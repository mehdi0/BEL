"""Runs the analysis on a project and aggregates the results (for reports, JSON and the web app)."""
import os
import time

from .engine import Analyzer
from . import project as project_mod

CONF_ORDER = {"high": 0, "medium": 1, "low": 2}

# kinds of modelling assumptions that can make an UNSAT wrong; the other kinds are informational
RISKY = ("unmodelled", "stored", "bounded", "contract", "integers")


def assumption_kind(text):
    if text.startswith("trusted contract of") or "adds no character" in text:
        return "contract-verified" if "(verified by differential tests)" in text else "contract"
    if text.startswith(("unmodelled call", "an unsupported construct", "an expression the engine")):
        return "unmodelled"
    if text.startswith("the record returned by"):
        return "stored"
    if text.startswith("the loop at"):
        return "bounded"
    if "mathematical integers" in text or "wrap-around is not modelled" in text or "numbers are modelled" in text:
        return "integers"
    return "info"


def site_tier(v):
    """'proven': UNSAT on the model alone; 'conditional': UNSAT, but resting on a risky assumption."""
    return "conditional" if any(assumption_kind(a) in RISKY for a in v.get("assumptions", ())) else "proven"


class Results:
    def __init__(self, proj, analyzers, spec, classifier, opts, elapsed):
        self.proj = proj
        self.secrets = None
        self.analyzers = analyzers          # [(language, Analyzer)]
        self.spec = spec
        self.classifier = classifier
        self.opts = opts
        self.elapsed = elapsed
        self.strict = bool(opts.get("strict")) if isinstance(opts, dict) else False
        items = []
        for lang, an in analyzers:
            for key, f in an.findings.items():
                items.append((an, key, f))
        items.sort(key=lambda t: (not t[2].attacker_controlled, CONF_ORDER.get(t[2].confidence, 3),
                                  t[1][1], t[2].line))
        # one finding per (file, line, CWE): e.g. yaml.load is both a data-flow sink and an unsafe API
        seen, uniq = set(), []
        for t in items:
            k = (t[1][1], t[2].line, t[2].cls.get("id"))
            if k not in seen:
                seen.add(k)
                uniq.append(t)
        self.items = uniq
        self.site_list = []
        for lang, an in analyzers:
            for key, v in an.sites.items():
                self.site_list.append((an, key, v))

    # ------------------------------------------------------------ views
    def findings(self, show_all=False):
        return [(i, an, f) for i, (an, k, f) in enumerate(self.items)
                if show_all or f.attacker_controlled]

    def hidden_count(self):
        return sum(1 for _, _, f in self.items if not f.attacker_controlled)

    def safe_sites(self):
        """No exploitable path: every path reaching the point is UNSAT, i.e. the modelled forbidden zone is
        unreachable under the model and the assumptions recorded for the site (site["assumptions"]).
        With strict mode, a proof that rests on a risky assumption does not count."""
        return [(an, k, v) for an, k, v in self.site_list if v["sat"] == 0 and v["unknown"] == 0
                and not (self.strict and site_tier(v) == "conditional")]

    def undecided_sites(self):
        """No witness found, but Z3 gave up (timeout) on at least one path: neither proof nor bug.
        With strict mode, also the proofs that rest on a risky assumption."""
        return [(an, k, v) for an, k, v in self.site_list if v["sat"] == 0 and (
            v["unknown"] > 0 or (self.strict and site_tier(v) == "conditional"))]

    def second_order(self):
        return [(i, an, f) for i, an, f in self.findings(True) if not f.attacker_controlled
                and f.evidence.startswith("second order")]

    def tiers(self):
        safe = self.safe_sites()
        cond = sum(1 for _, _, v in safe if site_tier(v) == "conditional")
        return len(safe) - cond, cond

    def verdict(self):
        parsed = sum(len(v) for v in self.proj.files.values())
        if not parsed:
            if self.proj.missing:
                return "NOTHING ANALYSED: " + "; ".join(self.proj.missing.values())
            if self.proj.errors:
                return (f"NOTHING ANALYSED: {len(self.proj.errors)} files could not be parsed "
                        f"(first error: {self.proj.errors[0][1]})")
            return "NOTHING ANALYSED: no C, Python or TypeScript/JavaScript files found"
        if self.findings():
            return "VULNERABLE"
        if any(an.incomplete for _, an in self.analyzers) or self.undecided_sites():
            return "PARTIAL (time or path limits reached: incomplete analysis)"
        if not self.site_list:
            return "NO SENSITIVE POINTS FOUND"
        proven, cond = self.tiers()
        second = len(self.second_order())
        tail = f"; {second} second-order paths through stored data (--show-all)" if second else ""
        if any(an.bounded for _, an in self.analyzers):
            return (f"NO EXPLOITABLE PATH up to the loop bound (bounded proof: {proven} points on the model alone, "
                    f"{cond} under listed assumptions{tail})")
        if cond:
            return (f"NO EXPLOITABLE PATH FOUND ({proven} points proven on the model alone, {cond} under listed "
                    f"assumptions{tail})")
        return f"NO EXPLOITABLE PATH (proven on the model alone at all {proven} points{tail})"

    def assumption_summary(self):
        """Every modelling assumption that some UNSAT answer depends on, with how many points depend on it."""
        count = {}
        for _, _, v in self.site_list:
            if v["sat"]:
                continue
            for a in v.get("assumptions", ()):
                count[a] = count.get(a, 0) + 1
        return sorted(count.items(), key=lambda t: (-t[1], t[0]))

    def model_notes(self):
        """Assumptions that hold for the whole run (the model itself)."""
        langs = sorted({an.lang for _, an in self.analyzers})
        out = [f"strings range over every character (control characters and Unicode included), up to "
               f"{self.spec.get('max_input_len', 4096)} characters",
               f"loops: {self.opts.get('bound', 8)} iterations unrolled, then one generic iteration under inductive "
               f"invariants (loops nested inside a generic iteration are not generalised)",
               "attacker input = entry-point parameters, argv, input(), HTTP request data",
               "forbidden zones are context-aware for SQL, HTML, shell and paths; other sinks use one marker "
               "pattern (see the README, section 'What a proof covers')",
               "sanitizers are trusted through their contract, only for the sink kinds they are listed for; "
               "contracts checked against the real functions are marked verified",
               "file paths follow POSIX rules (Linux, macOS): '\\' is not a folder separator "
               "(set \"path_platform\": \"windows\" in the spec for Windows servers)"]
        if any(x in langs for x in ("c", "cpp")):
            out.append("C / C++: machine integers (LP64: int 32 bits, long and size_t 64 bits): unsigned arithmetic "
                       "wraps, conversions follow C, signed overflow is a finding")
        if any(x in langs for x in ("java", "kotlin", "csharp", "go", "rust", "typescript", "php")):
            out.append("integer arithmetic in Java, Kotlin, C#, Go, Rust, PHP and JavaScript is modelled with "
                       "mathematical integers (no wrap-around)")
        return out

    def coverage(self):
        s = self.proj.summary()
        s.update({
            "entries": sum(len(an.entries_done) for _, an in self.analyzers),
            "timeouts": [t for _, an in self.analyzers for t in an.timeouts],
            "sites": len(self.site_list),
            "undecided": len(self.undecided_sites()),
            "proofs": sum(len(an.proofs) for _, an in self.analyzers),
            "elapsed_s": round(self.elapsed, 1),
            "catalog": self.classifier.catalog.label,
            "missing": self.proj.missing,
            "skipped_generated": len(self.proj.skipped_generated),
            "loops_generalised": sum(an.loops_generalised for _, an in self.analyzers),
            "skipped_files": self.proj.skipped,
        })
        return s

    # ------------------------------------------------------------ graph for the 3D map
    def graph(self):
        nodes, edges = {}, {}
        paths, site_paths = {}, {}          # finding id / site id -> node ids along its path (for "selected only")

        def node(nid, **kw):
            n = nodes.setdefault(nid, dict(id=nid, **kw))
            for k, v in kw.items():
                if k == "kind" and n.get("kind") == "entry":
                    continue
                n.setdefault(k, v)
            return n

        def edge(a, b, kind):
            k = (a, b)
            e = edges.setdefault(k, {"source": a, "target": b, "kind": kind, "count": 0})
            e["count"] += 1
            if kind == "vuln":
                e["kind"] = "vuln"

        for idx, (an, key, f) in enumerate(self.items):
            rel = an.m.rel
            chain, prev = [], None
            path_ids = []
            for ev in f.trace:
                file, line, note, kind, func = ev
                if kind in ("entry", "call"):
                    target_file = file
                    if kind == "call":
                        fn = an.m.functions.get(func)
                        target_file = fn.file if fn else file
                    nid = f"fn:{func}:{rel(target_file)}"
                    node(nid, label=func, kind="entry" if kind == "entry" else "func",
                         file=rel(target_file), lang=an.lang)
                    if prev:
                        edge(prev, nid, "vuln" if f.attacker_controlled else "weak")
                    prev = nid
                    path_ids.append(nid)
            sid = f"sink:{rel(f.file)}:{f.line}:{f.rule}"
            node(sid, label=f"{f.cls.get('id', '?')}", kind="vuln" if f.attacker_controlled else "weak",
                 file=rel(f.file), line=f.line, finding=idx, lang=an.lang,
                 title=f.cls.get("name", ""), confidence=f.confidence)
            if prev:
                edge(prev, sid, "vuln" if f.attacker_controlled else "weak")
            paths[idx] = path_ids + [sid]
        for si, (an, key, v) in enumerate(self.site_list):
            if v["sat"]:
                continue
            kind = "undecided" if v["unknown"] else "safe"
            rule, file, line = key
            smp = an.site_samples.get(key, {})
            rel = an.m.rel
            prev = None
            sp_ids = []
            for j, fn_name in enumerate(smp.get("calls", [])):
                fn = an.m.functions.get(fn_name)
                ffile = rel(fn.file) if fn else rel(file)
                if j == 0:
                    entry = smp.get("entry", fn_name).split(".")[-1]
                    nid = f"fn:{entry}:{rel(smp.get('entry_file', file))}"
                    node(nid, label=entry, kind="entry", file=rel(smp.get("entry_file", file)), lang=an.lang)
                else:
                    nid = f"fn:{fn_name}:{ffile}"
                    node(nid, label=fn_name, kind="func", file=ffile, lang=an.lang)
                if prev and prev != nid:
                    edge(prev, nid, "safe")
                prev = nid
                sp_ids.append(nid)
            sid = f"safe:{rel(file)}:{line}:{rule}"
            cls = self.classifier.classify(v["features"], v.get("explicit_cwe"))
            node(sid, label=cls.get("id", rule), kind=kind, file=rel(file), line=line, site=si,
                 lang=an.lang, title=cls.get("name", ""))
            if prev:
                edge(prev, sid, "safe")
            site_paths[si] = sp_ids + [sid]
        return {"nodes": list(nodes.values()), "edges": list(edges.values()), "paths": paths, "site_paths": site_paths}

    # ------------------------------------------------------------ input space of a finding or a safe site
    def space_for_finding(self, idx):
        an, key, f = self.items[idx]
        return an.space(an.site_samples[key])

    def space_for_site(self, si):
        an, key, v = self.site_list[si]
        return an.space(an.site_samples[key])


class Cancelled(Exception):
    pass


def run(path, spec, classifier, bound=8, entry=None, all_public=False, entry_timeout=20.0,
        exclude=(), include_tests=False, progress=None, should_stop=None, include_deps=False, on_check=None,
        scan_secrets=False):
    """progress(stage, i, n, what, fraction, findings_so_far, file) is called during the run.
    It may raise Cancelled to stop the analysis. on_check(event) receives every solver query."""
    t0 = time.monotonic()
    PARSE_W = 0.08

    def p_parse(i, n, f):
        if should_stop is not None and should_stop():
            raise Cancelled()
        if progress:
            progress("parsing", i, n, os.path.basename(f), PARSE_W * (i + 1) / max(1, n), 0, f)

    proj = project_mod.load(path, exclude, include_tests, progress=p_parse, include_deps=include_deps)
    analyzers = []
    sizes = {lang: max(1, len(p.functions) + sum(len(m) for m in p.classes.values()))
             for lang, p in proj.programs.items()}
    total = sum(sizes.values()) or 1
    done_w, found = 0.0, 0
    for lang, prog in proj.programs.items():
        an = Analyzer(prog, spec, classifier, bound=bound, entry_timeout=entry_timeout)
        an.should_stop = should_stop
        if on_check is not None:
            def oc(rule, file, line, res, viol, an=an):
                on_check({"rule": rule, "file": an.m.rel(file), "line": line, "result": res,
                          "formula": an._pretty(viol)[:90], "code": an.m.line_text(file, line)[:70]})
            an.on_check = oc
        share = sizes[lang] / total

        def p_an(i, n, fn, lang=lang, an=an, share=share, base=done_w, prev=found):
            if progress:
                frac = PARSE_W + (1 - PARSE_W) * (base + share * i / max(1, n))
                progress("analysing " + lang, i, n, fn.qualname or fn.name, frac,
                         prev + len(an.findings), fn.file)

        an.run(only=entry, all_public=all_public, progress=p_an)
        if should_stop is not None and should_stop():
            raise Cancelled()
        analyzers.append((lang, an))
        done_w += share
        found += len(an.findings)
    secrets = None
    if scan_secrets:
        from . import secrets_scan
        if progress:
            progress("searching secrets", 0, 1, "keys, tokens, passwords, URLs, IPs, e-mails", 0.99, found, "")
        secrets = secrets_scan.scan(path, include_tests=include_tests, include_deps=include_deps, exclude=exclude)
    if progress:
        progress("done", 1, 1, "", 1.0, found, "")
    R = Results(proj, analyzers, spec, classifier, {"bound": bound}, time.monotonic() - t0)
    R.secrets = secrets
    return R
