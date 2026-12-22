"""Text report (with light ANSI colours) and JSON report."""
import json
import os
import sys

from . import architecture, attack
from .results import RISKY, assumption_kind, site_tier, strict_rejects

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def c(txt, code):
    return f"\033[{code}m{txt}\033[0m" if USE_COLOR else txt


RED, GREEN, YEL, CYAN, DIM, BOLD = "31;1", "32;1", "33", "36", "2", "1"


def _cls_line(cls):
    if cls.get("cwe") is None:
        feats = ", ".join(f"{k}={v}" for k, v in cls.get("features", {}).items())
        return f"UNCLASSIFIED (features: {feats})"
    chain = " <- ".join(f"CWE-{x}" for x in cls.get("chain", [])) or cls["id"]
    tag = {"specific": "", "generic": " [generic classification]", "explicit": " [CWE set by the spec]"}
    return f"{cls['id']} {cls['name']}{tag.get(cls['match'], '')}\n      MITRE hierarchy: {chain}"


PROTECTION = {"protected": "check seen", "none": "NO CHECK SEEN", "verify": "to verify", "local": "local"}


def entry_list(R) -> list:
    """The entry points, the ones with no check that reach a sensitive point first."""
    out = []
    rank = {"none": 0, "verify": 1, "protected": 2, "local": 3}
    for e in sorted(architecture.entry_points(R), key=lambda e: (rank[e["protection"]], not e["findings"], -e["sites"], e["file"], e["line"])):
        what = f"{e['method']} {e['path']}".strip() or e["name"]
        out.append(f"   {PROTECTION[e['protection']]:<14} {e['kind']:<8} {what:<44} {e['file']}:{e['line']}   "
                   f"{e['sites']} sensitive points" + (f", {len(e['findings'])} findings" if e["findings"] else "")
                   + (f"   [{e['protected_by']}]" if e["protected_by"] and e["protection"] != "local" else ""))
    return out


def text_report(R, show_all=False, entries=False) -> str:
    out = []
    cov = R.coverage()
    v = R.verdict()
    col = RED if v.startswith(("VULN", "NOTHING")) else (GREEN if v.startswith("NO EXPLOITABLE") else YEL)
    out.append(c("=" * 78, DIM))
    out.append(c(" BEL ", BOLD) + f" {cov['root']}")
    out.append(c("=" * 78, DIM))
    out.append(f"VERDICT: {c(v, col)}")
    langs = ", ".join(f"{k}: {n} files" for k, n in cov["files_by_language"].items()) or "no supported files"
    out.append(c(f"coverage: {langs}; {cov['functions']} functions; {cov['entries']} entry points; "
                 f"{cov['sites']} sensitive points; {cov['proofs']} UNSAT proofs; {cov['elapsed_s']} s", DIM))
    if cov["parse_errors"] or cov["unsupported_constructs"]:
        out.append(c(f"          {cov['parse_errors']} files could not be parsed, "
                     f"{cov['unsupported_constructs']} unsupported constructs (modelled as opaque)", DIM))
    if cov["timeouts"]:
        out.append(c(f"          time or memory limit hit on: {', '.join(cov['timeouts'][:6])}"
                     f"{' ...' if len(cov['timeouts']) > 6 else ''}", YEL))
    for why in cov.get("missing", {}).values():
        out.append(c(f"NOT ANALYSED: {why}", RED))
    out.append(c(f"CWE catalog: {cov['catalog']}", DIM))
    eps = architecture.entry_points(R)
    if eps:
        n = {k: sum(e["protection"] == k for e in eps) for k in PROTECTION}
        out.append(c(f"entry points: {len(eps)} ({n['protected']} with an access check, {n['none']} with no check seen, "
                     f"{n['verify']} to verify, {n['local']} local)" + ("" if entries else "; list them with --entry-points"), DIM))
        if entries:
            out += entry_list(R)
            out.append(c("   'no check seen' means in this code: a proxy or a gateway in front of it is not visible here", DIM))
    out.append("")
    fl = R.findings(show_all)
    for n, (i, an, f) in enumerate(fl, 1):
        rel = an.m.rel
        out.append(c(f"[{n}] {_cls_line(f.cls)}", RED if f.attacker_controlled else YEL))
        out.append(f"    where:       {rel(f.file)}:{f.line}   {c(f.sink, CYAN)}")
        out.append(f"    entry point: {f.entry}()  [{rel(f.entry_file)}]")
        if f.features.get("property") == "authz" or f.confidence != "high":
            out.append(f"    confidence:  {f.confidence}  ({f.evidence})")
        if not f.attacker_controlled and not f.evidence.startswith(("second order", "unknown provenance", "advisory: ")):
            out.append(c("    note:        depends only on internal state, not on attacker input", YEL))
        out.append("    ATTACK VECTOR:")
        for k, t in attack.lines(attack.describe(f)):
            out.append(f"      {k + ':':<16} {t}")
        out.append("    EXPLOITATION PATH:")
        for (file, line, note, kind, func) in f.trace:
            mark = {"entry": ">", "call": "->", "branch": " |", "sink": "!!", "raise": " x"}.get(kind, " ")
            code = an.m.line_text(file, line)
            out.append(f"      {mark:>2} {rel(file)}:{line:<5} {note}")
            if kind in ("entry", "sink", "branch") and code:
                out.append(c(f"           {code[:90]}", DIM))
        out.append("    EXPLOITABILITY CONDITIONS (reduced: no condition implied by the others):")
        labels = {"attacker": "attacker must", "auth": "access control", "state": "system state"}
        any_c = False
        for k in ("attacker", "auth", "state"):
            for t in f.conditions[k]:
                out.append(f"      [{labels[k]}] {t}")
                any_c = True
        if not any_c:
            out.append("      none: any input that reaches this point exploits it")
        if f.power:
            out.append(f"    ATTACKER POWER: {f.power}")
        wit = [f"{k} = {v}" for k, (cat, v) in f.witness.items() if cat == "attacker"][:6]
        if wit:
            out.append("    WITNESS (concrete input that proves it): " + "; ".join(wit))
        out.append(f"    REPRODUCE: {c(f.reproducer, CYAN)}")
        out.append(f"    FIX:       {f.guard}")
        out.append("")
    hidden = R.hidden_count()
    if hidden and not show_all:
        out.append(c(f"({hidden} violations with no direct path from the attacker (internal state, stored data, advisory "
                     f"notes): use --show-all to see them)", DIM))
    safe = R.safe_sites()
    if safe:
        out.append(c(f"SENSITIVE POINTS WITH NO EXPLOITABLE PATH ({len(safe)}): UNSAT for the modelled property, "
                     f"under the assumptions listed", GREEN))
        for an, (rule, file, line), v in safe[:40]:
            cls = R.classifier.classify(v["features"], v.get("explicit_cwe"))
            asm = sorted(v.get("assumptions", ()), key=lambda a: (assumption_kind(a) not in RISKY, a))
            tier = {"proven": "proven", "tested": "tested"}.get(site_tier(v), "assumes")
            out.append(f"   ok  {an.m.rel(file)}:{line:<5} {cls['id']:<10} {tier:<8}"
                       f"{v['unsat']} paths, all UNSAT   {c(an.m.line_text(file, line)[:60], DIM)}")
            for a in asm[:3]:
                out.append(c(f"         assumes: {a}", DIM))
            if len(asm) > 3:
                out.append(c(f"         ... {len(asm) - 3} more assumptions (JSON report)", DIM))
        if len(safe) > 40:
            out.append(c(f"   ... {len(safe) - 40} more", DIM))
    und = R.undecided_sites()
    if und:
        out.append(c(f"UNDECIDED ({len(und)}): no witness, but Z3 hit its time or memory limit on some paths"
                     + (", or (--strict) the proof rests on a risky assumption" + (" or on tested contracts" if R.strict == "proof" else "") if R.strict else "")
                     + " (neither a proof nor a bug)", YEL))
        for an, (rule, file, line), v in und[:40]:
            cls = R.classifier.classify(v["features"], v.get("explicit_cwe"))
            out.append(f"   ??  {an.m.rel(file)}:{line:<5} {cls['id']:<10} "
                       f"{v['unsat']} UNSAT, {v['unknown']} unknown   {c(an.m.line_text(file, line)[:60], DIM)}")
    if getattr(R, "secrets", None):
        sc = R.secrets
        out.append("")
        out.append(c(f"SECRETS ({len(sc['secrets'])}) - pattern matching, values masked:", RED if sc["secrets"] else GREEN))
        for x in sc["secrets"][:60]:
            out.append(f"   {x['severity']:<8} {x['file']}:{x['line']:<5} {x['kind']:<18} {x['masked']}")
        by = {}
        for it in sc["indicators"]:
            by.setdefault(it["kind"], []).append(it)
        for kind, label in (("url", "URLs"), ("ip", "IP addresses"), ("email", "e-mail addresses")):
            items = by.get(kind, [])
            if not items:
                continue
            out.append(c(f"{label.upper()} ({len(items)}):", CYAN))
            for it in items[:25]:
                extra = f" [{it.get('scope')}]" if kind == "ip" else (" [internal]" if it.get("internal") else "")
                loc = it["locations"][0]
                out.append(f"   {it['value'][:90]}{extra}  x{it['count']}  ({loc['file']}:{loc['line']})")
            if len(items) > 25:
                out.append(c(f"   ... {len(items) - 25} more", DIM))
    out.append("")
    out.append(c("MODEL: what every proof above assumes", BOLD))
    for n in R.model_notes():
        out.append(c(f"   - {n}", DIM))
    summ = R.assumption_summary()
    if summ:
        out.append(c(f"ASSUMPTIONS SOME PROOFS DEPEND ON ({len(summ)}):", BOLD))
        for a, n in summ[:25]:
            out.append(c(f"   {n:>3} pts  {a}", DIM))
        if len(summ) > 25:
            out.append(c(f"   ... {len(summ) - 25} more in the JSON report", DIM))
    return "\n".join(out)


def json_report(R, show_all=False) -> str:
    out = {"verdict": R.verdict(), "coverage": R.coverage(), "model": R.model_notes(),
           "assumptions": [{"assumption": a, "points": n} for a, n in R.assumption_summary()],
           "entry_points": architecture.entry_points(R), "findings": [], "safe_sites": [], "undecided_sites": []}
    for i, an, f in R.findings(show_all):
        rel = an.m.rel
        out["findings"].append({
            "id": i, "classification": f.cls, "features": f.features, "file": rel(f.file), "line": f.line,
            "sink": f.sink, "entry": f.entry, "entry_file": rel(f.entry_file),
            "attacker_controlled": f.attacker_controlled, "confidence": f.confidence, "evidence": f.evidence,
            "trace": [{"file": rel(a), "line": b, "note": n, "kind": k, "func": fn,
                       "code": an.m.line_text(a, b)} for a, b, n, k, fn in f.trace],
            "conditions": f.conditions, "power": f.power,
            "witness": {k: {"category": cat, "value": v} for k, (cat, v) in f.witness.items()},
            "reproducer": f.reproducer, "fix": f.guard, "attack_vector": attack.describe(f),
        })
    for si, (an, (rule, file, line), v) in enumerate(R.site_list):
        if v["sat"]:
            continue
        strict_und = strict_rejects(R.strict, v)
        out["undecided_sites" if v["unknown"] or strict_und else "safe_sites"].append({"site": si, "rule": rule, "file": an.m.rel(file), "line": line,
                                  "code": an.m.line_text(file, line), "paths_unsat": v["unsat"],
                                  "unknown": v["unknown"],
                                  "assumptions": sorted(v.get("assumptions", ())),
                                  "tier": site_tier(v),
                                  "classification": R.classifier.classify(v["features"], v.get("explicit_cwe"))})
    if getattr(R, "secrets", None) is not None:
        from .secrets_scan import public
        out["secrets"] = public(R.secrets)          # values masked: safe to share
    return json.dumps(out, indent=2, ensure_ascii=False, default=str)
