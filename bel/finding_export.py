"""
Single-finding export (JSON) made for a second reviewer, human or AI: everything needed to decide whether
the finding is a true or a false positive and to write test payloads, in one self-contained file.

Contents: the finding as reported; the full source of every function on the exploitation path (numbered
lines); the entry point with its decorators / middlewares and which parameters the attacker controls; the
rule that fired (sinks, sanitizers, the forbidden zone); the formal part (SMT-LIB of path condition,
violation and assumptions, the witness, variable categories); what the engine saw about authorization;
related findings and proven-safe sites in the same file; the file header (imports = framework); payload
starters for the sink kind; and a brief telling the reviewer what to check.
"""
import json
import re
import time

import z3

from . import ir, __version__

MAX_FN_LINES = 220

PAYLOADS = {
    "sql": ["'", "' OR '1'='1", "1 OR 1=1", "' UNION SELECT NULL-- -", "1 AND SLEEP(5)", "1;SELECT pg_sleep(5)--"],
    "shell": [";id", "|id", "$(id)", "`id`", "&& whoami", "; sleep 5"],
    "path": ["../../../../../../../../../../etc/passwd", "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
             "....//....//....//....//....//....//etc/passwd", "/etc/passwd", "../config.py",
             "..\\..\\..\\windows\\win.ini"],
    "include": ["../../../../etc/passwd", "php://filter/convert.base64-encode/resource=index.php",
                "data://text/plain,<?php echo 'BEL_TEST'; ?>"],
    "url": ["http://127.0.0.1:22/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "file:///etc/passwd",
            "http://YOUR-COLLABORATOR-HOST/"],
    "url_stored": ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:6379/"],
    "redirect": ["https://example.org/", "//example.org/", "https:example.org", "/\\example.org"],
    "html": ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "<svg onload=alert(1)>"],
    "code": ["1+1", "__import__('os').system('id')", "require('child_process').execSync('id')", "phpinfo()"],
    "template": ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}"],
    "deserialization": ["(build a harmless gadget with ysoserial / phpggc / ysoserial.net that only performs a DNS "
                        "lookup to your own collaborator host)"],
    "xml": ["<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/hostname\">]><x>&e;</x>"],
    "format": ["%x%x%x%x", "%n", "%s%s%s%s"],
    "regex": ["(a+)+$", ".*", "["],
    "redos": ["a" * 40 + "!"],
    "nosql": ["{\"$ne\": null}", "{\"$gt\": \"\"}", "{\"$where\": \"sleep(5000)\"}"],
    "mass_assign": ["(add privileged fields to the body: role, isAdmin, permissions, ownerId, id)"],
    "prototype": ["{\"__proto__\": {\"polluted\": \"yes\"}}", "{\"constructor\": {\"prototype\": {\"polluted\": \"yes\"}}}"],
}

BRIEF = [
    "Decide whether this finding is a TRUE or a FALSE positive, reading the code in `code.functions` first, "
    "not only the summary.",
    "The engine proved the forbidden zone reachable IN ITS MODEL of the code (see `formal`). False positives come "
    "from what the model does not know: check for validation, sanitizers or type conversions the engine did not "
    "recognise (they would appear in the code but not in `rule.sanitizers`), framework protections (ORM "
    "parameter binding, template auto-escaping, model binding to numeric types, global middlewares or filters, "
    "security config such as Spring Security / ASP.NET authorization policies / Laravel route groups), and "
    "whether the entry point is really exposed (route registered, not dead code, not admin-only by "
    "configuration outside these files).",
    "If it is real: explain the impact, give the exact HTTP request(s) or input to reproduce it against a "
    "system the user is authorised to test (start from `reproduce` and `payloads`; prefer harmless proofs such "
    "as time delays, canary strings or out-of-band callbacks to the user's own host), and propose a fix.",
    "If it is a false positive: say which line makes it safe and why, so the rule can be improved.",
    "If the answer depends on code that is not included (a called function, a config file, a middleware), say "
    "which file / symbol is needed.",
]


def _max_line(stmts):
    m = 0

    def walk(x):
        nonlocal m
        if isinstance(x, list):
            for y in x:
                walk(y)
            return
        if not hasattr(x, "__dataclass_fields__"):
            return
        ln = getattr(x, "line", None)
        if isinstance(ln, int):
            m = max(m, ln)
        for k in x.__dataclass_fields__:
            walk(getattr(x, k))
    walk(stmts)
    return m


def _all_functions(m):
    for fn in m.functions.values():
        yield fn
    for methods in m.classes.values():
        yield from methods.values()


def _numbered(m, file, a, b):
    lines = m.files.get(file) or []
    a, b = max(1, a), min(len(lines), b)
    return [f"{i:>5}  {lines[i - 1]}" for i in range(a, b + 1)]


def _function_code(m, fn):
    lines = m.files.get(fn.file) or []
    end = _max_line(fn.body) or fn.line
    end = min(len(lines), end + 2, fn.line + MAX_FN_LINES)
    start = fn.line
    # include decorators / annotations right above the signature
    while start > 1 and re.match(r"^\s*(@|\[|#\[)", lines[start - 2] if start - 2 < len(lines) else ""):
        start -= 1
    return {"function": fn.qualname or fn.name, "file": m.rel(fn.file), "start_line": start, "end_line": end,
            "truncated": end - fn.line >= MAX_FN_LINES, "code": _numbered(m, fn.file, start, end)}


def _find_fn(m, name, file=None, line=None):
    best = None
    for fn in _all_functions(m):
        if name in (fn.name, fn.qualname) or (fn.qualname or "").endswith(f".{name}"):
            if file is None or fn.file == file:
                if line is None or fn.line <= line:
                    if best is None or fn.line > best.line:
                        best = fn
    return best


def _smt(exprs):
    s = z3.Solver()
    for e in exprs:
        try:
            s.add(e)
        except Exception:
            pass
    try:
        return s.to_smt2()
    except Exception:
        return "\n".join(str(e) for e in exprs)


def _route(entry):
    m = re.match(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|ALL|ANY|ACTION)\s+(\S*)", entry or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def _request_template(entry, params, sink_kind, witness, routes=None):
    verb, path = _route(entry)
    if verb is None and routes:
        verb, path = routes[0]          # rotta letta dal decoratore (Python: Flask / FastAPI)
    if verb is None:
        return None
    attacker = [p for p in params if p["controlled_by"] == "attacker"]
    pl = (PAYLOADS.get(sink_kind) or ["PAYLOAD"])[0]
    q = []
    p2 = path or "/"
    for p in attacker:
        if "{" + p["name"] + "}" in p2:
            p2 = p2.replace("{" + p["name"] + "}", "PAYLOAD" if p is attacker[0] else "1")
        else:
            q.append(f"{p['name']}=PAYLOAD")
    form, body_json = [], []
    for k in witness:
        fm = re.search(r"""(?:form\.get|_POST|request\.form)\W+(\w+)""", k)
        jm = re.search(r"""(?:get_json\(\)|request\.json|req\.body|body)\W+(\w+)""", k)
        if fm and verb not in ("GET", "DELETE"):
            if fm.group(1) not in form:
                form.append(fm.group(1))
            continue
        if jm and verb not in ("GET", "DELETE"):
            if jm.group(1) not in body_json:
                body_json.append(jm.group(1))
            continue
        mm = re.search(r"""(?:args\.get|query|getParameter|input|Query|_GET|_POST|_REQUEST|form\.get)\W+(\w+)""", k)
        if mm and f"{mm.group(1)}=" not in " ".join(q):
            q.append(f"{mm.group(1)}=PAYLOAD")
    url = "http://TARGET" + (p2 if p2.startswith("/") else "/" + p2) + ("?" + "&".join(q) if q else "")
    method = "GET" if verb in ("ACTION", "ALL", "ANY") else verb
    return {"method": method, "url": url, "curl": f"curl -i -X {method} '{url}'", "form": form, "json": body_json,
            "note": f"replace PAYLOAD with a URL-encoded value from `payloads`, e.g. {pl!r}; add the session cookie "
                    f"or token of a normal user when the route needs a login"}


def finding_json(app, fid):
    R = app.R
    an, key, f = R.items[fid]
    m = an.m
    rel = m.rel
    data_f = next(x for x in app.data["findings"] if x["id"] == fid)
    c = f.cls or {}
    cwe = c.get("cwe")
    cat = app.clf.catalog
    cwe_info = cat.w.get(str(cwe), {}) if cwe else {}

    # ---- entry point and parameters
    entry_fn = None
    for fn in _all_functions(m):
        if f.entry in (fn.qualname, fn.name) and fn.file == f.entry_file:
            entry_fn = fn
            break
    if entry_fn is None:
        entry_fn = next((fn for fn in _all_functions(m) if f.entry in (fn.qualname, fn.name)), None)
    params = []
    if entry_fn is not None:
        for p in entry_fn.params:
            params.append({"name": p.name, "kind": p.kind,
                           "controlled_by": "framework (only its request parts listed in rule.sources are the attacker's)"
                           if p.kind == "state" else "attacker"})

    # ---- code of every function on the path
    funcs, seen = [], set()
    if entry_fn is not None:
        funcs.append(_function_code(m, entry_fn))
        seen.add(id(entry_fn))
    for file, line, note, kind, fname in f.trace:
        if kind == "entry":
            continue
        cand = None
        if kind == "call":
            cand = _find_fn(m, fname)
        elif fname:
            cand = _find_fn(m, fname, file, line)
        if cand is not None and id(cand) not in seen:
            seen.add(id(cand))
            funcs.append(_function_code(m, cand))
    snippets = []
    for file, line, note, kind, fname in f.trace:
        snippets.append({"file": rel(file), "line": line, "step": note, "kind": kind,
                         "context": _numbered(m, file, line - 6, line + 6)})

    # ---- the rule that fired
    chk = next((x for x in app.spec["checks"] if x["id"] == f.rule.replace("-stored", "")), {})

    def lang_list(v):
        return v.get(an.lang, []) if isinstance(v, dict) else (v or [])
    srcs = app.spec.get("sources", {})
    rule = {"id": f.rule, "kind": chk.get("kind"), "sink_kind": f.features.get("sink_kind"),
            "sink_patterns": lang_list(chk.get("sinks")), "sanitizers_known": lang_list(chk.get("sanitizers")),
            "forbidden_zone": {k: chk[k] for k in ("payload_contains", "attacker_controls_prefix", "min_length")
                               if k in chk},
            "sources": {"calls": lang_list(srcs.get("calls")), "names": lang_list(srcs.get("names"))[:60]},
            "guard": chk.get("guard")}

    # ---- formal part
    witness = {k: {"category": cat_, "value": v} for k, (cat_, v) in f.witness.items()}
    formal = {
        "solver": "Z3 " + z3.get_version_string(),
        "meaning": "SAT of (path_condition AND violation AND assumptions) = a concrete input exists that follows "
                   "the path and enters the forbidden zone; `witness` is that input",
        "path_condition_smt2": _smt(list(f.pc)),
        "violation": str(f.violation) if f.violation is not None else None,
        "assumptions_smt2": _smt(list(f.assume)) if f.assume else "",
        "full_query_smt2": _smt(list(f.pc) + ([f.violation] if f.violation is not None else []) + list(f.assume)),
        "variables": {k: v for k, v in (f.cats or {}).items()},
        "witness": witness,
        "minimal_conditions": f.conditions,
        "confidence": f.confidence,
        "evidence": f.evidence,
    }

    # ---- related information in the same file
    related = [{"id": i, "cwe": (g.cls or {}).get("id"), "line": g.line, "entry": g.entry}
               for i, (a2, k2, g) in enumerate(R.items) if g.file == f.file and i != fid][:30]
    safe_same_rule = []
    for si, (a3, (rl, file, line), v) in enumerate(R.site_list):
        if file == f.file and rl == f.rule and not v["sat"]:
            safe_same_rule.append({"line": line, "code": a3.m.line_text(file, line),
                                   "status": "undecided" if v["unknown"] else "no exploitable path (UNSAT under the model)",
                                   "assumptions": sorted(v.get("assumptions", ()))})
    header = _numbered(m, f.file, 1, 40)

    sink_kind = f.features.get("sink_kind") or f.features.get("property")
    doc = {
        "format": "BEL finding export v1",
        "tool": {"name": "BEL", "version": __version__},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "scanned_path": app.path,
        "language": an.lang,
        "ai_brief": BRIEF,
        "finding": data_f,
        "classification": {"id": c.get("id"), "name": c.get("name"), "chain": c.get("chain"),
                           "match": c.get("match"), "description": cwe_info.get("description", ""),
                           "url": f"https://cwe.mitre.org/data/definitions/{cwe}.html" if cwe else None},
        "entry_point": {"name": f.entry, "file": rel(f.entry_file), "line": entry_fn.line if entry_fn else None,
                        "decorators_and_middlewares": entry_fn.decorators if entry_fn else [],
                        "parameters": params},
        "code": {"functions_on_path": funcs, "steps": snippets, "file_header": header},
        "rule": rule,
        "formal": formal,
        "authorization_seen": {"entry_decorator": next((d for d in (entry_fn.decorators if entry_fn else [])
                                                        if re.search(r"auth|role|perm|admin|guard|secured|can:", d, re.I)),
                                                       None),
                               "evidence": f.evidence if f.features.get("property") == "authz" else None},
        "related": {"other_findings_same_file": related, "same_rule_not_vulnerable_same_file": safe_same_rule[:30]},
        "reproduce": {"engine_reproducer": f.reproducer,
                      "http_request_template": _request_template(f.entry, params, sink_kind, witness,
                                                                 getattr(entry_fn, "http_routes", None) if entry_fn else None)},
        "payloads": {"sink_kind": sink_kind, "starters": PAYLOADS.get(sink_kind, []),
                     "note": "only against systems you own or are authorised to test"},
        "fix": f.guard,
    }
    slug = re.sub(r"[^A-Za-z0-9]+", "-", f"{c.get('id', 'finding')}-{rel(f.file).split('/')[-1]}-{f.line}").strip("-")
    return json.dumps(doc, indent=2, ensure_ascii=False, default=str).encode("utf-8"), f"bel-{slug}.json"
