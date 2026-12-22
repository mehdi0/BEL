"""
BEL inside the local loop of a coding agent (Claude Code, opencode, or any other) and of git.

  bel check [PATH] --changed          only the entry points that reach the files changed since the last commit
  bel agent install claude-code       hook at the end of the agent's turn + MCP server
  bel agent install opencode          MCP server in opencode.json
  bel agent install pre-commit        git hook
  bel mcp [PATH]                      MCP server on standard input / output

What blocks is narrow on purpose: a finding that is NEW (not in the baseline) and has HIGH confidence. The rest is shown.
What BEL could not decide or analyse is always said, so an agent cannot read silence as a proof. Accepting a finding means
changing .bel/baseline.json, a file under version control: every check reports that change for a person to review.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys

from . import attack

BASELINE = os.path.join(".bel", "baseline.json")
# files that decide what BEL reports, or whether it runs at all: a change here is for a person to look at
CONTROL = (".bel/", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json", "opencode.json", "opencode.jsonc",
           ".pre-commit-config.yaml", ".github/workflows/")


# ------------------------------------------------------------------ git
def _git(root, *args):
    try:
        r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def changed_files(path, ref="HEAD"):
    """Absolute paths of the files changed since `ref`, untracked ones included; None when there is no git history."""
    root = path if os.path.isdir(path) else os.path.dirname(path) or "."
    top = _git(root, "rev-parse", "--show-toplevel")
    if top is None:
        return None
    top = top.strip()
    out = _git(top, "diff", "--name-only", "-z", "--diff-filter=d", ref, "--")
    if out is None:                                     # no commit yet: everything tracked is new
        out = _git(top, "ls-files", "-z") or ""
    new = _git(top, "ls-files", "-z", "--others", "--exclude-standard") or ""
    return sorted({os.path.realpath(os.path.join(top, f)) for f in (out + new).split("\0") if f})


# ------------------------------------------------------------------ baseline
def fingerprint(an, f) -> str:
    """The same finding after lines moved: class, file and the text of the vulnerable line."""
    cid = (f.cls or {}).get("id") or f.rule
    return hashlib.sha256(f"{cid}|{an.m.rel(f.file)}|{an.m.line_text(f.file, f.line).strip()}".encode()).hexdigest()[:32]


def read_baseline(file):
    try:
        with open(file, encoding="utf-8") as fh:
            return {x["fingerprint"] for x in json.load(fh).get("accepted", [])}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return set()


def write_baseline(file, R):
    items = {}
    for _, an, f in R.findings():
        items.setdefault(fingerprint(an, f), {"fingerprint": fingerprint(an, f), "class": (f.cls or {}).get("id"),
                                              "file": an.m.rel(f.file), "code": an.m.line_text(f.file, f.line)[:160]})
    os.makedirs(os.path.dirname(os.path.abspath(file)), exist_ok=True)
    with open(file, "w", encoding="utf-8") as fh:
        json.dump({"about": "Findings accepted for now (bel check --update-baseline). Review every change to this file.",
                   "accepted": sorted(items.values(), key=lambda x: (x["file"], str(x["class"]), x["fingerprint"]))},
                  fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return len(items)


# ------------------------------------------------------------------ the answer
def summary(R, known=(), block="high", scope="", control=()) -> dict:
    new, old = [], 0
    for _, an, f in R.findings():
        fp = fingerprint(an, f)
        if fp in known:
            old += 1
            continue
        v = attack.describe(f)
        wit = {k: val for k, (cat, val) in f.witness.items() if cat == "attacker"}
        new.append({
            "id": fp[:12], "class": (f.cls or {}).get("id"), "name": (f.cls or {}).get("name"), "file": an.m.rel(f.file),
            "line": f.line, "code": an.m.line_text(f.file, f.line)[:200], "confidence": f.confidence,
            "blocks": block == "any" or (block == "high" and f.confidence == "high"),
            "severity": v["severity"], "enters_through": v["channel"], "entry": f.entry,
            "path": [f"{an.m.rel(a)}:{b} {n}" for a, b, n, k, _ in f.trace if k in ("entry", "call", "sink", "writer")],
            "input_that_proves_it": dict(list(wit.items())[:4]), "why": f.power, "evidence": f.evidence, "fix": f.guard})
    new.sort(key=lambda x: (not x["blocks"], {"high": 0, "medium": 1}.get(x["confidence"], 2), x["file"], x["line"]))
    cov = R.coverage()
    und = [f"{an.m.rel(k[1])}:{k[2]} {R.classifier.classify(v['features'], v.get('explicit_cwe')).get('id')}"
           for an, k, v in R.undecided_sites()]
    return {"new": new, "accepted_before": old, "blocking": sum(x["blocks"] for x in new), "undecided": und,
            "not_finished": cov["timeouts"], "not_parsed": [R.proj.root and os.path.relpath(f, R.proj.root) for f, _ in R.proj.errors],
            "languages_missing": list(cov.get("missing", {}).values()), "entries": cov["entries"], "scope": scope,
            "control_changed": list(control)}


def text(s) -> str:
    out = []
    n, b = len(s["new"]), s["blocking"]
    head = f"BEL: {n} new finding{'s' if n != 1 else ''}, {b} to fix now" if n else "BEL: no new finding"
    out.append(head + (f" ({s['scope']})" if s["scope"] else "") + (f"; {s['accepted_before']} already in the baseline" if s["accepted_before"] else ""))
    for x in s["new"][:12]:
        out.append("")
        out.append(f"[{'FIX' if x['blocks'] else 'CHECK'}] {x['class']} {x['name']}")
        out.append(f"  at      {x['file']}:{x['line']}   {x['code']}")
        out.append(f"  enters  {x['enters_through']}, {x['entry']}; confidence {x['confidence']}, severity {x['severity']}; id {x['id']}")
        if x["why"]:
            out.append(f"  why     {x['why']}")
        if x["input_that_proves_it"]:
            out.append("  input   " + "; ".join(f"{k} = {v}" for k, v in x["input_that_proves_it"].items())[:300])
        if x["evidence"]:
            out.append(f"  note    {x['evidence'][:300]}")
        out.append(f"  fix     {x['fix']}")
    if n > 12:
        out.append(f"\n... {n - 12} more: bel check --json")
    out.append("")
    if s["undecided"]:
        out.append(f"Undecided, neither a bug nor a proof ({len(s['undecided'])}): " + ", ".join(s["undecided"][:8]) + (" ..." if len(s["undecided"]) > 8 else ""))
    if s["not_finished"]:
        out.append(f"Not finished, time or memory limit ({len(s['not_finished'])}): " + ", ".join(s["not_finished"][:6]) + (" ..." if len(s["not_finished"]) > 6 else ""))
    if s["not_parsed"]:
        out.append(f"Not parsed ({len(s['not_parsed'])}): " + ", ".join(map(str, s["not_parsed"][:6])))
    out += [f"Not analysed: {w}" for w in s["languages_missing"]]
    if s["control_changed"]:
        out.append("FOR A PERSON: this change also touches files that decide what BEL reports or when it runs: "
                   + ", ".join(s["control_changed"][:8]) + ". Do not accept findings or change these files without asking.")
    if not n:
        out.append(f"{s['entries']} entry points analysed. This is not a proof that the code is secure: BEL checks the classes of "
                   "weakness it knows.")
    return "\n".join(out)


def check(path, spec, clf, args):
    """Runs the analysis for `bel check`; returns (summary, Results or None)."""
    from . import results
    path = os.path.abspath(os.path.expanduser(path))
    root = path if os.path.isdir(path) else os.path.dirname(path)
    base = args.baseline or os.path.join(root, BASELINE)
    touching, scope, control = None, "", []
    if args.files:
        touching = {os.path.realpath(os.path.join(root, f)) for f in args.files}
        scope = f"{len(touching)} files given"
    elif args.changed is not None:
        ch = changed_files(path, args.changed)
        if ch is None:
            scope = "whole project: no git history here"
        else:
            top = os.path.realpath((_git(root, "rev-parse", "--show-toplevel") or root).strip())
            rels = [os.path.relpath(f, top).replace(os.sep, "/") for f in ch]
            control = [r for r in rels if any(r == c or (c.endswith("/") and r.startswith(c)) for c in CONTROL)]
            touching = set(ch)
            scope = f"entry points reaching {len(touching)} changed files"
    R = results.run(path, spec, clf, bound=args.bound, entry_timeout=args.timeout, exclude=tuple(args.exclude or ()),
                    include_tests=args.include_tests, touching=touching)
    if args.update_baseline:
        n = write_baseline(base, R)
        return {"written": base, "accepted": n}, R
    return summary(R, read_baseline(base), args.block, scope, control), R


# ------------------------------------------------------------------ running BEL from the hook and the server
def _bel(*argv, cwd=None):
    from .supervise import _command
    env = dict(os.environ)
    if not getattr(sys, "frozen", False):
        env["PYTHONPATH"] = os.pathsep.join(x for x in (os.path.dirname(os.path.dirname(os.path.abspath(__file__))), env.get("PYTHONPATH")) if x)
    env.pop("BEL_CHILD", None)
    return subprocess.run(_command(list(argv)), capture_output=True, text=True, cwd=cwd, env=env,
                          stdin=subprocess.DEVNULL)              # the server's own input is not for the child


def hook_claude_code() -> int:
    """Claude Code, event Stop: exit code 2 sends the text on stderr back to the agent, which goes on and fixes it."""
    try:
        ev = json.load(sys.stdin)
    except ValueError:
        ev = {}
    cwd = ev.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    r = _bel("check", cwd, "--changed", "--json", "--timeout", "10")
    try:
        s = json.loads(r.stdout)
    except ValueError:
        print("BEL could not run: " + (r.stderr.strip()[-400:] or "no output"), file=sys.stderr)
        return 1                                              # shown to the person, does not stop the agent
    again = bool(ev.get("stop_hook_active"))
    if s["blocking"] and not again:
        print(text(s), file=sys.stderr)
        return 2
    if s["new"] or s["control_changed"] or s["not_finished"]:
        # one correction round only: what is left is for the person
        print(json.dumps({"systemMessage": text(s)}))
    return 0


# ------------------------------------------------------------------ MCP server (JSON-RPC over stdio)
TOOLS = [
    {"name": "bel_check",
     "description": "Search exploitable vulnerabilities with a formal solver. By default only in the entry points that reach the files "
                    "changed since the last commit. Every finding has an input that proves it and a fix. 'Undecided' and 'not finished' "
                    "points are neither bugs nor proofs: say so, never report them as safe.",
     "inputSchema": {"type": "object", "properties": {
         "files": {"type": "array", "items": {"type": "string"}, "description": "only entry points that reach these files (relative paths)"},
         "all": {"type": "boolean", "description": "analyse the whole project (slower)"}}}},
    {"name": "bel_finding",
     "description": "Everything about one finding of the last bel_check: path, conditions, input, attack vector, fix.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
]
PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def mcp(root) -> int:
    from . import __version__
    root = os.path.realpath(os.path.expanduser(root or "."))
    last = {}

    def call(name, a):
        if name == "bel_finding":
            f = next((x for x in last.get("new", []) if x["id"] == a.get("id")), None)
            return (json.dumps(f, indent=1, ensure_ascii=False), False) if f else ("no finding with this id in the last check", True)
        if name != "bel_check":
            return f"unknown tool {name}", True
        argv = ["check", root, "--json"]
        files = a.get("files") or []
        for f in files:
            full = os.path.realpath(os.path.join(root, str(f)))
            if full != root and not full.startswith(root + os.sep):
                return f"{f} is outside {root}", True
        if files:
            argv += ["--files=" + os.path.relpath(os.path.realpath(os.path.join(root, str(f))), root) for f in files]
        elif not a.get("all"):
            argv.append("--changed")
        r = _bel(*argv)
        try:
            s = json.loads(r.stdout)
        except ValueError:
            return "BEL could not run: " + (r.stderr.strip()[-600:] or "no output"), True
        last.clear()
        last.update(s)
        return text(s), False

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}), flush=True)
            continue
        if not isinstance(msg, dict) or "id" not in msg:                       # a notification: nothing to answer
            continue
        meth, p = msg.get("method"), msg.get("params") or {}
        ans = {"jsonrpc": "2.0", "id": msg["id"]}
        if meth == "initialize":
            want = p.get("protocolVersion")
            ans["result"] = {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0], "capabilities": {"tools": {}},
                             "serverInfo": {"name": "bel", "version": __version__},
                             "instructions": "Run bel_check after changing code that handles input, before saying the work is done."}
        elif meth == "ping":
            ans["result"] = {}
        elif meth == "tools/list":
            ans["result"] = {"tools": TOOLS}
        elif meth == "tools/call":
            try:
                out, err = call(p.get("name"), p.get("arguments") or {})
            except Exception as e:
                out, err = f"{type(e).__name__}: {e}", True
            ans["result"] = {"content": [{"type": "text", "text": out}], "isError": err}
        else:
            ans["error"] = {"code": -32601, "message": f"method not found: {meth}"}
        print(json.dumps(ans, ensure_ascii=False), flush=True)
    return 0


# ------------------------------------------------------------------ installation
def _self_command():
    if getattr(sys, "frozen", False) or shutil.which("bel"):
        return ["bel"]
    return [sys.executable, "-m", "bel"]


def _merge(file, change):
    """Reads a JSON file, applies `change`, writes it back. None when the file has comments or is not JSON."""
    data = {}
    if os.path.exists(file):
        try:
            with open(file, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return None
        except ValueError:
            return None
    before = json.dumps(data, sort_keys=True)
    change(data)
    if json.dumps(data, sort_keys=True) == before:
        return "already there"
    os.makedirs(os.path.dirname(file) or ".", exist_ok=True)
    with open(file, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return "written"


def install(what, root, v1=False) -> int:
    root = os.path.abspath(os.path.expanduser(root or "."))
    cmd = _self_command()
    shell = " ".join(f'"{c}"' if " " in c else c for c in cmd)

    def report(file, res, snippet):
        rel = os.path.relpath(file, root)
        if res is None:
            print(f"{rel}: not plain JSON, not changed. Add this yourself:\n{json.dumps(snippet, indent=2)}")
        else:
            print(f"{rel}: {res}")

    if what == "claude-code":
        hook = {"type": "command", "command": f"{shell} hook claude-code", "timeout": 600}

        def add_hook(d):
            groups = d.setdefault("hooks", {}).setdefault("Stop", [])
            if not any("hook claude-code" in str(h.get("command", "")) for g in groups for h in g.get("hooks", [])):
                groups.append({"hooks": [hook]})
        f = os.path.join(root, ".claude", "settings.json")
        report(f, _merge(f, add_hook), {"hooks": {"Stop": [{"hooks": [hook]}]}})
        srv = {"command": cmd[0], "args": cmd[1:] + ["mcp"]}
        f = os.path.join(root, ".mcp.json")
        report(f, _merge(f, lambda d: d.setdefault("mcpServers", {}).setdefault("bel", srv)), {"mcpServers": {"bel": srv}})
        print("At the end of each turn Claude Code runs BEL on what it changed; a new high-confidence finding goes back to it once.")
    elif what == "opencode":
        f = next((p for p in (os.path.join(root, n) for n in ("opencode.json", "opencode.jsonc")) if os.path.exists(p)),
                 os.path.join(root, "opencode.json"))
        srv = {"type": "local", "command": cmd + ["mcp"]}

        def add_srv(d):
            d.setdefault("$schema", "https://opencode.ai/config.json")
            m = d.setdefault("mcp", {})
            old = v1 or ("servers" not in m and any(isinstance(x, dict) and "type" in x for x in m.values()))
            if old:                                                      # opencode 1: the servers are directly under "mcp"
                m.setdefault("bel", dict(srv, enabled=True))
            else:
                m.setdefault("servers", {}).setdefault("bel", srv)
        report(f, _merge(f, add_srv), {"mcp": {"bel": dict(srv, enabled=True)} if v1 else {"servers": {"bel": srv}}})
        print("opencode can now call bel_check. Written for opencode 2 unless the file already used the old layout (--v1 forces it).\n"
              "An MCP tool is called when the model decides to: for a check that always runs, also install pre-commit.")
    elif what == "pre-commit":
        hooks = _git(root, "rev-parse", "--git-path", "hooks")
        if hooks is None:
            print("not a git repository", file=sys.stderr)
            return 2
        f = os.path.join(root, hooks.strip(), "pre-commit")
        line = f"{shell} check . --changed"
        if os.path.exists(f):
            with open(f, encoding="utf-8", errors="replace") as fh:
                there = line in fh.read()
            print(f"{f}: " + ("already there" if there else f"exists, not changed. Add this line to it:\n{line} || exit 1"))
        else:
            os.makedirs(os.path.dirname(f), exist_ok=True)
            with open(f, "w", encoding="utf-8") as fh:
                fh.write(f"#!/bin/sh\n# BEL: stops the commit on a new high-confidence finding (git commit --no-verify skips it)\n{line}\n")
            os.chmod(f, 0o755)
            print(f"{f}: written")
    if not os.path.exists(os.path.join(root, BASELINE)):
        print(f"\nFirst time on an existing project: '{shell} check . --update-baseline' accepts what is there today, so only new findings "
              f"count.\nReview {BASELINE} and commit it.")
    print("\nBEL is free for non-commercial use only: inside a company it needs a commercial licence (bel license).")
    return 0
