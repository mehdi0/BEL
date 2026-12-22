"""
BEL: language-independent formal vulnerability verification.

Usage:
  python3 -m bel serve [PATH] [--port 8765]   local web app: pick a folder, watch progress,
                                                   explore the 3D map and the input space
  python3 -m bel analyze PATH                 analyse a file or a whole folder (repo)
        [--spec SPEC] [--entry NAME] [--all-public] [--bound N] [--timeout S]
        [--json] [--sarif FILE] [--fail-on any|high|never] [--show-all] [--dump-ir]
        [--emit-proofs DIR] [--html FILE]
  python3 -m bel check [PATH] --changed       short check of what changed, for coding agents and git hooks
  python3 -m bel agent install TARGET         claude-code, opencode or pre-commit
  python3 -m bel mcp [PATH]                   MCP server for coding agents
  python3 -m bel update-cwe                   download the full CWE catalog from MITRE
  python3 -m bel check-proofs DIR             independently re-check the UNSAT proofs
  python3 -m bel license                      licence terms (free for non-commercial use)

Exit codes of analyze: 0 = no exploitable finding, 1 = exploitable findings (see --fail-on),
2 = usage or runtime error.
"""
import argparse
import json
import os
import sys

import z3

from . import ir
from .classify import Classifier
from .cwe import Catalog, update as update_cwe
from . import results
from .report import text_report, json_report

HERE = os.path.dirname(os.path.abspath(__file__))
MIN_Z3 = (5, 5)          # older versions stall on several character checks of the same string, and use gigabytes
DEFAULT_SPEC = os.path.join(os.path.dirname(HERE), "specs", "default.json")


def _progress(stage, i, n, what, frac=None, found=0, file=None):
    if sys.stderr.isatty():
        w = os.path.basename(str(what))[:40]
        pct = f"{frac * 100:5.1f}%  " if frac is not None else ""
        sys.stderr.write(f"\r\033[2K  {pct}{stage}: {i + 1}/{n}  {w}   findings: {found}")
        sys.stderr.flush()


def analyze_path(a):
    spec = json.load(open(a.spec, encoding="utf-8"))
    clf = Classifier(Catalog.load())
    R = results.run(a.path, spec, clf, bound=a.bound, entry=a.entry, all_public=a.all_public,
                    entry_timeout=a.timeout, exclude=tuple(a.exclude or ()),
                    include_tests=a.include_tests, include_deps=a.include_deps, progress=_progress,
                    scan_secrets=a.secrets)
    R.strict = getattr(a, "strict", None) or False
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[2K")
    return R


def cmd_analyze(a):
    R = analyze_path(a)
    if a.dump_ir:
        for lang, an in R.analyzers:
            print(ir.dump_module(an.m))
            print()
    print(json_report(R, a.show_all) if a.json else text_report(R, a.show_all, a.entry_points))
    if R.proj.errors and not a.json:
        print(f"\nfiles that could not be parsed ({len(R.proj.errors)}):")
        for f, why in R.proj.errors[:15]:
            print(f"   {os.path.relpath(f, R.proj.root)}: {why}")
    if a.emit_proofs:
        os.makedirs(a.emit_proofs, exist_ok=True)
        n = 0
        for lang, an in R.analyzers:
            for name, smt in an.proofs:
                fn = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in name)
                with open(os.path.join(a.emit_proofs, fn + ".smt2"), "w") as fh:
                    fh.write(smt)
                n += 1
        print(f"\n{n} proofs written to {a.emit_proofs}/ "
              f"(check them with: python3 -m bel check-proofs {a.emit_proofs})")
    if a.html:
        from .server import export_html
        export_html(R, a.html)
        print(f"\ninteractive map saved to {a.html}", file=sys.stderr if a.json else sys.stdout)
    if a.sarif:
        from .sarif import sarif_report
        with open(a.sarif, "w", encoding="utf-8") as fh:
            fh.write(sarif_report(R, a.show_all))
        print(f"\nSARIF report saved to {a.sarif}", file=sys.stderr if a.json else sys.stdout)
    found = [f for _, _, f in R.findings(a.show_all)]
    if a.fail_on == "never":
        return 0
    if a.fail_on == "high":
        return 1 if any(f.confidence == "high" for f in found) else 0
    return 1 if found else 0


def cmd_serve(a):
    from .server import serve
    serve(a, a.port, open_browser=not a.no_browser)
    return 0


def cmd_update_cwe(a):
    try:
        from .cwe import USER_CATALOG as CATALOG_PATH
        cat = update_cwe(a.url) if a.url else update_cwe()
        n, path = len(cat["weaknesses"]), CATALOG_PATH
    except Exception as e:
        print(f"download failed: {e}\n(needs access to cwe.mitre.org; otherwise the built-in catalog is used)")
        return 2
    print(f"CWE catalog updated: {n} entries in {path}")
    return 0


def cmd_check(a):
    """Independent check: every file must be UNSAT."""
    files = sorted(f for f in os.listdir(a.dir) if f.endswith(".smt2"))
    ok = 0
    for f in files:
        s = z3.Solver()
        s.add(z3.parse_smt2_file(os.path.join(a.dir, f)))
        r = s.check()
        good = r == z3.unsat
        ok += good
        print(f"{'OK  ' if good else 'FAIL'} {r}  {f}")
    print(f"\n{ok}/{len(files)} proofs confirmed UNSAT")
    return 0 if ok == len(files) else 2


def cmd_check_agent(a):
    from . import agent
    spec = json.load(open(a.spec, encoding="utf-8"))
    s, _ = agent.check(a.path, spec, Classifier(Catalog.load()), a)
    if a.json:
        print(json.dumps(s, indent=1, ensure_ascii=False, default=str))
    elif "written" in s:
        print(f"{s['written']}: {s['accepted']} findings accepted. Review the file and commit it.")
    else:
        print(agent.text(s))
    return 1 if s.get("blocking") else 0


LICENSE_TEXT = """BEL is source-available software. Copyright (c) 2026 Mehdi Tazi (mehdi@0t.systems).

Free for non-commercial use under the PolyForm Noncommercial License 1.0.0:
personal use, study, research, hobby projects, education, charities and public
institutions. Any commercial use (for example paid security assessments, use inside
a company, or embedding BEL in a product or service) needs a commercial licence.

BEL is meant for education and for teams that defend their own code before release.
Use it only on code you own or are authorised to assess; never for illegal activities.

Full terms: LICENSE file, https://polyformproject.org/licenses/noncommercial/1.0.0
Commercial licence: COMMERCIAL.md
Third-party components: THIRD_PARTY_NOTICES.md"""


def cmd_license(a):
    print(LICENSE_TEXT)
    return 0


def _common(p, path_required=True):
    if path_required:
        p.add_argument("path", help="source file or folder (e.g. a cloned repository)")
    else:
        p.add_argument("path", nargs="?", help="optional: analyse this folder right away")
    p.add_argument("--spec", default=DEFAULT_SPEC, help="vulnerability definitions (JSON)")
    p.add_argument("--entry", help="analyse only this function/method")
    p.add_argument("--all-public", action="store_true", help="use every public function as an entry point")
    p.add_argument("--bound", type=int, default=8, help="maximum iterations per loop (default 8)")
    p.add_argument("--timeout", type=float, default=20.0, help="maximum seconds per entry point")
    p.add_argument("--max-memory", type=int, metavar="MB",
                   help="memory limit of the solver (default 512, normal use is about 100); a point that needs more is undecided")
    p.add_argument("--no-supervisor", action="store_true",
                   help="run in one process: a solver that stops answering or crashes then stops BEL too")
    p.add_argument("--exclude", action="append", help="folder to exclude (repeatable)")
    p.add_argument("--include-tests", action="store_true", help="also analyse tests")
    p.add_argument("--include-deps", action="store_true",
                   help="also analyse dependencies and build output (node_modules, vendor, dist, minified bundles)")
    p.add_argument("--secrets", action="store_true",
                   help="also search secrets (keys, tokens, passwords) and list URLs, IP addresses and e-mails")
    p.add_argument("--show-all", action="store_true",
                   help="also show violations that depend only on internal state")


def main(argv=None):
    from . import __version__
    p = argparse.ArgumentParser(prog="bel", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"bel {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve", help="local web app (folder picker, progress, 3D map, input space)")
    _common(sv, path_required=False)
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--no-browser", action="store_true", help="do not open the browser")
    sv.set_defaults(fn=cmd_serve)
    an = sub.add_parser("analyze", help="analyse a file or a folder")
    _common(an)
    an.add_argument("--json", action="store_true", help="JSON output")
    an.add_argument("--entry-points", action="store_true",
                    help="list every entry point with its protection and what it reaches")
    an.add_argument("--dump-ir", action="store_true", help="print the generated common IR")
    an.add_argument("--emit-proofs", metavar="DIR", help="save the UNSAT proofs as SMT-LIB")
    an.add_argument("--html", metavar="FILE", help="also save the interactive 3D map as an HTML file")
    an.add_argument("--sarif", metavar="FILE", help="also save the findings as SARIF 2.1.0 (GitHub / GitLab code scanning)")
    an.add_argument("--strict", nargs="?", const="tested", choices=("tested", "proof"), default=None,
                    help="count a proof that rests on a risky assumption (unmodelled call, stored data, loop bound, "
                         "untested sanitizer contract, integer semantics) as undecided, not as no exploitable path. "
                         "'--strict proof' also refuses proofs that rest on sanitizer contracts that were only "
                         "tested empirically (bel verify-contracts)")
    an.add_argument("--fail-on", choices=("any", "high", "never"), default="any",
                    help="exit code 1 on any finding (default), only on high-confidence ones, or never")
    an.set_defaults(fn=cmd_analyze)
    ch = sub.add_parser("check", help="short check for coding agents and git hooks: new findings only")
    _common(ch, path_required=False)
    ch.add_argument("--changed", nargs="?", const="HEAD", metavar="REF",
                    help="only the entry points that reach files changed since REF (default HEAD), untracked files included")
    ch.add_argument("--files", action="append", metavar="FILE", help="only the entry points that reach this file (repeatable)")
    ch.add_argument("--baseline", metavar="FILE", help="accepted findings (default PATH/.bel/baseline.json)")
    ch.add_argument("--update-baseline", action="store_true", help="accept every finding of today")
    ch.add_argument("--block", choices=("high", "any", "never"), default="high",
                    help="new findings that give exit code 1 (default: high confidence only)")
    ch.add_argument("--json", action="store_true", help="JSON output")
    ch.set_defaults(fn=cmd_check_agent)
    ag = sub.add_parser("agent", help="install BEL in a coding agent or in git")
    ag.add_argument("action", choices=("install",))
    ag.add_argument("target", choices=("claude-code", "opencode", "pre-commit"))
    ag.add_argument("path", nargs="?", default=".")
    ag.add_argument("--v1", action="store_true", help="opencode 1 configuration layout")
    ag.set_defaults(fn=lambda a: __import__("bel.agent", fromlist=["x"]).install(a.target, a.path, a.v1))
    hk = sub.add_parser("hook", help="called by the hook of a coding agent (reads the event on standard input)")
    hk.add_argument("target", choices=("claude-code",))
    hk.set_defaults(fn=lambda a: __import__("bel.agent", fromlist=["x"]).hook_claude_code())
    mc = sub.add_parser("mcp", help="MCP server on standard input / output, for coding agents")
    mc.add_argument("path", nargs="?", default=".", help="project folder: nothing outside it is analysed")
    mc.set_defaults(fn=lambda a: __import__("bel.agent", fromlist=["x"]).mcp(a.path))
    up = sub.add_parser("update-cwe", help="download the full CWE catalog from MITRE")
    up.add_argument("--url", help="alternative URL of the XML zip")
    up.set_defaults(fn=cmd_update_cwe)
    ck = sub.add_parser("check-proofs", help="re-check SMT-LIB proofs")
    ck.add_argument("dir")
    ck.set_defaults(fn=cmd_check)
    vc = sub.add_parser("verify-contracts", help="run the real sanitizers (Python, Node, PHP, Ruby, Go) on hostile "
                                                 "strings and check the contracts the spec gives them")
    vc.add_argument("--node-path", default=os.environ.get("NODE_PATH"),
                    help="node_modules folder with the npm packages to test (escape-html, he, lodash, ...)")
    vc.add_argument("--write", action="store_true", help="save the result in specs/verified_contracts.json")
    vc.add_argument("-n", type=int, default=1500, help="strings in the corpus")
    vc.set_defaults(fn=lambda a: __import__("bel.contract_check", fromlist=["main"]).main(
        (["--node-path", a.node_path] if a.node_path else []) + (["--write"] if a.write else []) + ["-n", str(a.n)]))
    lc = sub.add_parser("license", help="licence terms")
    lc.set_defaults(fn=cmd_license)
    a = p.parse_args(argv)
    if getattr(a, "max_memory", None):
        from .engine import set_memory_limit
        set_memory_limit(max(128, a.max_memory))
    if os.environ.get("BEL_CHILD"):
        from .supervise import follow_parent
        follow_parent()
    if a.cmd == "check" and not a.path:
        a.path = "."
    if a.cmd in ("analyze", "serve", "check") and not a.no_supervisor and not os.environ.get("BEL_CHILD"):
        from . import supervise
        extra = {}
        if a.cmd == "serve":
            import secrets
            import socket
            port = a.port
            for port in range(a.port, a.port + 20):           # the address must not change if the analysis is restarted
                with socket.socket() as s:
                    if s.connect_ex(("127.0.0.1", port)) != 0:
                        break
            extra = {"BEL_TOKEN": secrets.token_urlsafe(24), "BEL_PORT": str(port)}
        return supervise.run(list(sys.argv[1:] if argv is None else argv), silence=float(os.environ.get("BEL_SILENCE") or max(60.0, 3 * a.timeout)),
                             memory_mb=max(4096, 6 * (a.max_memory or 512)), extra=extra)
    if a.cmd in ("analyze", "serve", "check", "check-proofs") and z3.get_version()[:2] < MIN_Z3:
        print(f"warning: Z3 {z3.get_version_string()} is older than {MIN_Z3[0]}.{MIN_Z3[1]}: it is much slower on strings, "
              f"so more points stay undecided. Update it: pip install -U z3-solver", file=sys.stderr)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
