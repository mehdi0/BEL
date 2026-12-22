"""More regression suites, run by tests/run_tests.py (or alone: python3 tests/suites.py).

forms     596 small programs in 11 languages, all vulnerable, each moving the attacker's value through one ordinary construct (a
          dictionary, a closure, an assignment inside a condition...). None may be "proven": that would be a wrong proof.
attacks   one annotated file per language for the newer classes of attack (# V88 must be found, # OK must not).
stored    second order without input: one entry point stores, another one reads and shows.
agent     baseline, changed files, Claude Code hook, MCP server.
watch     a solver that hangs or crashes is stopped, and its entry point is reported as not analysed.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
# never proven, but only "no exploitable path under assumptions": known limits, listed so that they do not grow
KNOWN = {"ts/keys.ts", "ts/replfn.ts", "ts/throwc.ts", "java/exc.java", "java/sess.java", "py/exc.py", "kt/apply.kt", "kt/bs.kt",
         "cpp/rng.cpp"}


def _spec():
    from bel.classify import Classifier
    return json.load(open(os.path.join(ROOT, "specs", "default.json"), encoding="utf-8")), Classifier()


def _form(job):
    name, src = job
    from bel import results
    spec, clf = _spec()
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, name.split("/")[1])
        open(p, "w", encoding="utf-8").write(src)
        R = results.run(p, spec, clf, entry_timeout=20.0)
        if [1 for _, _, f in R.findings(True) if f.cls.get("cwe") in (78, 129, 787)]:
            return name, "found"
        tiers = [results.site_tier(v) for _, k, v in R.safe_sites() if k[0] == "shell-injection"]
        return name, "WRONGLY PROVEN" if "proven" in tiers else "assumes" if tiers else "not analysed"


def forms():
    jobs = []
    for f in sorted(os.listdir(os.path.join(HERE, "forms"))):
        d = json.load(open(os.path.join(HERE, "forms", f), encoding="utf-8"))
        jobs += [(f"{f[:-5]}/{n}", s) for n, s in d.items()]
    bad = []
    with ProcessPoolExecutor() as ex:
        for name, r in ex.map(_form, jobs, chunksize=8):
            if r != "found" and not (r == "assumes" and name in KNOWN):
                bad.append(f"{name}: {r}")
    return bad, f"{len(jobs)} programs"


def attacks():
    from bel import attack, results
    spec, clf = _spec()
    bad, n = [], 0
    for f in sorted(os.listdir(os.path.join(HERE, "attacks"))):
        p = os.path.join(HERE, "attacks", f)
        with tempfile.TemporaryDirectory() as d:
            src = open(p, encoding="utf-8").read()
            q = os.path.join(d, f)
            open(q, "w", encoding="utf-8").write(src)
            R = results.run(q, spec, clf)
            got = {}
            for _, _, x in R.findings(True):
                got.setdefault(x.line, set()).add(x.cls["cwe"])
                v = attack.describe(x)
                if not v["cvss"].startswith("CVSS:3.1/") or not 0 <= v["score"] <= 10 or not v["channel"]:
                    bad.append(f"{f}:{x.line} attack vector {v}")
            for i, line in enumerate(src.splitlines(), 1):
                m = re.search(r"(?:#|//) (V|A|OK)(\d*)\s*$", line)
                if m:
                    n += 1
                want = {int(m[2])} if m and m[2] else set()
                if (m or got.get(i)) and got.get(i, set()) != want:
                    bad.append(f"{f}:{i} expected {want or 'nothing'}, got {got.get(i, 'nothing')}")
    # the name of a session attribute comes from a call BEL does not know: an assumption, never a proof
    src = ("import javax.servlet.http.*;\npublic class S extends HttpServlet {\n"
           "  public void doGet(HttpServletRequest q, HttpServletResponse r) {\n"
           "    String n = new Unknown(q).name();\n    q.getSession().putValue(n, \"1\");\n  }\n}\n")
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "S.java"), "w", encoding="utf-8").write(src)
        R = results.run(d, spec, clf)
        if "proven" in [results.site_tier(v) for _, k, v in R.safe_sites() if k[0] == "trust-boundary"]:
            bad.append("trust boundary: the name of the attribute is not in the assumptions")
    if attack.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") != 6.1 or \
            attack.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") != 9.8:
        bad.append("CVSS formula")
    return bad, f"{n} points"


def stored():
    from bel import results
    spec, clf = _spec()
    # file -> line of the stored XSS. In pycol the page shows a column that no client writes: apart, not direct
    want = {"java-A.java": 5, "php-a.php": 4, "py-a.py": 17, "ts-a.ts": 6, "pycol-a.py": None}
    bad = []
    for f, line in want.items():
        with tempfile.TemporaryDirectory() as d:
            q = os.path.join(d, f)
            open(q, "w", encoding="utf-8").write(open(os.path.join(HERE, "stored", f), encoding="utf-8").read())
            R = results.run(q, spec, clf)
            got = {x.line for _, _, x in R.findings() if x.cls["cwe"] == 79}
            if got != ({line} if line else set()):
                bad.append(f"{f}: expected {line}, got {got}")
    return bad, f"{len(want)} programs"


def _bel(*argv, cwd=None, stdin="", **env):
    e = {k: v for k, v in os.environ.items() if not k.startswith("BEL_")}
    e.update(env, PYTHONPATH=ROOT)
    return subprocess.run([sys.executable, "-m", "bel", *argv], cwd=cwd, input=stdin, capture_output=True, text=True, env=e)


def agent():
    bad = []

    def need(ok, what):
        if not ok:
            bad.append(what)
    with tempfile.TemporaryDirectory() as d:
        git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *a], cwd=d, capture_output=True)   # noqa: E731
        app = os.path.join(d, "app.py")
        old = ("import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/a')\ndef a():\n"
               "    os.system('ls ' + request.args.get('q'))\n    return 'x'\n")
        open(app, "w").write(old)
        git("init", "-q")
        git("add", "-A")
        git("commit", "-qm", "x")
        need(_bel("check", ".", cwd=d).returncode == 1, "an old finding without a baseline blocks")
        need(_bel("check", ".", "--changed", cwd=d).returncode == 0, "nothing changed: nothing to report")
        need(_bel("check", ".", "--update-baseline", cwd=d).returncode == 0, "baseline written")
        need(_bel("check", ".", cwd=d).returncode == 0, "a finding in the baseline does not block")
        open(app, "a").write("\n@app.route('/b')\ndef b():\n    os.popen('cat ' + request.args.get('f'))\n    return 'x'\n")
        r = _bel("check", ".", "--changed", "--json", cwd=d)
        s = json.loads(r.stdout)
        need(r.returncode == 1 and [x["line"] for x in s["new"]] == [12], f"only the new finding: {s['new']}")
        need(".bel/baseline.json" in s["control_changed"], "a changed baseline is reported")
        h = _bel("hook", "claude-code", stdin=json.dumps({"cwd": d, "stop_hook_active": False}))
        need(h.returncode == 2 and "app.py:12" in h.stderr, "the hook sends the finding back")
        h = _bel("hook", "claude-code", stdin=json.dumps({"cwd": d, "stop_hook_active": True}))
        need(h.returncode == 0 and "systemMessage" in h.stdout, "the hook does not loop")
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bel_check", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bel_check", "arguments": {"files": ["../x"]}}},
                {"jsonrpc": "2.0", "id": 4, "method": "ping"}]
        m = [json.loads(x) for x in _bel("mcp", d, stdin="\n".join(map(json.dumps, msgs)) + "\n").stdout.splitlines()]
        need([x["id"] for x in m] == [1, 2, 3, 4], "MCP: one answer per request")
        need("app.py:12" in m[1]["result"]["content"][0]["text"] and m[2]["result"]["isError"], "MCP: finding, and no file outside the root")
        for t in ("claude-code", "opencode", "pre-commit"):
            _bel("agent", "install", t, d)
            again = _bel("agent", "install", t, d).stdout
            need("already there" in again and "written" not in again.split("\n")[0], f"install {t} twice")
    return bad, "baseline, changed files, hook, MCP, install"


def watch():
    bad = []
    patch = ("import os, sys, threading, time, signal\n"
             "def go():\n    while not hasattr(sys.modules.get('bel.engine'), 'last_of') or not hasattr(getattr(sys.modules['bel.engine'], 'Analyzer', None), 'space'): time.sleep(.0005)\n"
             "    A = sys.modules['bel.engine'].Analyzer; old = A._tick\n"
             "    def tick(self):\n        old(self)\n"
             "        if self.entry_name.endswith('.backup'):\n"
             "            time.sleep(600) if os.environ['BEL_TEST'] == 'hang' else os.kill(os.getpid(), signal.SIGKILL)\n"
             "    A._tick = tick\n"
             "if os.environ.get('BEL_CHILD'): threading.Thread(target=go, daemon=True).start()\n")
    if os.name != "posix":
        return bad, "skipped on Windows"
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "sitecustomize.py"), "w").write(patch)
        for how in ("hang", "crash"):
            e = {k: v for k, v in os.environ.items() if not k.startswith("BEL_")}
            e.update(PYTHONPATH=d + os.pathsep + ROOT, BEL_TEST=how, BEL_SILENCE="5")
            r = subprocess.run([sys.executable, "-m", "bel", "analyze", os.path.join(ROOT, "examples", "webapp")], capture_output=True, text=True, env=e)
            if "restarting the analysis without it" not in r.stderr or "app.backup (stopped)" not in r.stdout or "app.py:49" not in r.stdout:
                bad.append(f"{how}: {r.stderr[-300:]}")
    return bad, "hang, crash"


SUITES = (attacks, stored, agent, watch, forms)


def main():
    ok = True
    for s in SUITES:
        bad, what = s()
        ok = ok and not bad
        print(f"{'FAIL' if bad else 'PASS'}  suite {s.__name__:<22} {what}", flush=True)
        for b in bad[:20]:
            print("     ", b)
    return ok


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
