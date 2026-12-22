"""Smoke test of a built binary: start its web app on the example project and export a finding to Word.
python-docx reads its templates from disk, so this breaks only inside a PyInstaller bundle, not from source.
Usage, from the repository folder:   python packaging/smoke_web.py dist/bel"""
import json
import re
import subprocess
import sys
import time
import urllib.request

PORT = 8931
web = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # never through a proxy: it is localhost


token = ""


def get(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data, headers={"X-Token": token, "Content-Type": "application/json"})
    return web.open(req, timeout=30).read()


p = subprocess.Popen([sys.argv[1], "serve", "examples/webapp", "--port", str(PORT), "--no-browser"])
try:
    findings, err, started = [], None, False
    for _ in range(120):
        time.sleep(1)
        try:
            if not token:                      # the page carries the token its own requests send
                token = re.search(r'const TOKEN = "([^"]+)"', get("/").decode()).group(1)
            state = json.loads(get("/api/state"))
            if state["status"] == "mapped" and not started:               # the page shows the architecture, then the user starts
                if not json.loads(get("/api/map"))["architecture"]["entry_points"]:
                    sys.exit("smoke test failed: the architecture has no entry point")
                started = json.loads(get("/api/analyze", {"path": state["path"], "options": {}}))["ok"]
            findings = json.loads(get("/api/results")).get("findings") or []
        except OSError as e:
            err = e
        if findings:
            break
    if not findings:
        sys.exit(f"smoke test failed: the web app gave no findings ({err})")
    blob = get(f"/api/finding.docx?id={findings[0]['id']}")
    if blob[:2] != b"PK":
        sys.exit("smoke test failed: the Word export is not a .docx file")
    print(f"smoke test: {len(findings)} findings, Word export of {len(blob)} bytes")
finally:
    if sys.platform == "win32":                # a one-file binary runs in a child process: stop both
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
    else:
        p.terminate()
