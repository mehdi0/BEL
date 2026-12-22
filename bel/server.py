"""
Local web app (standard library only).

  python3 -m bel serve [PATH] [--port 8765]

From the browser you pick a folder on this computer, follow the progress of the
analysis, then explore the 3D attack map and the input space.

Security: the server listens on 127.0.0.1 only, rejects requests whose Host header
is not localhost (DNS-rebinding protection) and requires a random per-session token
on every API call. The page loads Three.js from cdn.jsdelivr.net.
"""
import base64
import collections
import json
import os
import secrets
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from . import architecture, results
from .classify import Classifier
from .cwe import Catalog
from .project import discover, LANGS, SKIP_DIRS
from .report import json_report
from .supervise import beat, scanning

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "web", "index.html")


def _page():
    page = open(WEB, encoding="utf-8").read()
    js = open(os.path.join(ROOT, "web", "architecture.js"), encoding="utf-8").read()
    return page.replace("/*__ARCHITECTURE_JS__*/", js)


RECENT = os.path.join(os.path.expanduser("~"), ".config", "bel", "recent.json")


# ------------------------------------------------------------------ data for the page
def payload(R):
    data = json.loads(json_report(R, show_all=True))
    data["graph"] = R.graph()
    data["architecture"] = architecture.build(R)
    data["errors"] = [[os.path.relpath(f, R.proj.root), why] for f, why in R.proj.errors[:50]]
    for item in data["findings"]:
        an = R.items[item["id"]][0]
        for t in item["trace"]:
            t["context"] = _context(an, t["file"], t["line"])
    for s in data["safe_sites"]:
        an = R.site_list[s["site"]][0]
        s["context"] = _context(an, s["file"], s["line"])
    return data


def _context(an, relfile, line, around=3):
    full = os.path.join(an.m.root, relfile) if an.m.root else relfile
    out = []
    for n in range(max(1, line - around), line + around + 1):
        txt = an.m.raw_line(full, n)
        if txt is not None:
            out.append([n, txt])
    return out


def export_doc(app):
    """Everything needed to review a scan elsewhere: findings with full paths and code,
    points with no exploitable path (with their assumptions) and undecided points, coverage, options and a summary of the solver log."""
    from . import __version__
    d = {k: v for k, v in app.data.items() if k not in ("graph",)}
    by = {}
    for e in app.log:
        by[e.get("result", "?")] = by.get(e.get("result", "?"), 0) + 1
    return {
        "tool": "BEL", "version": __version__,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "scanned_path": app.path, "options": app.progress.get("opts", {}),
        "verdict": d.get("verdict"), "coverage": d.get("coverage"),
        "model": d.get("model", []), "assumptions": d.get("assumptions", []),
        "solver_queries": {"total": len(app.log), "by_result": by},
        "findings": d.get("findings", []), "undecided_sites": d.get("undecided_sites", []),
        "safe_sites": d.get("safe_sites", []), "parse_errors": d.get("errors", []),
        "secrets": d.get("secrets"),
        "sat_queries": [e for e in app.log if e.get("result") == "sat"][:500],
    }


# ------------------------------------------------------------------ application state
class App:
    def __init__(self, args):
        self.args = args
        self.spec = json.load(open(args.spec, encoding="utf-8"))
        self.clf = Classifier(Catalog.load())
        self.token = os.environ.get("BEL_TOKEN") or secrets.token_urlsafe(24)     # kept when the analysis is restarted
        self.lock = threading.Lock()          # Z3 is not thread-safe: one user at a time
        self.status = "idle"                  # idle | reading | mapped | running | done | error | cancelled
        self.map = None                       # architecture of the folder, read before the scan
        self.live = {}                        # relative file -> vulnerable points found so far
        self.progress = {}
        self.path = None
        self.error = None
        self.R = None
        self.data = None
        self.cache = {}
        self.cancel = False
        self.feed = collections.deque(maxlen=300)   # live solver queries: (seq, event)
        self.feed_seq = 0
        self.log = []                                # full solver log of the last scan (for copy / download)
        self.cur_file = ""

    # -------------------------------------------------------------- reading the project, before the scan
    def open(self, path, opts):
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.exists(path):
            return False, "path does not exist"
        if self.status in ("running", "reading"):
            return False, "an analysis is already running"
        self.status, self.path, self.error, self.map, self.live, self.R, self.data = "reading", path, None, None, {}, None, None
        self.progress = {"stage": "reading the project", "pct": 0.0, "i": 0, "n": 0, "what": "", "found": 0, "elapsed": 0, "eta": None}
        _remember(path)

        def prog(stage, i, n, what, frac, found, file=""):
            self.progress.update({"i": i, "n": n, "what": what, "pct": round(frac, 4)})

        def work():
            with self.lock:
                try:
                    self._read(path, opts, prog)
                    self.status = "mapped"
                except Exception as e:
                    self.status, self.error = "error", f"{type(e).__name__}: {e}"
                    traceback.print_exc()
        threading.Thread(target=work, daemon=True).start()
        return True, ""

    def _read(self, path, opts, progress=None):
        R = results.survey(path, self.spec, self.clf, exclude=tuple(x for x in opts.get("exclude", []) if x),
                           include_tests=bool(opts.get("include_tests")), include_deps=bool(opts.get("include_deps")),
                           progress=progress)
        self.map = {"architecture": architecture.build(R), "coverage": R.coverage(), "options": opts,
                    "errors": [[os.path.relpath(f, R.proj.root), why] for f, why in R.proj.errors[:50]]}

    # -------------------------------------------------------------- analysis
    def start(self, path, opts):
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.exists(path):
            return False, "path does not exist"
        if self.status in ("running", "reading"):
            return False, "an analysis is already running"
        if self.path != path:
            self.map = None
        self.status, self.path, self.error, self.cancel = "running", path, None, False
        self.feed.clear()
        self.feed_seq = 0
        self.log, self.live, self._hits = [], {}, set()
        self.R, self.data, self.cache = None, None, {}
        self.progress = {"stage": "starting", "pct": 0.0, "i": 0, "n": 0, "what": "", "found": 0,
                         "elapsed": 0, "eta": None, "started": time.time(), "opts": opts}
        _remember(path)
        scanning({"path": path, "opts": opts})
        threading.Thread(target=self._run, args=(path, opts), daemon=True).start()
        return True, ""

    def _run(self, path, opts):
        t0 = time.time()

        def prog(stage, i, n, what, frac, found, file=""):
            if file:
                self.cur_file = os.path.relpath(file, path) if os.path.isdir(path) else os.path.basename(file)
            el = time.time() - t0
            eta = el * (1 - frac) / frac if frac > 0.03 else None
            self.progress.update({"stage": stage, "i": i, "n": n, "what": str(what), "pct": round(frac, 4),
                                  "found": found, "elapsed": round(el, 1),
                                  "eta": round(eta, 1) if eta is not None else None, "file": self.cur_file})
            if stage == "parsing":
                self._push({"result": "parse", "file": self.cur_file, "rule": "", "line": 0,
                            "formula": "tokenize \u2192 AST \u2192 IR", "code": ""})

        def on_check(ev):
            self._push(ev)

        with self.lock:
            try:
                if self.map is None or os.path.abspath(self.map["coverage"]["root"]) != os.path.abspath(path):
                    self._read(path, opts)
                R = results.run(path, self.spec, self.clf, bound=int(opts.get("bound", 8)),
                                entry=opts.get("entry") or None, all_public=bool(opts.get("all_public")),
                                entry_timeout=float(opts.get("timeout", 20)),
                                exclude=tuple(x for x in opts.get("exclude", []) if x),
                                include_tests=bool(opts.get("include_tests")),
                                include_deps=bool(opts.get("include_deps")),
                                scan_secrets=bool(opts.get("secrets")),
                                progress=prog, should_stop=lambda: self.cancel, on_check=on_check)
                data = payload(R)
                self.R, self.data, self.status = R, data, "done"
            except results.Cancelled:
                self.status = "cancelled"
            except Exception as e:
                beat("")
                self.status, self.error = "error", f"{type(e).__name__}: {e}"
                traceback.print_exc()
        self.progress["elapsed"] = round(time.time() - t0, 1)

    def _push(self, ev):
        self.feed_seq += 1
        if ev.get("result") == "sat" and (ev["rule"], ev["file"], ev["line"]) not in self._hits:
            self._hits.add((ev["rule"], ev["file"], ev["line"]))
            f = ev["file"].replace(os.sep, "/")
            self.live[f] = self.live.get(f, 0) + 1
        self.feed.append((self.feed_seq, ev))
        if len(self.log) < 50000:
            self.log.append(ev)

    def log_text(self):
        out = []
        for e in self.log:
            loc = f"{e['file']}:{e['line']}" if e.get("line") else e.get("file", "")
            out.append(f"[{e['result']:>7}] {loc}  {e.get('rule', '')}  {e.get('formula', '')}"
                       + (f"    // {e['code']}" if e.get("code") else ""))
        return "\n".join(out)

    def state(self, since=0):
        evs = [dict(e, seq=n) for n, e in list(self.feed) if n > since][-60:]
        return {"status": self.status, "path": self.path, "error": self.error, "progress": self.progress,
                "home": os.path.expanduser("~"), "recent": _recent(), "feed": evs, "feed_seq": self.feed_seq,
                "live": dict(self.live)}

    def space(self, kind, idx):
        key = (kind, idx)
        if key in self.cache:
            return self.cache[key]
        if not self.lock.acquire(timeout=0.5):
            return {"axes": [], "grid": [], "note": "busy: an analysis is running"}
        try:
            sp = self.R.space_for_finding(idx) if kind == "finding" else self.R.space_for_site(idx)
        except Exception as e:
            sp = {"axes": [], "grid": [], "note": f"error: {e}"}
        finally:
            self.lock.release()
        self.cache[key] = sp
        return sp


# ------------------------------------------------------------------ folder browser
def list_dir(path):
    path = os.path.abspath(os.path.expanduser(path or "~"))
    if not os.path.isdir(path):
        path = os.path.dirname(path)
    dirs, nfiles = [], {}
    try:
        for e in sorted(os.scandir(path), key=lambda e: e.name.lower()):
            if e.name.startswith("."):
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    dirs.append({"name": e.name, "path": e.path, "skip": e.name in SKIP_DIRS})
                elif e.is_file():
                    ext = os.path.splitext(e.name)[1]
                    if ext in LANGS:
                        nfiles[LANGS[ext]] = nfiles.get(LANGS[ext], 0) + 1
            except OSError:
                continue
    except PermissionError:
        return {"path": path, "parent": os.path.dirname(path), "dirs": [], "here": {},
                "error": "permission denied (on macOS grant the terminal access to this folder)"}
    return {"path": path, "parent": os.path.dirname(path) if path != "/" else None, "dirs": dirs, "here": nfiles}


def count_files(path, cap=20000, budget=2.0, include_deps=False):
    """Supported files under a folder (recursive, capped in count and time)."""
    t0, n, by = time.time(), 0, {}
    for f in discover(path, include_deps=include_deps):
        lang = LANGS[os.path.splitext(f)[1]]
        if lang == "c_header":
            continue
        by[lang] = by.get(lang, 0) + 1
        n += 1
        if n >= cap or time.time() - t0 > budget:
            return {"by_language": by, "total": n, "partial": True}
    return {"by_language": by, "total": n, "partial": False}


def _recent():
    try:
        return [p for p in json.load(open(RECENT)) if os.path.exists(p)][:6]
    except Exception:
        return []


def _remember(path):
    try:
        os.makedirs(os.path.dirname(RECENT), exist_ok=True)
        lst = [path] + [p for p in _recent() if p != path]
        json.dump(lst[:8], open(RECENT, "w"))
    except Exception:
        pass


# ------------------------------------------------------------------ HTTP
def make_handler(app, port):
    page = _page().replace('/*__TOKEN__*/""', json.dumps(app.token))
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            if not isinstance(body, (str, bytes)):
                body = json.dumps(body, default=str)
            b = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b)

        def _guard(self, api=True):
            if self.headers.get("Host", "") not in allowed_hosts:
                self._send(403, {"error": "bad host"})
                return False
            if api and self.headers.get("X-Token") != app.token:
                self._send(403, {"error": "bad token"})
                return False
            return True

        def _docx(self, fid, image):
            png = None
            if image:
                try:
                    png = base64.b64decode(image, validate=True)
                except ValueError:
                    png = None
                if png is None or png[:8] != b"\x89PNG\r\n\x1a\n" or len(png) > 8_000_000:
                    return self._send(400, {"error": "bad image"})
            try:
                from .docx_report import finding_docx
                blob, name = finding_docx(app, fid, png)
            except ImportError:
                return self._send(500, {"error": "Word export needs python-docx: pip install -r requirements.txt"})
            except (IndexError, KeyError, ValueError, StopIteration):
                return self._send(404, {"error": "finding not found"})
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/", "/index.html"):
                if self._guard(api=False):
                    self._send(200, page, "text/html; charset=utf-8")
                return
            if not self._guard():
                return
            if u.path == "/api/state":
                return self._send(200, app.state(int(q.get("since", 0) or 0)))
            if u.path == "/api/export":
                if not app.data:
                    return self._send(404, {"error": "no results"})
                return self._send(200, json.dumps(export_doc(app), indent=2, ensure_ascii=False, default=str),
                                  "application/json; charset=utf-8")
            if u.path == "/api/map":
                return self._send(200, app.map if app.map else {"error": "no project open"})
            if u.path == "/api/results":
                return self._send(200, app.data if app.data else {"error": "no results"})
            if u.path == "/api/space":
                if not app.R:
                    return self._send(409, {"error": "no results"})
                kind = "finding" if "finding" in q else "site"
                return self._send(200, app.space(kind, int(q.get("finding", q.get("site", 0)))))
            if u.path == "/api/log":
                if q.get("format") == "text":
                    return self._send(200, app.log_text(), "text/plain; charset=utf-8")
                return self._send(200, {"events": app.log[-4000:], "total": len(app.log)})
            if u.path == "/api/secret":
                # reveal one secret value, locally, on explicit request
                sc = app.R.secrets if app.R is not None else None
                i = int(q.get("i", -1))
                if not sc or not (0 <= i < len(sc["secrets"])):
                    return self._send(404, {"error": "not found"})
                return self._send(200, {"value": sc["secrets"][i]["value"]})
            if u.path == "/api/finding.docx":
                return self._docx(int(q.get("id", -1)), None)
            if u.path == "/api/finding.json":
                try:
                    from .finding_export import finding_json
                    blob, name = finding_json(app, int(q.get("id", -1)))
                except (IndexError, KeyError, ValueError, StopIteration):
                    return self._send(404, {"error": "finding not found"})
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.send_header("Content-Length", str(len(blob)))
                self.end_headers()
                self.wfile.write(blob)
                return
            if u.path == "/api/ls":
                return self._send(200, list_dir(q.get("path")))
            if u.path == "/api/count":
                return self._send(200, count_files(q.get("path", "~"), include_deps=q.get("deps") == "1"))
            self._send(404, {"error": "not found"})

        def do_POST(self):
            u = urlparse(self.path)
            if not self._guard():
                return
            n = int(self.headers.get("Content-Length", 0) or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad json"})
            if u.path == "/api/open":
                ok, why = app.open(body.get("path", ""), body.get("options", {}))
                return self._send(200 if ok else 409, {"ok": ok, "error": why})
            if u.path == "/api/analyze":
                ok, why = app.start(body.get("path", ""), body.get("options", {}))
                return self._send(200 if ok else 409, {"ok": ok, "error": why})
            if u.path == "/api/finding.docx":                       # with the drawing of the flow made by the page
                return self._docx(int(body.get("id", -1)), body.get("image"))
            if u.path == "/api/cancel":
                app.cancel = True
                return self._send(200, {"ok": True})
            self._send(404, {"error": "not found"})

    return H


def serve(args, port=8765, open_browser=True):
    app = App(args)
    again = json.loads(os.environ.get("BEL_RESUME") or "{}")
    if again.get("path"):                          # restarted by the supervisor: same scan, without what was stuck
        app.start(again["path"], again.get("opts") or {})
        open_browser = False
    elif getattr(args, "path", None):
        app.open(args.path, {"timeout": args.timeout, "bound": args.bound, "all_public": args.all_public,
                              "include_tests": args.include_tests, "exclude": args.exclude or [],
                              "include_deps": args.include_deps, "secrets": args.secrets,
                              "entry": args.entry})
    httpd = None
    port = int(os.environ.get("BEL_PORT") or port)
    for p in range(port, port + 20):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", p), make_handler(app, p))
            break
        except OSError:
            print(f"port {p} is busy (another BEL still running?), trying {p + 1}")
    if httpd is None:
        raise SystemExit(f"no free port between {port} and {port + 19}")
    port = p
    url = f"http://127.0.0.1:{port}/"
    print(f"BEL web app: {url}   (Ctrl+C to quit)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    # the HTTP server and the analysis run in background threads, so the main thread
    # always receives Ctrl+C at once, even while Z3 is busy inside a long query
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        while True:
            time.sleep(0.3)
    except KeyboardInterrupt:
        app.cancel = True
        print("\nbye")
        os._exit(0)


def export_html(R, path):
    """Single self-contained page, no server: data and precomputed spaces embedded."""
    data = payload(R)
    spaces = {}
    for f in data["findings"]:
        try:
            spaces[f"f{f['id']}"] = R.space_for_finding(f["id"])
        except Exception as e:
            spaces[f"f{f['id']}"] = {"axes": [], "grid": [], "note": str(e)}
    for s in data["safe_sites"][:30]:
        try:
            spaces[f"s{s['site']}"] = R.space_for_site(s["site"])
        except Exception as e:
            spaces[f"s{s['site']}"] = {"axes": [], "grid": [], "note": str(e)}
    data["spaces"] = spaces
    page = _page()
    blob = json.dumps(data, default=str).replace("</", "<\\/")
    page = page.replace("/*__EMBEDDED_DATA__*/null", blob)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)
