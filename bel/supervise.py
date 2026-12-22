"""
The analysis runs in a child process, watched by a small parent.

Time and memory limits are asked of Z3, but a solver can ignore them: a query that never returns, a crash of the native
library, memory that grows without control. The child writes a sign of life at every solver query. When it is silent for too
long, dies, or uses too much memory, the parent stops it and starts it again without the entry point it was working on, which
is reported as not analysed (the result is then PARTIAL, never "no exploitable path").
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time

MAX_RESTARTS = 5
_last = [0.0, ""]


# ------------------------------------------------------------------ child side
def beat(label, scan=None):
    """Sign of life: `label` is the entry point being analysed, '' when no analysis is running."""
    path = os.environ.get("BEL_BEAT")
    now = time.monotonic()
    if not path or (label == _last[1] and now - _last[0] < 1.0):
        return
    _last[:] = [now, label]
    try:
        with open(path + ".new", "w", encoding="utf-8") as fh:
            json.dump({"label": label, "scan": scan if scan is not None else _scan[0]}, fh)
        os.replace(path + ".new", path)
    except OSError:
        pass


def follow_parent():
    """Child: stop when the supervisor is gone (killed, terminal closed), so no analysis is left running alone."""
    parent = os.getppid()

    def watch():
        while os.getppid() == parent:
            time.sleep(1.0)
        os._exit(1)
    if os.name == "posix":
        threading.Thread(target=watch, daemon=True).start()


_scan = [None]


def scanning(scan):
    _scan[0] = scan


def skipped() -> list:
    try:
        return json.loads(os.environ.get("BEL_SKIP") or "[]")
    except ValueError:
        return []


# ------------------------------------------------------------------ parent side
def _rss_mb(pid):
    """Resident memory of a process, None when it cannot be read (Windows)."""
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    if sys.platform == "darwin":
        try:
            out = subprocess.run(["/bin/ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=5).stdout
            return int(out.strip() or 0) // 1024
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return None


def _command(argv):
    if getattr(sys, "frozen", False):
        return [sys.executable, *argv]
    return [sys.executable, "-m", "bel", *argv]


def _kill(p):
    p.kill()
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        pass


def run(argv, silence=60.0, memory_mb=4096, extra=None):
    """Run `bel argv` in a watched child process; returns its exit code."""
    fd, beat_file = tempfile.mkstemp(prefix="bel-", suffix=".beat")
    os.close(fd)
    skip, env, restarts = [], dict(os.environ, BEL_CHILD="1", BEL_BEAT=beat_file, **(extra or {})), 0
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if not getattr(sys, "frozen", False):
        env["PYTHONPATH"] = os.pathsep.join(x for x in (root, env.get("PYTHONPATH")) if x)
    try:
        while True:
            env["BEL_SKIP"] = json.dumps(skip)
            open(beat_file, "w").close()
            p = subprocess.Popen(_command(argv), env=env)
            why, state, seen, stamp, tick = "", {}, time.monotonic(), None, 0
            while True:
                try:
                    code = p.wait(0.5)
                    break
                except subprocess.TimeoutExpired:
                    pass
                except KeyboardInterrupt:
                    try:
                        return p.wait(5)
                    except (subprocess.TimeoutExpired, KeyboardInterrupt):
                        _kill(p)
                        return 130
                now = time.monotonic()
                try:
                    st = os.stat(beat_file)
                    if (st.st_mtime_ns, st.st_ino) != stamp:
                        stamp, seen = (st.st_mtime_ns, st.st_ino), now
                        with open(beat_file, encoding="utf-8") as fh:
                            state = json.loads(fh.read() or "{}")
                except (OSError, ValueError):
                    pass
                if not state.get("label"):
                    continue
                if now - seen > silence:
                    why = f"no answer for {silence:.0f} s"
                tick += 1
                if not why and memory_mb and tick % 4 == 0:
                    used = _rss_mb(p.pid)
                    if used and used > memory_mb:
                        why = f"{used} MB of memory"
                if why:
                    _kill(p)
                    code = None
                    break
            try:
                with open(beat_file, encoding="utf-8") as fh:
                    state = json.loads(fh.read() or "{}")
            except (OSError, ValueError):
                pass
            label = state.get("label")
            died = code is not None and (code < 0 or code > 128 or code == 3221225477)       # signal / access violation
            if not label or not (why or died):
                return 2 if code is None else code
            restarts += 1
            if label in skip or restarts > MAX_RESTARTS:
                print(f"\nBEL stopped: the analysis failed again on {label} ({why or 'crash of the solver'})", file=sys.stderr)
                return 2
            skip.append(label)
            print(f"\nBEL: {label} stopped ({why or 'crash of the solver'}); restarting the analysis without it", file=sys.stderr)
            env["BEL_RESUME"] = json.dumps(state.get("scan") or {})
    finally:
        for f in (beat_file, beat_file + ".new"):
            try:
                os.unlink(f)
            except OSError:
                pass
