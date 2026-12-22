"""Differential verification of sanitizer contracts.

BEL trusts a sanitizer through its contract (specs/default.json: sanitizer_contract / sanitizer_contracts). A wrong
contract turns a wrong assumption into a mathematically correct but false UNSAT, so this module runs the REAL
functions, in their own runtimes, on a corpus of hostile strings and checks the property each contract promises:

  escape   / html   no < > " ' in the output, and every & starts a character reference
  escape   / sql    wrapped in '...', the output is ONE literal (nothing breaks out of the quotes), checked
                    separately for each dialect: MySQL (backslash escapes) and standard SQL (PostgreSQL, SQLite,
                    SQL Server: only a doubled quote); the contract holds only in the dialects where it passes
  escape   / shell  every shell metacharacter in the output is escaped with a backslash
  literal  / shell  the output is exactly one shell word, equal to the input (POSIX quoting rules)
  literal  / sql    the output is one complete quoted literal that decodes back to the input
  literal  / html   the output has no character that matters in HTML (< > " ' ` = & : spaces)
  literal  / regex  the output, used as a regular expression, matches the input and only the input
  filename / path   no / or \\ in the output, and it is not "." or ".."
  component / path  no / in the output unless it is exactly "/" (it may be "." or ".."; POSIX paths)
  digits            only digits (and a leading minus sign)

A function passes only if the property holds on every string of the corpus. The result is written to
specs/verified_contracts.json; the engine then marks those contracts as verified in the assumption ledger.
Runtimes that are not installed are skipped: their contracts stay "declared, not verified".
"""
from __future__ import annotations

import json
import os
import random
import re
import shlex
import shutil
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "specs", "verified_contracts.json")

SPECIAL = list("'\"\\`;|&$()<>{}[]*?+.^=:,%#!~-_/ \t\n\r") + ["..", "../", "..\\", "&amp;", "&#", "\u00e9", "\u2028",
                                                                 "\u202e", "\U0001f600", "--", "/*", "%00"]


def corpus(n=1500, seed=1337):
    rnd = random.Random(seed)
    fixed = ["", ".", "..", "/", "\\", "a", "abc", "../etc/passwd", "..\\win.ini", "/etc/passwd", "a b", "'", '"', "\\",
             "\\'", "'; DROP TABLE t; --", "1 OR 1=1", "<script>alert(1)</script>", "x onmouseover=alert(1)",
             "javascript:alert(1)", "$(reboot)", "`id`", "a\nb", "a\rb", "&lt;", "&", "&&", "|", "%2e%2e%2f",
             "C:\\x", "a/..", "./x", "x/", "\u00e9\u00e8", "\U0001f600", "(a+)+", "[a-z]", "^x$", "\\d"]
    alpha = SPECIAL + list("abcXYZ019")
    out = list(fixed)
    while len(out) < n:
        out.append("".join(rnd.choice(alpha) for _ in range(rnd.randint(1, 12))))
    return out


# ------------------------------------------------------------------ properties
def _entities_ok(s):
    i = 0
    while True:
        i = s.find("&", i)
        if i < 0:
            return True
        if not re.match(r"&(#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);", s[i:]):
            return False
        i += 1


def _sql_literal(s, q, backslash=True):
    """Parse a literal starting at s[0] == q; return (decoded, rest) or None. backslash=True: MySQL rules
    (a backslash escapes the next character); False: standard SQL (PostgreSQL, SQLite, SQL Server: only a doubled
    quote stands for a quote)."""
    if not s or s[0] != q:
        return None
    out, i = [], 1
    while i < len(s):
        c = s[i]
        if backslash and c == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            out.append({"n": "\n", "r": "\r", "t": "\t", "0": "\0", "Z": "\x1a", "b": "\b"}.get(nxt, nxt))
            i += 2
            continue
        if c == q:
            if i + 1 < len(s) and s[i + 1] == q:
                out.append(q)
                i += 2
                continue
            return "".join(out), s[i + 1:]
        out.append(c)
        i += 1
    return None


def _sh_word(s, multi=False):
    """Decode s as exactly ONE POSIX shell word with no expansion; None if it is not one (several words, an
    unquoted metacharacter, a $ or ` that the shell would expand, an unterminated quote)."""
    out, i, n = [], 0, len(s)
    if n == 0:
        return [] if multi else None
    while i < n:
        c = s[i]
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                return None
            out.append(s[i + 1:j])
            i = j + 1
        elif c == '"':
            i += 1
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n and s[i + 1] in '$`"\\\n':
                    if s[i + 1] != "\n":
                        out.append(s[i + 1])
                    i += 2
                elif s[i] in "$`":
                    return None
                else:
                    out.append(s[i])
                    i += 1
            if i >= n:
                return None
            i += 1
        elif c == "\\":
            if i + 1 >= n:
                return None
            if s[i + 1] != "\n":
                out.append(s[i + 1])
            i += 2
        elif multi and c in " \t":
            out.append("\0")                     # word separator
            i += 1
        elif c in " \t\n;|&$`()<>*?[]#~=%{}!" or (c == "^"):
            if c in "=%}!^" or (c in "#~" and i > 0):
                out.append(c)
                i += 1
                continue
            return None
        else:
            out.append(c)
            i += 1
    return "".join(out)


SQL_DIALECTS = {"mysql": True, "postgres": False, "sqlite": False, "mssql": False}   # backslash escapes?


def sql_dialects(prop, x, y):
    """Dialects in which an SQL escape / quote output is correct for input x."""
    ok = []
    for d, bs in SQL_DIALECTS.items():
        if y is None:
            ok.append(d)
        elif prop == "escape":
            # the security property: wrapped in quotes, the output is ONE literal (no break-out). Whether it decodes
            # back to exactly x (pg_escape_string also doubles backslashes) is data fidelity, not injection.
            if all((r := _sql_literal(q + y + q, q, bs)) is not None and r[1] == "" for q in ("'",)):
                ok.append(d)
        elif prop == "literal":
            for q in ("'", '"', "`"):
                r = _sql_literal(y.lstrip("EN"), q, bs and not y.startswith("E") or y.startswith("E"))
                if r is not None and r[1] == "" and r[0] == x:
                    ok.append(d)
                    break
    return ok


def check(prop, kind, x, y, extra=None):
    """True if output y of the sanitizer on input x satisfies the contract `prop` for sink kind `kind`."""
    if y is None:
        return True                       # the function rejected the input (exception): nothing reaches the sink
    if prop == "digits":
        return re.fullmatch(r"-?[0-9]*", y) is not None
    if prop == "escape" and kind == "html":
        return not any(c in y for c in "<>\"'") and _entities_ok(y)
    if prop in ("escape", "literal") and kind == "sql":
        return bool(sql_dialects(prop, x, y))
    if prop == "escape" and kind == "shell":
        # read by a POSIX shell, the output is only a list of words: no command separator, redirection,
        # substitution or expansion is active (arguments may still be split: that is argument injection)
        return _sh_word(y, multi=True) is not None
    if prop == "literal" and kind == "shell":
        return _sh_word(y) == x
    if prop == "literal" and kind == "html":
        return not any(c in y for c in "<>\"'`=&: \t\n\r")
    if prop == "literal" and kind == "regex":
        return extra is True              # computed in the runtime: matches x and rejects x + "!" and "!"
    if prop == "filename":
        return "/" not in y and "\\" not in y and y not in (".", "..")
    if prop == "component":
        return "/" not in y or y == "/"            # POSIX: '\\' is an ordinary character in a file name
    if prop == "normalize":
        return ".." not in re.split(r"[/\\]", y)
    return False


# ------------------------------------------------------------------ runtimes
# (runtime, spec name, sink kind, call) ; the call is source code with X for the input
FUNCS = [
    ("python", "html.escape", "html", "html.escape(X)"),
    ("python", "markupsafe.escape", "html", "str(markupsafe.escape(X))"),
    ("python", "escape", "html", "str(markupsafe.escape(X))"),
    ("python", "shlex.quote", "shell", "shlex.quote(X)"),
    ("python", "re.escape", "regex", "re.escape(X)"),
    ("python", "os.path.basename", "path", "os.path.basename(X)"),
    ("python", "secure_filename", "path", "werkzeug.utils.secure_filename(X)"),
    ("python", "*.secure_filename", "path", "werkzeug.utils.secure_filename(X)"),
    ("typescript", "escapeHtml", "html", "require('escape-html')(X)"),
    ("typescript", "he.encode", "html", "require('he').encode(X)"),
    ("typescript", "validator.escape", "html", "require('validator').escape(X)"),
    ("typescript", "escape", "html", "require('lodash').escape(X)"),
    ("typescript", "escape", "sql", "require('sqlstring').escape(X)"),
    ("typescript", "SqlString.escape", "sql", "require('sqlstring').escape(X)"),
    ("typescript", "mysql.escape", "sql", "require('sqlstring').escape(X)"),
    ("typescript", "shellQuote.quote", "shell", "require('shell-quote').quote([X])"),
    ("typescript", "escapeRegExp", "regex", "require('lodash').escapeRegExp(X)"),
    ("typescript", "_.escapeRegExp", "regex", "require('lodash').escapeRegExp(X)"),
    ("typescript", "escapeStringRegexp", "regex", "require('escape-string-regexp')(X)"),
    ("typescript", "path.basename", "path", "require('path').basename(X)"),
    ("typescript", "sanitizeFilename", "path", "require('sanitize-filename')(X)"),
    ("php", "htmlspecialchars", "html", "htmlspecialchars(X)"),
    ("php", "htmlentities", "html", "htmlentities(X)"),
    ("php", "addslashes", "sql", "addslashes(X)"),
    ("php", "pg_escape_string", "sql", "@pg_escape_string(X)"),
    ("php", "SQLite3.escapeString", "sql", "SQLite3::escapeString(X)"),
    ("php", "escapeshellarg", "shell", "escapeshellarg(X)"),
    ("php", "escapeshellcmd", "shell", "escapeshellcmd(X)"),
    ("php", "basename", "path", "basename(X)"),
    ("php", "intval", "sql", "strval(intval(X))"),
    ("php", "intval", "html", "strval(intval(X))"),
    ("php", "urlencode", "html", "urlencode(X)"),
    ("php", "rawurlencode", "html", "rawurlencode(X)"),
    ("php", "preg_quote", "regex", "preg_quote(X, '/')"),
    ("ruby", "ERB.Util.html_escape", "html", "ERB::Util.html_escape(X)"),
    ("ruby", "CGI.escapeHTML", "html", "CGI.escapeHTML(X)"),
    ("ruby", "Shellwords.escape", "shell", "Shellwords.escape(X)"),
    ("ruby", "Regexp.escape", "regex", "Regexp.escape(X)"),
    ("ruby", "File.basename", "path", "File.basename(X)"),
    ("go", "html.EscapeString", "html", "html.EscapeString(X)"),
    ("go", "template.HTMLEscapeString", "html", "template.HTMLEscapeString(X)"),
    ("go", "url.QueryEscape", "html", "url.QueryEscape(X)"),
    ("go", "filepath.Base", "path", "filepath.Base(X)"),
    ("go", "path.Base", "path", "path.Base(X)"),
    ("go", "regexp.QuoteMeta", "regex", "regexp.QuoteMeta(X)"),
]


def _run_python(calls, xs):
    import html
    import importlib
    mods = {"html": html, "shlex": shlex, "re": re, "os": os}
    for name in ("markupsafe", "werkzeug.utils"):      # optional: their functions are "not run" when missing
        try:
            importlib.import_module(name)
            mods[name.split(".")[0]] = importlib.import_module(name.split(".")[0])
        except ImportError:
            pass
    out = []
    for call in calls:
        col = []
        for x in xs:
            try:
                y = eval(call, mods, {"X": x})
                ok = None
                if "re.escape" in call:
                    ok = bool(re.fullmatch(y, x)) and not re.fullmatch(y, x + "!") and (x == "!" or not re.fullmatch(y, "!"))
                col.append([y, ok])
            except Exception:
                col.append([None, None])
        out.append(col)
    return out


def _script(rt, calls):
    if rt == "typescript":
        body = ";\n".join(
            f"out.push(xs.map(X => {{ try {{ const y = {c}; let ok = null; "
            f"if ({json.dumps('egExp' in c or 'regexp' in c)}) {{ const r = new RegExp('^(?:' + y + ')$', 'u'); "
            f"ok = r.test(X) && !r.test(X + '!') && (X === '!' || !r.test('!')); }} return [y, ok]; }} "
            f"catch (e) {{ return [null, null]; }} }}))" for c in calls)
        return ("node", ".js", f"const fs=require('fs');const xs=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));"
                               f"const out=[];\n{body};\nprocess.stdout.write(JSON.stringify(out));")
    if rt == "php":
        body = "\n".join(
            f"$col=[]; foreach ($xs as $X) {{ try {{ $y = {c.replace('X', '$X')}; $ok = null; "
            + ("$ok = preg_match('/^(?:'.$y.')$/u', $X) === 1 && preg_match('/^(?:'.$y.')$/u', $X.'!') !== 1 && "
               "($X === '!' || preg_match('/^(?:'.$y.')$/u', '!') !== 1); " if "preg_quote" in c else "")
            + "$col[] = [$y, $ok]; } catch (Throwable $e) { $col[] = [null, null]; } } $out[] = $col;" for c in calls)
        return ("php", ".php", f"<?php $xs=json_decode(file_get_contents($argv[1]), true); $out=[];\n{body}\n"
                               f"echo json_encode($out, JSON_INVALID_UTF8_SUBSTITUTE);")
    if rt == "ruby":
        body = "\n".join(
            f"out << xs.map {{ |x| begin; y = ({c.replace('X', 'x')}); ok = nil; "
            + ("r = Regexp.new('\\A(?:' + y + ')\\z'); ok = !!(r =~ x) && !(r =~ x + '!') && (x == '!' || !(r =~ '!')); "
               if "Regexp.escape" in c else "")
            + "[y, ok]; rescue StandardError; [nil, nil]; end }" for c in calls)
        return ("ruby", ".rb", f"require 'json'; require 'erb'; require 'cgi'; require 'shellwords'\n"
                               f"xs = JSON.parse(File.read(ARGV[0])); out = []\n{body}\nprint JSON.generate(out)")
    if rt == "go":
        body = "\n".join(
            "{ col := [][2]interface{}{}; for _, X := range xs { y := " + c + "; var ok interface{} = nil; "
            + ("r, err := regexp.Compile(\"^(?:\" + y + \")$\"); if err == nil { ok = r.MatchString(X) && "
               "!r.MatchString(X+\"!\") && (X == \"!\" || !r.MatchString(\"!\")) } else { ok = false }; "
               if "QuoteMeta" in c else "")
            + "col = append(col, [2]interface{}{y, ok}) }; out = append(out, col) }" for c in calls)
        return ("go", ".go", "package main\nimport (\"encoding/json\"; \"fmt\"; \"html\"; \"html/template\"; "
                             "\"net/url\"; \"os\"; \"path\"; \"path/filepath\"; \"regexp\")\n"
                             "var _ = template.HTMLEscapeString; var _ = url.QueryEscape; var _ = path.Base; "
                             "var _ = filepath.Base; var _ = html.EscapeString\n"
                             "func main() { b, _ := os.ReadFile(os.Args[1]); var xs []string; json.Unmarshal(b, &xs); "
                             "out := [][][2]interface{}{}\n" + body + "\nj, _ := json.Marshal(out); fmt.Print(string(j)) }")
    raise ValueError(rt)


def _run_external(rt, calls, xs, node_path=None):
    exe, ext, src = _script(rt, calls)
    if shutil.which(exe) is None:
        return None
    with tempfile.TemporaryDirectory() as d:
        inp, prog = os.path.join(d, "in.json"), os.path.join(d, "prog" + ext)
        with open(inp, "w", encoding="utf-8") as fh:
            json.dump(xs, fh)
        with open(prog, "w", encoding="utf-8") as fh:
            fh.write(src)
        env = dict(os.environ)
        if node_path:
            env["NODE_PATH"] = node_path
        cmd = [exe, "run", prog, inp] if rt == "go" else [exe, prog, inp]
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600, cwd=d)
        if r.returncode != 0:
            raise RuntimeError(f"{rt}: {r.stderr.strip()[:400]}")
        return json.loads(r.stdout)


def run(spec, node_path=None, n=1500, log=print):
    """Verify every runnable sanitizer against the contract the spec gives it. Returns the result dict."""
    xs = corpus(n)
    contracts = {}
    for chk in spec["checks"]:
        if chk.get("kind") != "taint":
            continue
        kind = chk.get("sink_kind")
        for lang, names in (chk.get("sanitizers") or {}).items():
            for name in names:
                ct = chk.get("sanitizer_contract", "escape")
                for pat, c in (chk.get("sanitizer_contracts") or {}).items():
                    if re.fullmatch(pat.replace(".", r"\.").replace("*", ".*"), name):
                        ct = c
                        break
                contracts[(lang, name, kind)] = ct
    result = {"generated": time.strftime("%Y-%m-%d"), "corpus": len(xs), "runtimes": {}, "verified": {},
              "failed": {}, "not_run": []}
    by_rt = {}
    for rt, name, kind, call in FUNCS:
        if (rt, name, kind) in contracts:
            by_rt.setdefault(rt, []).append((name, kind, call))
    for rt, items in by_rt.items():
        calls = [c for _, _, c in items]
        try:
            res = _run_python(calls, xs) if rt == "python" else _run_external(rt, calls, xs, node_path)
        except Exception as e:                                  # runtime or package missing
            log(f"  {rt}: not run ({str(e)[:160]})")
            result["not_run"] += [f"{rt}:{nm}" for nm, _, _ in items]
            continue
        if res is None:
            log(f"  {rt}: runtime not installed")
            result["not_run"] += [f"{rt}:{nm}" for nm, _, _ in items]
            continue
        result["runtimes"][rt] = True
        for (name, kind, call), col in zip(items, res):
            ct = contracts[(rt, name, kind)]
            key = f"{rt}:{name}:{kind}"
            ran = sum(1 for y, _ in col if y is not None)
            if ran == 0:
                # raised on every input: the package or module is not installed here
                result["not_run"].append(f"{rt}:{name}")
                log(f"  --    {key:<45} not run (module or package not installed)")
                continue
            if ran < 0.5 * len(xs):
                # an exception on most inputs means the call itself is broken here: no evidence either way
                result["failed"][key] = {"contract": ct, "input": None,
                                         "output": f"the function raised on {len(xs) - ran} of {len(xs)} inputs"}
                log(f"  FAIL  {key:<45} {ct}: raised on {len(xs) - ran}/{len(xs)} inputs")
                continue
            bad = next(((x, y) for x, (y, ok) in zip(xs, col) if not check(ct, kind, x, y, ok)), None)
            # the weaker property used at sinks of other kinds: no character added except its escape sequences
            from .engine import Analyzer
            adds = Analyzer._ADDS.get((ct, kind), Analyzer._ADDS.get((ct, None), set()))
            danger = {c for k in Analyzer._DANGER.values() for c in k}
            pres = next(((x, y) for x, (y, _) in zip(xs, col) if y is not None and
                         any(c in y and c not in x and c not in adds for c in danger)), None)
            dialects = None
            if kind == "sql" and ct in ("escape", "literal"):
                # a contract holds in a dialect only if it holds on EVERY input of the corpus in that dialect
                dialects = sorted(set(SQL_DIALECTS).intersection(*[set(sql_dialects(ct, x, y)) for x, (y, _) in
                                                                   zip(xs, col)]))
                if not dialects:
                    bad = bad or next(((x, y) for x, (y, _) in zip(xs, col) if y is not None), (None, None))
            if bad is None:
                result["verified"][key] = {"contract": ct, "cases": len(xs), "adds_only_escapes": pres is None}
                if dialects is not None:
                    result["verified"][key]["dialects"] = dialects
                log(f"  ok    {key:<45} {ct}" + (f" [{', '.join(dialects)}]" if dialects else "")
                    + ("" if pres is None else
                                                  f"   (adds {set(pres[1]) - set(pres[0])} beyond its escapes)"))
            else:
                result["failed"][key] = {"contract": ct, "input": bad[0], "output": bad[1]}
                log(f"  FAIL  {key:<45} {ct}: input {bad[0]!r} -> output {bad[1]!r}")
    return result


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(prog="bel verify-contracts", description=__doc__.split("\n\n")[0])
    p.add_argument("--spec", default=os.path.join(ROOT, "specs", "default.json"))
    p.add_argument("--node-path", default=os.environ.get("NODE_PATH"), help="node_modules with the npm packages")
    p.add_argument("--write", action="store_true", help=f"write the result to {os.path.relpath(OUT, ROOT)}")
    p.add_argument("-n", type=int, default=1500, help="strings in the corpus")
    a = p.parse_args(argv)
    res = run(json.load(open(a.spec, encoding="utf-8")), a.node_path, a.n)
    print(f"\n{len(res['verified'])} contracts verified, {len(res['failed'])} failed, {len(res['not_run'])} not run")
    if a.write:
        with open(OUT, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    return 1 if res["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
