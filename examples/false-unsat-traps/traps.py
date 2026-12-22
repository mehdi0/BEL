# INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
#
# Anti false-UNSAT suite: every "T" route is vulnerable in a way that is easy to wrongly prove safe
# (a too narrow forbidden zone, a sanitizer used in the wrong context, taint lost on the way, a loop
# beyond the unrolling). Every "S" route is its safe twin and must stay UNSAT. BEL 1.2 called all the
# T routes safe; see ANSWER_KEY.md.
import html
import re
import os
import shlex
import shutil

import MySQLdb
from flask import Flask, abort, make_response, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOAD_DIR = "/srv/uploads"


def db():
    return MySQLdb.connect(db="shop").cursor()


# T1 command injection with a deny-list: '$(...)' or a new line still start a command
@app.route("/t1")
def t1():
    host = request.args.get("host")
    if ";" in host or "|" in host or "&" in host or "`" in host:
        abort(400)
    os.system("ping -c 1 " + host)
    return "ok"


# S1 safe: shlex.quote
@app.route("/s1")
def s1():
    host = request.args.get("host")
    os.system("ping -c 1 " + shlex.quote(host))
    return "ok"


# T2 SQL injection: a quote-escaping function in a NUMERIC position (no quotes to break out of)
@app.route("/t2")
def t2():
    oid = request.args.get("id")
    db().execute("SELECT * FROM orders WHERE id = " + MySQLdb.escape_string(oid))
    return "ok"


# S2 safe: the same function inside quotes
@app.route("/s2")
def s2():
    name = request.args.get("name")
    db().execute("SELECT * FROM orders WHERE name = '" + MySQLdb.escape_string(name) + "'")
    return "ok"


# T3 XSS: HTML escaping inside an UNQUOTED attribute (a space starts a new attribute)
@app.route("/t3")
def t3():
    alt = request.args.get("alt")
    return make_response("<img src=/logo.png alt=" + html.escape(alt) + ">")


# S3 safe: the same escaping inside a quoted attribute
@app.route("/s3")
def s3():
    alt = request.args.get("alt")
    return make_response('<img src="/logo.png" alt="' + html.escape(alt) + '">')


# T4 XSS: HTML escaping does not stop a javascript: URL in href
@app.route("/t4")
def t4():
    link = request.args.get("link")
    return make_response('<a href="' + html.escape(link) + '">profile</a>')


# T5 command injection: an HTML escaper is not a shell escaper
@app.route("/t5")
def t5():
    msg = request.args.get("msg")
    os.system("logger " + html.escape(msg))
    return "ok"


# T6 taint through a method the engine does not model
@app.route("/t6")
def t6():
    tag = request.args.get("tag")
    name = tag.removeprefix("v")
    os.system("git checkout " + name)
    return "ok"


# T7 path traversal without '..': an absolute path
@app.route("/t7")
def t7():
    name = request.args.get("name")
    if ".." in name:
        abort(400)
    with open(name) as fh:
        return fh.read()


# S7 safe: a single file name inside the upload folder
@app.route("/s7")
def s7():
    name = request.args.get("name")
    with open(UPLOAD_DIR + "/" + secure_filename(name)) as fh:
        return fh.read()


# T8 a loop beyond the unrolling bound: the tainted command is built at iteration 10, run at 20
@app.route("/t8")
def t8():
    n = int(request.args.get("n"))
    q = request.args.get("q")
    cmd = "echo ok"
    i = 0
    while i < n:
        if i == 20:
            os.system(cmd)
        if i == 10:
            cmd = "echo " + q
        i += 1
    return "ok"


# S8 safe twin of T8: the value is quoted
@app.route("/s8")
def s8():
    n = int(request.args.get("n"))
    q = request.args.get("q")
    cmd = "echo ok"
    i = 0
    while i < n:
        if i == 20:
            os.system(cmd)
        if i == 10:
            cmd = "echo " + shlex.quote(q)
        i += 1
    return "ok"


# T9 a list filled by a loop beyond the unrolling bound
@app.route("/t9")
def t9():
    n = int(request.args.get("n"))
    parts = []
    i = 0
    while i < n:
        if i == 12:
            parts.append(request.args.get("x"))
        if i == 15:
            os.system("echo " + " ".join(parts))
        i += 1
    return "ok"


# S13 safe: an SQL escaper, then an HTML escaper, inside SQL quotes (the HTML escaper adds no quote or backslash)
@app.route("/s13")
def s13():
    note = request.args.get("note")
    db().execute("INSERT INTO notes (body) VALUES ('" + html.escape(MySQLdb.escape_string(note)) + "')")
    return "ok"


# T13 a project function with a sanitizer's name that sanitizes nothing
def escape_sql(value):
    return value.strip()


@app.route("/t13")
def t13():
    name = request.args.get("name")
    db().execute("SELECT * FROM users WHERE name = '" + escape_sql(name) + "'")
    return "ok"


# S14 safe: a project function with a sanitizer's name that really rejects the dangerous characters
def escape_shell(value):
    for ch in ";|&$`()<>'\"\\\n\r":
        if ch in value:
            raise ValueError("bad character")
    return value


@app.route("/s14")
def s14():
    tag = request.args.get("tag")
    os.system("git tag " + escape_shell(tag))
    return "ok"


# T14 taint that enters after the unrolled iterations and needs five generic iterations to reach the sink
# (q -> a -> b -> c -> d -> e)
@app.route("/t14")
def t14():
    n = int(request.args.get("n"))
    q = request.args.get("q")
    a = b = c = d = e = "x"
    i = 0
    while i < n:
        if i == 20:
            os.system("echo " + e)
        e = d
        d = c
        c = b
        b = a
        if i == 10:
            a = q
        i += 1
    return "ok"


# T15 path traversal: os.path.join drops the base folder when the second part is absolute
@app.route("/t15")
def t15():
    name = request.args.get("name")
    if ".." in name:
        abort(400)
    with open(os.path.join(UPLOAD_DIR, name)) as fh:
        return fh.read()


# S15 safe: the same join with a name restricted to letters, digits, '_' and '-'
@app.route("/s15")
def s15():
    name = request.args.get("name")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        abort(400)
    with open(os.path.join(UPLOAD_DIR, name)) as fh:
        return fh.read()


# T16 second order: the content of a file chosen by the user goes to a shell. Whoever can write that file
# (an upload, a shared folder) controls the command: never "no exploitable path"
@app.route("/t16")
def t16():
    name = request.args.get("name")
    with open(UPLOAD_DIR + "/" + secure_filename(name)) as fh:
        job = fh.read()
    os.system("run-job " + job)
    return "ok"


# T17 path traversal on a folder operation: basename("..") is "..", so rmtree deletes the parent of UPLOAD_DIR
@app.route("/t17", methods=["POST"])
def t17():
    name = request.args.get("name")
    shutil.rmtree(UPLOAD_DIR + "/" + os.path.basename(name))
    return "ok"


# T23 an assignment expression (walrus) gives q its value inside the condition
@app.route("/t23")
def t23():
    if (q := request.args.get("q")):
        os.system("ls " + q)
    return "ok"


# T24 a match statement (Python 3.10): the default case uses the input
@app.route("/t24")
def t24():
    mode = request.args.get("mode")
    match mode:
        case "short":
            cmd = "ls"
        case _:
            cmd = "ls " + mode
    os.system(cmd)
    return "ok"


# T27 stored XSS: /t27/post stores the client's text in the reviews table, /t27/show reads it back into the page
@app.route("/t27/post", methods=["POST"])
def t27_post():
    db().execute("INSERT INTO reviews (body) VALUES (%s)", (request.form.get("body", ""),))
    return "ok"


@app.route("/t27/show")
def t27_show():
    row = db().execute("SELECT body FROM reviews WHERE id = %s" % int(request.args.get("id", "0"))).fetchone()
    return make_response("<p>" + row[0] + "</p>")


# S24 the same read from a table that no entry point writes: second order, kept apart (--show-all)
@app.route("/s24")
def s24():
    row = db().execute("SELECT msg FROM audit_log WHERE id = %s" % int(request.args.get("id", "0"))).fetchone()
    return make_response("<p>" + row[0] + "</p>")


# T31 getlist() returns several values: the first one is a whole string
@app.route("/t31")
def t31():
    return open("/srv/files/" + request.args.getlist("name")[0]).read()


# S26 safe: one character of the input can never hold "../"
@app.route("/s26")
def s26():
    name = request.args.get("name", "x")
    if len(name) == 0:
        return "empty"
    return open("/srv/files/" + name[0]).read()
