import os, ldap, subprocess, shlex, importlib, smtplib, torch
from flask import Flask, request, make_response, session
from mcp.server.fastmcp import FastMCP
from openai import OpenAI
app = Flask(__name__)
mcp = FastMCP("x")
client = OpenAI()
con = ldap.initialize("ldap://x")

@app.route("/ldap")
def l1():
    u = request.args.get("u")
    return str(con.search_s("dc=x", 2, f"(uid={u})"))   # V90

@app.route("/ldapok")
def l2():
    u = ldap.filter.escape_filter_chars(request.args.get("u"))
    return str(con.search_s("dc=x", 2, f"(uid={u})"))   # OK

@app.route("/xp")
def x1():
    u = request.args.get("u")
    return str(tree.xpath("//user[@name='" + u + "']"))   # V643

@app.route("/arg")
def a1():
    subprocess.run(["git", "clone", request.args.get("u")])   # V88
    return "k"

@app.route("/argok")
def a2():
    subprocess.run(["git", "clone", "--", request.args.get("u")])   # OK
    return "k"

@app.route("/argok2")
def a3():
    u = request.args.get("u")
    if u.startswith("-"):
        return "no"
    subprocess.run(["git", "clone", u])   # OK
    return "k"

@app.route("/argq")
def a4():
    os.system("git clone " + shlex.quote(request.args.get("u")))   # V88
    return "k"

@app.route("/env")
def e1():
    os.environ[request.args.get("k")] = request.args.get("v")   # V454
    return "k"

@app.route("/env2")
def e2():
    os.environ["LANG"] = request.args.get("v")   # OK
    return "k"

@app.route("/env3")
def e3():
    os.environ["LD_PRELOAD"] = request.args.get("v")   # V454
    return "k"

@app.route("/imp")
def i1():
    importlib.import_module(request.args.get("m"))   # V470
    return "k"

@app.route("/imp2")
def i2():
    m = request.args.get("m")
    if m not in ("json", "csv"):
        return "no"
    importlib.import_module(m)   # OK
    return "k"

@app.route("/mail")
def m1():
    s = smtplib.SMTP("x")
    s.sendmail("a@x", "b@x", "From: " + request.args.get("f") + "\n\nhello")   # V93
    return "k"

@app.route("/mail2")
def m2():
    s = smtplib.SMTP("x")
    s.sendmail("a@x", "b@x", "From: a\n\n" + request.args.get("f"))   # OK
    return "k"

@app.route("/llm")
def g1():
    r = client.chat.completions.create(model="m", messages=[{"role": "system", "content": "You are " + request.args.get("p")}, {"role": "user", "content": "hi"}])   # V1427
    os.system(r.choices[0].message.content)   # V78
    return "k"

@app.route("/llm2")
def g2():
    r = client.chat.completions.create(model="m", messages=[{"role": "system", "content": "You are good"}, {"role": "user", "content": request.args.get("p")}])   # OK
    eval(r.choices[0].message.content)   # V94
    return "k"

@app.route("/ck")
def c1():
    r = make_response("x")
    r.set_cookie("session", "abc", secure=False, httponly=True)   # V614
    return r

@mcp.tool()
def run_it(cmd: str) -> str:
    return os.popen("ls " + cmd).read()   # V78

@mcp.tool()
def read_it(path: str) -> str:
    return open("/data/" + path).read()   # V22

@app.route("/prog")
def prog1():
    subprocess.run([request.args.get("p"), "x"])   # V78
    return "k"

@app.route("/progok")
def prog2():
    p = request.args.get("p")
    if p not in ("ls", "id"):
        return ""
    subprocess.run([p, "x"])   # OK
    subprocess.run(["/opt/tools/run", "--", p])   # OK
    return "k"
