# INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
import os
import pickle
import shlex
import sqlite3

import requests
import yaml
from flask import Flask, request, render_template_string, session

app = Flask(__name__)
UPLOAD_DIR = "/srv/uploads"


def db():
    return sqlite3.connect("/srv/app.db")


# V13 SQL injection (f-string)
@app.route("/customers")
def customers():
    name = request.args.get("name")
    return str(db().execute(f"SELECT * FROM customers WHERE name = '{name}'").fetchall())


# S9 safe: parameterised
@app.route("/customers/safe")
def customers_safe():
    name = request.args.get("name")
    return str(db().execute("SELECT * FROM customers WHERE name = ?", (name,)).fetchall())


# V14 OS command injection
@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return "ok"


# S10 safe: shlex.quote
@app.route("/ping/safe")
def ping_safe():
    host = request.args.get("host")
    os.system("ping -c 1 " + shlex.quote(host))
    return "ok"


# V15 path traversal
@app.route("/uploads")
def read_upload():
    fname = request.args.get("f")
    with open(UPLOAD_DIR + "/" + fname) as fh:
        return fh.read()


# V16 insecure deserialization
@app.route("/session/restore", methods=["POST"])
def restore():
    state = pickle.loads(request.data)
    return str(state)


# V17 SSRF
@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")
    return requests.get(url).text


# V18 server-side template injection
@app.route("/greet")
def greet():
    who = request.args.get("who")
    return render_template_string("<h1>Hi " + who + "</h1>")


# V19 unsafe YAML
@app.route("/import", methods=["POST"])
def import_yaml():
    data = yaml.load(request.data)
    return str(data)


# V20 index out of range (managed memory)
@app.route("/slot")
def slot():
    slots = [0] * 8
    i = int(request.args.get("i"))
    return str(slots[i])


# S11 safe: bounds checked
@app.route("/slot/safe")
def slot_safe():
    slots = [0] * 8
    i = int(request.args.get("i"))
    if i < 0 or i >= len(slots):
        return "bad index", 400
    return str(slots[i])


# V21 division by zero
@app.route("/avg")
def avg():
    total = int(request.args.get("total"))
    count = int(request.args.get("count"))
    return str(total / count)


# S12 safe: admin check before deleting
@app.route("/admin/customers/<cid>", methods=["DELETE"])
def admin_delete_customer(cid):
    if session.get("role") != "admin":
        return "forbidden", 403
    db().execute("DELETE FROM customers WHERE id = ?", (cid,))
    return "", 204


# V22 missing authorization: same DELETE, no check
@app.route("/customers/<cid>", methods=["DELETE"])
def delete_customer(cid):
    db().execute("DELETE FROM customers WHERE id = ?", (cid,))
    return "", 204


def main():
    # V23 debug mode (interactive console exposed)
    app.run(host="0.0.0.0", debug=True)
