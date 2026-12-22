# Only for testing BEL: do not use this code in production.
# Small Flask application over several files with intentional vulnerabilities.
import os
import subprocess

import requests
from flask import Flask, request, redirect, render_template_string
from flask_login import login_required

from storage import Storage
from helpers import build_backup_cmd, is_admin, current_role

app = Flask(__name__)
store = Storage("/var/data/app.db")


@app.route("/search")
def search():
    term = request.args.get("q")
    return store.find_products(term)


@app.route("/product")
def product():
    pid = request.args.get("id")
    if not pid.isdigit():
        return "invalid id"
    return store.product_by_id(pid)


@app.route("/backup")
def backup():
    target = request.args.get("dir")
    cmd = build_backup_cmd(target)
    os.system(cmd)
    return "ok"


@app.route("/backup_safe")
def backup_safe():
    target = request.args.get("dir")
    subprocess.run(["tar", "czf", "/tmp/b.tgz", "--", target])
    return "ok"


@app.route("/preview")
def preview():
    url = request.args.get("url")
    return requests.get(url).text


@app.route("/go")
def go():
    nxt = request.args.get("next")
    return redirect(nxt)


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/admin/user/delete", methods=["POST"])
def admin_delete_user():
    uid = request.form.get("uid")
    if not is_admin():
        return "forbidden", 403
    store.delete_user(uid)
    return "deleted"


@app.route("/user/delete", methods=["POST"])
def delete_user_route():
    uid = request.form.get("uid")
    store.delete_user(uid)
    return "deleted"


@app.route("/user/promote", methods=["POST"])
@login_required
def promote():
    uid = request.form.get("uid")
    if current_role() != "admin":
        return "forbidden", 403
    store.set_role(uid, "admin")
    return "ok"


@app.route("/page")
def page():
    n = int(request.args.get("n"))
    per_page = int(request.args.get("per"))
    pages = n // 1
    return str(pages / per_page)
