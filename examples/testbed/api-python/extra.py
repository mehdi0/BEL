# INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
# Second batch: XXE, NoSQL injection, ReDoS, IDOR, mass assignment.
import re

from defusedxml import ElementTree as SafeET
from flask import Flask, abort, request, session
from flask_login import login_required
from lxml import etree
from pymongo import MongoClient

app = Flask(__name__)
mongo = MongoClient()
db = mongo.shop


# V41 XXE: lxml resolves external entities
@app.route("/xml/import", methods=["POST"])
def xml_import():
    doc = etree.fromstring(request.data)
    return doc.tag


# S21 safe: defusedxml
@app.route("/xml/import-safe", methods=["POST"])
def xml_import_safe():
    doc = SafeET.fromstring(request.data)
    return doc.tag


# V42 NoSQL injection: the JSON value can be {"$ne": null}
@app.route("/api/login", methods=["POST"])
def api_login():
    user = db.users.find_one({"email": request.json["email"], "password": request.json["password"]})
    return {"ok": user is not None}


# S22 safe: values forced to strings
@app.route("/api/login-safe", methods=["POST"])
def api_login_safe():
    user = db.users.find_one({"email": str(request.json["email"]), "password": str(request.json["password"])})
    return {"ok": user is not None}


# V43 ReDoS
@app.route("/check")
def check():
    q = request.args.get("q")
    return {"ok": bool(re.match(r"^(a+)+$", q))}


# V44 IDOR: logged in, but the invoice is never checked against the user
@app.route("/invoices/<invoice_id>")
@login_required
def invoice(invoice_id):
    inv = db.invoices.find_one({"_id": str(invoice_id)})
    return {"total": inv["total"]}


# S23 safe: ownership checked
@app.route("/my-invoices/<invoice_id>")
@login_required
def my_invoice(invoice_id):
    inv = db.invoices.find_one({"_id": str(invoice_id)})
    if inv is None or inv["owner_id"] != session["user_id"]:
        abort(404)
    return {"total": inv["total"]}


# V45 mass assignment: the whole JSON body is stored
@app.route("/profile", methods=["POST"])
@login_required
def profile():
    db.profiles.update_one({"user": session["user_id"]}, {"$set": request.json})
    return "", 204
