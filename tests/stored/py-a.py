from flask import Flask, request
import sqlite3
app = Flask(__name__)
db = sqlite3.connect("x")
@app.route("/add", methods=["POST"])
def add():
    db.execute("INSERT INTO comments (author, text) VALUES (?, ?)", (request.form["a"], request.form["t"]))
    return "ok"
@app.route("/list")
def lst():
    cur = db.cursor()
    cur.execute("SELECT author, text FROM comments")
    rows = cur.fetchall()
    out = ""
    for r in rows:
        out += "<p>" + r["text"] + "</p>"
    return make_response(out)
@app.route("/other")
def other():
    rows = db.execute("SELECT name FROM cities").fetchall()
    return make_response("<p>" + rows[0]["name"] + "</p>")
