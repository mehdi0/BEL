from flask import Flask, request
app = Flask(__name__)
@app.route("/add", methods=["POST"])
def add():
    db.execute("INSERT INTO comments (kind, text) VALUES (?, ?)", ("x", request.form["t"]))
    return "ok"
@app.route("/list")
def lst():
    row = db.execute("SELECT kind, text FROM comments").fetchone()
    return make_response("<p>" + row["kind"] + "</p>")
