# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")  # BUG: PY-TAINT-SQLI
    return cur.fetchone()


@app.route("/search")
def search():
    term = request.form["q"]
    query = "SELECT * FROM items WHERE name LIKE '%%%s%%'" % term
    db = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    rows = db.execute(query).fetchall()  # BUG: PY-TAINT-SQLI
    db.close()
    return rows


@app.route("/order/<oid>")
def order(oid):
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    sql = "SELECT * FROM orders WHERE id = {}".format(oid)
    conn.execute(sql)  # BUG: PY-TAINT-SQLI
    conn.close()


@app.route("/safe")
def safe_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    conn.execute("SELECT * FROM users WHERE id = ?", (uid,))  # SAFE
    conn.close()


@app.route("/safe-int")
def safe_int():
    uid = int(request.args.get("id", "0"))
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    conn.execute("SELECT * FROM users WHERE id = %d" % uid)  # SAFE
    conn.close()
