# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import os
import re
import subprocess
import sqlite3

from flask import request

QUERY = "SELECT name FROM users WHERE id = ?"


def constant_sql():
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    conn.execute("DELETE FROM sessions WHERE expired = 1")  # SAFE
    conn.close()


def digit_guard():
    page = request.args.get("page", "1")
    if not page.isdigit():
        return None
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    conn.execute("SELECT * FROM t LIMIT 10 OFFSET " + page)  # SAFE
    conn.close()


def regex_guard():
    name = request.args.get("name", "")
    if not re.fullmatch(r"[a-z]{1,16}", name):
        return None
    os.system("id " + name)  # SAFE


def constant_shell():
    subprocess.run("ls -la /tmp", shell=True, check=True)  # SAFE


def reassigned():
    value = request.args.get("v")
    value = "fixed"
    os.system("echo " + value)  # SAFE


def bound_query():
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    row = conn.execute(QUERY, (request.args.get("id"),)).fetchone()  # SAFE
    conn.close()
    return row
