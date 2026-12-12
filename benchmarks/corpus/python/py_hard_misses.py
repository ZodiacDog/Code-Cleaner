# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import os as o
import sqlite3

from flask import request


def _param():
    return request.args["q"]


def interprocedural():
    conn = sqlite3.connect("app.db")  # BUG: PY-RESOURCE-LEAK
    conn.execute("SELECT * FROM t WHERE c = '" + _param() + "'")  # BUG: PY-TAINT-SQLI
    conn.close()


def aliased_module():
    o.system("echo " + request.args["msg"])  # BUG: PY-TAINT-CMDI
