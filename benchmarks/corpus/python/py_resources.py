# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import socket
import sqlite3


def read_all(path):
    fh = open(path)  # BUG: PY-RESOURCE-LEAK
    return len(fh.read())


def count_rows(path):
    conn = sqlite3.connect(path)  # BUG: PY-RESOURCE-LEAK
    rows = conn.execute("SELECT count(*) FROM t").fetchone()
    conn.close()
    return rows


def safe_with(path):
    with open(path) as fh:  # SAFE
        return fh.read()


def safe_finally(host):
    s = socket.socket()  # SAFE
    try:
        s.connect((host, 80))
        return s.recv(16)
    finally:
        s.close()


def safe_returned(path):
    fh = open(path)  # SAFE
    return fh
