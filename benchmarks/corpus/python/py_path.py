# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import os
from flask import request, send_file

BASE = "/srv/files"


def download():
    name = request.args["file"]
    return send_file(os.path.join(BASE, name))  # BUG: PY-TAINT-PATH


def read_note():
    name = request.args.get("note")
    path = BASE + "/" + name
    with open(path) as fh:  # BUG: PY-TAINT-PATH
        return fh.read()


def delete():
    victim = request.form["victim"]
    os.remove(victim)  # BUG: PY-TAINT-PATH


def safe_download():
    name = os.path.basename(request.args["file"])
    return send_file(os.path.join(BASE, name))  # SAFE


def safe_guarded():
    full = os.path.realpath(os.path.join(BASE, request.args["file"]))
    if not full.startswith(BASE + os.sep):
        raise PermissionError(full)
    with open(full) as fh:  # SAFE
        return fh.read()
