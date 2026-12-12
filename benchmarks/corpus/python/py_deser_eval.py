# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import json
import pickle

import yaml
from flask import request


def load_session():
    blob = request.data
    return pickle.loads(blob)  # BUG: PY-TAINT-DESER


def load_config():
    return yaml.load(request.files["cfg"].read())  # BUG: PY-TAINT-DESER


def calc():
    expr = input("expression: ")
    return eval(expr)  # BUG: PY-TAINT-EVAL


def run_plugin():
    code = request.form["code"]
    exec(compile(code, "<plugin>", "exec"))  # BUG: PY-TAINT-EVAL


def safe_config():
    return yaml.load(request.files["cfg"].read(), Loader=yaml.SafeLoader)  # SAFE


def safe_json():
    return json.loads(request.data)  # SAFE


def safe_eval():
    return eval("1 + 2")  # SAFE
