# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import urllib.request

import requests
from flask import request

ALLOWED = {"https://api.example.com/status", "https://api.example.com/health"}


def fetch():
    url = request.args["url"]
    return requests.get(url, timeout=5).text  # BUG: PY-TAINT-SSRF


def webhook():
    target = request.json["callback"]
    return urllib.request.urlopen(target).read()  # BUG: PY-TAINT-SSRF


def safe_fetch():
    url = request.args["url"]
    if url in ALLOWED:
        return requests.get(url, timeout=5).text  # SAFE
    return "denied"


def safe_constant():
    return requests.get("https://api.example.com/status", timeout=5).text  # SAFE
