# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import os
import re

PATTERN = re.compile(r"v(\d+)\.(\d+)")


def version(tag):
    m = PATTERN.match(tag)
    return int(m.group(1))  # BUG: PY-NONE-DEREF


def home():
    return os.environ.get("HOME").rstrip("/")  # BUG: PY-NONE-DEREF


def config_value(cfg, key):
    value = cfg.get(key)
    return value.strip()  # BUG: PY-NONE-DEREF


def editor():
    ed = os.getenv("EDITOR")
    return ed.split()[0]  # BUG: PY-NONE-DEREF


def safe_version(tag):
    m = PATTERN.match(tag)
    if m is None:
        return None
    return int(m.group(1))  # SAFE


def safe_short_circuit(tag):
    m = PATTERN.match(tag)
    return m and m.group(2)  # SAFE


def safe_walrus(tag):
    if (m := PATTERN.match(tag)) is not None:
        return m.group(1)  # SAFE
    return ""


def safe_default(cfg, key):
    value = cfg.get(key)
    if not value:
        return ""
    return value.strip()  # SAFE
