# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import json
import logging

log = logging.getLogger(__name__)


def parse(text):
    try:
        return json.loads(text)
    except:  # BUG: PY-SWALLOWED-EXC
        pass


def load_all(items):
    out = []
    for item in items:
        try:
            out.append(json.loads(item))
        except Exception:  # BUG: PY-SWALLOWED-EXC
            continue
    return out


def safe_narrow(text):
    try:
        return int(text)
    except ValueError:  # SAFE
        pass
    return 0


def safe_logged(text):
    try:
        return json.loads(text)
    except Exception:  # SAFE
        log.exception("bad json")
        return None
