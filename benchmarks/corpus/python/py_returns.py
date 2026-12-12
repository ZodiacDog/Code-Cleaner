# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import subprocess


def normalize(name):
    name.strip()  # BUG: PY-UNCHECKED-RETURN
    name.replace("-", "_")  # BUG: PY-UNCHECKED-RETURN
    return name


def top(items):
    sorted(items)  # BUG: PY-UNCHECKED-RETURN
    return items[:3]


def deploy():
    subprocess.run(["make", "deploy"])  # BUG: PY-UNCHECKED-RETURN


def safe_normalize(name):
    name = name.strip()  # SAFE
    return name.replace("-", "_")


def safe_deploy():
    subprocess.run(["make", "deploy"], check=True)  # SAFE
