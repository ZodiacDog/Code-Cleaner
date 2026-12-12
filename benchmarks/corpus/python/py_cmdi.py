# Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
# vulnerable / tricky code. '# BUG: RULE' marks ground truth, '# SAFE' marks a look-alike that is safe.
import os
import shlex
import subprocess
import sys


def ping():
    host = input("host: ")
    os.system("ping -c 1 " + host)  # BUG: PY-TAINT-CMDI


def archive():
    target = sys.argv[1]
    subprocess.check_output("tar czf backup.tgz " + target, shell=True)  # BUG: PY-TAINT-CMDI


def listing():
    folder = os.environ.get("FOLDER", ".")
    with os.popen("ls -la " + folder) as fh:  # BUG: PY-TAINT-CMDI
        return fh.read()


def safe_list():
    folder = sys.argv[1]
    return subprocess.run(["ls", "-la", folder], check=True)  # SAFE


def safe_quoted():
    host = input("host: ")
    os.system("ping -c 1 " + shlex.quote(host))  # SAFE


def safe_allowlist():
    tool = input("tool: ")
    if tool not in ("uptime", "whoami"):
        raise SystemExit("not allowed")
    os.system(tool)  # SAFE
