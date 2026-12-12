"""
Code Cleaner v2.0 - Python reproducer / pytest runner
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

A reproducer DEMONSTRATES a bug: it passes only when the bug is present.
  * pytest style (any 'def test_...'): confirmed when pytest exits 0 with at least one passed test.
  * script style: confirmed when it exits 0 and prints CODE_CLEANER_BUG_CONFIRMED.
It runs in a fresh temporary directory (cwd), with a timeout, a scrubbed environment (no API keys)
and PYTHONPATH pointing at the project, so it can import the code under test.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
from typing import Any, Dict, Optional

SENTINEL = "CODE_CLEANER_BUG_CONFIRMED"


def tool_status() -> Dict[str, Any]:
    return {"python": sys.version.split()[0],
            "pytest": importlib.util.find_spec("pytest") is not None,
            "hypothesis": importlib.util.find_spec("hypothesis") is not None}


def _env(project_dir: str) -> Dict[str, str]:
    keep = {k: v for k, v in os.environ.items()
            if k in ("PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP")}
    keep["PYTHONPATH"] = os.path.abspath(project_dir)
    keep["PYTHONDONTWRITEBYTECODE"] = "1"
    keep["PYTHONHASHSEED"] = "0"
    return keep


def run_reproducer(code: str, project_dir: str, timeout: int = 60, must_reference: Optional[str] = None) -> Dict[str, Any]:
    """Execute one Python reproducer. Returns {'status': confirmed|not-confirmed|error|timeout|rejected, ...}."""
    if must_reference and must_reference not in code:
        return {"status": "rejected", "detail": "reproducer does not reference '%s'" % must_reference}
    with tempfile.TemporaryDirectory(prefix="cc-repro-") as tmp:
        path = os.path.join(tmp, "test_code_cleaner_repro.py")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(code)
        use_pytest = "def test_" in code and importlib.util.find_spec("pytest") is not None
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", path] if use_pytest \
            else [sys.executable, path]
        try:
            p = subprocess.run(cmd, cwd=tmp, env=_env(project_dir), capture_output=True, text=True,
                               timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "runner": "pytest" if use_pytest else "python", "detail": "timed out"}
        out = (p.stdout + p.stderr)[-2000:]
        if use_pytest:
            ok = p.returncode == 0 and " passed" in p.stdout
            if p.returncode not in (0, 1):
                return {"status": "error", "runner": "pytest", "exit": p.returncode, "detail": out}
        else:
            ok = p.returncode == 0 and SENTINEL in p.stdout
            if p.returncode != 0 and any(e in p.stderr for e in ("SyntaxError", "ModuleNotFoundError", "ImportError")):
                return {"status": "error", "runner": "python", "exit": p.returncode, "detail": out}
        return {"status": "confirmed" if ok else "not-confirmed", "runner": "pytest" if use_pytest else "python",
                "exit": p.returncode, "detail": out}


def run_pytest(target: str, timeout: int = 600) -> Dict[str, Any]:
    """Run a project's own pytest suite (or one test file) in a subprocess and summarise it."""
    if importlib.util.find_spec("pytest") is None:
        return {"available": False}
    try:
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", target],
                           capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {"available": True, "status": "timeout"}
    last = [l for l in p.stdout.strip().split("\n") if l.strip()][-1:] or [""]
    return {"available": True, "exit": p.returncode, "summary": last[0]}
