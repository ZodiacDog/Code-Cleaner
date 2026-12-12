"""
Code Cleaner v2.0 - Rust verification runner (cargo test / clippy / miri / fuzz)
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

Every function reports honestly: if cargo, clippy, miri or cargo-fuzz is not installed the result
says so ({'available': False}); nothing is simulated.
"""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional


def _run(cmd: List[str], cwd: Optional[str] = None, timeout: int = 900, env: Optional[Dict[str, str]] = None):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return e


def _version(cmd: List[str]) -> Optional[str]:
    if shutil.which(cmd[0]) is None:
        return None
    p = _run(cmd, timeout=60)
    if isinstance(p, Exception) or p.returncode != 0:
        return None
    return (p.stdout or p.stderr).strip().split("\n")[0]


def tool_status() -> Dict[str, Any]:
    return {"cargo": _version(["cargo", "--version"]),
            "clippy": _version(["cargo", "clippy", "--version"]),
            "miri": _version(["cargo", "miri", "--version"]),
            "cargo_fuzz": _version(["cargo", "fuzz", "--version"])}


def find_crate(path: str) -> Optional[str]:
    d = os.path.abspath(path if os.path.isdir(path) else os.path.dirname(path))
    while True:
        if os.path.isfile(os.path.join(d, "Cargo.toml")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def cargo_test(crate: str, timeout: int = 900) -> Dict[str, Any]:
    if shutil.which("cargo") is None:
        return {"available": False}
    p = _run(["cargo", "test", "--quiet"], cwd=crate, timeout=timeout)
    if isinstance(p, Exception):
        return {"available": True, "status": "error", "detail": str(p)}
    passed = failed = 0
    for line in (p.stdout + p.stderr).split("\n"):
        if line.startswith("test result:"):
            parts = line.replace(";", "").split()
            for k, w in enumerate(parts):
                if w == "passed" and k > 0 and parts[k - 1].isdigit():
                    passed += int(parts[k - 1])
                if w == "failed" and k > 0 and parts[k - 1].isdigit():
                    failed += int(parts[k - 1])
    return {"available": True, "exit": p.returncode, "passed": passed, "failed": failed}


def clippy(crate: str, timeout: int = 900) -> Dict[str, Any]:
    """cargo clippy --message-format=json -> [{'file','line','code','level','message'}]."""
    if _version(["cargo", "clippy", "--version"]) is None:
        return {"available": False}
    p = _run(["cargo", "clippy", "--quiet", "--message-format=json"], cwd=crate, timeout=timeout)
    if isinstance(p, Exception):
        return {"available": True, "status": "error", "detail": str(p)}
    diags = []
    for line in p.stdout.split("\n"):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("reason") != "compiler-message":
            continue
        m = msg.get("message") or {}
        spans = [s for s in m.get("spans", []) if s.get("is_primary")]
        code = (m.get("code") or {}).get("code") if m.get("code") else None
        if not spans:
            continue
        diags.append({"file": spans[0].get("file_name"), "line": spans[0].get("line_start"), "code": code,
                      "level": m.get("level"), "message": m.get("message")})
    return {"available": True, "exit": p.returncode, "diagnostics": diags}


def miri_test(crate: str, timeout: int = 1800) -> Dict[str, Any]:
    if _version(["cargo", "miri", "--version"]) is None:
        return {"available": False, "detail": "cargo miri is not installed (rustup +nightly component add miri)"}
    p = _run(["cargo", "miri", "test", "--quiet"], cwd=crate, timeout=timeout)
    if isinstance(p, Exception):
        return {"available": True, "status": "error", "detail": str(p)}
    ub = "Undefined Behavior" in (p.stdout + p.stderr)
    return {"available": True, "exit": p.returncode, "undefined_behavior": ub,
            "detail": (p.stdout + p.stderr)[-1500:]}


def fuzz_targets(crate: str) -> Dict[str, Any]:
    if _version(["cargo", "fuzz", "--version"]) is None:
        return {"available": False, "detail": "cargo-fuzz is not installed (cargo install cargo-fuzz)"}
    p = _run(["cargo", "fuzz", "list"], cwd=crate, timeout=120)
    if isinstance(p, Exception) or p.returncode != 0:
        return {"available": True, "targets": []}
    return {"available": True, "targets": [l.strip() for l in p.stdout.split("\n") if l.strip()]}


def _copy_crate(crate: str, dest: str):
    def ignore(d, names):
        return [n for n in names if n in ("target", ".git")]
    shutil.copytree(crate, dest, ignore=ignore)


def run_reproducer(crate: str, test_code: str, timeout: int = 900, must_reference: Optional[str] = None) -> Dict[str, Any]:
    """Copy the crate, add tests/code_cleaner_repro.rs and run it. Confirmed when it passes
    (a reproducer passes only when the bug is present, e.g. #[should_panic] on the bad input)."""
    if shutil.which("cargo") is None:
        return {"status": "unavailable", "detail": "cargo not installed"}
    if must_reference and must_reference not in test_code:
        return {"status": "rejected", "detail": "reproducer does not reference '%s'" % must_reference}
    cache = os.path.join(os.path.expanduser("~"), ".cache", "code-cleaner",
                         "target-" + hashlib.sha256(os.path.abspath(crate).encode()).hexdigest()[:16])
    os.makedirs(cache, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cc-rs-repro-") as tmp:
        dest = os.path.join(tmp, "crate")
        _copy_crate(crate, dest)
        os.makedirs(os.path.join(dest, "tests"), exist_ok=True)
        with open(os.path.join(dest, "tests", "code_cleaner_repro.rs"), "w", encoding="utf-8") as fh:
            fh.write(test_code)
        env = dict(os.environ, CARGO_TARGET_DIR=cache)
        p = _run(["cargo", "test", "--quiet", "--test", "code_cleaner_repro"], cwd=dest, timeout=timeout, env=env)
        if isinstance(p, Exception):
            return {"status": "timeout", "detail": str(p)}
        out = p.stdout + p.stderr
        if "error[E" in out or "could not compile" in out:
            return {"status": "error", "exit": p.returncode, "detail": out[-1500:]}
        ok = p.returncode == 0 and "test result: ok" in out and " 0 passed" not in out
        return {"status": "confirmed" if ok else "not-confirmed", "exit": p.returncode, "detail": out[-1500:]}
