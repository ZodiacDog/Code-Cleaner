"""
Code Cleaner v2.0 - --changed-only (git diff) support
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

changed_lines(base) -> {absolute path: set of changed line numbers | None (= whole file is new)}
Uses 'git diff -U0 <base>' for tracked files plus 'git ls-files --others --exclude-standard' for
new files, so a pull request only pays for what it changed.
"""

import os
import re
import subprocess
from typing import Dict, Optional, Set


class GitError(RuntimeError):
    pass


def _git(args, cwd):
    try:
        p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise GitError(str(e))
    if p.returncode != 0:
        raise GitError(p.stderr.strip() or "git %s failed" % " ".join(args))
    return p.stdout


def changed_lines(base: str = "HEAD", cwd: str = ".") -> Dict[str, Optional[Set[int]]]:
    top = _git(["rev-parse", "--show-toplevel"], cwd).strip()
    out: Dict[str, Optional[Set[int]]] = {}
    diff = _git(["diff", "-U0", "--no-color", "--no-ext-diff", base, "--"], top)
    current = None
    for line in diff.split("\n"):
        if line.startswith("+++ "):
            path = line[4:].strip()
            if path == "/dev/null":
                current = None
                continue
            if path.startswith("b/"):
                path = path[2:]
            current = os.path.realpath(os.path.join(top, path))
            out.setdefault(current, set())
        elif line.startswith("@@") and current is not None:
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                bucket = out[current]
                if bucket is not None:
                    bucket.update(range(start, start + count))
    for path in _git(["ls-files", "--others", "--exclude-standard"], top).split("\n"):
        if path.strip():
            out[os.path.realpath(os.path.join(top, path.strip()))] = None
    return out
