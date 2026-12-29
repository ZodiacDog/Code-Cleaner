"""
Optional integration with the SCRAWL `rosetta` command-line tool (SCRAWL v1.4.0 and later)
ML Innovations - M. L. McKnight
December 2026
SCRAWL created by M. L. McKnight / ML Innovations Research Lab
Contributor: Korg (AI assistant, Grok Bot) - SCRAWL language support

Code Cleaner reads SCRAWL with its own pure-Python port of the ROSETTA v1.4 compiler
(scrawl_rosetta). When the real compiler is installed, Code Cleaner also asks it:
  * `rosetta check FILE` during analysis, so a line the real compiler rejects is always reported
    (rule scrawl-compile-error), even if the Python port and the compiler ever disagree;
  * `rosetta run FILE` for `code-cleaner scrawl run`, which executes a program on the SCRAWL VM.
Nothing here is required: without `rosetta` the analysis runs exactly the same and only the
VM run is unavailable.

`rosetta` is looked up on PATH only. There is deliberately no environment variable or config
setting that names a binary to run, so nothing in a scanned project can choose what is executed.
Install:  cargo install --git https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta
or download a prebuilt binary from https://github.com/ZodiacDog/SCRAWL-v1.1/releases
"""

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

MIN_VERSION = (1, 4, 0)
INSTALL_HINT = ("install the SCRAWL compiler: cargo install --git https://github.com/ZodiacDog/SCRAWL-v1.1 "
                "--tag v1.4.0 --bin rosetta (or a prebuilt binary from "
                "https://github.com/ZodiacDog/SCRAWL-v1.1/releases)")
TIMEOUT = 20.0
_VERSION_RE = re.compile(r'^rosetta (\d+)\.(\d+)\.(\d+)')
_ERROR_RE = re.compile(r": line (\d+): cannot compile '(.*)': (.*)$")
_NOTE_RE = re.compile(r": line (\d+): note: (.*)$")


@dataclass
class Toolchain:
    path: Optional[str]
    version: Optional[str] = None
    problem: Optional[str] = None

    @property
    def available(self) -> bool:
        return self.path is not None and self.problem is None

    def describe(self) -> str:
        if self.available:
            return f"rosetta {self.version} at {self.path}"
        return f"{self.problem}; {INSTALL_HINT}"


@dataclass
class CheckResult:
    ok: bool
    errors: List[Tuple[int, str, str]] = field(default_factory=list)   # (line, text, message)
    notes: List[Tuple[int, str]] = field(default_factory=list)
    summary: str = ''
    stderr: str = ''


_cache: dict = {}


def find_rosetta(refresh: bool = False) -> Toolchain:
    """Locate `rosetta` and check that it is v1.4.0 or newer (it needs the `check` subcommand)."""
    if not refresh and 'tc' in _cache:
        return _cache['tc']
    path = shutil.which('rosetta')       # run as an argument list, never through a shell
    if not path:
        tc = Toolchain(None, problem='rosetta not found on PATH')
    else:
        try:
            out = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=TIMEOUT)
            m = _VERSION_RE.match(out.stdout.strip())
            if out.returncode != 0 or not m:
                tc = Toolchain(path, problem=f'{path} does not report a version (SCRAWL older than 1.4.0?)')
            elif tuple(int(g) for g in m.groups()) < MIN_VERSION:
                tc = Toolchain(path, '.'.join(m.groups()), problem=f"rosetta {'.'.join(m.groups())} is older than 1.4.0")
            else:
                tc = Toolchain(path, '.'.join(m.groups()))
        except (OSError, subprocess.SubprocessError) as e:
            tc = Toolchain(path, problem=f'cannot run {path}: {e}')
    _cache['tc'] = tc
    return tc


def _parse_messages(stderr: str):
    errors, notes = [], []
    for line in stderr.splitlines():
        m = _ERROR_RE.search(line)
        if m:
            errors.append((int(m.group(1)), m.group(2), m.group(3)))
            continue
        m = _NOTE_RE.search(line)
        if m:
            notes.append((int(m.group(1)), m.group(2)))
    return errors, notes


def check_file(path: str, tc: Optional[Toolchain] = None) -> CheckResult:
    """`rosetta check FILE`: does the real compiler accept the file?"""
    tc = tc or find_rosetta()
    if not tc.available:
        raise RuntimeError(tc.describe())
    out = subprocess.run([tc.path, 'check', path], capture_output=True, text=True, timeout=TIMEOUT)
    errors, notes = _parse_messages(out.stderr)
    if out.returncode != 0 and not errors:
        errors = [(1, '', out.stderr.strip().splitlines()[-1] if out.stderr.strip() else 'rosetta check failed')]
    return CheckResult(out.returncode == 0, errors, notes, out.stdout.strip(), out.stderr)


def check_source(code: str, tc: Optional[Toolchain] = None) -> CheckResult:
    """`rosetta check` on source text (through a temporary file)."""
    fd, tmp = tempfile.mkstemp(suffix='.rosetta')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(code)
        return check_file(tmp, tc)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def run_file(path: str, tc: Optional[Toolchain] = None) -> subprocess.CompletedProcess:
    """`rosetta run FILE`: compile and execute on the SCRAWL VM (exit code 1 if it traps)."""
    tc = tc or find_rosetta()
    if not tc.available:
        raise RuntimeError(tc.describe())
    return subprocess.run([tc.path, 'run', path], capture_output=True, text=True, timeout=TIMEOUT)
