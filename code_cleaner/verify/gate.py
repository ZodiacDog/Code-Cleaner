"""
Code Cleaner v2.0 - the Prove-or-Drop gate
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

classify(reproduced, ai_origin, static_path):
    reproduced            -> 1 proven  (a reproducer actually triggered the bug)
    ai_origin (unproven)  -> 3 dropped (AI proposals never survive without proof)
    static_path           -> 1 proven  (complete taint path)
    otherwise             -> 2 warning

The same decision table is the SCRAWL program scrawl/verify_gate.scrawl; ScrawlGate executes that
program on the real rosetta VM for each decision, so the SCRAWL implementation is the one deciding.
"""

import os
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

PROVEN, WARNING, DROPPED = 1, 2, 3
NAMES = {PROVEN: "proven", WARNING: "warning", DROPPED: "dropped"}


def classify(reproduced: bool, ai_origin: bool, static_path: bool) -> int:
    if reproduced:
        return PROVEN
    if ai_origin:
        return DROPPED
    if static_path:
        return PROVEN
    return WARNING


def scrawl_dir() -> Optional[str]:
    env = os.environ.get("CODE_CLEANER_SCRAWL_DIR")
    if env and os.path.isdir(env):
        return env
    # 1) the copy shipped inside the installed package (code_cleaner/scrawl/), 2) the repository's scrawl/
    packaged = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scrawl")
    if os.path.isfile(os.path.join(packaged, "verify_gate.scrawl")):
        return packaged
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    cand = os.path.join(here, "scrawl")
    return cand if os.path.isfile(os.path.join(cand, "verify_gate.scrawl")) else None


def render_inputs(template: str, values: Dict[int, int], flag: int = 9) -> str:
    """Replace the template's input block (lines between '# @inputs-begin' and '# @inputs-end')
    with one compare-and-swap per input register: 'Rflag = state.compare_and_swap(Rk, expected=0, new=v)'."""
    lines = template.split("\n")
    try:
        a = next(i for i, l in enumerate(lines) if l.strip() == "# @inputs-begin")
        b = next(i for i, l in enumerate(lines) if l.strip() == "# @inputs-end")
    except StopIteration:
        raise ValueError("SCRAWL template has no '# @inputs-begin' / '# @inputs-end' block")
    block = ["R%d = state.compare_and_swap(R%d, expected=0, new=%d)" % (flag, reg, val)
             for reg, val in sorted(values.items())]
    return "\n".join(lines[:a + 1] + block + lines[b:]) + ("\n" if not template.endswith("\n") else "")


class ScrawlProgramRunner:
    """Runs one of the scrawl/*.scrawl decision programs on the real rosetta VM (with a cache)."""

    def __init__(self, name: str, rosetta: Optional[str] = None):
        d = scrawl_dir()
        if d is None:
            raise FileNotFoundError("scrawl/ directory with the v2.0 SCRAWL programs not found "
                                    "(set CODE_CLEANER_SCRAWL_DIR)")
        self.path = os.path.join(d, name)
        with open(self.path, encoding="utf-8") as fh:
            self.template = fh.read()
        self.rosetta = rosetta or shutil.which("rosetta")
        if not self.rosetta:
            raise FileNotFoundError("rosetta 1.4.0 not found on PATH")
        self.cache: Dict[Tuple, List[int]] = {}
        self.runs = 0

    def run(self, values: Dict[int, int]) -> List[int]:
        key = tuple(sorted(values.items()))
        if key in self.cache:
            return self.cache[key]
        text = render_inputs(self.template, values)
        with tempfile.NamedTemporaryFile("w", suffix=".rosetta", delete=False) as fh:
            fh.write(text)
            tmp = fh.name
        try:
            p = subprocess.run([self.rosetta, "run", tmp], capture_output=True, text=True, timeout=30, check=False)
        finally:
            os.unlink(tmp)
        self.runs += 1
        m = re.search(r"yielded: \[(.*?)\]", p.stdout)
        if p.returncode != 0 or not m:
            raise RuntimeError("rosetta run failed for %s: %s" % (os.path.basename(self.path), (p.stdout + p.stderr)[-300:]))
        out = [int(x) for x in m.group(1).split(",") if x.strip()]
        self.cache[key] = out
        return out


class ScrawlGate:
    """classify() executed by scrawl/verify_gate.scrawl on rosetta (R1 static_path, R2 reproduced, R3 ai_origin)."""

    def __init__(self, rosetta: Optional[str] = None):
        self.runner = ScrawlProgramRunner("verify_gate.scrawl", rosetta)

    def classify(self, reproduced: bool, ai_origin: bool, static_path: bool) -> int:
        out = self.runner.run({1: int(static_path), 2: int(reproduced), 3: int(ai_origin)})
        if len(out) != 1 or out[0] not in (PROVEN, WARNING, DROPPED):
            raise RuntimeError("verify_gate.scrawl yielded %r" % (out,))
        return out[0]
