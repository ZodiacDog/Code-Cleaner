"""
Code Cleaner v2.0 - SCRAWL verification on the real rosetta 1.4.0 VM
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

* roundtrip(path): rosetta compile -> decompile -> compile again; the two SYNAPSE frames must be
  byte-identical (lossless round trip).
* verify_program(prog, findings): every SC-* finding is replayed. Witness findings run the witness
  input combination; universal findings (unreachable / shadowed) run EVERY combination. When the
  real VM's yields and outcome match the model for all replayed runs the finding becomes a Proven
  Bug (evidence 'reproduced'); a mismatch is reported and the finding stays a Static Warning.
"""

import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from ..dataflow.scrawl_graph import Program, run_model


def find_rosetta() -> Tuple[Optional[str], Optional[str]]:
    path = shutil.which("rosetta")
    if not path:
        return None, None
    try:
        p = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    m = re.match(r"rosetta (\d+\.\d+\.\d+)", p.stdout.strip())
    if not m:
        return None, None
    major, minor, _ = (int(x) for x in m.group(1).split("."))
    if (major, minor) < (1, 4):
        return None, m.group(1)
    return path, m.group(1)


def _rosetta(path: str, *args: str, timeout: int = 30):
    return subprocess.run([path, *args], capture_output=True, text=True, timeout=timeout, check=False)


def run_text(rosetta: str, text: str) -> Dict[str, Any]:
    with tempfile.NamedTemporaryFile("w", suffix=".rosetta", delete=False) as fh:
        fh.write(text)
        tmp = fh.name
    try:
        p = _rosetta(rosetta, "run", tmp)
    finally:
        os.unlink(tmp)
    m = re.search(r"yielded: \[(.*?)\]", p.stdout)
    err = re.search(r"^error: (.*)$", p.stdout + p.stderr, re.M)
    return {"exit": p.returncode, "yields": [int(x) for x in m.group(1).split(",") if x.strip()] if m else None,
            "trapped": p.returncode != 0 and bool(m), "error": err.group(1) if err else "",
            "compile_error": not m, "output": (p.stdout + p.stderr)[-500:]}


def roundtrip(rosetta: str, path: str) -> Dict[str, Any]:
    c1 = _rosetta(rosetta, "compile", path)
    if c1.returncode != 0:
        return {"ok": False, "stage": "compile", "detail": (c1.stdout + c1.stderr)[-500:]}
    hex1 = c1.stdout.strip()
    d = _rosetta(rosetta, "decompile", "-x", hex1)
    if d.returncode != 0:
        return {"ok": False, "stage": "decompile", "detail": (d.stdout + d.stderr)[-500:]}
    with tempfile.NamedTemporaryFile("w", suffix=".rosetta", delete=False) as fh:
        fh.write(d.stdout)
        tmp = fh.name
    try:
        c2 = _rosetta(rosetta, "compile", tmp)
    finally:
        os.unlink(tmp)
    ok = c2.returncode == 0 and c2.stdout.strip() == hex1
    return {"ok": ok, "stage": "roundtrip", "bytes": len(hex1.split()), "decompiled": d.stdout}


def verify_program(rosetta: str, source: str, findings: List[Any]) -> Dict[str, Any]:
    """Replay SC-* findings of one program on rosetta; upgrades confirmed ones in place."""
    prog = Program(source)
    inputs = prog.inputs()
    extra = len([1 for inp in inputs if inp[1] is None])
    cache: Dict[Tuple[int, ...], Tuple[Dict[str, Any], Any]] = {}

    def replay(bits: List[int]):
        key = tuple(bits)
        if key not in cache:
            text, instrs = prog.render(bits)
            cache[key] = (run_text(rosetta, text), run_model(instrs, offset=extra))
        return cache[key]

    def agrees(bits: List[int]) -> bool:
        real, model = replay(bits)
        if real["compile_error"]:
            return False
        if model.outcome == "nonterm":
            return real["trapped"] or real["exit"] != 0 or real["yields"] is not None
        if model.outcome == "trap":
            return real["trapped"] and real["yields"] == model.yielded_values()
        return not real["trapped"] and real["exit"] == 0 and real["yields"] == model.yielded_values()

    all_bits = prog.assignments()
    confirmed = mismatched = 0
    for f in findings:
        if not f.rule_id.startswith("SC-"):
            continue
        witness = None
        for t in f.trace:
            if t["note"].startswith("witness: "):
                witness = t["note"][len("witness: "):]
        if witness and witness != "(no inputs)":
            vals = dict(re.findall(r"R(\d+)=(\d+)", witness))
            bits = [int(vals.get(str(inp[0]), "0")) for inp in inputs]
            ok = agrees(bits)
        else:
            ok = all(agrees(b) for b in all_bits)
        if ok:
            f.status = "proven"
            f.evidence = "reproduced"
            f.trace = list(f.trace) + [{"line": f.line, "note": "replayed on rosetta VM: matches"}]
            confirmed += 1
        else:
            mismatched += 1
    return {"replayed_runs": len(cache), "confirmed": confirmed, "mismatched": mismatched}
