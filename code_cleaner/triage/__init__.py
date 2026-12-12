"""
Code Cleaner v2.0 - risk triage and context slicer
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

Scores every function / SCRAWL program and cuts a compact, self-contained context slice for the
highest-risk ones (the only code an opt-in AI reviewer is ever shown). The formula is integer
and identical in rust/src/triage.rs and scrawl/triage_slicer.scrawl (bucket thresholds):

  score = 10 * proven findings + 4 * static warnings + cyclomatic complexity
        + 3 * external-input exposure + 3 * unsafe blocks + 2 * sink call sites

  bucket: high (score >= 20), medium (score >= 10), low.
"""

from typing import Any, Dict, List

from ..dataflow.findings import Finding, FunctionInfo

HIGH = 20
MEDIUM = 10


def bucket(score: int) -> str:
    return "high" if score >= HIGH else ("medium" if score >= MEDIUM else "low")


def score_functions(infos: List[FunctionInfo], findings: List[Finding]) -> List[Dict[str, Any]]:
    rows = []
    for f in infos:
        mine = [x for x in findings if x.file == f.file and f.line <= x.line <= f.end_line and x.function == f.name]
        proven = sum(1 for x in mine if x.status == "proven")
        warns = sum(1 for x in mine if x.status != "proven")
        score = 10 * proven + 4 * warns + f.complexity + 3 * int(f.exposed) + 3 * f.unsafe_blocks + 2 * f.sink_calls
        rows.append({"file": f.file, "function": f.name, "line": f.line, "end_line": f.end_line, "score": score,
                     "bucket": bucket(score),
                     "factors": {"proven": proven, "warnings": warns, "complexity": f.complexity,
                                 "exposed": bool(f.exposed), "unsafe_blocks": f.unsafe_blocks,
                                 "sink_calls": f.sink_calls}})
    rows.sort(key=lambda r: (-r["score"], r["file"], r["line"], r["function"]))
    return rows


def slice_for(row: Dict[str, Any], infos: List[FunctionInfo], sources: Dict[str, str]) -> Dict[str, Any]:
    """Target + direct callers/callees (same file) + file-local types it names."""
    same = [f for f in infos if f.file == row["file"]]
    target = next(f for f in same if f.name == row["function"] and f.line == row["line"])
    simple = target.name.split(".")[-1].split("::")[-1]
    callers = sorted({f.name for f in same if simple in f.calls and f is not target})
    callees = sorted({f.name for f in same if f.name.split(".")[-1].split("::")[-1] in target.calls and f is not target})
    lines = sources.get(row["file"], "").split("\n")

    def text(a: int, b: int) -> str:
        return "\n".join("%5d | %s" % (k, lines[k - 1]) for k in range(a, min(b, len(lines)) + 1))

    parts = ["# target: %s (%s:%d-%d)" % (target.name, target.file, target.line, target.end_line),
             text(target.line, target.end_line)]
    for f in same:
        if f.name in callees and f is not target:
            parts.append("# callee: %s" % f.name)
            parts.append(text(f.line, f.end_line))
    for f in same:
        if f.name in callers and f is not target:
            parts.append("# caller: %s (signature)" % f.name)
            parts.append(text(f.line, f.line))
    return {"callers": callers, "callees": callees, "types": list(target.types), "text": "\n".join(parts)}


def triage(infos: List[FunctionInfo], findings: List[Finding], sources: Dict[str, str], top_k: int) -> List[Dict[str, Any]]:
    rows = score_functions(infos, findings)[:max(0, top_k)]
    for r in rows:
        r["slice"] = slice_for(r, infos, sources)
    return rows
