"""
Code Cleaner v2.0 - the bug-hunting engine ('code-cleaner hunt')
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

Pipeline (identical in the standalone Rust binary, rust/src/hunt.rs):
  collect files (.py .rs .scrawl .rosetta) -> per-language deterministic analysis (dataflow/)
  -> cleaning checks -> inline suppressions + --changed-only filter (scrawl/bug_hunt_engine.scrawl)
  -> Proof-First status (verify/gate.py == scrawl/verify_gate.scrawl)
  -> optional --verify (rosetta replay, cargo test/clippy/miri, pytest)
  -> risk triage + context slices -> optional --ai-review (Prove-or-Drop) -> report.
"""

import fnmatch
import os
import re
import time
from typing import Any, Dict, List, Optional, Set

from .dataflow import clean_rules, python_cfg, rust_cfg, scrawl_graph
from .dataflow.findings import MISSION, VERSION, Finding, FunctionInfo, sort_findings
from .triage import triage as run_triage
from .verify import gate

EXTENSIONS = {".py": "python", ".rs": "rust", ".scrawl": "scrawl", ".rosetta": "scrawl", ".sql": "sql"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
             ".pytest_cache", "dist", "build", "target", ".idea", ".vscode"}
SUPPRESS = re.compile(r"(?:#|//|/\*)\s*code-cleaner:\s*ignore(?![\w-])(?:\s*\[([^\]]*)\])?", re.I)


def collect(paths: List[str], exclude: Optional[List[str]] = None) -> List[str]:
    exclude = exclude or []
    out: List[str] = []

    def walk(d: str):
        try:
            names = sorted(os.listdir(d))
        except OSError:
            return
        files = [n for n in names if os.path.isfile(os.path.join(d, n))]
        dirs = [n for n in names if os.path.isdir(os.path.join(d, n)) and n not in SKIP_DIRS
                and not n.startswith(".venv")]
        for n in files:
            fp = d + "/" + n if not d.endswith("/") else d + n
            if os.path.splitext(n)[1].lower() in EXTENSIONS and not excluded(fp):
                out.append(fp)
        for n in dirs:
            walk(d + "/" + n if not d.endswith("/") else d + n)

    def excluded(fp: str) -> bool:
        return any(fnmatch.fnmatch(fp, pat) or fnmatch.fnmatch(os.path.basename(fp), pat) for pat in exclude)

    for p in paths:
        p = p.replace("\\", "/")
        if os.path.isdir(p):
            walk(p.rstrip("/") or "/")
        elif os.path.isfile(p) and not excluded(p) and os.path.splitext(p)[1].lower() in EXTENSIONS:
            out.append(p)
    return out


def missing_paths(paths: List[str]) -> List[str]:
    """Paths that do not exist (reported like analyze does: exit 2 when nothing could be scanned)."""
    return [p for p in paths if not os.path.exists(p.replace("\\", "/"))]


def unsupported_files(paths: List[str]) -> List[str]:
    """Explicit file arguments whose extension hunt does not analyse (they are skipped)."""
    return [p for p in paths if os.path.isfile(p.replace("\\", "/"))
            and os.path.splitext(p)[1].lower() not in EXTENSIONS]


def supported_extensions() -> str:
    return ", ".join(sorted(EXTENSIONS))


def suppressions(code: str) -> Dict[int, Optional[Set[str]]]:
    table: Dict[int, Optional[Set[str]]] = {}
    for n, text in enumerate(code.split("\n"), 1):
        if "code-cleaner" not in text.lower():
            continue
        for m in SUPPRESS.finditer(text):
            if m.group(1) is None or not m.group(1).strip():
                table[n] = None
                break
            ids = {s.strip() for s in m.group(1).split(",") if s.strip()}
            if table.get(n, set()) is not None:
                table.setdefault(n, set()).update(ids)
    return table


def engine_decision(fired: bool, suppressed: bool, changed_mode: bool, in_diff: bool) -> int:
    """scrawl/bug_hunt_engine.scrawl: 1 = report, 2 = filtered."""
    if not fired:
        return 2
    if suppressed:
        return 2
    if changed_mode and not in_diff:
        return 2
    return 1


def analyze_source(code: str, file: str, lang: str):
    """(findings, function infos, metrics) for one file - deterministic, offline."""
    if lang == "python":
        comments, brackets = clean_rules.python_scan(code)
        bad = clean_rules.bracket_check(brackets, file)
        findings, infos, metrics = python_cfg.analyze_python(code, file) if not bad else ([], [], {"parsed": False})
        findings = bad + findings + clean_rules.todo_findings(comments, file)
    elif lang == "rust":
        findings, infos, metrics = rust_cfg.analyze_rust(code, file)
        _, comments, _ = rust_cfg.lex(code)
        findings += clean_rules.todo_findings([(s, t) for s, _, t in comments], file)
    elif lang == "sql":
        from .dataflow.sql_concat import sql_concat_findings
        findings, infos, metrics = sql_concat_findings(code, file), [], {"parsed": True}
    else:
        findings, infos, metrics = scrawl_graph.analyze_scrawl(code, file)
        comments = []
        for n, raw in enumerate(code.split("\n"), 1):
            stripped = scrawl_graph.strip_comment(raw)
            if len(stripped) < len(raw.strip()):
                k = raw.find("#", len(raw) - len(raw.lstrip()) + len(stripped))
                if k >= 0:
                    comments.append((n, raw[k:]))
        findings += clean_rules.todo_findings(comments, file)
    findings += clean_rules.function_findings(infos)
    return findings, infos, metrics


def hunt(paths: List[str], *, exclude: Optional[List[str]] = None, changed_only: bool = False, base: str = "HEAD",  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
         top_k: int = 10, verify: bool = False, ai_review: bool = False, ai_config: Any = None,
         scrawl_gate: bool = False, implementation: str = "python",
         reproducers: Optional[List[str]] = None) -> Dict[str, Any]:
    t0 = time.perf_counter()
    files = collect(paths, exclude)
    changed: Optional[Dict[str, Optional[Set[int]]]] = None
    if changed_only:
        from .gitdiff import changed_lines
        changed = changed_lines(base)
        files = [f for f in files if os.path.realpath(f) in changed]
    classify = gate.classify
    gate_runner = None
    if scrawl_gate:
        gate_runner = gate.ScrawlGate()
        classify = gate_runner.classify
    all_findings: List[Finding] = []
    infos: List[FunctionInfo] = []
    sources: Dict[str, str] = {}
    suppressed = filtered = 0
    metrics: Dict[str, Any] = {}
    for fp in files:
        lang = EXTENSIONS[os.path.splitext(fp)[1].lower()]
        try:
            with open(fp, encoding="utf-8") as fh:
                code = fh.read()
        except (OSError, UnicodeDecodeError):
            continue
        sources[fp] = code
        fnd, fi, met = analyze_source(code, fp, lang)
        metrics[fp] = met
        table = suppressions(code)
        lines_changed = changed.get(os.path.realpath(fp)) if changed is not None else None
        for f in fnd:
            ids = table.get(f.line, set()) if f.line in table else set()
            is_supp = f.line in table and (ids is None or any(f.rule_id == p or fnmatch.fnmatchcase(f.rule_id, p)
                                                               for p in ids))
            in_diff = lines_changed is None or f.line in lines_changed or any(
                t["line"] in lines_changed for t in f.trace)
            decision = engine_decision(True, is_supp, changed is not None, in_diff)
            if decision == 1:
                all_findings.append(f)
            elif is_supp:
                suppressed += 1
            else:
                filtered += 1
        infos += fi
    verification: Dict[str, Any] = {}
    if verify:
        verification = run_verification(files, sources, all_findings, reproducers or [])
    for f in all_findings:
        code_ = classify(f.evidence == "reproduced", False, f.evidence == "taint-path")
        f.status = gate.NAMES[code_]
    findings = sort_findings(all_findings)
    rows = run_triage(infos, findings, sources, top_k)
    ai: Dict[str, Any] = {"enabled": False}
    if ai_review:
        from .review import AIConfig, review
        cfg = ai_config or AIConfig()
        ai = review(rows, sources, cfg, classify=classify)
        proven_ai = ai.pop("proven")
        ai["proven_count"] = len(proven_ai)
        findings = sort_findings(findings + proven_ai)
    proven = [f.to_dict() for f in findings if f.status == "proven"]
    warns = [f.to_dict() for f in findings if f.status != "proven"]
    by_rule: Dict[str, int] = {}
    for f in findings:
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    report = {
        "tool": "code-cleaner", "version": VERSION, "implementation": implementation, "mission": MISSION,
        "summary": {"files": len(files), "functions": len(infos), "proven": len(proven), "warnings": len(warns),
                    "suppressed": suppressed, "filtered_by_diff": filtered,
                    "by_rule": dict(sorted(by_rule.items()))},
        "proven_bugs": proven, "static_warnings": warns, "triage": rows,
        "verification": verification, "ai_review": ai,
        "timing_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }
    if gate_runner is not None:
        report["verification"]["scrawl_gate"] = {"program": "scrawl/verify_gate.scrawl",
                                                 "rosetta_runs": gate_runner.runner.runs}
    return report


def run_verification(files: List[str], sources: Dict[str, str], findings: List[Finding],  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
                     reproducers: Optional[List[str]] = None) -> Dict[str, Any]:
    from .verify import python_runner, rust_runner, scrawl_runner
    from .cli_v2 import parse_reproducer_header
    out: Dict[str, Any] = {}
    repro_results = []
    for rp in reproducers or []:
        with open(rp, encoding="utf-8") as fh:
            text = fh.read()
        hdr = parse_reproducer_header(text)
        if hdr is None:
            repro_results.append({"reproducer": rp, "status": "rejected", "detail": "missing header"})
            continue
        target_file, target_line = hdr
        match = [f for f in findings if os.path.realpath(f.file) == os.path.realpath(target_file)
                 and f.line == target_line]
        if rp.endswith(".rs"):
            crate = rust_runner.find_crate(target_file)
            res = rust_runner.run_reproducer(crate, text) if crate else {"status": "rejected", "detail": "no crate"}
        else:
            res = python_runner.run_reproducer(text, os.path.dirname(os.path.abspath(target_file)))
        entry = {"reproducer": rp, "target": "%s:%d" % hdr, "status": res.get("status"),
                 "matched_findings": len(match)}
        repro_results.append(entry)
        if res.get("status") == "confirmed":
            for f in match:
                f.evidence = "reproduced"
                f.trace = list(f.trace) + [{"line": f.line, "note": "reproducer %s executed: confirmed"
                                            % os.path.basename(rp)}]
    if repro_results:
        out["reproducers"] = repro_results
    langs = {EXTENSIONS[os.path.splitext(f)[1].lower()] for f in files}
    if "scrawl" in langs:
        rosetta, version = scrawl_runner.find_rosetta()
        sc: Dict[str, Any] = {"rosetta": version, "available": rosetta is not None}
        if rosetta:
            sc["roundtrip"] = {}
            sc["replay"] = {}
            for f in files:
                if EXTENSIONS[os.path.splitext(f)[1].lower()] != "scrawl":
                    continue
                rt = scrawl_runner.roundtrip(rosetta, f)
                sc["roundtrip"][f] = "ok" if rt["ok"] else "FAILED at " + rt["stage"]
                mine = [x for x in findings if x.file == f and x.rule_id.startswith("SC-")]
                if mine:
                    sc["replay"][f] = scrawl_runner.verify_program(rosetta, sources[f], mine)
        out["scrawl"] = sc
    if "rust" in langs:
        crates = sorted({c for c in (rust_runner.find_crate(f) for f in files if f.endswith(".rs")) if c})
        rs: Dict[str, Any] = {"tools": rust_runner.tool_status(), "crates": {}}
        for c in crates:
            entry = {"cargo_test": rust_runner.cargo_test(c), "miri": rust_runner.miri_test(c),
                     "fuzz": rust_runner.fuzz_targets(c)}
            cl = rust_runner.clippy(c)
            if cl.get("available") and "diagnostics" in cl:
                cl = {"available": True, "exit": cl["exit"], "count": len(cl["diagnostics"]),
                      "diagnostics": cl["diagnostics"][:50]}
            entry["clippy"] = cl
            rs["crates"][c] = entry
        out["rust"] = rs
    if "python" in langs:
        out["python"] = {"tools": python_runner.tool_status(),
                         "note": "Python findings are proven by executed reproducers (--reproducer or --ai-review)"}
    return out
