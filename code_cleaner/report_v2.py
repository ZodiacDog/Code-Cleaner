"""
Code Cleaner v2.0 - report writers: text, json, sarif (2.1.0), scrawl-audit
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

The JSON document is the canonical result shared with the Rust binary (tests/test_parity_v2.py
compares them). scrawl-audit emits one SCRAWL v1.4.0 audit-verdict frame per finding: a program
that, run on the SCRAWL VM, yields [rule code, line, status code, severity code].
"""

import json
from typing import Any, Dict, List

from .dataflow.findings import MISSION, RULE_HELP, RULE_INFO, RULES, SEVERITY_CODE, STATUS_CODE, VERSION, rule_code

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/ZodiacDog/Code-Cleaner"


def sarif_level(severity: str) -> str:
    """Same table as scrawl/sarif_audit.scrawl."""
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def to_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    findings = report["proven_bugs"] + report["static_warnings"]
    used = sorted({f["rule_id"] for f in findings}, key=lambda r: rule_code(r))
    rules = []
    for rid in used:
        info = RULE_INFO[rid]
        props: Dict[str, Any] = {"tags": ["security" if info["cwe"] else "quality", "code-cleaner-v2"]}
        if info["cwe"]:
            props["cwe"] = info["cwe"]
        rules.append({"id": rid, "name": rid, "shortDescription": {"text": info["title"]},
                      "defaultConfiguration": {"level": sarif_level(info["severity"])},
                      "help": {"text": RULE_HELP[rid]}, "properties": props})
    index = {r: i for i, r in enumerate(used)}
    results = []
    for f in findings:
        res: Dict[str, Any] = {
            "ruleId": f["rule_id"], "ruleIndex": index[f["rule_id"]], "level": sarif_level(f["severity"]),
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                "region": {"startLine": max(1, f["line"])}}}],
            "properties": {"status": f["status"], "evidence": f["evidence"], "severity": f["severity"],
                           "function": f["function"]},
        }
        if f["trace"]:
            res["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                   "region": {"startLine": max(1, t["line"])}},
                              "message": {"text": t["note"]}}} for t in f["trace"]]}]}]
        results.append(res)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Code Cleaner", "version": VERSION, "informationUri": INFO_URI,
                                          "rules": rules}},
                      "results": results}]}


def to_scrawl_audit(report: Dict[str, Any]) -> str:
    findings = report["proven_bugs"] + report["static_warnings"]
    out = ["# Code Cleaner v2.0 audit-verdict frames (SCRAWL / ROSETTA v1.4.0)",
           "# " + MISSION,
           "# One frame per finding; each frame yields [rule code, line, status (1 proven, 2 warning),"
           " severity (1 critical .. 5 info)].",
           "# Rule codes: code-cleaner rules --format json. %d finding(s)." % len(findings), ""]
    for i, f in enumerate(findings, 1):
        out.append("# ---- frame %d: %s %s:%d %s" % (i, f["rule_id"], f["file"], f["line"], f["status"]))
        out.append("R9 = state.compare_and_swap(R1, expected=0, new=%d)" % rule_code(f["rule_id"]))
        out.append("R9 = state.compare_and_swap(R2, expected=0, new=%d)" % f["line"])
        out.append("R9 = state.compare_and_swap(R3, expected=0, new=%d)" % STATUS_CODE[f["status"]])
        out.append("R9 = state.compare_and_swap(R4, expected=0, new=%d)" % SEVERITY_CODE[f["severity"]])
        out += ["yield R1", "yield R2", "yield R3", "yield R4", "halt", ""]
    return "\n".join(out)


def split_frames(text: str) -> List[str]:
    """Split a scrawl-audit document into standalone ROSETTA programs (one per frame)."""
    frames, cur = [], None
    for line in text.split("\n"):
        if line.startswith("# ---- frame "):
            if cur is not None:
                frames.append("\n".join(cur) + "\n")
            cur = [line]
        elif cur is not None:
            cur.append(line)
    if cur is not None:
        frames.append("\n".join(cur) + "\n")
    return frames


def to_text(report: Dict[str, Any]) -> str:
    out = ["Code Cleaner %s (%s) - bug hunt + code review + code cleaning" % (VERSION, report["implementation"]),
           MISSION, ""]
    s = report["summary"]
    out.append("Scanned %d file(s): %d Proven Bug(s), %d Static Warning(s)%s" % (
        s["files"], s["proven"], s["warnings"],
        (", %d suppressed" % s["suppressed"]) if s["suppressed"] else ""))
    for title, key in (("PROVEN BUGS", "proven_bugs"), ("STATIC WARNINGS", "static_warnings")):
        items = report[key]
        out.append("")
        out.append("== %s (%d) ==" % (title, len(items)))
        for f in items:
            cwe = (" " + f["cwe"]) if f["cwe"] else ""
            out.append("%s:%d: [%s] %s%s %s" % (f["file"], f["line"], f["severity"].upper(), f["rule_id"], cwe,
                                                f["message"]))
            out.append("    in %s - evidence: %s" % (f["function"], f["evidence"]))
            for t in f["trace"]:
                out.append("      line %d: %s" % (t["line"], t["note"]))
    if report.get("triage"):
        out.append("")
        out.append("== RISK TRIAGE (top %d) ==" % len(report["triage"]))
        for r in report["triage"]:
            fx = r["factors"]
            out.append("%4d %-6s %s:%d %s  (proven %d, warnings %d, complexity %d, exposed %s, unsafe %d, sinks %d)" % (
                r["score"], r["bucket"], r["file"], r["line"], r["function"], fx["proven"], fx["warnings"],
                fx["complexity"], "yes" if fx["exposed"] else "no", fx["unsafe_blocks"], fx["sink_calls"]))
    ver = report.get("verification")
    if ver:
        out.append("")
        out.append("== VERIFICATION ==")
        out.append(json.dumps(ver, indent=2, sort_keys=True, default=str))
    ai = report.get("ai_review")
    if ai and ai.get("enabled"):
        out.append("")
        out.append("== AI DEEP REVIEW (opt-in, Prove-or-Drop) ==")
        out.append("endpoint %s, model %s: %d slice(s) sent, %d proposal(s), %d proven, %d dropped%s" % (
            ai["endpoint"], ai["model"], ai["slices_sent"], ai["proposals"], ai["proven_count"], len(ai["dropped"]),
            (" - " + ai["error"]) if ai.get("error") else ""))
        for d in ai["dropped"]:
            out.append("  dropped %s:%s %s (%s)" % (d["file"], d["line"], d["title"], d["verification"]))
    return "\n".join(out) + "\n"


def rules_json() -> List[Dict[str, Any]]:
    return [{"code": i + 1, "id": r[0], "severity": r[1], "cwe": r[2], "title": r[3]} for i, r in enumerate(RULES)]
