"""
Code Cleaner v2.0 - finding model and rule table (shared by the Python, Rust and SCRAWL implementations)
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

The rule table below is mirrored exactly by rust/src/findings.rs; tests/test_parity_v2.py checks
that 'code-cleaner rules --format json' and 'code-cleaner-rs rules --format json' agree.

Status ("Proof-First" reporting):
  proven   - a Proven Bug. Evidence is either 'taint-path' (a complete, unsanitised data-flow path
             from an untrusted source to a dangerous sink inside one function, shown step by step
             in 'trace') or 'reproduced' (a reproducer was executed by code_cleaner.verify and the
             bug actually triggered: a confirming test, a VM run, a cargo/Miri report).
  warning  - a Static Warning: a real pattern or data-flow fact that has not been proven to trigger.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

VERSION = "2.0.2"
MISSION = ("Code Cleaner v2.0 is built to actively hunt bugs in addition to reviewing and cleaning code. "
           "Free, open source and offline-first for every company and individual.")

# (rule_id, severity, cwe, title) - ORDER MATTERS: the 1-based index is the rule code used in
# SCRAWL audit frames (--format scrawl-audit). Append new rules at the end only.
RULES = [
    ("PY-TAINT-SQLI", "critical", "CWE-89", "SQL injection: untrusted data reaches a SQL query"),
    ("PY-TAINT-CMDI", "critical", "CWE-78", "OS command injection: untrusted data reaches a shell command"),
    ("PY-TAINT-PATH", "high", "CWE-22", "Path traversal: untrusted data reaches a file-system path"),
    ("PY-TAINT-DESER", "critical", "CWE-502", "Unsafe deserialization of untrusted data"),
    ("PY-TAINT-EVAL", "critical", "CWE-95", "Code injection: untrusted data reaches eval/exec"),
    ("PY-TAINT-SSRF", "high", "CWE-918", "Server-side request forgery: untrusted data selects the URL"),
    ("PY-NONE-DEREF", "high", "CWE-476", "Possible None dereference on a path without a check"),
    ("PY-RESOURCE-LEAK", "medium", "CWE-772", "Resource is not released on every path"),
    ("PY-SWALLOWED-EXC", "medium", "CWE-390", "Broad exception silently swallowed"),
    ("PY-UNCHECKED-RETURN", "medium", "CWE-252", "Return value discarded (result or failure lost)"),
    ("PY-MUTABLE-DEFAULT", "medium", "CWE-665", "Mutable default argument is mutated (state leaks between calls)"),
    ("RS-UNSAFE-NO-SAFETY", "medium", "CWE-119", "unsafe block without a SAFETY justification"),
    ("RS-RAW-PTR-DEREF", "high", "CWE-476", "Raw pointer dereferenced without a null check"),
    ("RS-TAINT-PANIC", "medium", "CWE-248", "unwrap()/expect() on untrusted input can panic (denial of service)"),
    ("RS-TAINT-INDEX", "high", "CWE-129", "Indexing driven by untrusted input without a bounds check"),
    ("RS-TAINT-CMDI", "critical", "CWE-78", "OS command injection: untrusted data reaches a process command"),
    ("RS-TAINT-PATH", "high", "CWE-22", "Path traversal: untrusted data reaches a file-system path"),
    ("RS-TAINT-SQLI", "critical", "CWE-89", "SQL injection: untrusted data reaches a SQL query"),
    ("RS-INT-OVERFLOW", "medium", "CWE-190", "Unchecked arithmetic or truncating cast on untrusted integer"),
    ("SC-UNREACHABLE", "medium", "CWE-561", "SCRAWL rule is unreachable for every input combination"),
    ("SC-SHADOWED-BRANCH", "medium", "CWE-570", "SCRAWL branch always goes the same way (shadowed rule)"),
    ("SC-CONFLICT-VERDICT", "high", "CWE-697", "SCRAWL rules write conflicting verdicts"),
    ("SC-NONTERMINATION", "high", "CWE-835", "SCRAWL program does not terminate for some input"),
    ("SC-NO-VERDICT", "high", "CWE-636", "SCRAWL path ends without a verdict (not fail-closed)"),
    ("SC-FAIL-OPEN-DEFAULT", "critical", "CWE-636", "SCRAWL default (all inputs false) is an allow verdict"),
    ("SC-PRIV-ESC", "critical", "CWE-269", "SCRAWL allow verdict reachable without any auth input"),
    ("SC-TRAP-PATH", "medium", "CWE-248", "SCRAWL program traps for some input combination"),
    ("CLEAN-COMPLEXITY", "low", "", "Function is too complex (cyclomatic complexity above 10)"),
    ("CLEAN-LONG-FUNCTION", "low", "", "Function is too long (more than 80 lines)"),
    ("CLEAN-TODO", "info", "", "TODO/FIXME/XXX marker left in a comment"),
    ("SYNTAX-UNBALANCED", "high", "", "Unbalanced bracket (syntax error)"),
    ("AI-PROVEN-BUG", "high", "", "AI-proposed bug confirmed by an executed reproducer"),
    ("SQL-STRING-CONCAT", "high", "CWE-89", "SQL string literal concatenated with a variable or column"),
]
RULE_INDEX = {r[0]: i for i, r in enumerate(RULES)}
RULE_INFO = {r[0]: {"severity": r[1], "cwe": r[2], "title": r[3]} for r in RULES}
# SARIF rule help (2.0.2): plain-language fix guidance written to rules[].help.text in hunt SARIF.
# Mirrored exactly by RULE_HELP in rust/src/findings.rs; tests/test_parity_v2.py compares the SARIF of both editions.
RULE_HELP = {
    "PY-TAINT-SQLI": "Build the query with placeholders and pass the untrusted values as bound parameters, for example cursor.execute(sql, params), instead of joining them into the SQL text.",
    "PY-TAINT-CMDI": "Pass the command as an argument list with shell=False, for example subprocess.run([program, arg]), and validate the untrusted values; never build a shell string from input.",
    "PY-TAINT-PATH": "Resolve the path (os.path.realpath) and check that it stays inside an allowed base folder before opening, writing or deleting it.",
    "PY-TAINT-DESER": "Do not unpickle or otherwise deserialize untrusted data; use a safe format such as JSON, or yaml.safe_load(), and validate the result.",
    "PY-TAINT-EVAL": "Do not pass untrusted data to eval() or exec(); parse it with ast.literal_eval() or json.loads(), or map it to a fixed set of allowed operations.",
    "PY-TAINT-SSRF": "Check the URL's scheme and host against an allow-list before making the request, and block internal and loopback addresses.",
    "PY-NONE-DEREF": "Check for None before using the value (if value is not None), or give it a safe default, on every path that can reach this line.",
    "PY-RESOURCE-LEAK": "Release the resource on every path: open files with a with statement, or close the resource in a finally block.",
    "PY-SWALLOWED-EXC": "Catch only the specific exceptions you expect, and log, handle or re-raise them instead of ignoring them with pass.",
    "PY-UNCHECKED-RETURN": "Check the returned value or error indicator and handle the failure case instead of discarding the result.",
    "PY-MUTABLE-DEFAULT": "Use None as the default (def f(items=None)) and create a new list, dict or set inside the function.",
    "RS-UNSAFE-NO-SAFETY": "Add a // SAFETY: comment that explains why the invariants of the unsafe block hold, or rewrite the code without unsafe.",
    "RS-RAW-PTR-DEREF": "Check that the raw pointer is non-null and points to valid, aligned memory before dereferencing it, and document this in a // SAFETY: comment.",
    "RS-TAINT-PANIC": "Handle the error instead of calling unwrap() or expect() on untrusted input: use match, if let, unwrap_or, or return a Result or Option.",
    "RS-TAINT-INDEX": "Check the index against the length before indexing, or use get() / get_mut() and handle the None case.",
    "RS-TAINT-CMDI": "Pass untrusted values as separate arguments with Command::new(program).arg(value), never through a shell string, and validate them.",
    "RS-TAINT-PATH": "Canonicalize the path and check that it stays inside an allowed base folder before opening, writing or deleting it.",
    "RS-TAINT-SQLI": "Use bound parameters (placeholders) for untrusted values instead of formatting them into the SQL text.",
    "RS-INT-OVERFLOW": "Use checked_*, saturating_* or wrapping_* arithmetic, or validate the range before a truncating cast (try_from), when the integer comes from untrusted input.",
    "SC-UNREACHABLE": "Remove the unreachable rule, or correct the conditions that stop it from ever matching.",
    "SC-SHADOWED-BRANCH": "Remove the shadowed branch or fix the earlier rule that always decides the outcome first.",
    "SC-CONFLICT-VERDICT": "Make the conflicting rules agree on one verdict, or give one of them explicit priority.",
    "SC-NONTERMINATION": "Make sure every input combination reaches a verdict in a bounded number of steps; remove or bound the loop that keeps running.",
    "SC-NO-VERDICT": "End every path with an explicit verdict, and make the fallback a deny (fail closed).",
    "SC-FAIL-OPEN-DEFAULT": "Change the default so that, when all inputs are false, the program denies instead of allowing.",
    "SC-PRIV-ESC": "Require an authentication or authorization input on every path that can reach an allow verdict.",
    "SC-TRAP-PATH": "Fix the instruction or operand that traps for this input combination, or handle that combination with an explicit verdict.",
    "CLEAN-COMPLEXITY": "Split the function into smaller functions, or simplify its branches, so its cyclomatic complexity is 10 or lower.",
    "CLEAN-LONG-FUNCTION": "Split the function into smaller functions so that it is 80 lines or fewer.",
    "CLEAN-TODO": "Finish the noted work or track it in an issue, then remove the TODO/FIXME/XXX marker.",
    "SYNTAX-UNBALANCED": "Fix the unmatched bracket so the file parses.",
    "AI-PROVEN-BUG": "Fix the confirmed bug, then run the reproducer again to verify that it is gone.",
    "SQL-STRING-CONCAT": "Use placeholders with bound parameters instead of concatenating a SQL string literal with a variable or column.",
}


SEVERITY_CODE = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}
STATUS_CODE = {"proven": 1, "warning": 2}


def rule_code(rule_id: str) -> int:
    """1-based rule code used in SCRAWL audit frames."""
    return RULE_INDEX[rule_id] + 1


def rules_table() -> List[Dict[str, Any]]:
    return [{"code": i + 1, "id": r[0], "severity": r[1], "cwe": r[2], "title": r[3]} for i, r in enumerate(RULES)]


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    function: str
    message: str
    status: str = "warning"          # proven | warning
    evidence: str = "pattern"        # taint-path | reproduced | dataflow | pattern | model
    trace: List[Dict[str, Any]] = field(default_factory=list)
    severity: Optional[str] = None
    cwe: Optional[str] = None

    def __post_init__(self):
        info = RULE_INFO[self.rule_id]
        if self.severity is None:
            self.severity = info["severity"]
        if self.cwe is None:
            self.cwe = info["cwe"]

    def key(self):
        return (self.file, self.line, self.rule_id, self.message)

    def to_dict(self) -> Dict[str, Any]:
        return {"rule_id": self.rule_id, "severity": self.severity, "cwe": self.cwe, "file": self.file,
                "line": self.line, "function": self.function, "message": self.message,
                "status": self.status, "evidence": self.evidence,
                "trace": [{"line": t["line"], "note": t["note"]} for t in self.trace]}


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Canonical order shared with the Rust implementation: file, line, rule id, message."""
    uniq: Dict[Any, Finding] = {}
    for f in findings:
        uniq.setdefault(f.key(), f)
    return sorted(uniq.values(), key=lambda f: f.key())


@dataclass
class FunctionInfo:
    """One analysable unit (function, method, <module>, or a SCRAWL <program>)."""
    file: str
    name: str
    line: int
    end_line: int
    complexity: int
    exposed: bool = False            # reads an untrusted source / has tainted parameters
    sink_calls: int = 0
    unsafe_blocks: int = 0
    calls: List[str] = field(default_factory=list)       # simple names it calls (sorted, unique)
    types: List[str] = field(default_factory=list)       # file-local classes/structs it names
