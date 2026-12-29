//! Code Cleaner v2.0 (Rust) - rule table, findings and analysable units (same table and order as code_cleaner/dataflow/findings.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.

use crate::json::Json;
use std::collections::BTreeMap;

pub const VERSION: &str = "2.0.1";
pub const MISSION: &str = "Code Cleaner v2.0 is built to actively hunt bugs in addition to reviewing and cleaning code. Free, open source and offline-first for every company and individual.";

/// (rule_id, severity, cwe, title). ORDER MATTERS: the 1-based index is the rule code used in
/// SCRAWL audit frames. Append new rules at the end only.
pub const RULES: &[(&str, &str, &str, &str)] = &[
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
];

pub fn rule_info(id: &str) -> (&'static str, &'static str, &'static str) {
    for r in RULES {
        if r.0 == id {
            return (r.1, r.2, r.3);
        }
    }
    panic!("unknown rule id {}", id)
}

/// 1-based rule code used in SCRAWL audit frames.
pub fn rule_code(id: &str) -> usize {
    RULES.iter().position(|r| r.0 == id).map(|p| p + 1).unwrap_or(0)
}

pub fn severity_code(sev: &str) -> u32 {
    match sev {
        "critical" => 1,
        "high" => 2,
        "medium" => 3,
        "low" => 4,
        _ => 5,
    }
}

pub fn status_code(status: &str) -> u32 {
    if status == "proven" {
        1
    } else {
        2
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    pub line: i64,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub rule_id: String,
    pub file: String,
    pub line: i64,
    pub function: String,
    pub message: String,
    pub status: String,
    pub evidence: String,
    pub trace: Vec<Step>,
    pub severity: String,
    pub cwe: String,
}

impl Finding {
    pub fn new(rule: &str, file: &str, line: i64, function: &str, message: String) -> Finding {
        let (sev, cwe, _) = rule_info(rule);
        Finding {
            rule_id: rule.to_string(),
            file: file.to_string(),
            line,
            function: function.to_string(),
            message,
            status: "warning".to_string(),
            evidence: "pattern".to_string(),
            trace: Vec::new(),
            severity: sev.to_string(),
            cwe: cwe.to_string(),
        }
    }
    pub fn ev(mut self, status: &str, evidence: &str) -> Finding {
        self.status = status.to_string();
        self.evidence = evidence.to_string();
        self
    }
    pub fn tr(mut self, trace: Vec<Step>) -> Finding {
        self.trace = trace;
        self
    }
    pub fn key(&self) -> (String, i64, String, String) {
        (self.file.clone(), self.line, self.rule_id.clone(), self.message.clone())
    }
    pub fn to_json(&self) -> Json {
        let trace = self
            .trace
            .iter()
            .map(|t| Json::obj().with("line", Json::Int(t.line)).with("note", Json::s(&t.note)))
            .collect();
        Json::obj()
            .with("rule_id", Json::s(&self.rule_id))
            .with("severity", Json::s(&self.severity))
            .with("cwe", Json::s(&self.cwe))
            .with("file", Json::s(&self.file))
            .with("line", Json::Int(self.line))
            .with("function", Json::s(&self.function))
            .with("message", Json::s(&self.message))
            .with("status", Json::s(&self.status))
            .with("evidence", Json::s(&self.evidence))
            .with("trace", Json::Arr(trace))
    }
}

pub fn step(line: i64, note: &str) -> Step {
    Step { line, note: note.to_string() }
}

/// Canonical order shared with the Python implementation: file, line, rule id, message (deduplicated,
/// first occurrence kept).
pub fn sort_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut uniq: BTreeMap<(String, i64, String, String), Finding> = BTreeMap::new();
    for f in findings {
        uniq.entry(f.key()).or_insert(f);
    }
    uniq.into_values().collect()
}

/// One analysable unit (function, method, <module>, or a SCRAWL <program>).
#[derive(Clone, Debug)]
pub struct FunctionInfo {
    pub file: String,
    pub name: String,
    pub line: i64,
    pub end_line: i64,
    pub complexity: i64,
    pub exposed: bool,
    pub sink_calls: i64,
    pub unsafe_blocks: i64,
    pub calls: Vec<String>,
    pub types: Vec<String>,
}

pub fn rules_json() -> Json {
    Json::Arr(
        RULES
            .iter()
            .enumerate()
            .map(|(i, r)| {
                Json::obj()
                    .with("code", Json::Int(i as i64 + 1))
                    .with("id", Json::s(r.0))
                    .with("severity", Json::s(r.1))
                    .with("cwe", Json::s(r.2))
                    .with("title", Json::s(r.3))
            })
            .collect(),
    )
}
