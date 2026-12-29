//! Code Cleaner v2.0 (Rust) - report formatters: JSON, SARIF 2.1.0, text and SCRAWL audit frames
//! (port of code_cleaner/report_v2.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.

use crate::findings::{rule_code, rule_info, severity_code, status_code, MISSION, RULES, VERSION};
use crate::json::Json;
use std::collections::BTreeSet;

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const INFO_URI: &str = "https://github.com/ZodiacDog/Code-Cleaner";

/// Same table as scrawl/sarif_audit.scrawl.
pub fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

fn findings_of(report: &Json) -> Vec<Json> {
    let mut v: Vec<Json> = Vec::new();
    for key in ["proven_bugs", "static_warnings"] {
        if let Some(a) = report.get(key).and_then(|x| x.as_arr()) {
            v.extend(a.iter().cloned());
        }
    }
    v
}

fn gs<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn gi(j: &Json, k: &str) -> i64 {
    j.get(k).and_then(|x| x.as_i64()).unwrap_or(0)
}

fn location(uri: &str, line: i64) -> Json {
    Json::obj().with(
        "physicalLocation",
        Json::obj().with("artifactLocation", Json::obj().with("uri", Json::s(uri))).with("region", Json::obj().with("startLine", Json::Int(line.max(1)))),
    )
}

pub fn to_sarif(report: &Json) -> Json {
    let findings = findings_of(report);
    let used_set: BTreeSet<String> = findings.iter().map(|f| gs(f, "rule_id").to_string()).collect();
    let mut used: Vec<String> = used_set.into_iter().collect();
    used.sort_by_key(|r| rule_code(r));
    let mut rules = Vec::new();
    for rid in &used {
        let (sev, cwe, title) = rule_info(rid);
        let mut props = Json::obj().with("tags", Json::Arr(vec![Json::s(if cwe.is_empty() { "quality" } else { "security" }), Json::s("code-cleaner-v2")]));
        if !cwe.is_empty() {
            props.set("cwe", Json::s(cwe));
        }
        rules.push(
            Json::obj()
                .with("id", Json::s(rid))
                .with("name", Json::s(rid))
                .with("shortDescription", Json::obj().with("text", Json::s(title)))
                .with("defaultConfiguration", Json::obj().with("level", Json::s(sarif_level(sev))))
                .with("help", Json::obj().with("text", Json::s(crate::findings::rule_help(rid))))
                .with("properties", props),
        );
    }
    let mut results = Vec::new();
    for f in &findings {
        let rid = gs(f, "rule_id");
        let idx = used.iter().position(|r| r == rid).unwrap_or(0);
        let file = gs(f, "file");
        let mut res = Json::obj()
            .with("ruleId", Json::s(rid))
            .with("ruleIndex", Json::Int(idx as i64))
            .with("level", Json::s(sarif_level(gs(f, "severity"))))
            .with("message", Json::obj().with("text", Json::s(gs(f, "message"))))
            .with("locations", Json::Arr(vec![location(file, gi(f, "line"))]))
            .with(
                "properties",
                Json::obj()
                    .with("status", Json::s(gs(f, "status")))
                    .with("evidence", Json::s(gs(f, "evidence")))
                    .with("severity", Json::s(gs(f, "severity")))
                    .with("function", Json::s(gs(f, "function"))),
            );
        let trace = f.get("trace").and_then(|t| t.as_arr()).cloned().unwrap_or_default();
        if !trace.is_empty() {
            let locs: Vec<Json> = trace
                .iter()
                .map(|t| Json::obj().with("location", location(file, gi(t, "line")).with("message", Json::obj().with("text", Json::s(gs(t, "note"))))))
                .collect();
            res.set("codeFlows", Json::Arr(vec![Json::obj().with("threadFlows", Json::Arr(vec![Json::obj().with("locations", Json::Arr(locs))]))]));
        }
        results.push(res);
    }
    Json::obj().with("$schema", Json::s(SARIF_SCHEMA)).with("version", Json::s("2.1.0")).with(
        "runs",
        Json::Arr(vec![Json::obj()
            .with(
                "tool",
                Json::obj().with(
                    "driver",
                    Json::obj()
                        .with("name", Json::s("Code Cleaner"))
                        .with("version", Json::s(VERSION))
                        .with("informationUri", Json::s(INFO_URI))
                        .with("rules", Json::Arr(rules)),
                ),
            )
            .with("results", Json::Arr(results))]),
    )
}

pub fn to_scrawl_audit(report: &Json) -> String {
    let findings = findings_of(report);
    let mut out = vec![
        "# Code Cleaner v2.0 audit-verdict frames (SCRAWL / ROSETTA v1.4.0)".to_string(),
        format!("# {}", MISSION),
        "# One frame per finding; each frame yields [rule code, line, status (1 proven, 2 warning), severity (1 critical .. 5 info)].".to_string(),
        format!("# Rule codes: code-cleaner rules --format json. {} finding(s).", findings.len()),
        String::new(),
    ];
    for (i, f) in findings.iter().enumerate() {
        out.push(format!("# ---- frame {}: {} {}:{} {}", i + 1, gs(f, "rule_id"), gs(f, "file"), gi(f, "line"), gs(f, "status")));
        out.push(format!("R9 = state.compare_and_swap(R1, expected=0, new={})", rule_code(gs(f, "rule_id"))));
        out.push(format!("R9 = state.compare_and_swap(R2, expected=0, new={})", gi(f, "line")));
        out.push(format!("R9 = state.compare_and_swap(R3, expected=0, new={})", status_code(gs(f, "status"))));
        out.push(format!("R9 = state.compare_and_swap(R4, expected=0, new={})", severity_code(gs(f, "severity"))));
        for l in ["yield R1", "yield R2", "yield R3", "yield R4", "halt", ""] {
            out.push(l.to_string());
        }
    }
    out.join("\n")
}

pub fn to_text(report: &Json) -> String {
    let mut out = vec![format!("Code Cleaner {} ({}) - bug hunt + code review + code cleaning", VERSION, gs(report, "implementation")), MISSION.to_string(), String::new()];
    let s = report.get("summary").cloned().unwrap_or(Json::obj());
    let supp = gi(&s, "suppressed");
    out.push(format!(
        "Scanned {} file(s): {} Proven Bug(s), {} Static Warning(s){}",
        gi(&s, "files"),
        gi(&s, "proven"),
        gi(&s, "warnings"),
        if supp != 0 { format!(", {} suppressed", supp) } else { String::new() }
    ));
    for (title, key) in [("PROVEN BUGS", "proven_bugs"), ("STATIC WARNINGS", "static_warnings")] {
        let items = report.get(key).and_then(|x| x.as_arr()).cloned().unwrap_or_default();
        out.push(String::new());
        out.push(format!("== {} ({}) ==", title, items.len()));
        for f in &items {
            let cwe = gs(f, "cwe");
            let cwe = if cwe.is_empty() { String::new() } else { format!(" {}", cwe) };
            out.push(format!("{}:{}: [{}] {}{} {}", gs(f, "file"), gi(f, "line"), gs(f, "severity").to_uppercase(), gs(f, "rule_id"), cwe, gs(f, "message")));
            out.push(format!("    in {} - evidence: {}", gs(f, "function"), gs(f, "evidence")));
            for t in f.get("trace").and_then(|t| t.as_arr()).cloned().unwrap_or_default() {
                out.push(format!("      line {}: {}", gi(&t, "line"), gs(&t, "note")));
            }
        }
    }
    let tri = report.get("triage").and_then(|x| x.as_arr()).cloned().unwrap_or_default();
    if !tri.is_empty() {
        out.push(String::new());
        out.push(format!("== RISK TRIAGE (top {}) ==", tri.len()));
        for r in &tri {
            let fx = r.get("factors").cloned().unwrap_or(Json::obj());
            let exposed = matches!(fx.get("exposed"), Some(Json::Bool(true)));
            out.push(format!(
                "{:>4} {:<6} {}:{} {}  (proven {}, warnings {}, complexity {}, exposed {}, unsafe {}, sinks {})",
                gi(r, "score"),
                gs(r, "bucket"),
                gs(r, "file"),
                gi(r, "line"),
                gs(r, "function"),
                gi(&fx, "proven"),
                gi(&fx, "warnings"),
                gi(&fx, "complexity"),
                if exposed { "yes" } else { "no" },
                gi(&fx, "unsafe_blocks"),
                gi(&fx, "sink_calls")
            ));
        }
    }
    if let Some(ver) = report.get("verification") {
        if matches!(ver, Json::Obj(items) if !items.is_empty()) {
            out.push(String::new());
            out.push("== VERIFICATION ==".to_string());
            out.push(ver.dump(Some(2), true));
        }
    }
    if let Some(ai) = report.get("ai_review") {
        if matches!(ai.get("enabled"), Some(Json::Bool(true))) {
            let dropped = ai.get("dropped").and_then(|x| x.as_arr()).cloned().unwrap_or_default();
            out.push(String::new());
            out.push("== AI DEEP REVIEW (opt-in, Prove-or-Drop) ==".to_string());
            let err = ai.get("error").and_then(|e| e.as_str()).map(|e| format!(" - {}", e)).unwrap_or_default();
            out.push(format!(
                "endpoint {}, model {}: {} slice(s) sent, {} proposal(s), {} proven, {} dropped{}",
                gs(ai, "endpoint"),
                gs(ai, "model"),
                gi(ai, "slices_sent"),
                gi(ai, "proposals"),
                gi(ai, "proven_count"),
                dropped.len(),
                err
            ));
            for d in &dropped {
                out.push(format!("  dropped {}:{} {} ({})", py_str(d.get("file")), py_str(d.get("line")), py_str(d.get("title")), py_str(d.get("verification"))));
            }
        }
    }
    out.join("\n") + "\n"
}

/// Python str() of a JSON value (None for null, True/False for booleans).
pub fn py_str(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => "None".into(),
        Some(Json::Bool(b)) => if *b { "True".into() } else { "False".into() },
        Some(Json::Str(s)) => s.clone(),
        Some(other) => other.dump(None, false),
    }
}

pub fn rules_text() -> String {
    let mut out = String::new();
    for (i, r) in RULES.iter().enumerate() {
        out.push_str(&format!("{:>2}  {:<22} {:<8} {:<8} {}\n", i + 1, r.0, r.1, if r.2.is_empty() { "-" } else { r.2 }, r.3));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::Finding;

    fn rep() -> Json {
        let f = Finding::new("RS-TAINT-CMDI", "a.rs", 4, "run", "m".into()).ev("proven", "taint-path").tr(vec![crate::findings::step(2, "src"), crate::findings::step(4, "sink")]);
        let w = Finding::new("CLEAN-TODO", "a.rs", 0, "<file>", "TODO marker left in a comment".into());
        Json::obj()
            .with("implementation", Json::s("rust"))
            .with("summary", Json::obj().with("files", Json::Int(1)).with("proven", Json::Int(1)).with("warnings", Json::Int(1)).with("suppressed", Json::Int(0)))
            .with("proven_bugs", Json::Arr(vec![f.to_json()]))
            .with("static_warnings", Json::Arr(vec![w.to_json()]))
            .with("triage", Json::Arr(vec![]))
    }

    #[test]
    fn sarif_shape() {
        let s = to_sarif(&rep());
        assert_eq!(s.get("version").unwrap().as_str(), Some("2.1.0"));
        let run = s.get("runs").unwrap().idx(0).unwrap();
        let rules = run.get("tool").unwrap().get("driver").unwrap().get("rules").unwrap().as_arr().unwrap();
        assert_eq!(rules[0].get("id").unwrap().as_str(), Some("RS-TAINT-CMDI"));
        let res = run.get("results").unwrap().as_arr().unwrap();
        assert_eq!(res[0].get("level").unwrap().as_str(), Some("error"));
        assert!(res[0].get("codeFlows").is_some());
        // line 0 is clamped to 1 (SARIF regions are 1-based)
        let loc = res[1].get("locations").unwrap().idx(0).unwrap().get("physicalLocation").unwrap();
        assert_eq!(loc.get("region").unwrap().get("startLine").unwrap().as_i64(), Some(1));
    }

    #[test]
    fn audit_frames() {
        let t = to_scrawl_audit(&rep());
        assert!(t.contains("# ---- frame 1: RS-TAINT-CMDI a.rs:4 proven"));
        assert!(t.contains("R9 = state.compare_and_swap(R1, expected=0, new=16)"));
        assert!(to_text(&rep()).contains("== PROVEN BUGS (1) =="));
        assert_eq!(rules_text().lines().count(), RULES.len());
    }
}
