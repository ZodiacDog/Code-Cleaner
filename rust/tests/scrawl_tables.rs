//! Cross-language check: the Rust decision functions agree with the SCRAWL programs in scrawl/
//! executed on the real rosetta 1.4.0 VM, for EVERY input combination.
//! (Skipped with a message when rosetta is not on PATH.)

use code_cleaner_rs::hunt::engine_decision;
use code_cleaner_rs::report::sarif_level;
use code_cleaner_rs::review::ai_policy;
use code_cleaner_rs::triage::bucket;
use code_cleaner_rs::verify::{classify, find_rosetta, ScrawlProgramRunner};
use std::collections::BTreeMap;

fn runner(name: &str) -> Option<ScrawlProgramRunner> {
    if find_rosetta().0.is_none() {
        eprintln!("rosetta 1.4.0 not on PATH - skipping SCRAWL VM cross-check");
        return None;
    }
    Some(ScrawlProgramRunner::new(name).expect("scrawl program"))
}

fn vals(pairs: &[(u64, u64)]) -> BTreeMap<u64, u64> {
    pairs.iter().copied().collect()
}

#[test]
fn verify_gate_matches_classify() {
    let Some(mut r) = runner("verify_gate.scrawl") else { return };
    for bits in 0..8u64 {
        let (s, rep, ai) = (bits & 1, (bits >> 1) & 1, (bits >> 2) & 1);
        let out = r.run(&vals(&[(1, s), (2, rep), (3, ai)])).unwrap();
        assert_eq!(out, vec![classify(rep == 1, ai == 1, s == 1) as u64], "bits {}", bits);
    }
}

#[test]
fn bug_hunt_engine_matches_engine_decision() {
    let Some(mut r) = runner("bug_hunt_engine.scrawl") else { return };
    for bits in 0..16u64 {
        let b: Vec<u64> = (0..4).map(|k| (bits >> k) & 1).collect();
        let out = r.run(&vals(&[(1, b[0]), (2, b[1]), (3, b[2]), (4, b[3])])).unwrap();
        assert_eq!(out, vec![engine_decision(b[0] == 1, b[1] == 1, b[2] == 1, b[3] == 1) as u64], "bits {:?}", b);
    }
}

#[test]
fn ai_review_policy_matches_ai_policy() {
    let Some(mut r) = runner("ai_review_policy.scrawl") else { return };
    for bits in 0..16u64 {
        let b: Vec<u64> = (0..4).map(|k| (bits >> k) & 1).collect();
        let out = r.run(&vals(&[(1, b[0]), (2, b[1]), (3, b[2]), (4, b[3])])).unwrap();
        assert_eq!(out, vec![ai_policy(b[0] == 1, b[1] == 1, b[2] == 1, b[3] == 1) as u64], "bits {:?}", b);
    }
}

#[test]
fn triage_slicer_matches_bucket() {
    let Some(mut r) = runner("triage_slicer.scrawl") else { return };
    for score in 0..=45u64 {
        let out = r.run(&vals(&[(1, score)])).unwrap();
        let want = match bucket(score as i64) {
            "high" => 1,
            "medium" => 2,
            _ => 3,
        };
        assert_eq!(out, vec![want], "score {}", score);
    }
}

#[test]
fn sarif_audit_matches_sarif_level() {
    let Some(mut r) = runner("sarif_audit.scrawl") else { return };
    for sev in ["critical", "high", "medium", "low", "info"] {
        let v = |s: &str| if sev == s { 1 } else { 0 };
        let out = r.run(&vals(&[(1, v("critical")), (2, v("high")), (3, v("medium"))])).unwrap();
        let want = match sarif_level(sev) {
            "error" => 1,
            "warning" => 2,
            _ => 3,
        };
        assert_eq!(out, vec![want], "severity {}", sev);
    }
}
