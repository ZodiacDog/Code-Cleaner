//! End-to-end tests of the code-cleaner-rs binary on the shared benchmark corpus.

use code_cleaner_rs::json::{parse, Json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_code-cleaner-rs"))
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn run(args: &[&str], cwd: &Path) -> (i32, String, String) {
    let o = Command::new(bin()).args(args).current_dir(cwd).output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ccrs-{}-{}-{}", tag, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn help_states_the_bug_hunting_mission() {
    let (code, out, _) = run(&["--help"], &root());
    assert_eq!(code, 0);
    assert!(out.contains("actively hunt bugs in addition to reviewing and cleaning code"));
    assert!(out.contains("HUNTS BUGS"));
    assert!(out.contains("--ai-review"));
}

#[test]
fn rules_json_has_32_rules() {
    let (code, out, _) = run(&["rules", "--format", "json"], &root());
    assert_eq!(code, 0);
    let j = parse(&out).unwrap();
    assert_eq!(j.as_arr().unwrap().len(), 32);
}

#[test]
fn corpus_hunt_finds_proven_bugs_and_fails_build() {
    let (code, out, _) = run(&["hunt", "benchmarks/corpus", "--format", "json"], &root());
    assert_eq!(code, 1, "proven bugs must fail the run by default");
    let j = parse(&out).unwrap();
    let s = j.get("summary").unwrap();
    assert!(s.get("proven").unwrap().as_i64().unwrap() > 10);
    assert_eq!(j.get("implementation").unwrap().as_str(), Some("rust"));
    let (code, _, _) = run(&["hunt", "benchmarks/corpus/python/py_tricky_clean.py", "--fail-on", "proven"], &root());
    assert_eq!(code, 0, "the tricky-clean file has no proven bugs");
}

#[test]
fn sarif_and_audit_formats() {
    let (_, out, _) = run(&["hunt", "benchmarks/corpus/rust", "--format", "sarif", "--fail-on", "none"], &root());
    let j = parse(&out).unwrap();
    assert_eq!(j.get("version").unwrap().as_str(), Some("2.1.0"));
    assert!(!j.get("runs").unwrap().idx(0).unwrap().get("results").unwrap().as_arr().unwrap().is_empty());
    let (_, out, _) = run(&["hunt", "benchmarks/corpus/scrawl", "--format", "scrawl-audit", "--fail-on", "none"], &root());
    assert!(out.contains("# ---- frame 1:"));
}

#[test]
fn suppression_and_exclude() {
    let d = tmpdir("supp");
    std::fs::write(d.join("a.py"), "import os\nimport sys\n\ndef run():\n    os.system(sys.argv[1])  # code-cleaner: ignore[PY-TAINT-CMDI]\n").unwrap();
    let (code, out, _) = run(&["hunt", ".", "--format", "json"], &d);
    assert_eq!(code, 0);
    let j = parse(&out).unwrap();
    assert_eq!(j.get("summary").unwrap().get("suppressed").unwrap().as_i64(), Some(1));
    let (_, out, _) = run(&["hunt", ".", "--format", "json", "--exclude", "a.py"], &d);
    assert_eq!(parse(&out).unwrap().get("summary").unwrap().get("files").unwrap().as_i64(), Some(0));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn changed_only_reports_only_new_lines() {
    if Command::new("git").arg("--version").output().is_err() {
        return;
    }
    let d = tmpdir("git");
    let g = |args: &[&str]| {
        let ok = Command::new("git").args(args).current_dir(&d).output().unwrap().status.success();
        assert!(ok, "git {:?}", args);
    };
    g(&["init", "-q"]);
    g(&["config", "user.email", "t@example.com"]);
    g(&["config", "user.name", "t"]);
    std::fs::write(d.join("a.py"), "import os, sys\n\ndef old():\n    os.system(sys.argv[1])\n").unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "base"]);
    std::fs::write(d.join("a.py"), "import os, sys\n\ndef old():\n    os.system(sys.argv[1])\n\ndef new():\n    eval(sys.argv[2])\n").unwrap();
    let (_, out, err) = run(&["hunt", ".", "--changed-only", "--format", "json", "--fail-on", "none"], &d);
    let j = parse(&out).unwrap_or_else(|e| panic!("{} {}", e, err));
    let rules: Vec<String> = j.get("proven_bugs").unwrap().as_arr().unwrap().iter().map(|f| f.get("rule_id").unwrap().as_str().unwrap().to_string()).collect();
    assert_eq!(rules, vec!["PY-TAINT-EVAL".to_string()]);
    assert!(j.get("summary").unwrap().get("filtered_by_diff").unwrap().as_i64().unwrap() >= 1);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn verify_confirms_python_reproducer() {
    let d = tmpdir("repro");
    std::fs::write(d.join("calc.py"), "import sys\n\ndef first(items):\n    return items[0]\n\ndef main():\n    eval(sys.argv[1])\n").unwrap();
    std::fs::write(
        d.join("repro.py"),
        "# code-cleaner-reproduces: calc.py:7\nimport calc, sys\nsys.argv = ['x', 'print(\"CODE_CLEANER_BUG_CONFIRMED\")']\ncalc.main()\n",
    )
    .unwrap();
    let (_, out, err) = run(&["hunt", "calc.py", "--reproducer", "repro.py", "--format", "json", "--fail-on", "none"], &d);
    let j = parse(&out).unwrap_or_else(|e| panic!("{} {}", e, err));
    let r = j.get("verification").unwrap().get("reproducers").unwrap().idx(0).unwrap();
    assert_eq!(r.get("status").unwrap().as_str(), Some("confirmed"), "{}", out);
    let f = j.get("proven_bugs").unwrap().idx(0).unwrap();
    assert_eq!(f.get("evidence").unwrap().as_str(), Some("reproduced"));
    let _ = std::fs::remove_dir_all(&d);
}

/// --ai-review against a local mock OpenAI-compatible server: one proposal carries a reproducer that
/// really triggers the bug (-> AI-PROVEN-BUG), one does not (-> dropped).
#[test]
fn ai_review_prove_or_drop_with_mock_server() {
    let d = tmpdir("ai");
    std::fs::write(d.join("lib.py"), "def parse_port(text):\n    value = int(text)\n    if value > 65535:\n        return None\n    return value\n").unwrap();
    let good = "import lib\\nassert lib.parse_port('-5') == -5\\nprint('CODE_CLEANER_BUG_CONFIRMED')\\n";
    let bad = "import lib\\nassert lib.parse_port('80') is None\\nprint('CODE_CLEANER_BUG_CONFIRMED')\\n";
    let answer = format!(
        "[{{\"file\": \"lib.py\", \"line\": 3, \"title\": \"negative ports accepted\", \"explanation\": \"no lower bound\", \"reproducer\": {{\"language\": \"python\", \"code\": \"{}\"}}}}, {{\"file\": \"lib.py\", \"line\": 3, \"title\": \"bogus\", \"reproducer\": {{\"language\": \"python\", \"code\": \"{}\"}}}}]",
        good, bad
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        loop {
            let n = s.read(&mut tmp).unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                let cl: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse().unwrap()).unwrap_or(0);
                if buf.len() >= p + 4 + cl {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let body = Json::obj()
            .with("choices", Json::Arr(vec![Json::obj().with("message", Json::obj().with("content", Json::s(&answer)))]))
            .dump(None, false);
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
        s.write_all(resp.as_bytes()).unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });
    let url = format!("http://127.0.0.1:{}/v1", port);
    let (_, out, err) = run(&["hunt", "lib.py", "--ai-review", "--ai-base-url", &url, "--ai-model", "mock", "--format", "json", "--fail-on", "none"], &d);
    let req = h.join().unwrap();
    assert!(req.contains("parse_port"), "the triage slice is what gets sent");
    let j = parse(&out).unwrap_or_else(|e| panic!("{} {}", e, err));
    let ai = j.get("ai_review").unwrap();
    assert_eq!(ai.get("proposals").unwrap().as_i64(), Some(2), "{}", out);
    assert_eq!(ai.get("proven_count").unwrap().as_i64(), Some(1), "{}", out);
    assert_eq!(ai.get("dropped").unwrap().as_arr().unwrap().len(), 1);
    let pb = j.get("proven_bugs").unwrap().as_arr().unwrap();
    assert!(pb.iter().any(|f| f.get("rule_id").unwrap().as_str() == Some("AI-PROVEN-BUG")));
    let _ = std::fs::remove_dir_all(&d);
}
