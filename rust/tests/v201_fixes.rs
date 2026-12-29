//! Regression tests for the 2.0.1 fixes: unsupported files and missing paths in 'hunt',
//! one-level interprocedural taint and SQL string concatenation.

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
    let d = std::env::temp_dir().join(format!("ccrs-201-{}-{}-{}", tag, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn unsupported_files_are_skipped_with_a_note() {
    let d = tmpdir("unsupported");
    for ext in ["js", "ts", "go", "html"] {
        let p = d.join(format!("f.{}", ext));
        std::fs::write(&p, "x\n").unwrap();
        let (code, out, err) = run(&["hunt", p.to_str().unwrap()], &d);
        assert_eq!(code, 0, "{}", err);
        assert!(err.contains("skipping unsupported file"), "{}", err);
        assert!(out.contains("Scanned 0 file(s)"), "{}", out);
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn missing_path_exits_2() {
    let d = tmpdir("missing");
    let nope = d.join("nope.py");
    let (code, _, err) = run(&["hunt", nope.to_str().unwrap()], &d);
    assert_eq!(code, 2);
    assert!(err.contains("no such file or directory"), "{}", err);
    std::fs::write(d.join("ok.py"), "x = 1\n").unwrap();
    let (code, out, _) = run(&["hunt", nope.to_str().unwrap(), "ok.py"], &d);
    assert_eq!(code, 2);
    assert!(out.contains("Scanned 1 file(s)"), "{}", out);
    std::fs::write(d.join("app.js"), "x\n").unwrap();
    let (code, _, _) = run(&["hunt", nope.to_str().unwrap(), "app.js"], &d);
    assert_eq!(code, 2);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cross_function_taint_in_messy_example() {
    let (_, out, _) = run(&["hunt", "examples/before_after/messy.py", "--format", "json", "--fail-on", "none"], &root());
    assert!(out.contains("reaches conn.execute() in get_user()"), "{}", out);
    assert!(out.contains("reaches os.system() in backup()"), "{}", out);
}

#[test]
fn sql_string_concatenation_is_flagged() {
    let d = tmpdir("sql");
    std::fs::write(d.join("a.sql"), "SELECT * FROM users WHERE id = ' + @id;\nSELECT 'a' || 'b';\n").unwrap();
    let (code, out, err) = run(&["hunt", "a.sql", "--format", "json"], &d);
    assert_eq!(code, 0, "{}", err);
    assert!(out.contains("SQL-STRING-CONCAT"), "{}", out);
    assert_eq!(out.matches("SQL-STRING-CONCAT").count(), 2, "{}", out);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn any_missing_path_exits_2_and_reports_valid_files() {
    let d = tmpdir("mixed-missing");
    std::fs::write(d.join("clean.py"), "x = 1\n").unwrap();
    std::fs::copy(root().join("examples/before_after/messy.py"), d.join("bad.py")).unwrap();
    std::fs::write(d.join("q.sql"), "SELECT * FROM users WHERE id = ' + @id;\n").unwrap();

    let (code, _, err) = run(&["hunt", "clean.py"], &d);
    assert_eq!(code, 0, "{}", err);
    let (code, _, err) = run(&["hunt", "bad.py"], &d);
    assert_eq!(code, 1, "{}", err);

    for valid in ["clean.py", "bad.py", "q.sql"] {
        for paths in [vec![valid, "nope.py"], vec!["nope.py", valid], vec![valid, "nope.py", "absent-dir"]] {
            for fail in ["none", "proven", "warning"] {
                for format in ["json", "sarif"] {
                    let mut args = vec!["hunt"];
                    args.extend(paths.iter().copied());
                    args.extend(["--format", format, "--fail-on", fail]);
                    let (code, out, err) = run(&args, &d);
                    assert_eq!(code, 2, "{:?}: {}", args, err);
                    assert!(err.contains("no such file or directory: nope.py"), "{}", err);
                    if paths.contains(&"absent-dir") {
                        assert!(err.contains("no such file or directory: absent-dir"), "{}", err);
                    }
                    if format == "json" {
                        let compact: String = out.chars().filter(|c| !c.is_whitespace()).collect();
                        assert!(compact.contains("\"files\":1,"), "{}", out);
                    }
                    if valid != "clean.py" {
                        assert!(out.contains(valid), "{}", out);
                    }
                }
            }
        }
    }

    let (code, _, err) = run(&["hunt", "bad.py", "nope.py", "--format", "sarif", "-o", "report.sarif"], &d);
    assert_eq!(code, 2, "{}", err);
    let saved = std::fs::read_to_string(d.join("report.sarif")).unwrap();
    assert!(saved.contains("bad.py"), "{}", saved);
    let _ = std::fs::remove_dir_all(&d);
}
