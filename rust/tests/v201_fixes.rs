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
    let (code, _, _) = run(&["hunt", nope.to_str().unwrap(), "ok.py"], &d);
    assert_eq!(code, 0);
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
