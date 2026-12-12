//! Code Cleaner v2.0 (Rust) - dynamic verification: the Prove-or-Drop gate, SCRAWL replay on the real
//! rosetta 1.4.0 VM, Python reproducers (pytest / sentinel scripts) and Rust cargo test / clippy / Miri /
//! cargo-fuzz runners (port of code_cleaner/verify/*.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! ml.innovations.research.lab@gmail.com | Pheba, Mississippi
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! Every external tool runs in a subprocess with a hard timeout; nothing is faked: when a tool is
//! missing the result says "available": false.

use crate::findings::{Finding, Step};
use crate::json::{self, Json};
use crate::scrawlflow::{run_model, Program};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const PROVEN: i64 = 1;
pub const WARNING: i64 = 2;
pub const DROPPED: i64 = 3;
pub const SENTINEL: &str = "CODE_CLEANER_BUG_CONFIRMED";

pub fn status_name(code: i64) -> &'static str {
    match code {
        PROVEN => "proven",
        WARNING => "warning",
        _ => "dropped",
    }
}

/// The Prove-or-Drop gate (same table as scrawl/verify_gate.scrawl).
pub fn classify(reproduced: bool, ai_origin: bool, static_path: bool) -> i64 {
    if reproduced {
        PROVEN
    } else if ai_origin {
        DROPPED
    } else if static_path {
        PROVEN
    } else {
        WARNING
    }
}

// ------------------------------------------------------------------ subprocess helpers
pub struct Out {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.code == Some(0) && !self.timed_out
    }
    pub fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

pub struct Cmd<'a> {
    pub prog: &'a str,
    pub args: Vec<String>,
    pub cwd: Option<&'a Path>,
    pub env: Option<Vec<(String, String)>>,
    pub extra_env: Vec<(String, String)>,
    pub timeout: Duration,
}

pub fn cmd<'a>(prog: &'a str, args: &[&str]) -> Cmd<'a> {
    Cmd { prog, args: args.iter().map(|s| s.to_string()).collect(), cwd: None, env: None, extra_env: Vec::new(), timeout: Duration::from_secs(900) }
}

impl<'a> Cmd<'a> {
    pub fn cwd(mut self, d: &'a Path) -> Self {
        self.cwd = Some(d);
        self
    }
    pub fn timeout(mut self, secs: u64) -> Self {
        self.timeout = Duration::from_secs(secs);
        self
    }
    pub fn run(&self) -> Result<Out, String> {
        let mut c = Command::new(self.prog);
        c.args(&self.args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(d) = self.cwd {
            c.current_dir(d);
        }
        if let Some(env) = &self.env {
            c.env_clear();
            for (k, v) in env {
                c.env(k, v);
            }
        }
        for (k, v) in &self.extra_env {
            c.env(k, v);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            c.process_group(0);
        }
        let mut child = c.spawn().map_err(|e| format!("{}: {}", self.prog, e))?;
        let mut so = child.stdout.take().ok_or("no stdout")?;
        let mut se = child.stderr.take().ok_or("no stderr")?;
        let (tx1, rx1) = std::sync::mpsc::channel();
        let (tx2, rx2) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = so.read_to_end(&mut b);
            let _ = tx1.send(b);
        });
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = se.read_to_end(&mut b);
            let _ = tx2.send(b);
        });
        let start = Instant::now();
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) => {
                    if start.elapsed() > self.timeout {
                        // kill the whole process group (cargo, pytest, ... spawn children)
                        #[cfg(unix)]
                        {
                            let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).stdout(Stdio::null()).stderr(Stdio::null()).status();
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        timed_out = true;
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e.to_string()),
            }
        };
        let wait = if timed_out { Duration::from_secs(2) } else { Duration::from_secs(3600) };
        let stdout = String::from_utf8_lossy(&rx1.recv_timeout(wait).unwrap_or_default()).into_owned();
        let stderr = String::from_utf8_lossy(&rx2.recv_timeout(wait).unwrap_or_default()).into_owned();
        Ok(Out { code: status.and_then(|s| s.code()), stdout, stderr, timed_out })
    }
}

pub fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return if p.is_file() { Some(p) } else { None };
    }
    let path = std::env::var_os("PATH")?;
    for d in std::env::split_paths(&path) {
        let p = d.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh path in the system temp directory (not created).
pub fn temp_path(prefix: &str, suffix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    std::env::temp_dir().join(format!("{}{}-{}-{}{}", prefix, std::process::id(), nanos, n, suffix))
}

/// A temporary directory removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> std::io::Result<TempDir> {
        let p = temp_path(prefix, "");
        std::fs::create_dir_all(&p)?;
        Ok(TempDir(p))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tail(s: &str, n: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    c[c.len().saturating_sub(n)..].iter().collect()
}

fn opt_str(v: Option<String>) -> Json {
    v.map(|s| Json::s(&s)).unwrap_or(Json::Null)
}

// ------------------------------------------------------------------ rosetta / SCRAWL
/// (path, version) of a rosetta >= 1.4 on PATH.
pub fn find_rosetta() -> (Option<String>, Option<String>) {
    let path = match which("rosetta") {
        Some(p) => p.to_string_lossy().into_owned(),
        None => return (None, None),
    };
    let out = match cmd(&path, &["--version"]).timeout(30).run() {
        Ok(o) => o,
        Err(_) => return (None, None),
    };
    let s = out.stdout.trim().to_string();
    let rest = match s.strip_prefix("rosetta ") {
        Some(r) => r,
        None => return (None, None),
    };
    let ver: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() < 3 || parts[..3].iter().any(|p| p.is_empty()) {
        return (None, None);
    }
    let ver = parts[..3].join(".");
    let major: u64 = parts[0].parse().unwrap_or(0);
    let minor: u64 = parts[1].parse().unwrap_or(0);
    if (major, minor) < (1, 4) {
        return (None, Some(ver));
    }
    (Some(path), Some(ver))
}

pub struct RunText {
    pub exit: Option<i32>,
    pub yields: Option<Vec<u64>>,
    pub trapped: bool,
    pub error: String,
    pub compile_error: bool,
    pub output: String,
}

fn parse_yields(stdout: &str) -> Option<Vec<u64>> {
    let k = stdout.find("yielded: [")?;
    let rest = &stdout[k + "yielded: [".len()..];
    let end = rest.find(']')?;
    Some(rest[..end].split(',').filter(|x| !x.trim().is_empty()).map(|x| x.trim().parse::<u64>().unwrap_or(0)).collect())
}

/// Run ROSETTA text on the real VM.
pub fn run_text(rosetta: &str, text: &str) -> RunText {
    let tmp = temp_path("cc-", ".rosetta");
    if std::fs::write(&tmp, text).is_err() {
        return RunText { exit: None, yields: None, trapped: false, error: "cannot write temp file".into(), compile_error: true, output: String::new() };
    }
    let out = cmd(rosetta, &["run", &tmp.to_string_lossy()]).timeout(30).run();
    let _ = std::fs::remove_file(&tmp);
    match out {
        Ok(o) => {
            let y = parse_yields(&o.stdout);
            let all = o.all();
            let err = all.lines().find_map(|l| l.strip_prefix("error: ").map(|s| s.to_string())).unwrap_or_default();
            RunText { exit: o.code, trapped: o.code != Some(0) && y.is_some(), compile_error: y.is_none(), yields: y, error: err, output: tail(&all, 500) }
        }
        Err(e) => RunText { exit: None, yields: None, trapped: false, error: e, compile_error: true, output: String::new() },
    }
}

/// rosetta compile -> decompile -> compile again; the two SYNAPSE frames must be identical.
pub fn roundtrip(rosetta: &str, path: &str) -> (bool, String) {
    let c1 = match cmd(rosetta, &["compile", path]).timeout(30).run() {
        Ok(o) if o.ok() => o,
        _ => return (false, "compile".into()),
    };
    let hex1 = c1.stdout.trim().to_string();
    let d = match cmd(rosetta, &["decompile", "-x", &hex1]).timeout(30).run() {
        Ok(o) if o.ok() => o,
        _ => return (false, "decompile".into()),
    };
    let tmp = temp_path("cc-rt-", ".rosetta");
    if std::fs::write(&tmp, &d.stdout).is_err() {
        return (false, "roundtrip".into());
    }
    let c2 = cmd(rosetta, &["compile", &tmp.to_string_lossy()]).timeout(30).run();
    let _ = std::fs::remove_file(&tmp);
    let ok = matches!(&c2, Ok(o) if o.ok() && o.stdout.trim() == hex1);
    (ok, "roundtrip".into())
}

/// Replay the SC-* findings of one program on rosetta; upgrades confirmed ones in place.
pub fn verify_program(rosetta: &str, source: &str, findings: &mut [&mut Finding]) -> Json {
    let prog = Program::new(source);
    let inputs = prog.inputs();
    let extra = inputs.iter().filter(|i| i.1.is_none()).count();
    let mut cache: BTreeMap<Vec<u64>, bool> = BTreeMap::new();
    let mut agrees = |bits: &Vec<u64>| -> bool {
        if let Some(v) = cache.get(bits) {
            return *v;
        }
        let (text, instrs) = prog.render(bits);
        let real = run_text(rosetta, &text);
        let model = run_model(&instrs, extra);
        let ok = if real.compile_error {
            false
        } else if model.outcome == "nonterm" {
            real.trapped || real.exit != Some(0) || real.yields.is_some()
        } else if model.outcome == "trap" {
            real.trapped && real.yields.as_ref() == Some(&model.yielded_values())
        } else {
            !real.trapped && real.exit == Some(0) && real.yields.as_ref() == Some(&model.yielded_values())
        };
        cache.insert(bits.clone(), ok);
        ok
    };
    let all_bits = prog.assignments();
    let (mut confirmed, mut mismatched) = (0i64, 0i64);
    for f in findings.iter_mut() {
        if !f.rule_id.starts_with("SC-") {
            continue;
        }
        let mut witness: Option<String> = None;
        for t in &f.trace {
            if let Some(w) = t.note.strip_prefix("witness: ") {
                witness = Some(w.to_string());
            }
        }
        let ok = match witness {
            Some(w) if w != "(no inputs)" => {
                let vals = parse_assign(&w);
                let bits: Vec<u64> = inputs.iter().map(|i| *vals.get(&i.0).unwrap_or(&0)).collect();
                agrees(&bits)
            }
            _ => all_bits.iter().all(&mut agrees),
        };
        if ok {
            f.status = "proven".into();
            f.evidence = "reproduced".into();
            let line = f.line;
            f.trace.push(Step { line, note: "replayed on rosetta VM: matches".into() });
            confirmed += 1;
        } else {
            mismatched += 1;
        }
    }
    Json::obj().with("replayed_runs", Json::Int(cache.len() as i64)).with("confirmed", Json::Int(confirmed)).with("mismatched", Json::Int(mismatched))
}

/// 'R1=0 R2=1' / 'R1 = 0' -> {1: 0, 2: 1} (later assignments win).
pub fn parse_assign(text: &str) -> BTreeMap<u64, u64> {
    let s: Vec<char> = text.chars().collect();
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] == 'R' {
            let mut j = i + 1;
            while j < s.len() && s[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 {
                let reg: String = s[i + 1..j].iter().collect();
                let mut k = j;
                while k < s.len() && s[k].is_whitespace() {
                    k += 1;
                }
                if k < s.len() && s[k] == '=' {
                    k += 1;
                    while k < s.len() && s[k].is_whitespace() {
                        k += 1;
                    }
                    let mut m = k;
                    while m < s.len() && s[m].is_ascii_digit() {
                        m += 1;
                    }
                    if m > k {
                        let v: String = s[k..m].iter().collect();
                        out.insert(reg.parse().unwrap_or(u64::MAX), v.parse().unwrap_or(u64::MAX));
                        i = m;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// Directory with the v2.0 SCRAWL programs (CODE_CLEANER_SCRAWL_DIR, ../scrawl next to the crate, ./scrawl).
pub fn scrawl_dir() -> Option<PathBuf> {
    if let Ok(env) = std::env::var("CODE_CLEANER_SCRAWL_DIR") {
        let p = PathBuf::from(env);
        if p.is_dir() {
            return Some(p);
        }
    }
    let mut cands = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("scrawl")];
    if let Ok(exe) = std::env::current_exe() {
        let mut d = exe.parent().map(|p| p.to_path_buf());
        while let Some(x) = d {
            cands.push(x.join("scrawl"));
            d = x.parent().map(|p| p.to_path_buf());
        }
    }
    cands.push(PathBuf::from("scrawl"));
    cands.into_iter().find(|c| c.join("verify_gate.scrawl").is_file())
}

/// Replace the template's '# @inputs-begin' .. '# @inputs-end' block with one CAS per input register.
pub fn render_inputs(template: &str, values: &BTreeMap<u64, u64>, flag: u64) -> Result<String, String> {
    let lines: Vec<&str> = template.split('\n').collect();
    let a = lines.iter().position(|l| l.trim() == "# @inputs-begin");
    let b = lines.iter().position(|l| l.trim() == "# @inputs-end");
    let (a, b) = match (a, b) {
        (Some(a), Some(b)) => (a, b),
        _ => return Err("SCRAWL template has no '# @inputs-begin' / '# @inputs-end' block".into()),
    };
    let mut out: Vec<String> = lines[..=a].iter().map(|s| s.to_string()).collect();
    for (reg, val) in values {
        out.push(format!("R{} = state.compare_and_swap(R{}, expected=0, new={})", flag, reg, val));
    }
    out.extend(lines[b..].iter().map(|s| s.to_string()));
    let mut text = out.join("\n");
    if !template.ends_with('\n') {
        text.push('\n');
    }
    Ok(text)
}

/// Runs one scrawl/*.scrawl decision program on the real rosetta VM (cached per input combination).
pub struct ScrawlProgramRunner {
    pub path: PathBuf,
    pub template: String,
    pub rosetta: String,
    cache: BTreeMap<Vec<(u64, u64)>, Vec<u64>>,
    pub runs: i64,
}

impl ScrawlProgramRunner {
    pub fn new(name: &str) -> Result<Self, String> {
        let d = scrawl_dir().ok_or("scrawl/ directory with the v2.0 SCRAWL programs not found (set CODE_CLEANER_SCRAWL_DIR)")?;
        let path = d.join(name);
        let template = std::fs::read_to_string(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let rosetta = which("rosetta").ok_or("rosetta 1.4.0 not found on PATH")?.to_string_lossy().into_owned();
        Ok(ScrawlProgramRunner { path, template, rosetta, cache: BTreeMap::new(), runs: 0 })
    }

    pub fn run(&mut self, values: &BTreeMap<u64, u64>) -> Result<Vec<u64>, String> {
        let key: Vec<(u64, u64)> = values.iter().map(|(a, b)| (*a, *b)).collect();
        if let Some(v) = self.cache.get(&key) {
            return Ok(v.clone());
        }
        let text = render_inputs(&self.template, values, 9)?;
        let r = run_text(&self.rosetta, &text);
        self.runs += 1;
        match (r.exit, r.yields) {
            (Some(0), Some(y)) => {
                self.cache.insert(key, y.clone());
                Ok(y)
            }
            _ => Err(format!("rosetta run failed for {}: {}", self.path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), tail(&r.output, 300))),
        }
    }
}

/// classify() executed by scrawl/verify_gate.scrawl on rosetta (R1 static_path, R2 reproduced, R3 ai_origin).
pub struct ScrawlGate {
    pub runner: ScrawlProgramRunner,
}

impl ScrawlGate {
    pub fn new() -> Result<Self, String> {
        Ok(ScrawlGate { runner: ScrawlProgramRunner::new("verify_gate.scrawl")? })
    }
    pub fn classify(&mut self, reproduced: bool, ai_origin: bool, static_path: bool) -> Result<i64, String> {
        let mut v = BTreeMap::new();
        v.insert(1, static_path as u64);
        v.insert(2, reproduced as u64);
        v.insert(3, ai_origin as u64);
        let out = self.runner.run(&v)?;
        if out.len() != 1 || !(1..=3).contains(&out[0]) {
            return Err(format!("verify_gate.scrawl yielded {:?}", out));
        }
        Ok(out[0] as i64)
    }
}

// ------------------------------------------------------------------ Python
pub fn python_exe() -> String {
    std::env::var("CODE_CLEANER_PYTHON").unwrap_or_else(|_| "python3".to_string())
}

fn py_has(module: &str) -> bool {
    matches!(cmd(&python_exe(), &["-c", &format!("import {}", module)]).timeout(60).run(), Ok(o) if o.ok())
}

pub fn python_tool_status() -> Json {
    let ver = cmd(&python_exe(), &["-c", "import sys; print(sys.version.split()[0])"]).timeout(60).run().ok().filter(|o| o.ok()).map(|o| o.stdout.trim().to_string());
    Json::obj().with("python", opt_str(ver)).with("pytest", Json::Bool(py_has("pytest"))).with("hypothesis", Json::Bool(py_has("hypothesis")))
}

fn status(s: &str) -> Json {
    Json::obj().with("status", Json::s(s))
}

/// Execute one Python reproducer. status: confirmed | not-confirmed | error | timeout | rejected.
pub fn run_python_reproducer(code: &str, project_dir: &str, timeout: u64, must_reference: Option<&str>) -> Json {
    if let Some(m) = must_reference {
        if !code.contains(m) {
            return status("rejected").with("detail", Json::s(&format!("reproducer does not reference '{}'", m)));
        }
    }
    let tmp = match TempDir::new("cc-repro-") {
        Ok(t) => t,
        Err(e) => return status("error").with("detail", Json::s(&e.to_string())),
    };
    let path = tmp.0.join("test_code_cleaner_repro.py");
    if let Err(e) = std::fs::write(&path, code) {
        return status("error").with("detail", Json::s(&e.to_string()));
    }
    let use_pytest = code.contains("def test_") && py_has("pytest");
    let p = path.to_string_lossy().into_owned();
    let args: Vec<&str> = if use_pytest { vec!["-m", "pytest", "-q", "-p", "no:cacheprovider", &p] } else { vec![&p] };
    let py = python_exe();
    let mut c = cmd(&py, &args).cwd(&tmp.0).timeout(timeout);
    let mut env: Vec<(String, String)> = std::env::vars().filter(|(k, _)| ["PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP"].contains(&k.as_str())).collect();
    let abs = std::fs::canonicalize(project_dir).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| project_dir.to_string());
    env.push(("PYTHONPATH".into(), abs));
    env.push(("PYTHONDONTWRITEBYTECODE".into(), "1".into()));
    env.push(("PYTHONHASHSEED".into(), "0".into()));
    c.env = Some(env);
    let runner = if use_pytest { "pytest" } else { "python" };
    let o = match c.run() {
        Ok(o) => o,
        Err(e) => return status("error").with("runner", Json::s(runner)).with("detail", Json::s(&e)),
    };
    if o.timed_out {
        return status("timeout").with("runner", Json::s(runner)).with("detail", Json::s("timed out"));
    }
    let out = tail(&o.all(), 2000);
    let exit = o.code.map(|c| Json::Int(c as i64)).unwrap_or(Json::Null);
    let ok;
    if use_pytest {
        ok = o.code == Some(0) && o.stdout.contains(" passed");
        if o.code != Some(0) && o.code != Some(1) {
            return status("error").with("runner", Json::s("pytest")).with("exit", exit).with("detail", Json::s(&out));
        }
    } else {
        ok = o.code == Some(0) && o.stdout.contains(SENTINEL);
        if o.code != Some(0) && ["SyntaxError", "ModuleNotFoundError", "ImportError"].iter().any(|e| o.stderr.contains(e)) {
            return status("error").with("runner", Json::s("python")).with("exit", exit).with("detail", Json::s(&out));
        }
    }
    status(if ok { "confirmed" } else { "not-confirmed" }).with("runner", Json::s(runner)).with("exit", exit).with("detail", Json::s(&out))
}

// ------------------------------------------------------------------ Rust
fn tool_version(prog: &str, args: &[&str]) -> Option<String> {
    which(prog)?;
    let o = cmd(prog, args).timeout(60).run().ok()?;
    if !o.ok() {
        return None;
    }
    let s = if o.stdout.trim().is_empty() { o.stderr } else { o.stdout };
    Some(s.trim().lines().next().unwrap_or("").to_string())
}

pub fn rust_tool_status() -> Json {
    Json::obj()
        .with("cargo", opt_str(tool_version("cargo", &["--version"])))
        .with("clippy", opt_str(tool_version("cargo", &["clippy", "--version"])))
        .with("miri", opt_str(tool_version("cargo", &["miri", "--version"])))
        .with("cargo_fuzz", opt_str(tool_version("cargo", &["fuzz", "--version"])))
}

/// Nearest directory at or above 'path' with a Cargo.toml.
pub fn find_crate(path: &str) -> Option<String> {
    let p = std::fs::canonicalize(path).ok().or_else(|| std::env::current_dir().ok().map(|c| c.join(path)))?;
    let mut d = if p.is_dir() { p } else { p.parent()?.to_path_buf() };
    loop {
        if d.join("Cargo.toml").is_file() {
            return Some(d.to_string_lossy().into_owned());
        }
        d = d.parent()?.to_path_buf();
    }
}

fn unavailable() -> Json {
    Json::obj().with("available", Json::Bool(false))
}

pub fn cargo_test(crate_dir: &str, timeout: u64) -> Json {
    if which("cargo").is_none() {
        return unavailable();
    }
    let o = match cmd("cargo", &["test", "--quiet"]).cwd(Path::new(crate_dir)).timeout(timeout).run() {
        Ok(o) if !o.timed_out => o,
        Ok(_) => return Json::obj().with("available", Json::Bool(true)).with("status", Json::s("error")).with("detail", Json::s("timed out")),
        Err(e) => return Json::obj().with("available", Json::Bool(true)).with("status", Json::s("error")).with("detail", Json::s(&e)),
    };
    let (mut passed, mut failed) = (0i64, 0i64);
    for line in o.all().split('\n') {
        if line.starts_with("test result:") {
            let parts: Vec<&str> = line.split_whitespace().map(|w| w.trim_end_matches(';')).collect();
            for k in 1..parts.len() {
                if let Ok(n) = parts[k - 1].parse::<i64>() {
                    if parts[k] == "passed" {
                        passed += n;
                    }
                    if parts[k] == "failed" {
                        failed += n;
                    }
                }
            }
        }
    }
    Json::obj()
        .with("available", Json::Bool(true))
        .with("exit", o.code.map(|c| Json::Int(c as i64)).unwrap_or(Json::Null))
        .with("passed", Json::Int(passed))
        .with("failed", Json::Int(failed))
}

/// cargo clippy --message-format=json -> [{file, line, code, level, message}].
pub fn clippy(crate_dir: &str, timeout: u64) -> Json {
    if tool_version("cargo", &["clippy", "--version"]).is_none() {
        return unavailable();
    }
    let o = match cmd("cargo", &["clippy", "--quiet", "--message-format=json"]).cwd(Path::new(crate_dir)).timeout(timeout).run() {
        Ok(o) if !o.timed_out => o,
        Ok(_) => return Json::obj().with("available", Json::Bool(true)).with("status", Json::s("error")).with("detail", Json::s("timed out")),
        Err(e) => return Json::obj().with("available", Json::Bool(true)).with("status", Json::s("error")).with("detail", Json::s(&e)),
    };
    let mut diags = Vec::new();
    for line in o.stdout.split('\n') {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let msg = match json::parse(line) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if msg.get("reason").and_then(|r| r.as_str()) != Some("compiler-message") {
            continue;
        }
        let m = match msg.get("message") {
            Some(m) => m.clone(),
            None => continue,
        };
        let spans: Vec<Json> = m.get("spans").and_then(|s| s.as_arr()).cloned().unwrap_or_default().into_iter().filter(|s| matches!(s.get("is_primary"), Some(Json::Bool(true)))).collect();
        if spans.is_empty() {
            continue;
        }
        let code = m.get("code").and_then(|c| c.get("code")).cloned().unwrap_or(Json::Null);
        diags.push(
            Json::obj()
                .with("file", spans[0].get("file_name").cloned().unwrap_or(Json::Null))
                .with("line", spans[0].get("line_start").cloned().unwrap_or(Json::Null))
                .with("code", code)
                .with("level", m.get("level").cloned().unwrap_or(Json::Null))
                .with("message", m.get("message").cloned().unwrap_or(Json::Null)),
        );
    }
    Json::obj().with("available", Json::Bool(true)).with("exit", o.code.map(|c| Json::Int(c as i64)).unwrap_or(Json::Null)).with("diagnostics", Json::Arr(diags))
}

pub fn miri_test(crate_dir: &str, timeout: u64) -> Json {
    if tool_version("cargo", &["miri", "--version"]).is_none() {
        return unavailable().with("detail", Json::s("cargo miri is not installed (rustup +nightly component add miri)"));
    }
    match cmd("cargo", &["miri", "test", "--quiet"]).cwd(Path::new(crate_dir)).timeout(timeout).run() {
        Ok(o) if !o.timed_out => {
            let all = o.all();
            Json::obj()
                .with("available", Json::Bool(true))
                .with("exit", o.code.map(|c| Json::Int(c as i64)).unwrap_or(Json::Null))
                .with("undefined_behavior", Json::Bool(all.contains("Undefined Behavior")))
                .with("detail", Json::s(&tail(&all, 1500)))
        }
        Ok(_) => Json::obj().with("available", Json::Bool(true)).with("status", Json::s("error")).with("detail", Json::s("timed out")),
        Err(e) => Json::obj().with("available", Json::Bool(true)).with("status", Json::s("error")).with("detail", Json::s(&e)),
    }
}

pub fn fuzz_targets(crate_dir: &str) -> Json {
    if tool_version("cargo", &["fuzz", "--version"]).is_none() {
        return unavailable().with("detail", Json::s("cargo-fuzz is not installed (cargo install cargo-fuzz)"));
    }
    let targets: Vec<Json> = match cmd("cargo", &["fuzz", "list"]).cwd(Path::new(crate_dir)).timeout(120).run() {
        Ok(o) if o.ok() => o.stdout.split('\n').map(|l| l.trim()).filter(|l| !l.is_empty()).map(Json::s).collect(),
        _ => Vec::new(),
    };
    Json::obj().with("available", Json::Bool(true)).with("targets", Json::Arr(targets))
}

fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let ft = e.file_type()?;
        let to = dst.join(&name);
        if ft.is_dir() {
            copy_dir(&e.path(), &to)?;
        } else if ft.is_file() {
            std::fs::copy(e.path(), to)?;
        }
    }
    Ok(())
}

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

/// Copy the crate, add tests/code_cleaner_repro.rs and run it. Confirmed when it passes.
pub fn run_rust_reproducer(crate_dir: &str, test_code: &str, timeout: u64, must_reference: Option<&str>) -> Json {
    if which("cargo").is_none() {
        return status("unavailable").with("detail", Json::s("cargo not installed"));
    }
    if let Some(m) = must_reference {
        if !test_code.contains(m) {
            return status("rejected").with("detail", Json::s(&format!("reproducer does not reference '{}'", m)));
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());
    let cache = PathBuf::from(home).join(".cache").join("code-cleaner").join(format!("target-{}", fnv(crate_dir)));
    let _ = std::fs::create_dir_all(&cache);
    let tmp = match TempDir::new("cc-rs-repro-") {
        Ok(t) => t,
        Err(e) => return status("error").with("detail", Json::s(&e.to_string())),
    };
    let dest = tmp.0.join("crate");
    if let Err(e) = copy_dir(Path::new(crate_dir), &dest) {
        return status("error").with("detail", Json::s(&e.to_string()));
    }
    let _ = std::fs::create_dir_all(dest.join("tests"));
    if let Err(e) = std::fs::write(dest.join("tests").join("code_cleaner_repro.rs"), test_code) {
        return status("error").with("detail", Json::s(&e.to_string()));
    }
    let mut c = cmd("cargo", &["test", "--quiet", "--test", "code_cleaner_repro"]).cwd(&dest).timeout(timeout);
    c.extra_env.push(("CARGO_TARGET_DIR".into(), cache.to_string_lossy().into_owned()));
    let o = match c.run() {
        Ok(o) if !o.timed_out => o,
        Ok(_) => return status("timeout").with("detail", Json::s("timed out")),
        Err(e) => return status("timeout").with("detail", Json::s(&e)),
    };
    let out = o.all();
    let exit = o.code.map(|c| Json::Int(c as i64)).unwrap_or(Json::Null);
    if out.contains("error[E") || out.contains("could not compile") {
        return status("error").with("exit", exit).with("detail", Json::s(&tail(&out, 1500)));
    }
    let ok = o.code == Some(0) && out.contains("test result: ok") && !out.contains(" 0 passed");
    status(if ok { "confirmed" } else { "not-confirmed" }).with("exit", exit).with("detail", Json::s(&tail(&out, 1500)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_table() {
        assert_eq!(classify(true, true, false), PROVEN);
        assert_eq!(classify(false, true, true), DROPPED);
        assert_eq!(classify(false, false, true), PROVEN);
        assert_eq!(classify(false, false, false), WARNING);
    }

    #[test]
    fn render_block() {
        let mut v = BTreeMap::new();
        v.insert(2, 1);
        v.insert(1, 0);
        let t = render_inputs("a\n# @inputs-begin\nold\n# @inputs-end\nb", &v, 9).unwrap();
        assert_eq!(t, "a\n# @inputs-begin\nR9 = state.compare_and_swap(R1, expected=0, new=0)\nR9 = state.compare_and_swap(R2, expected=0, new=1)\n# @inputs-end\nb\n");
        assert!(render_inputs("x", &v, 9).is_err());
    }

    #[test]
    fn assign_parse_and_yields() {
        let m = parse_assign("R1=0 R12 = 3 R1=1");
        assert_eq!(m.get(&1), Some(&1));
        assert_eq!(m.get(&12), Some(&3));
        assert_eq!(parse_yields("halted: true\nyielded: [1, 22]\n"), Some(vec![1, 22]));
        assert_eq!(parse_yields("yielded: []"), Some(vec![]));
    }

    #[test]
    fn subprocess_timeout_and_output() {
        let o = cmd("sh", &["-c", "echo hi; echo err >&2"]).timeout(10).run().unwrap();
        assert!(o.ok());
        assert_eq!(o.stdout, "hi\n");
        assert_eq!(o.stderr, "err\n");
        let t = cmd("sh", &["-c", "sleep 5"]).timeout(1).run().unwrap();
        assert!(t.timed_out);
    }

    #[test]
    fn python_reproducer_sentinel() {
        if which(&python_exe()).is_none() {
            return;
        }
        let tmp = TempDir::new("cc-t-").unwrap();
        std::fs::write(tmp.0.join("mod_x.py"), "def f(s):\n    return s[0]\n").unwrap();
        let p = tmp.0.to_string_lossy().into_owned();
        let ok = run_python_reproducer("import mod_x\ntry:\n    mod_x.f('')\nexcept IndexError:\n    print('CODE_CLEANER_BUG_CONFIRMED')\n", &p, 60, Some("f"));
        assert_eq!(ok.get("status").unwrap().as_str(), Some("confirmed"));
        let no = run_python_reproducer("import mod_x\nmod_x.f('a')\n", &p, 60, None);
        assert_eq!(no.get("status").unwrap().as_str(), Some("not-confirmed"));
        let rej = run_python_reproducer("print(1)\n", &p, 60, Some("zzz"));
        assert_eq!(rej.get("status").unwrap().as_str(), Some("rejected"));
    }
}
