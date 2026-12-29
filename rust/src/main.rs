//! code-cleaner-rs - Code Cleaner v2.0, the complete program in pure-std Rust
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.

use code_cleaner_rs::findings::{rules_json, MISSION, VERSION};
use code_cleaner_rs::hunt::{hunt, HuntOptions};
use code_cleaner_rs::report;
use code_cleaner_rs::review::AIConfig;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

fn help() -> String {
    format!(
        "code-cleaner-rs {v} - Code Cleaner v2.0 (Rust implementation)

MISSION: {m}
Code Cleaner v2.0 HUNTS BUGS (CFG + taint for Python, token flow for Rust, exhaustive rule-graph
execution for SCRAWL), REVIEWS code (risk triage, Proven Bugs vs Static Warnings, opt-in
Prove-or-Drop AI review) and CLEANS code (complexity, length, TODO markers, bracket balance).

USAGE:
  code-cleaner-rs hunt <paths>... [options]   bug hunt + code review + code cleaning
  code-cleaner-rs rules [--format text|json]   list the v2.0 rules (shared with Python and SCRAWL)
  code-cleaner-rs version                      print the version
  code-cleaner-rs --help

HUNT OPTIONS:
  --format text|json|sarif|scrawl-audit   output format (default text; sarif = SARIF 2.1.0)
  -o, --output FILE                       write the report to FILE
  --changed-only                          only report findings on lines changed vs --base (git)
  --base REF                              git ref for --changed-only (default HEAD)
  --top-k N                               triage slices to keep (default 10)
  --verify                                dynamic verification: rosetta replay + round trip,
                                          cargo test / clippy / miri / fuzz, reproducers
  --reproducer FILE                       reproducer whose first line is
                                          '# code-cleaner-reproduces: FILE:LINE' ('//' for Rust);
                                          a confirmed run upgrades that finding to a Proven Bug
  --scrawl-gate                           decide Proven/Warning/Dropped by executing
                                          scrawl/verify_gate.scrawl on rosetta
  --ai-review                             OPT-IN: send the top-K triage slices to an
                                          OpenAI-compatible endpoint; Prove-or-Drop
  --ai-base-url URL                       http:// base URL (or CODE_CLEANER_AI_BASE_URL;
                                          API key from CODE_CLEANER_AI_API_KEY)
  --ai-model NAME                         model (or CODE_CLEANER_AI_MODEL)
  --ai-top-k N                            slices sent to the model (default 5)
  --fail-on proven|warning|none           exit 1 when findings of that level exist (default proven)
  --exclude GLOB                          skip matching files (repeatable)

Free and open source (Apache-2.0) - offline-first; nothing leaves the machine unless you pass --ai-review.
ML Innovations Research Lab - Michael L. McKnight (ML) - 
Co-author: Korg (AI assistant, Grok Bot)
",
        v = VERSION,
        m = MISSION
    )
}

fn die(msg: &str) -> ExitCode {
    eprintln!("code-cleaner-rs: {}", msg);
    ExitCode::from(2)
}

fn emit(text: String, output: &Option<String>) -> Result<(), String> {
    let text = if text.ends_with('\n') { text } else { text + "\n" };
    match output {
        Some(p) => std::fs::write(p, text).map_err(|e| format!("{}: {}", p, e)),
        None => {
            let mut so = std::io::stdout().lock();
            so.write_all(text.as_bytes()).map_err(|e| e.to_string())
        }
    }
}

fn main() -> ExitCode {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
        print!("{}", help());
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" || args[0] == "version" {
        println!("code-cleaner-rs {}", VERSION);
        return ExitCode::SUCCESS;
    }
    // split --opt=value
    let mut rest: Vec<String> = Vec::new();
    for a in &args[1..] {
        if a.starts_with("--") && a.contains('=') {
            let (k, v) = a.split_once('=').unwrap_or((a, ""));
            rest.push(k.to_string());
            rest.push(v.to_string());
        } else {
            rest.push(a.clone());
        }
    }
    match args[0].as_str() {
        "rules" => {
            let mut fmt = "text".to_string();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--format" if i + 1 < rest.len() => {
                        fmt = rest[i + 1].clone();
                        i += 1;
                    }
                    "-h" | "--help" => {
                        println!("usage: code-cleaner-rs rules [--format text|json]");
                        return ExitCode::SUCCESS;
                    }
                    other => return die(&format!("rules: unknown argument '{}'", other)),
                }
                i += 1;
            }
            match fmt.as_str() {
                "json" => println!("{}", rules_json().dump(Some(2), false)),
                "text" => print!("{}", report::rules_text()),
                f => return die(&format!("rules: invalid --format '{}'", f)),
            }
            ExitCode::SUCCESS
        }
        "hunt" => {
            let mut opt = HuntOptions::default();
            let mut paths: Vec<String> = Vec::new();
            let mut fmt = "text".to_string();
            let mut output: Option<String> = None;
            let mut fail_on = "proven".to_string();
            let (mut ai_url, mut ai_model, mut ai_top_k): (Option<String>, Option<String>, usize) = (None, None, 5);
            let mut i = 0;
            let needs = |i: usize, name: &str| -> Result<String, String> { rest.get(i + 1).cloned().ok_or_else(|| format!("hunt: {} needs a value", name)) };
            while i < rest.len() {
                let a = rest[i].clone();
                let r: Result<(), String> = (|| {
                    match a.as_str() {
                        "-h" | "--help" => {
                            print!("{}", help());
                            std::process::exit(0);
                        }
                        "--format" => {
                            fmt = needs(i, &a)?;
                            i += 1;
                        }
                        "-o" | "--output" => {
                            output = Some(needs(i, &a)?);
                            i += 1;
                        }
                        "--changed-only" => opt.changed_only = true,
                        "--base" => {
                            opt.base = needs(i, &a)?;
                            i += 1;
                        }
                        "--top-k" => {
                            opt.top_k = needs(i, &a)?.parse().map_err(|_| "hunt: --top-k needs an integer".to_string())?;
                            i += 1;
                        }
                        "--verify" => opt.verify = true,
                        "--reproducer" => {
                            opt.reproducers.push(needs(i, &a)?);
                            i += 1;
                        }
                        "--scrawl-gate" => opt.scrawl_gate = true,
                        "--ai-review" => opt.ai_review = true,
                        "--ai-base-url" => {
                            ai_url = Some(needs(i, &a)?);
                            i += 1;
                        }
                        "--ai-model" => {
                            ai_model = Some(needs(i, &a)?);
                            i += 1;
                        }
                        "--ai-top-k" => {
                            ai_top_k = needs(i, &a)?.parse().map_err(|_| "hunt: --ai-top-k needs an integer".to_string())?;
                            i += 1;
                        }
                        "--fail-on" => {
                            fail_on = needs(i, &a)?;
                            i += 1;
                        }
                        "--exclude" => {
                            opt.exclude.push(needs(i, &a)?);
                            i += 1;
                        }
                        s if s.starts_with('-') && s.len() > 1 => return Err(format!("hunt: unknown option '{}'", s)),
                        _ => paths.push(a.clone()),
                    }
                    Ok(())
                })();
                if let Err(e) = r {
                    return die(&e);
                }
                i += 1;
            }
            if paths.is_empty() {
                return die("hunt: at least one path is required");
            }
            if !["text", "json", "sarif", "scrawl-audit"].contains(&fmt.as_str()) {
                return die(&format!("hunt: invalid --format '{}'", fmt));
            }
            if !["proven", "warning", "none"].contains(&fail_on.as_str()) {
                return die(&format!("hunt: invalid --fail-on '{}'", fail_on));
            }
            if !opt.reproducers.is_empty() {
                opt.verify = true;
            }
            if opt.ai_review {
                opt.ai_config = Some(AIConfig::new(ai_url, ai_model, ai_top_k));
            }
            let norm = |p: &String| p.replace('\\', "/");
            let missing: Vec<&String> = paths.iter().filter(|p| !Path::new(&norm(p)).exists()).collect();
            for m in &missing {
                eprintln!("code-cleaner-rs: no such file or directory: {}", m);
            }
            let mut exts: Vec<&str> = [".py", ".rs", ".scrawl", ".rosetta", ".sql"].to_vec();
            exts.sort();
            for u in paths.iter().filter(|p| Path::new(&norm(p)).is_file() && code_cleaner_rs::hunt::lang_of(&norm(p)).is_none()) {
                eprintln!(
                    "code-cleaner-rs: note: skipping unsupported file {} (hunt supports {}; use the Python 'code-cleaner analyze' for other languages)",
                    u,
                    exts.join(", ")
                );
            }
            let rep = match hunt(&paths, &opt) {
                Ok(r) => r,
                Err(e) => return die(&e),
            };
            let text = match fmt.as_str() {
                "json" => rep.dump(Some(2), false),
                "sarif" => report::to_sarif(&rep).dump(Some(2), false),
                "scrawl-audit" => report::to_scrawl_audit(&rep),
                _ => report::to_text(&rep),
            };
            if let Err(e) = emit(text, &output) {
                return die(&e);
            }
            let s = rep.get("summary");
            let n = |k: &str| s.and_then(|s| s.get(k)).and_then(|v| v.as_i64()).unwrap_or(0);
            if !missing.is_empty() && n("files") == 0 {
                return ExitCode::from(2);
            }
            if (fail_on == "proven" && n("proven") > 0) || (fail_on == "warning" && (n("proven") > 0 || n("warnings") > 0)) {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        other => die(&format!("unknown command '{}' (try --help)", other)),
    }
}
