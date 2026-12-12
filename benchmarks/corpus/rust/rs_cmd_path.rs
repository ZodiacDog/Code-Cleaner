// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::Command;

fn run_tool() -> std::io::Result<()> {
    let tool = env::var("TOOL").unwrap_or_default();
    Command::new(&tool).status()?; // BUG: RS-TAINT-CMDI
    Ok(())
}

fn run_shell() -> std::io::Result<()> {
    let user = env::var("PATTERN").unwrap_or_default();
    let line = format!("grep {user} /var/log/app.log");
    Command::new("sh").arg("-c").arg(&line).status()?; // BUG: RS-TAINT-CMDI
    Ok(())
}

fn read_report() -> std::io::Result<String> {
    let name = env::var("REPORT").unwrap_or_default();
    let mut out = String::new();
    File::open(format!("/srv/reports/{}", name))?.read_to_string(&mut out)?; // BUG: RS-TAINT-PATH
    Ok(out)
}

fn safe_read_report() -> std::io::Result<String> {
    let name = env::var("REPORT").unwrap_or_default();
    let base = Path::new("/srv/reports").canonicalize()?;
    let full = base.join(name).canonicalize()?;
    if !full.starts_with(&base) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "outside base"));
    }
    std::fs::read_to_string(&full) // SAFE
}

fn safe_command() -> std::io::Result<()> {
    Command::new("uptime").status()?; // SAFE
    Ok(())
}
