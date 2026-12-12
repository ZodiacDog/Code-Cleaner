// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
use std::env;
use std::process::Command;

struct Job {
    cmd: String,
}

fn job_from_env() -> Job {
    Job { cmd: env::var("JOB").unwrap_or_default() }
}

fn run_job() {
    let job = job_from_env();
    Command::new(&job.cmd).status().ok(); // BUG: RS-TAINT-CMDI
}
