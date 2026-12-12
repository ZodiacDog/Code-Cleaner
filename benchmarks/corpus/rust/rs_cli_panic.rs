// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let port: u16 = args[1].parse().unwrap(); // BUG: RS-TAINT-INDEX, RS-TAINT-PANIC
    let home = env::var("HOME").unwrap(); // BUG: RS-TAINT-PANIC
    println!("{home}:{port}");
}

fn safe_main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: tool PORT");
        return;
    }
    let port: u16 = match args[1].parse() { // SAFE
        Ok(p) => p,
        Err(_) => return,
    };
    let home = env::var("HOME").unwrap_or_default(); // SAFE
    println!("{home}:{port}");
}

fn safe_get() -> Option<u16> {
    let args: Vec<String> = env::args().collect();
    args.get(1)?.parse().ok() // SAFE
}
