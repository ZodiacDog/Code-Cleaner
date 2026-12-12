// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
use std::io::{self, BufRead};

fn buffer_size() -> u32 {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).unwrap_or(0);
    let kib: u32 = line.trim().parse().unwrap_or(1);
    kib * 1024 // BUG: RS-INT-OVERFLOW
}

fn level_byte() -> u8 {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).unwrap_or(0);
    let level: u32 = line.trim().parse().unwrap_or(0);
    level as u8 // BUG: RS-INT-OVERFLOW
}

fn safe_buffer_size() -> Option<u32> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).ok()?;
    let kib: u32 = line.trim().parse().ok()?;
    kib.checked_mul(1024) // SAFE
}
