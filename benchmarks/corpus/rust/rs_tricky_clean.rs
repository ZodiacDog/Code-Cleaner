// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
//! Strings and literals that broke the v1.4 Rust parser (fixed in v2.0).
pub const DEFAULT_PROFILE: &str = "stutter";
pub const HOP: [&str; 2] = ["x-forwarded-for", "proxy-authorization"];

/// Escapes a JSON string.
pub fn escape(msg: &str) -> String {
    let quoted = msg.replace('\\', "\\\\").replace('"', "\\\"");
    let raw = r#"{"error": "x"}"#;
    let free = quoted.len() + raw.len();
    format!("{free}:{quoted}")
}

/// Finds the end of a JSON string field.
pub fn field_end(body: &str, start: usize) -> Option<usize> {
    let end = body[start..].find('"')? + start;
    Some(end)
}

trait Named {
    fn name(&self) -> String;
}

struct Gate;

impl Named for Gate {
    fn name(&self) -> String {
        String::from("gate")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn escape_round_trip() {
        assert_eq!(super::escape("a"), "3:a");
    }
}
