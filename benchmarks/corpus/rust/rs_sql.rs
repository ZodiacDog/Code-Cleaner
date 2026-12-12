// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
use std::env;

struct Conn;

impl Conn {
    fn execute(&self, sql: &str, params: &[&str]) -> usize {
        sql.len() + params.len()
    }
}

fn find_user(conn: &Conn) -> usize {
    let name = env::var("USER_NAME").unwrap_or_default();
    let sql = format!("SELECT * FROM users WHERE name = '{}'", name);
    conn.execute(&sql, &[]) // BUG: RS-TAINT-SQLI
}

fn find_inline(conn: &Conn) -> usize {
    let name = env::var("USER_NAME").unwrap_or_default();
    conn.execute(&format!("DELETE FROM users WHERE name = '{name}'"), &[]) // BUG: RS-TAINT-SQLI
}

fn safe_find(conn: &Conn) -> usize {
    let name = env::var("USER_NAME").unwrap_or_default();
    conn.execute("SELECT * FROM users WHERE name = ?1", &[&name]) // SAFE
}
