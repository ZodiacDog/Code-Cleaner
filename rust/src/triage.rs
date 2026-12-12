//! Code Cleaner v2.0 (Rust) - code-cleaning checks, risk triage and context slicer
//! (port of code_cleaner/dataflow/clean_rules.py and code_cleaner/triage/__init__.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! ml.innovations.research.lab@gmail.com | Pheba, Mississippi
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! Cleaning: complexity and length limits, TODO/FIXME/XXX markers, Python bracket balance.
//! Triage (integer formula shared with Python and scrawl/triage_slicer.scrawl):
//!   score = 10 * proven + 4 * warnings + complexity + 3 * exposed + 3 * unsafe blocks + 2 * sink calls
//!   bucket: high (score >= 20), medium (score >= 10), low.

use crate::findings::{Finding, FunctionInfo};
use crate::json::Json;
use std::collections::{BTreeMap, BTreeSet};

pub const COMPLEXITY_LIMIT: i64 = 10;
pub const LENGTH_LIMIT: i64 = 80;
const TAGS: [&str; 3] = ["TODO", "FIXME", "XXX"];
pub const HIGH: i64 = 20;
pub const MEDIUM: i64 = 10;

fn starts(code: &[char], i: usize, pat: &[char]) -> bool {
    i + pat.len() <= code.len() && code[i..i + pat.len()] == *pat
}

/// (comments, brackets) of Python source: comments as (line, text); brackets as (line, char).
/// (line, comment text) and (line, bracket character).
pub type Comments = Vec<(i64, String)>;
pub type Brackets = Vec<(i64, char)>;

pub fn python_scan(code_s: &str) -> (Comments, Brackets) {
    let code: Vec<char> = code_s.chars().collect();
    let n = code.len();
    let mut comments = Vec::new();
    let mut brackets = Vec::new();
    let mut i = 0usize;
    let mut line: i64 = 1;
    while i < n {
        let c = code[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c == '#' {
            let j = (i..n).find(|&q| code[q] == '\n').unwrap_or(n);
            comments.push((line, code[i..j].iter().collect()));
            i = j;
            continue;
        }
        if c == '"' || c == '\'' {
            let triple = [c, c, c];
            if starts(&code, i, &triple) {
                let mut j = i + 3;
                while j < n && !starts(&code, j, &triple) {
                    if code[j] == '\\' {
                        if j + 1 < n && code[j + 1] == '\n' {
                            line += 1;
                        }
                        j += 2;
                        continue;
                    }
                    if code[j] == '\n' {
                        line += 1;
                    }
                    j += 1;
                }
                i = j + 3;
                continue;
            }
            let mut j = i + 1;
            while j < n && code[j] != c && code[j] != '\n' {
                if code[j] == '\\' {
                    if j + 1 < n && code[j + 1] == '\n' {
                        line += 1;
                    }
                    j += 2;
                    continue;
                }
                j += 1;
            }
            i = if j < n && code[j] == c { j + 1 } else { j };
            continue;
        }
        if "()[]{}".contains(c) {
            brackets.push((line, c));
        }
        i += 1;
    }
    (comments, brackets)
}

pub fn bracket_check(brackets: &[(i64, char)], file: &str) -> Vec<Finding> {
    let mut stack: Vec<(i64, char)> = Vec::new();
    for &(line, ch) in brackets {
        if "([{".contains(ch) {
            stack.push((line, ch));
        } else {
            let want = match ch {
                ')' => '(',
                ']' => '[',
                _ => '{',
            };
            if stack.last().map(|s| s.1) != Some(want) {
                return vec![Finding::new("SYNTAX-UNBALANCED", file, line, "<file>", format!("Unexpected '{}'", ch))];
            }
            stack.pop();
        }
    }
    if let Some(&(line, ch)) = stack.last() {
        return vec![Finding::new("SYNTAX-UNBALANCED", file, line, "<file>", format!("Unclosed '{}'", ch))];
    }
    Vec::new()
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn tag_in(text: &str) -> Option<&'static str> {
    let t: Vec<char> = text.chars().collect();
    for tag in TAGS {
        let tg: Vec<char> = tag.chars().collect();
        let mut k = 0usize;
        while k + tg.len() <= t.len() {
            if t[k..k + tg.len()] == tg[..] {
                let before = if k > 0 { t[k - 1] } else { ' ' };
                let after = t.get(k + tg.len()).copied().unwrap_or(' ');
                if !word_char(before) && !word_char(after) {
                    return Some(tag);
                }
            }
            k += 1;
        }
    }
    None
}

pub fn todo_findings(comments: &[(i64, String)], file: &str) -> Vec<Finding> {
    comments
        .iter()
        .filter_map(|(line, text)| tag_in(text).map(|tag| Finding::new("CLEAN-TODO", file, *line, "<file>", format!("{} marker left in a comment", tag))))
        .collect()
}

pub fn function_findings(infos: &[FunctionInfo]) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in infos {
        if f.name.starts_with('<') {
            continue;
        }
        if f.complexity > COMPLEXITY_LIMIT {
            out.push(Finding::new(
                "CLEAN-COMPLEXITY",
                &f.file,
                f.line,
                &f.name,
                format!("Function '{}' has cyclomatic complexity {} (limit {})", f.name, f.complexity, COMPLEXITY_LIMIT),
            ));
        }
        let length = f.end_line - f.line + 1;
        if length > LENGTH_LIMIT {
            out.push(Finding::new(
                "CLEAN-LONG-FUNCTION",
                &f.file,
                f.line,
                &f.name,
                format!("Function '{}' is {} lines long (limit {})", f.name, length, LENGTH_LIMIT),
            ));
        }
    }
    out
}

pub fn bucket(score: i64) -> &'static str {
    if score >= HIGH {
        "high"
    } else if score >= MEDIUM {
        "medium"
    } else {
        "low"
    }
}

#[derive(Clone, Debug)]
pub struct Slice {
    pub callers: Vec<String>,
    pub callees: Vec<String>,
    pub types: Vec<String>,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub file: String,
    pub function: String,
    pub line: i64,
    pub end_line: i64,
    pub score: i64,
    pub proven: i64,
    pub warnings: i64,
    pub complexity: i64,
    pub exposed: bool,
    pub unsafe_blocks: i64,
    pub sink_calls: i64,
    pub slice: Option<Slice>,
}

impl Row {
    pub fn to_json(&self) -> Json {
        let mut j = Json::obj()
            .with("file", Json::s(&self.file))
            .with("function", Json::s(&self.function))
            .with("line", Json::Int(self.line))
            .with("end_line", Json::Int(self.end_line))
            .with("score", Json::Int(self.score))
            .with("bucket", Json::s(bucket(self.score)))
            .with(
                "factors",
                Json::obj()
                    .with("proven", Json::Int(self.proven))
                    .with("warnings", Json::Int(self.warnings))
                    .with("complexity", Json::Int(self.complexity))
                    .with("exposed", Json::Bool(self.exposed))
                    .with("unsafe_blocks", Json::Int(self.unsafe_blocks))
                    .with("sink_calls", Json::Int(self.sink_calls)),
            );
        if let Some(s) = &self.slice {
            let arr = |v: &Vec<String>| Json::Arr(v.iter().map(|x| Json::s(x)).collect());
            j.set(
                "slice",
                Json::obj().with("callers", arr(&s.callers)).with("callees", arr(&s.callees)).with("types", arr(&s.types)).with("text", Json::s(&s.text)),
            );
        }
        j
    }
}

pub fn score_functions(infos: &[FunctionInfo], findings: &[Finding]) -> Vec<Row> {
    let mut rows: Vec<Row> = infos
        .iter()
        .map(|f| {
            let mine: Vec<&Finding> = findings.iter().filter(|x| x.file == f.file && f.line <= x.line && x.line <= f.end_line && x.function == f.name).collect();
            let proven = mine.iter().filter(|x| x.status == "proven").count() as i64;
            let warnings = mine.len() as i64 - proven;
            let score = 10 * proven + 4 * warnings + f.complexity + 3 * (f.exposed as i64) + 3 * f.unsafe_blocks + 2 * f.sink_calls;
            Row {
                file: f.file.clone(),
                function: f.name.clone(),
                line: f.line,
                end_line: f.end_line,
                score,
                proven,
                warnings,
                complexity: f.complexity,
                exposed: f.exposed,
                unsafe_blocks: f.unsafe_blocks,
                sink_calls: f.sink_calls,
                slice: None,
            }
        })
        .collect();
    rows.sort_by(|a, b| (-a.score, &a.file, a.line, &a.function).cmp(&(-b.score, &b.file, b.line, &b.function)));
    rows
}

fn simple_name(name: &str) -> &str {
    let last_dot = name.rsplit('.').next().unwrap_or(name);
    last_dot.rsplit("::").next().unwrap_or(last_dot)
}

/// Target + direct callers/callees (same file) + file-local types it names.
pub fn slice_for(row: &Row, infos: &[FunctionInfo], sources: &BTreeMap<String, String>) -> Slice {
    let same: Vec<(usize, &FunctionInfo)> = infos.iter().enumerate().filter(|(_, f)| f.file == row.file).collect();
    let (ti, target) = *same.iter().find(|(_, f)| f.name == row.function && f.line == row.line).expect("triage row without unit");
    let simple = simple_name(&target.name);
    let callers: BTreeSet<String> = same.iter().filter(|(i, f)| f.calls.iter().any(|c| c == simple) && *i != ti).map(|(_, f)| f.name.clone()).collect();
    let callees: BTreeSet<String> = same
        .iter()
        .filter(|(i, f)| target.calls.iter().any(|c| c == simple_name(&f.name)) && *i != ti)
        .map(|(_, f)| f.name.clone())
        .collect();
    let src = sources.get(&row.file).cloned().unwrap_or_default();
    let lines: Vec<&str> = src.split('\n').collect();
    let text = |a: i64, b: i64| -> String {
        let hi = b.min(lines.len() as i64);
        let mut parts = Vec::new();
        let mut k = a;
        while k <= hi {
            if k >= 1 {
                parts.push(format!("{:>5} | {}", k, lines[(k - 1) as usize]));
            } else {
                // Python lines[k - 1] with k = 0 is the last line
                parts.push(format!("{:>5} | {}", k, lines.last().copied().unwrap_or("")));
            }
            k += 1;
        }
        parts.join("\n")
    };
    let mut parts = vec![format!("# target: {} ({}:{}-{})", target.name, target.file, target.line, target.end_line), text(target.line, target.end_line)];
    for (i, f) in &same {
        if callees.contains(&f.name) && *i != ti {
            parts.push(format!("# callee: {}", f.name));
            parts.push(text(f.line, f.end_line));
        }
    }
    for (i, f) in &same {
        if callers.contains(&f.name) && *i != ti {
            parts.push(format!("# caller: {} (signature)", f.name));
            parts.push(text(f.line, f.line));
        }
    }
    Slice { callers: callers.into_iter().collect(), callees: callees.into_iter().collect(), types: target.types.clone(), text: parts.join("\n") }
}

pub fn triage(infos: &[FunctionInfo], findings: &[Finding], sources: &BTreeMap<String, String>, top_k: i64) -> Vec<Row> {
    let mut rows = score_functions(infos, findings);
    rows.truncate(top_k.max(0) as usize);
    for r in rows.iter_mut() {
        r.slice = Some(slice_for(r, infos, sources));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(name: &str, line: i64, end: i64, cx: i64, calls: &[&str]) -> FunctionInfo {
        FunctionInfo {
            file: "a.py".into(),
            name: name.into(),
            line,
            end_line: end,
            complexity: cx,
            exposed: false,
            sink_calls: 0,
            unsafe_blocks: 0,
            calls: calls.iter().map(|s| s.to_string()).collect(),
            types: vec![],
        }
    }

    #[test]
    fn scan_skips_strings_and_finds_todo() {
        let (c, b) = python_scan("x = '(#'  # TODO fix\ny = \"\"\"\n)\n\"\"\"\nz = (1]\n");
        assert_eq!(c, vec![(1, "# TODO fix".to_string())]);
        assert_eq!(bracket_check(&b, "a.py")[0].message, "Unexpected ']'");
        assert_eq!(todo_findings(&c, "a.py").len(), 1);
        assert!(todo_findings(&[(1, "# TODOS and XXXL".into())], "a.py").is_empty());
    }

    #[test]
    fn scores_rank_and_slice() {
        let infos = vec![info("a", 1, 2, 1, &["b"]), info("b", 3, 4, 12, &[])];
        let f = Finding::new("PY-TAINT-SQLI", "a.py", 4, "b", "m".into()).ev("proven", "taint-path");
        let mut src = BTreeMap::new();
        src.insert("a.py".to_string(), "def a():\n    b()\ndef b():\n    pass\n".to_string());
        let rows = triage(&infos, &[f], &src, 5);
        assert_eq!(rows[0].function, "b");
        assert_eq!(rows[0].score, 22);
        assert_eq!(bucket(rows[0].score), "high");
        let s = rows[0].slice.as_ref().unwrap();
        assert_eq!(s.callers, vec!["a".to_string()]);
        assert!(s.text.starts_with("# target: b (a.py:3-4)\n    3 | def b():"));
        assert_eq!(function_findings(&infos).len(), 1);
    }
}
