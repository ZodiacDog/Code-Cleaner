//! Code Cleaner v2.0 (Rust) - the bug-hunting engine pipeline (port of code_cleaner/hunt.py and gitdiff.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! collect files (.py .rs .scrawl .rosetta) -> per-language deterministic analysis -> cleaning checks
//! -> inline suppressions + --changed-only filter (scrawl/bug_hunt_engine.scrawl) -> Proof-First status
//! (scrawl/verify_gate.scrawl) -> optional --verify -> risk triage + context slices -> optional
//! --ai-review (Prove-or-Drop) -> report.

use crate::findings::{sort_findings, step, Finding, FunctionInfo, Step, MISSION, VERSION};
use crate::json::Json;
use crate::review::{self, AIConfig};
use crate::triage::{self, Row};
use crate::verify::{self, ScrawlGate};
use crate::{pyflow, rsflow, scrawlflow};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const SKIP_DIRS: [&str; 16] = [
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".idea",
    ".vscode", "",
];

/// os.path.splitext(name)[1].lower()
pub fn ext_of(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    let stripped = base.trim_start_matches('.');
    let lead = base.len() - stripped.len();
    match stripped.rfind('.') {
        Some(k) => base[lead + k..].to_lowercase(),
        None => String::new(),
    }
}

pub fn lang_of(path: &str) -> Option<&'static str> {
    match ext_of(path).as_str() {
        ".py" => Some("python"),
        ".rs" => Some("rust"),
        ".scrawl" | ".rosetta" => Some("scrawl"),
        ".sql" => Some("sql"),
        _ => None,
    }
}

/// fnmatch.fnmatchcase: '*', '?', '[seq]', '[!seq]'.
pub fn fnmatch(name: &str, pat: &str) -> bool {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let n: Vec<char> = name.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    fn class(p: &[char], i: usize, c: char) -> Option<(bool, usize)> {
        // returns (matched, index after ']') or None when '[' is literal
        let mut j = i + 1;
        let neg = j < p.len() && p[j] == '!';
        if neg {
            j += 1;
        }
        let start = j;
        if j < p.len() && p[j] == ']' {
            j += 1;
        }
        while j < p.len() && p[j] != ']' {
            j += 1;
        }
        if j >= p.len() {
            return None;
        }
        let body = &p[start..j];
        let mut hit = false;
        let mut k = 0;
        while k < body.len() {
            if k + 2 < body.len() && body[k + 1] == '-' {
                if body[k] <= c && c <= body[k + 2] {
                    hit = true;
                }
                k += 3;
            } else {
                if body[k] == c {
                    hit = true;
                }
                k += 1;
            }
        }
        Some((hit != neg, j + 1))
    }
    fn go(n: &[char], ni: usize, p: &[char], pi: usize) -> bool {
        if pi == p.len() {
            return ni == n.len();
        }
        match p[pi] {
            '*' => (ni..=n.len()).any(|k| go(n, k, p, pi + 1)),
            '?' => ni < n.len() && go(n, ni + 1, p, pi + 1),
            '[' => {
                if ni >= n.len() {
                    return false;
                }
                match class(p, pi, n[ni]) {
                    Some((true, next)) => go(n, ni + 1, p, next),
                    Some((false, _)) => false,
                    None => n[ni] == '[' && go(n, ni + 1, p, pi + 1),
                }
            }
            c => ni < n.len() && n[ni] == c && go(n, ni + 1, p, pi + 1),
        }
    }
    go(&n, 0, &p, 0)
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

pub fn collect(paths: &[String], exclude: &[String]) -> Vec<String> {
    let excluded = |fp: &str| exclude.iter().any(|pat| fnmatch(fp, pat) || fnmatch(basename(fp), pat));
    let mut out = Vec::new();
    fn walk(d: &str, out: &mut Vec<String>, excluded: &dyn Fn(&str) -> bool) {
        let rd = match std::fs::read_dir(d) {
            Ok(r) => r,
            Err(_) => return,
        };
        let mut names: Vec<String> = rd.filter_map(|e| e.ok()).filter_map(|e| e.file_name().into_string().ok()).collect();
        names.sort();
        let join = |n: &str| if d.ends_with('/') { format!("{}{}", d, n) } else { format!("{}/{}", d, n) };
        let mut dirs = Vec::new();
        for n in &names {
            let fp = join(n);
            let p = Path::new(&fp);
            if p.is_file() {
                if lang_of(n).is_some() && !excluded(&fp) {
                    out.push(fp.clone());
                }
            } else if p.is_dir() && !SKIP_DIRS.contains(&n.as_str()) && !n.starts_with(".venv") {
                dirs.push(fp);
            }
        }
        for dd in dirs {
            walk(&dd, out, excluded);
        }
    }
    for p in paths {
        let p = p.replace('\\', "/");
        let path = Path::new(&p);
        if path.is_dir() {
            let t = p.trim_end_matches('/');
            walk(if t.is_empty() { "/" } else { t }, &mut out, &excluded);
        } else if path.is_file() && !excluded(&p) && lang_of(&p).is_some() {
            out.push(p);
        }
    }
    out
}

/// Inline suppressions: line -> None (all rules) or the listed rule ids / globs.
pub fn suppressions(code: &str) -> BTreeMap<i64, Option<BTreeSet<String>>> {
    let mut table: BTreeMap<i64, Option<BTreeSet<String>>> = BTreeMap::new();
    for (n0, text) in code.split('\n').enumerate() {
        let n = n0 as i64 + 1;
        if !text.to_lowercase().contains("code-cleaner") {
            continue;
        }
        let s: Vec<char> = text.chars().collect();
        let lower: Vec<char> = s.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
        let lit = |i: usize, p: &str| -> Option<usize> {
            let mut k = i;
            for c in p.chars() {
                if k >= lower.len() || lower[k] != c {
                    return None;
                }
                k += 1;
            }
            Some(k)
        };
        let ws = |mut i: usize| {
            while i < s.len() && s[i].is_whitespace() {
                i += 1;
            }
            i
        };
        let mut i = 0;
        while i < s.len() {
            let after_marker = lit(i, "#").or_else(|| lit(i, "//")).or_else(|| lit(i, "/*"));
            let m = after_marker.and_then(|k| lit(ws(k), "code-cleaner:")).and_then(|k| lit(ws(k), "ignore")).filter(|&k| {
                s.get(k).map(|c| !(c.is_alphanumeric() || *c == '_' || *c == '-')).unwrap_or(true)
            });
            let k = match m {
                Some(k) => k,
                None => {
                    i += 1;
                    continue;
                }
            };
            // optional \s*\[([^\]]*)\]
            let mut group: Option<String> = None;
            let mut end = k;
            let b = ws(k);
            if b < s.len() && s[b] == '[' {
                if let Some(close) = (b + 1..s.len()).find(|&q| s[q] == ']') {
                    group = Some(s[b + 1..close].iter().collect());
                    end = close + 1;
                }
            }
            match group {
                None => {
                    table.insert(n, None);
                    break;
                }
                Some(g) if g.trim().is_empty() => {
                    table.insert(n, None);
                    break;
                }
                Some(g) => {
                    let ids: BTreeSet<String> = g.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
                    let entry = table.entry(n).or_insert_with(|| Some(BTreeSet::new()));
                    if let Some(set) = entry {
                        set.extend(ids);
                    }
                }
            }
            i = end.max(i + 1);
        }
    }
    table
}

/// scrawl/bug_hunt_engine.scrawl: 1 = report, 2 = filtered.
pub fn engine_decision(fired: bool, suppressed: bool, changed_mode: bool, in_diff: bool) -> i64 {
    if !fired || suppressed || (changed_mode && !in_diff) {
        2
    } else {
        1
    }
}

/// (findings, function infos) for one file - deterministic, offline.
// ------------------------------------------------------------------ SQL string concatenation (.sql)
fn sql_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn sql_code_mask(code: &str) -> Vec<char> {
    let ch: Vec<char> = code.chars().collect();
    let mut out = ch.clone();
    let n = ch.len();
    let mut i = 0;
    while i < n {
        let c = ch[i];
        if c == '\'' || c == '"' {
            let q = c;
            i += 1;
            while i < n && ch[i] != '\n' {
                if ch[i] == q {
                    if i + 1 < n && ch[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
        } else if c == '-' && i + 1 < n && ch[i + 1] == '-' {
            while i < n && ch[i] != '\n' {
                out[i] = ' ';
                i += 1;
            }
        } else if c == '/' && i + 1 < n && ch[i + 1] == '*' {
            let mut end = n;
            let mut k = i + 2;
            while k + 1 < n {
                if ch[k] == '*' && ch[k + 1] == '/' {
                    end = k + 2;
                    break;
                }
                k += 1;
            }
            for c in out[i..end].iter_mut() {
                if *c != '\n' {
                    *c = ' ';
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// End index of a closed string literal starting at i (optional N prefix), else None.
fn sql_literal_end(ch: &[char], i: usize) -> Option<usize> {
    let n = ch.len();
    let mut k = i;
    if k < n && (ch[k] == 'N' || ch[k] == 'n') {
        k += 1;
    }
    if k >= n || (ch[k] != '\'' && ch[k] != '"') {
        return None;
    }
    let q = ch[k];
    k += 1;
    while k < n && ch[k] != '\n' {
        if ch[k] == q {
            if k + 1 < n && ch[k + 1] == q {
                k += 2;
                continue;
            }
            return Some(k + 1);
        }
        k += 1;
    }
    None
}

/// End index of a literal or a lone quote at i.
fn sql_quote_or_lit_end(ch: &[char], i: usize) -> Option<usize> {
    if let Some(e) = sql_literal_end(ch, i) {
        return Some(e);
    }
    if i < ch.len() && (ch[i] == '\'' || ch[i] == '"') {
        return Some(i + 1);
    }
    None
}

fn sql_skip_ws(ch: &[char], mut i: usize) -> usize {
    while i < ch.len() && ch[i].is_whitespace() {
        i += 1;
    }
    i
}

/// End index after a concatenation operator (+ or ||) at i.
fn sql_op_end(ch: &[char], i: usize) -> Option<usize> {
    if i < ch.len() && ch[i] == '+' {
        return Some(i + 1);
    }
    if i + 1 < ch.len() && ch[i] == '|' && ch[i + 1] == '|' {
        return Some(i + 2);
    }
    None
}

/// (start, end, text) of a variable/column operand at i: @@?w+ | [:$]w+ | [A-Za-z_]w*
fn sql_var_at(ch: &[char], i: usize) -> Option<(usize, String)> {
    let n = ch.len();
    if i >= n {
        return None;
    }
    let mut k = i;
    if ch[k] == '@' {
        k += 1;
        if k < n && ch[k] == '@' {
            k += 1;
        }
        let s = k;
        while k < n && sql_word_char(ch[k]) {
            k += 1;
        }
        if k == s {
            return None;
        }
    } else if ch[k] == ':' || ch[k] == '$' {
        k += 1;
        let s = k;
        while k < n && sql_word_char(ch[k]) {
            k += 1;
        }
        if k == s {
            return None;
        }
    } else if ch[k].is_alphabetic() || ch[k] == '_' {
        while k < n && sql_word_char(ch[k]) {
            k += 1;
        }
    } else {
        return None;
    }
    Some((k, ch[i..k].iter().collect()))
}

const SQL_WORDS: [&str; 20] = ["AND", "OR", "NOT", "NULL", "IS", "LIKE", "IN", "BETWEEN", "THEN", "ELSE", "END", "WHEN",
    "AS", "SELECT", "FROM", "WHERE", "SET", "VALUES", "INTERVAL", "ESCAPE"];

fn sql_is_word(s: &str) -> bool {
    let u = s.to_uppercase();
    SQL_WORDS.contains(&u.as_str()) || u == "COLLATE"
}

fn sql_line_of(ch: &[char], pos: usize) -> i64 {
    ch[..pos].iter().filter(|&&c| c == '\n').count() as i64 + 1
}

pub fn sql_concat_findings(code: &str, file: &str) -> Vec<Finding> {
    let ch = sql_code_mask(code);
    let n = ch.len();
    let mut hits: BTreeMap<i64, String> = BTreeMap::new();
    for i in 0..n {
        // literal/quote  op  var
        if let Some(e) = sql_quote_or_lit_end(&ch, i) {
            let a = sql_skip_ws(&ch, e);
            if let Some(b) = sql_op_end(&ch, a) {
                let c = sql_skip_ws(&ch, b);
                if let Some((_, v)) = sql_var_at(&ch, c) {
                    if !sql_is_word(&v) {
                        hits.entry(sql_line_of(&ch, i)).or_insert(v);
                    }
                }
            }
        }
        // var  op  literal/quote
        let prev_ok = i == 0 || !(sql_word_char(ch[i - 1]) || ch[i - 1] == '@' || ch[i - 1] == '.');
        if prev_ok {
            if let Some((e, v)) = sql_var_at(&ch, i) {
                let a = sql_skip_ws(&ch, e);
                if let Some(b) = sql_op_end(&ch, a) {
                    let c = sql_skip_ws(&ch, b);
                    if sql_quote_or_lit_end(&ch, c).is_some() && !sql_is_word(&v) {
                        hits.entry(sql_line_of(&ch, i)).or_insert(v);
                    }
                }
            }
        }
        // CONCAT(...) / CONCAT_WS(...)
        let upper: String = ch[i..(i + 9).min(n)].iter().collect::<String>().to_uppercase();
        let fname_len = if upper.starts_with("CONCAT_WS") { 9 } else if upper.starts_with("CONCAT") { 6 } else { 0 };
        if fname_len > 0 && (i == 0 || !sql_word_char(ch[i - 1])) {
            let mut k = sql_skip_ws(&ch, i + fname_len);
            if k < n && ch[k] == '(' {
                k += 1;
                let start = k;
                while k < n && ch[k] != '(' && ch[k] != ')' {
                    k += 1;
                }
                if k < n && ch[k] == ')' {
                    let args: Vec<char> = ch[start..k].to_vec();
                    if args.contains(&'\'') || args.contains(&'"') {
                        // remove literals, then quotes, then look for variable names
                        let mut rest: Vec<char> = Vec::new();
                        let mut j = 0;
                        while j < args.len() {
                            if let Some(e) = sql_literal_end(&args, j) {
                                rest.push(' ');
                                j = e;
                            } else {
                                rest.push(args[j]);
                                j += 1;
                            }
                        }
                        let rest: Vec<char> = rest.iter().map(|&c| if c == '\'' || c == '"' { ' ' } else { c }).collect();
                        let mut j = 0;
                        let mut first: Option<String> = None;
                        while j < rest.len() && first.is_none() {
                            // Python re.findall finds matches at any position where the pattern starts; mimic left-to-right non-overlapping
                            if let Some((e, v)) = sql_var_at(&rest, j) {
                                if !sql_is_word(&v) {
                                    first = Some(v);
                                }
                                j = e.max(j + 1);
                            } else {
                                j += 1;
                            }
                        }
                        if let Some(v) = first {
                            hits.entry(sql_line_of(&ch, i)).or_insert(v);
                        }
                    }
                }
            }
        }
    }
    hits.into_iter()
        .map(|(line, v)| {
            Finding::new(
                "SQL-STRING-CONCAT",
                file,
                line,
                "<file>",
                format!(
                    "SQL string concatenation: a string literal is joined to '{}' with +, || or CONCAT (dynamic SQL built this way is open to SQL injection)",
                    v
                ),
            )
            .tr(vec![step(line, &format!("string literal concatenated with '{}'", v))])
        })
        .collect()
}

pub fn analyze_source(code: &str, file: &str, lang: &str) -> (Vec<Finding>, Vec<FunctionInfo>) {
    let (mut findings, infos) = match lang {
        "python" => {
            let (comments, brackets) = triage::python_scan(code);
            let bad = triage::bracket_check(&brackets, file);
            let (fnd, infos) = if bad.is_empty() {
                let r = pyflow::analyze_python(code, file);
                (r.findings, r.infos)
            } else {
                (Vec::new(), Vec::new())
            };
            let mut all = bad;
            all.extend(fnd);
            all.extend(triage::todo_findings(&comments, file));
            (all, infos)
        }
        "sql" => (sql_concat_findings(code, file), Vec::new()),
        "rust" => {
            let r = rsflow::analyze_rust(code, file);
            let comments: Vec<(i64, String)> = r.comments.iter().map(|(s, _, t)| (*s, t.clone())).collect();
            let mut all = r.findings;
            all.extend(triage::todo_findings(&comments, file));
            (all, r.infos)
        }
        _ => {
            let r = scrawlflow::analyze_scrawl(code, file);
            let mut all = r.findings;
            all.extend(triage::todo_findings(&scrawlflow::comments(code), file));
            (all, r.infos)
        }
    };
    findings.extend(triage::function_findings(&infos));
    (findings, infos)
}

// ------------------------------------------------------------------ git --changed-only
fn git(args: &[&str], cwd: &Path) -> Result<String, String> {
    let o = verify::cmd("git", args).cwd(cwd).timeout(120).run()?;
    if !o.ok() {
        let e = o.stderr.trim().to_string();
        return Err(if e.is_empty() { format!("git {} failed", args.join(" ")) } else { e });
    }
    Ok(o.stdout)
}

fn realpath(p: &Path) -> String {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().into_owned()
}

/// realpath -> None (untracked: every line counts) or the set of changed line numbers vs 'base'.
pub fn changed_lines(base: &str) -> Result<BTreeMap<String, Option<BTreeSet<i64>>>, String> {
    let top = PathBuf::from(git(&["rev-parse", "--show-toplevel"], Path::new("."))?.trim());
    let mut out: BTreeMap<String, Option<BTreeSet<i64>>> = BTreeMap::new();
    let diff = git(&["diff", "-U0", "--no-color", "--no-ext-diff", base, "--"], &top)?;
    let mut current: Option<String> = None;
    for line in diff.split('\n') {
        if let Some(path) = line.strip_prefix("+++ ") {
            let path = path.trim();
            if path == "/dev/null" {
                current = None;
                continue;
            }
            let path = path.strip_prefix("b/").unwrap_or(path);
            let rp = realpath(&top.join(path));
            out.entry(rp.clone()).or_insert_with(|| Some(BTreeSet::new()));
            current = Some(rp);
        } else if line.starts_with("@@") {
            if let Some(cur) = &current {
                if let Some((start, count)) = parse_hunk(line) {
                    if let Some(Some(set)) = out.get_mut(cur) {
                        for l in start..start + count {
                            set.insert(l);
                        }
                    }
                }
            }
        }
    }
    for path in git(&["ls-files", "--others", "--exclude-standard"], &top)?.split('\n') {
        if !path.trim().is_empty() {
            out.insert(realpath(&top.join(path.trim())), None);
        }
    }
    Ok(out)
}

/// '@@ -a[,b] +c[,d] @@' -> (c, d or 1)
fn parse_hunk(line: &str) -> Option<(i64, i64)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old, rest) = rest.split_once(' ')?;
    let mut o = old.splitn(2, ',');
    if !o.next()?.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if let Some(x) = o.next() {
        if x.is_empty() || !x.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    let rest = rest.strip_prefix('+')?;
    let (newr, rest) = rest.split_once(' ')?;
    if !rest.starts_with("@@") {
        return None;
    }
    let mut it = newr.splitn(2, ',');
    let start: i64 = it.next()?.parse().ok()?;
    let count: i64 = match it.next() {
        Some(c) => c.parse().ok()?,
        None => 1,
    };
    Some((start, count))
}

// ------------------------------------------------------------------ the hunt
pub struct HuntOptions {
    pub exclude: Vec<String>,
    pub changed_only: bool,
    pub base: String,
    pub top_k: i64,
    pub verify: bool,
    pub ai_review: bool,
    pub ai_config: Option<AIConfig>,
    pub scrawl_gate: bool,
    pub reproducers: Vec<String>,
}

impl Default for HuntOptions {
    fn default() -> Self {
        HuntOptions {
            exclude: Vec::new(),
            changed_only: false,
            base: "HEAD".into(),
            top_k: 10,
            verify: false,
            ai_review: false,
            ai_config: None,
            scrawl_gate: false,
            reproducers: Vec::new(),
        }
    }
}

pub fn hunt(paths: &[String], opt: &HuntOptions) -> Result<Json, String> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let t0 = Instant::now();
    let mut files = collect(paths, &opt.exclude);
    let changed = if opt.changed_only {
        let c = changed_lines(&opt.base).map_err(|e| format!("--changed-only needs a git repository: {}", e))?;
        files.retain(|f| c.contains_key(&realpath(Path::new(f))));
        Some(c)
    } else {
        None
    };
    let mut gate: Option<ScrawlGate> = if opt.scrawl_gate { Some(ScrawlGate::new()?) } else { None };
    let mut all: Vec<Finding> = Vec::new();
    let mut infos: Vec<FunctionInfo> = Vec::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let (mut suppressed, mut filtered) = (0i64, 0i64);
    for fp in &files {
        let lang = match lang_of(fp) {
            Some(l) => l,
            None => continue,
        };
        let code = match std::fs::read(fp).ok().and_then(|b| String::from_utf8(b).ok()) {
            Some(c) => c,
            None => continue,
        };
        let (fnd, fi) = analyze_source(&code, fp, lang);
        let table = suppressions(&code);
        let lines_changed: Option<BTreeSet<i64>> = changed.as_ref().and_then(|c| c.get(&realpath(Path::new(fp))).cloned().flatten());
        sources.insert(fp.clone(), code);
        for f in fnd {
            let is_supp = match table.get(&f.line) {
                None => false,
                Some(None) => true,
                Some(Some(ids)) => ids.iter().any(|p| f.rule_id == *p || fnmatch(&f.rule_id, p)),
            };
            let in_diff = match &lines_changed {
                None => true,
                Some(set) => set.contains(&f.line) || f.trace.iter().any(|t| set.contains(&t.line)),
            };
            match engine_decision(true, is_supp, changed.is_some(), in_diff) {
                1 => all.push(f),
                _ if is_supp => suppressed += 1,
                _ => filtered += 1,
            }
        }
        infos.extend(fi);
    }
    let mut verification = Json::obj();
    if opt.verify {
        verification = run_verification(&files, &sources, &mut all, &opt.reproducers);
    }
    let mut classify = |r: bool, a: bool, s: bool| -> Result<i64, String> {
        match gate.as_mut() {
            Some(g) => g.classify(r, a, s),
            None => Ok(verify::classify(r, a, s)),
        }
    };
    for f in all.iter_mut() {
        let code = classify(f.evidence == "reproduced", false, f.evidence == "taint-path")?;
        f.status = verify::status_name(code).to_string();
    }
    let mut findings = sort_findings(all);
    let rows: Vec<Row> = triage::triage(&infos, &findings, &sources, opt.top_k);
    let mut ai = Json::obj().with("enabled", Json::Bool(false));
    if opt.ai_review {
        let cfg = opt.ai_config.clone().unwrap_or_else(|| AIConfig::new(None, None, 5));
        let (mut res, proven_ai) = review::review(&rows, &sources, &cfg, &mut classify)?;
        res.set("proven_count", Json::Int(proven_ai.len() as i64));
        ai = res;
        findings.extend(proven_ai);
        findings = sort_findings(findings);
    }
    let proven: Vec<Json> = findings.iter().filter(|f| f.status == "proven").map(|f| f.to_json()).collect();
    let warns: Vec<Json> = findings.iter().filter(|f| f.status != "proven").map(|f| f.to_json()).collect();
    let mut by_rule: BTreeMap<String, i64> = BTreeMap::new();
    for f in &findings {
        *by_rule.entry(f.rule_id.clone()).or_insert(0) += 1;
    }
    let mut by = Json::obj();
    for (k, v) in by_rule {
        by.set(&k, Json::Int(v));
    }
    if let Some(g) = &gate {
        verification.set("scrawl_gate", Json::obj().with("program", Json::s("scrawl/verify_gate.scrawl")).with("rosetta_runs", Json::Int(g.runner.runs)));
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(Json::obj()
        .with("tool", Json::s("code-cleaner"))
        .with("version", Json::s(VERSION))
        .with("implementation", Json::s("rust"))
        .with("mission", Json::s(MISSION))
        .with(
            "summary",
            Json::obj()
                .with("files", Json::Int(files.len() as i64))
                .with("functions", Json::Int(infos.len() as i64))
                .with("proven", Json::Int(proven.len() as i64))
                .with("warnings", Json::Int(warns.len() as i64))
                .with("suppressed", Json::Int(suppressed))
                .with("filtered_by_diff", Json::Int(filtered))
                .with("by_rule", by),
        )
        .with("proven_bugs", Json::Arr(proven))
        .with("static_warnings", Json::Arr(warns))
        .with("triage", Json::Arr(rows.iter().map(|r| r.to_json()).collect()))
        .with("verification", verification)
        .with("ai_review", ai)
        .with("timing_ms", Json::Float((ms * 1000.0).round() / 1000.0)))
}

/// '# code-cleaner-reproduces: FILE:LINE' ('//' for Rust) on the first line.
pub fn parse_reproducer_header(text: &str) -> Option<(String, i64)> {
    let t = text.trim_start();
    let t = t.strip_prefix('#').or_else(|| t.strip_prefix("//"))?;
    let t = t.trim_start().strip_prefix("code-cleaner-reproduces:")?.trim_start();
    let token: Vec<char> = t.chars().take_while(|c| !c.is_whitespace()).collect();
    let mut p = token.len();
    while p > 0 {
        p -= 1;
        if p >= 1 && token[p] == ':' && token.get(p + 1).map(|c| c.is_ascii_digit()).unwrap_or(false) {
            let file: String = token[..p].iter().collect();
            let digits: String = token[p + 1..].iter().take_while(|c| c.is_ascii_digit()).collect();
            return digits.parse().ok().map(|l| (file, l));
        }
    }
    None
}

pub fn run_verification(files: &[String], sources: &BTreeMap<String, String>, findings: &mut [Finding], reproducers: &[String]) -> Json {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut out = Json::obj();
    let mut repro = Vec::new();
    for rp in reproducers {
        let text = match std::fs::read_to_string(rp) {
            Ok(t) => t,
            Err(e) => {
                repro.push(Json::obj().with("reproducer", Json::s(rp)).with("status", Json::s("rejected")).with("detail", Json::s(&e.to_string())));
                continue;
            }
        };
        let (tf, tl) = match parse_reproducer_header(&text) {
            Some(h) => h,
            None => {
                repro.push(Json::obj().with("reproducer", Json::s(rp)).with("status", Json::s("rejected")).with("detail", Json::s("missing header")));
                continue;
            }
        };
        let rt = realpath(Path::new(&tf));
        let matched: Vec<usize> = findings.iter().enumerate().filter(|(_, f)| realpath(Path::new(&f.file)) == rt && f.line == tl).map(|(i, _)| i).collect();
        let res = if rp.ends_with(".rs") {
            match verify::find_crate(&tf) {
                Some(c) => verify::run_rust_reproducer(&c, &text, 900, None),
                None => Json::obj().with("status", Json::s("rejected")).with("detail", Json::s("no crate")),
            }
        } else {
            let dir = std::fs::canonicalize(&tf)
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()))
                .unwrap_or_else(|| std::env::current_dir().map(|c| c.to_string_lossy().into_owned()).unwrap_or_else(|_| ".".into()));
            verify::run_python_reproducer(&text, &dir, 60, None)
        };
        let status = res.get("status").cloned().unwrap_or(Json::Null);
        repro.push(
            Json::obj()
                .with("reproducer", Json::s(rp))
                .with("target", Json::s(&format!("{}:{}", tf, tl)))
                .with("status", status.clone())
                .with("matched_findings", Json::Int(matched.len() as i64)),
        );
        if status.as_str() == Some("confirmed") {
            for i in matched {
                let f = &mut findings[i];
                f.evidence = "reproduced".into();
                let line = f.line;
                f.trace.push(Step { line, note: format!("reproducer {} executed: confirmed", basename(rp)) });
            }
        }
    }
    if !repro.is_empty() {
        out.set("reproducers", Json::Arr(repro));
    }
    let langs: BTreeSet<&str> = files.iter().filter_map(|f| lang_of(f)).collect();
    if langs.contains("scrawl") {
        let (rosetta, version) = verify::find_rosetta();
        let mut sc = Json::obj().with("rosetta", version.map(|v| Json::s(&v)).unwrap_or(Json::Null)).with("available", Json::Bool(rosetta.is_some()));
        if let Some(ros) = rosetta {
            let mut rtj = Json::obj();
            let mut replay = Json::obj();
            for f in files {
                if lang_of(f) != Some("scrawl") {
                    continue;
                }
                let (ok, stage) = verify::roundtrip(&ros, f);
                rtj.set(f, Json::s(&if ok { "ok".to_string() } else { format!("FAILED at {}", stage) }));
                let mut mine: Vec<&mut Finding> = findings.iter_mut().filter(|x| x.file == *f && x.rule_id.starts_with("SC-")).collect();
                if !mine.is_empty() {
                    if let Some(src) = sources.get(f) {
                        replay.set(f, verify::verify_program(&ros, src, &mut mine));
                    }
                }
            }
            sc.set("roundtrip", rtj);
            sc.set("replay", replay);
        }
        out.set("scrawl", sc);
    }
    if langs.contains("rust") {
        let crates: BTreeSet<String> = files.iter().filter(|f| f.ends_with(".rs")).filter_map(|f| verify::find_crate(f)).collect();
        let mut cj = Json::obj();
        for c in &crates {
            let mut cl = verify::clippy(c, 900);
            if matches!(cl.get("available"), Some(Json::Bool(true))) {
                if let Some(d) = cl.get("diagnostics").and_then(|d| d.as_arr()).cloned() {
                    cl = Json::obj()
                        .with("available", Json::Bool(true))
                        .with("exit", cl.get("exit").cloned().unwrap_or(Json::Null))
                        .with("count", Json::Int(d.len() as i64))
                        .with("diagnostics", Json::Arr(d.into_iter().take(50).collect()));
                }
            }
            cj.set(
                c,
                Json::obj().with("cargo_test", verify::cargo_test(c, 900)).with("miri", verify::miri_test(c, 1800)).with("fuzz", verify::fuzz_targets(c)).with("clippy", cl),
            );
        }
        out.set("rust", Json::obj().with("tools", verify::rust_tool_status()).with("crates", cj));
    }
    if langs.contains("python") {
        out.set(
            "python",
            Json::obj().with("tools", verify::python_tool_status()).with("note", Json::s("Python findings are proven by executed reproducers (--reproducer or --ai-review)")),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnmatch_cases() {
        assert!(fnmatch("tests/a.py", "tests/*"));
        assert!(fnmatch("a.py", "*.py"));
        assert!(fnmatch("PY-TAINT-SQLI", "PY-*"));
        assert!(!fnmatch("RS-X", "PY-*"));
        assert!(fnmatch("a1", "a[0-9]"));
        assert!(!fnmatch("a1", "a[!0-9]"));
        assert!(fnmatch("a?", "a[?]"));
    }

    #[test]
    fn ext_rules() {
        assert_eq!(ext_of("a.PY"), ".py");
        assert_eq!(ext_of(".py"), "");
        assert_eq!(ext_of("x/.hidden.rs"), ".rs");
        assert_eq!(lang_of("p.rosetta"), Some("scrawl"));
    }

    #[test]
    fn suppression_table() {
        let t = suppressions("x = 1  # code-cleaner: ignore\ny = 2  # CODE-CLEANER: ignore[PY-*, RS-TAINT-PANIC]\nz # code-cleaner: ignored\nw // code-cleaner: ignore []\n");
        assert_eq!(t.get(&1), Some(&None));
        assert_eq!(t.get(&2), Some(&Some(["PY-*".to_string(), "RS-TAINT-PANIC".to_string()].into_iter().collect())));
        assert!(!t.contains_key(&3));
        assert_eq!(t.get(&4), Some(&None));
    }

    #[test]
    fn reproducer_header() {
        assert_eq!(parse_reproducer_header("# code-cleaner-reproduces: app/x.py:12\n"), Some(("app/x.py".into(), 12)));
        assert_eq!(parse_reproducer_header("  // code-cleaner-reproduces: C:/a.rs:5 tail"), Some(("C:/a.rs".into(), 5)));
        assert_eq!(parse_reproducer_header("print(1)"), None);
    }

    #[test]
    fn hunk_header() {
        assert_eq!(parse_hunk("@@ -3,0 +4,2 @@ fn x"), Some((4, 2)));
        assert_eq!(parse_hunk("@@ -3 +4 @@"), Some((4, 1)));
        assert_eq!(parse_hunk("@@ -3,1 +4,0 @@"), Some((4, 0)));
    }

    #[test]
    fn engine_table() {
        assert_eq!(engine_decision(true, false, false, false), 1);
        assert_eq!(engine_decision(true, true, false, true), 2);
        assert_eq!(engine_decision(true, false, true, false), 2);
        assert_eq!(engine_decision(false, false, false, true), 2);
    }
}
