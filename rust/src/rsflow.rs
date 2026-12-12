//! Code Cleaner v2.0 (Rust) - Rust lexer, per-function token flow and bug hunter (port of code_cleaner/dataflow/rust_cfg.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! ml.innovations.research.lab@gmail.com | Pheba, Mississippi
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! Same algorithm as the Python module, token for token: one lexer (nested block comments, raw
//! strings that can only start at a token boundary, byte/char literals, lifetimes), function
//! discovery with impl/trait/mod context, an order-aware taint pass per function body and the
//! bug checks (panics, unchecked indexing, Command/fs/SQL sinks, integer overflow, unsafe without
//! SAFETY, raw pointer dereference without a null check).

use crate::findings::{Finding, FunctionInfo, Step};
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TK {
    Ident,
    Lifetime,
    Num,
    Str,
    Char,
    Punct,
}

#[derive(Clone, Debug)]
pub struct Tok {
    pub kind: TK,
    pub text: String,
    pub line: i64,
    pub raw: bool,
}

/// (start_line, end_line, text)
pub type Comment = (i64, i64, String);

const PUNCT3: [&str; 4] = ["<<=", ">>=", "...", "..="];
const PUNCT2: [&str; 20] = [
    "::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "<<", ">>", "..",
];

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || (c as u32) > 127
}

pub fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || (c as u32) > 127
}

fn starts(code: &[char], i: usize, pat: &str) -> bool {
    pat.chars().enumerate().all(|(o, p)| code.get(i + o) == Some(&p))
}

fn find_from(code: &[char], start: usize, pat: &str) -> Option<usize> {
    let mut i = start;
    while i < code.len() {
        if starts(code, i, pat) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn slice(code: &[char], a: usize, b: usize) -> String {
    let a = a.min(code.len());
    let b = b.min(code.len());
    if a >= b {
        return String::new();
    }
    code[a..b].iter().collect()
}

fn tok(kind: TK, text: String, line: i64) -> Tok {
    Tok { kind, text, line, raw: false }
}

/// Tokens and comments of a Rust source file.
pub fn lex(code_str: &str) -> (Vec<Tok>, Vec<Comment>) {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let code: Vec<char> = code_str.chars().collect();
    let n = code.len();
    let mut toks: Vec<Tok> = Vec::new();
    let mut comments: Vec<Comment> = Vec::new();
    let mut i = 0usize;
    let mut line: i64 = 1;
    while i < n {
        let c = code[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c == ' ' || c == '\t' || c == '\r' || c == '\x0c' || c == '\x0b' {
            i += 1;
            continue;
        }
        if starts(&code, i, "//") {
            let j = find_from(&code, i, "\n").unwrap_or(n);
            comments.push((line, line, slice(&code, i, j)));
            i = j;
            continue;
        }
        if starts(&code, i, "/*") {
            let mut depth = 1;
            let mut j = i + 2;
            let start_line = line;
            while j < n && depth > 0 {
                if starts(&code, j, "/*") {
                    depth += 1;
                    j += 2;
                } else if starts(&code, j, "*/") {
                    depth -= 1;
                    j += 2;
                } else {
                    if code[j] == '\n' {
                        line += 1;
                    }
                    j += 1;
                }
            }
            comments.push((start_line, line, slice(&code, i, j)));
            i = j;
            continue;
        }
        if is_ident_start(c) {
            let mut j = i + 1;
            while j < n && is_ident_char(code[j]) {
                j += 1;
            }
            let word = slice(&code, i, j);
            if (word == "r" || word == "br" || word == "cr") && j < n && (code[j] == '"' || code[j] == '#') {
                let mut k = j;
                while k < n && code[k] == '#' {
                    k += 1;
                }
                if k < n && code[k] == '"' {
                    let hashes = k - j;
                    let close: String = std::iter::once('"').chain(std::iter::repeat('#').take(hashes)).collect();
                    let end = find_from(&code, k + 1, &close).unwrap_or(n);
                    let body = slice(&code, k + 1, end);
                    let nl = body.matches('\n').count() as i64;
                    toks.push(Tok { kind: TK::Str, text: body, line, raw: true });
                    line += nl;
                    i = n.min(end + close.chars().count());
                    continue;
                }
            }
            if (word == "b" || word == "c") && j < n && code[j] == '"' {
                i = j;
                continue;
            }
            if word == "b" && j < n && code[j] == '\'' {
                i = j;
                continue;
            }
            toks.push(tok(TK::Ident, word, line));
            i = j;
            continue;
        }
        if c.is_ascii_digit() {
            let mut j = i + 1;
            while j < n
                && (is_ident_char(code[j]) || (code[j] == '.' && j + 1 < n && code[j + 1].is_ascii_digit() && code[j - 1] != '.'))
            {
                j += 1;
            }
            toks.push(tok(TK::Num, slice(&code, i, j), line));
            i = j;
            continue;
        }
        if c == '"' {
            let mut j = i + 1;
            let start_line = line;
            while j < n && code[j] != '"' {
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
            toks.push(tok(TK::Str, slice(&code, i + 1, j), start_line));
            i = j + 1;
            continue;
        }
        if c == '\'' {
            if i + 1 < n && code[i + 1] == '\\' {
                let mut j = i + 2;
                while j < n && code[j] != '\'' && code[j] != '\n' {
                    j += 1;
                }
                toks.push(tok(TK::Char, slice(&code, i + 1, j), line));
                i = j + 1;
                continue;
            }
            if i + 2 < n && code[i + 2] == '\'' && code[i + 1] != '\n' {
                toks.push(tok(TK::Char, code[i + 1].to_string(), line));
                i += 3;
                continue;
            }
            let mut j = i + 1;
            while j < n && is_ident_char(code[j]) {
                j += 1;
            }
            toks.push(tok(TK::Lifetime, slice(&code, i, j), line));
            i = j.max(i + 1);
            continue;
        }
        let three = slice(&code, i, i + 3);
        let two = slice(&code, i, i + 2);
        if PUNCT3.contains(&three.as_str()) {
            toks.push(tok(TK::Punct, three, line));
            i += 3;
        } else if PUNCT2.contains(&two.as_str()) {
            toks.push(tok(TK::Punct, two, line));
            i += 2;
        } else {
            toks.push(tok(TK::Punct, c.to_string(), line));
            i += 1;
        }
    }
    (toks, comments)
}

/// Python 'text in "([{"' (substring semantics, identical for single-character punctuation).
fn pin(t: &Tok, set: &str) -> bool {
    t.kind == TK::Punct && set.contains(t.text.as_str())
}

pub fn bracket_findings(toks: &[Tok], file: &str) -> Vec<Finding> {
    let mut stack: Vec<&Tok> = Vec::new();
    for t in toks {
        if t.kind != TK::Punct {
            continue;
        }
        if "([{".contains(t.text.as_str()) {
            stack.push(t);
        } else if ")]}".contains(t.text.as_str()) {
            let want = match t.text.as_str() {
                ")" => "(",
                "]" => "[",
                _ => "{",
            };
            if stack.last().map(|s| s.text.as_str()) != Some(want) {
                return vec![Finding::new("SYNTAX-UNBALANCED", file, t.line, "<file>", format!("Unexpected '{}'", t.text))];
            }
            stack.pop();
        }
    }
    if let Some(t) = stack.last() {
        return vec![Finding::new("SYNTAX-UNBALANCED", file, t.line, "<file>", format!("Unclosed '{}'", t.text))];
    }
    Vec::new()
}

/// Index of the bracket closing toks[i] (len-1 if unbalanced).
pub fn match_forward(toks: &[Tok], i: usize) -> usize {
    let o = toks[i].text.clone();
    let c = match o.as_str() {
        "(" => ")",
        "[" => "]",
        _ => "}",
    };
    let mut depth = 0;
    for (k, t) in toks.iter().enumerate().skip(i) {
        if t.kind == TK::Punct {
            if t.text == o {
                depth += 1;
            } else if t.text == c {
                depth -= 1;
                if depth == 0 {
                    return k;
                }
            }
        }
    }
    toks.len() - 1
}

pub fn match_backward(toks: &[Tok], i: usize) -> usize {
    let c = toks[i].text.clone();
    let o = match c.as_str() {
        ")" => "(",
        "]" => "[",
        _ => "{",
    };
    let mut depth = 0;
    let mut k = i as i64;
    while k >= 0 {
        let t = &toks[k as usize];
        if t.kind == TK::Punct {
            if t.text == c {
                depth += 1;
            } else if t.text == o {
                depth -= 1;
                if depth == 0 {
                    return k as usize;
                }
            }
        }
        k -= 1;
    }
    0
}

fn is_p(t: Option<&Tok>, text: &str) -> bool {
    matches!(t, Some(t) if t.kind == TK::Punct && t.text == text)
}

fn is_i(t: Option<&Tok>, text: &str) -> bool {
    matches!(t, Some(t) if t.kind == TK::Ident && t.text == text)
}

fn is_ident(t: Option<&Tok>) -> bool {
    matches!(t, Some(t) if t.kind == TK::Ident)
}

fn at(toks: &[Tok], i: i64) -> Option<&Tok> {
    if i < 0 {
        None
    } else {
        toks.get(i as usize)
    }
}

pub fn render(toks: &[Tok]) -> String {
    let mut out = String::new();
    let mut prev: Option<&Tok> = None;
    for t in toks {
        let txt = match t.kind {
            TK::Str => format!("\"{}\"", t.text),
            TK::Char => format!("'{}'", t.text),
            _ => t.text.clone(),
        };
        if let Some(p) = prev {
            if matches!(p.kind, TK::Ident | TK::Num | TK::Lifetime) && matches!(t.kind, TK::Ident | TK::Num) {
                out.push(' ');
            }
        }
        out.push_str(&txt);
        prev = Some(t);
    }
    out
}

#[derive(Clone, Debug)]
pub struct RustFn {
    pub name: String,
    pub line: i64,
    pub end_line: i64,
    pub body_start: usize,
    pub body_end: usize,
    pub header_start: usize,
    pub attrs: Vec<String>,
    pub public: bool,
    pub context: Vec<(String, String)>,
    pub params: Vec<(String, Vec<Tok>)>,
}

const MODIFIERS: [&str; 9] = ["pub", "const", "async", "unsafe", "extern", "default", "crate", "super", "self"];
const MODIFIER_IN: &str = "in";

fn is_modifier(s: &str) -> bool {
    MODIFIERS.contains(&s) || s == MODIFIER_IN
}

fn block_kinds(toks: &[Tok]) -> HashMap<usize, (String, String)> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut kinds = HashMap::new();
    let mut seg_start = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.kind == TK::Punct && (t.text == ";" || t.text == "}") {
            seg_start = i + 1;
            continue;
        }
        if t.kind == TK::Punct && t.text == "{" {
            let seg = &toks[seg_start.min(i)..i];
            let words: Vec<&str> = seg.iter().filter(|s| s.kind == TK::Ident).map(|s| s.text.as_str()).collect();
            let mut kind = "block".to_string();
            let mut name = String::new();
            let last_of = |w: &str| seg.iter().rposition(|s| is_i(Some(s), w)).unwrap_or(0);
            if words.contains(&"fn") {
                kind = "fn".into();
                let k = last_of("fn");
                if k + 1 < seg.len() && seg[k + 1].kind == TK::Ident {
                    name = seg[k + 1].text.clone();
                }
            } else if words.contains(&"impl") {
                let k = last_of("impl");
                let mut depth = 0i64;
                let mut idents: Vec<String> = Vec::new();
                let mut has_for = false;
                for s in &seg[k + 1..] {
                    if is_p(Some(s), "<") {
                        depth += 1;
                    } else if is_p(Some(s), ">") {
                        depth -= 1;
                    } else if is_p(Some(s), ">>") {
                        depth -= 2;
                    } else if depth == 0 && is_i(Some(s), "for") {
                        has_for = true;
                        idents.clear();
                    } else if depth == 0 && is_i(Some(s), "where") {
                        break;
                    } else if depth == 0 && s.kind == TK::Ident {
                        idents.push(s.text.clone());
                    }
                }
                kind = if has_for { "trait_impl".into() } else { "impl".into() };
                name = idents.last().cloned().unwrap_or_default();
            } else if words.contains(&"trait") {
                let k = last_of("trait");
                kind = "trait".into();
                if k + 1 < seg.len() {
                    name = seg[k + 1].text.clone();
                }
            } else if words.contains(&"mod") {
                let k = last_of("mod");
                if k + 1 < seg.len() {
                    name = seg[k + 1].text.clone();
                }
                let text = render(seg).replace(' ', "");
                kind = if text.contains("cfg(test)") { "test_mod".into() } else { "mod".into() };
            } else if !words.is_empty() && (words[0] == "struct" || words[0] == "enum" || words[0] == "union") {
                kind = "type".into();
            }
            kinds.insert(i, (kind, name));
            seg_start = i + 1;
        }
    }
    kinds
}

pub fn functions(toks: &[Tok]) -> Vec<RustFn> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let kinds = block_kinds(toks);
    let mut out = Vec::new();
    let mut stack: Vec<(usize, String, String)> = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if t.kind == TK::Punct && t.text == "{" {
            let (k, nm) = kinds.get(&i).cloned().unwrap_or(("block".into(), String::new()));
            stack.push((i, k, nm));
        } else if t.kind == TK::Punct && t.text == "}" {
            stack.pop();
        } else if is_i(Some(t), "fn")
            && i + 1 < toks.len()
            && toks[i + 1].kind == TK::Ident
            && !is_p(if i > 0 { toks.get(i - 1) } else { None }, ".")
        {
            let name_tok = &toks[i + 1];
            let mut j = i + 2;
            let mut depth = 0i64;
            let mut body: Option<usize> = None;
            while j < toks.len() {
                let s = &toks[j];
                if s.kind == TK::Punct {
                    if pin(s, "([") {
                        depth += 1;
                    } else if pin(s, ")]") {
                        depth -= 1;
                    } else if s.text == ";" && depth == 0 {
                        break;
                    } else if s.text == "{" && depth == 0 {
                        body = Some(j);
                        break;
                    }
                }
                j += 1;
            }
            let body = match body {
                Some(b) => b,
                None => continue,
            };
            let end = match_forward(toks, body);
            let mut h: i64 = i as i64 - 1;
            let mut public = false;
            while h >= 0 {
                let s = &toks[h as usize];
                if s.kind == TK::Ident && is_modifier(&s.text) {
                    if s.text == "pub" {
                        public = true;
                    }
                    h -= 1;
                } else if s.kind == TK::Str && h > 0 && is_i(at(toks, h - 1), "extern") {
                    h -= 1;
                } else if is_p(Some(s), ")") && h > 0 {
                    let m = match_backward(toks, h as usize) as i64;
                    if m > 0 && is_i(at(toks, m - 1), "pub") {
                        h = m - 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            let mut attrs: Vec<String> = Vec::new();
            while h >= 0 && is_p(at(toks, h), "]") {
                let m = match_backward(toks, h as usize) as i64;
                if m > 0 && is_p(at(toks, m - 1), "#") {
                    attrs.insert(0, render(&toks[(m + 1) as usize..(h as usize).max((m + 1) as usize)]));
                    h = m - 2;
                } else if m > 1 && is_p(at(toks, m - 1), "!") && is_p(at(toks, m - 2), "#") {
                    h = m - 3;
                } else {
                    break;
                }
            }
            let header_start = (h + 1) as usize;
            let mut params: Vec<(String, Vec<Tok>)> = Vec::new();
            let mut p = i + 2;
            while p < body && !is_p(toks.get(p), "(") {
                p += 1;
            }
            if p < body {
                let close = match_forward(toks, p);
                let mut depth = 0i64;
                let mut cur: Vec<Tok> = Vec::new();
                let sentinel = tok(TK::Punct, ",".into(), 0);
                let inner: Vec<&Tok> = toks[p + 1..close.max(p + 1)].iter().chain(std::iter::once(&sentinel)).collect();
                for s in inner {
                    if pin(s, "([{<") {
                        depth += 1;
                    } else if pin(s, ")]}>") {
                        depth -= 1;
                    }
                    if s.kind == TK::Punct && s.text == "," && depth == 0 {
                        if !cur.is_empty() {
                            if let Some(colon) = cur.iter().position(|c| is_p(Some(c), ":")) {
                                let names: Vec<&str> = cur[..colon]
                                    .iter()
                                    .filter(|c| c.kind == TK::Ident && c.text != "mut" && c.text != "ref")
                                    .map(|c| c.text.as_str())
                                    .collect();
                                if let Some(last) = names.last() {
                                    params.push((last.to_string(), cur[colon + 1..].to_vec()));
                                }
                            }
                        }
                        cur.clear();
                    } else {
                        cur.push(s.clone());
                    }
                }
            }
            let context: Vec<(String, String)> = stack.iter().map(|(_, k, nm)| (k.clone(), nm.clone())).collect();
            let mut owner = String::new();
            for (k, nm) in context.iter().rev() {
                if k == "impl" || k == "trait_impl" || k == "trait" {
                    owner = nm.clone();
                    break;
                }
                if k == "fn" {
                    break;
                }
            }
            let name = if owner.is_empty() { name_tok.text.clone() } else { format!("{}::{}", owner, name_tok.text) };
            out.push(RustFn {
                name,
                line: t.line,
                end_line: toks[end].line,
                body_start: body,
                body_end: end,
                header_start,
                attrs,
                public,
                context,
                params,
            });
        }
    }
    out
}

const SANITIZE_METHODS: [&str; 16] = [
    "len", "is_empty", "contains", "starts_with", "ends_with", "is_some", "is_none", "is_ok", "is_err", "eq", "ne",
    "is_ascii_digit", "is_ascii_alphanumeric", "is_ascii", "count", "",
];
const READ_METHODS: [&str; 5] = ["read_line", "read_to_string", "read_to_end", "read", "read_exact"];
const TAINT_PARAM_PREFIXES: [&str; 6] = ["parse", "decode", "handle", "deserialize", "from_bytes", "read"];
const TAINT_PARAM_TYPES: [&str; 5] = ["str", "String", "u8", "Request", "Bytes"];
const PATH_SINKS: [(&str, &str); 11] = [
    ("File", "open"),
    ("File", "create"),
    ("fs", "read"),
    ("fs", "read_to_string"),
    ("fs", "write"),
    ("fs", "remove_file"),
    ("fs", "remove_dir_all"),
    ("fs", "create_dir_all"),
    ("fs", "copy"),
    ("fs", "rename"),
    ("fs", "read_dir"),
];
const SQL_METHODS: [&str; 6] = ["query", "execute", "prepare", "query_row", "batch_execute", "query_as"];
const INT_TYPES: [&str; 12] = ["u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"];
const NARROW_TYPES: [&str; 6] = ["u8", "u16", "u32", "i8", "i16", "i32"];
const CHECKED_PREFIXES: [&str; 4] = ["checked_", "wrapping_", "saturating_", "overflowing_"];
const UNARY_BEFORE: [&str; 19] = ["(", "[", "{", ",", "=", ";", "!", "+", "-", "==", "&", "=>", ":", "&&", "||", "<", ">", "<=", ">="];
const KEYWORDS: [&str; 20] = [
    "return", "if", "while", "match", "in", "let", "else", "mut", "ref", "move", "as", "for", "loop", "unsafe", "break",
    "continue", "fn", "where", "impl", "dyn",
];

fn is_sanitizer(m: &str) -> bool {
    !m.is_empty() && SANITIZE_METHODS.contains(&m)
}

fn is_path_sink(a: &str, b: &str) -> bool {
    PATH_SINKS.iter().any(|(x, y)| *x == a && *y == b)
}

/// From the base token at k, the index just past its postfix chain, and the last method name.
pub fn chain_end(toks: &[Tok], k: usize, limit: usize) -> (usize, Option<String>) {
    let mut j = k + 1;
    let mut last: Option<String> = None;
    while j < limit {
        let t = &toks[j];
        if is_p(Some(t), "::") && j + 1 < limit && toks[j + 1].kind == TK::Ident {
            j += 2;
            continue;
        }
        if is_p(Some(t), "::") && j + 1 < limit && is_p(toks.get(j + 1), "<") {
            let mut depth = 0i64;
            while j < limit {
                if is_p(toks.get(j), "<") {
                    depth += 1;
                } else if is_p(toks.get(j), ">") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if is_p(toks.get(j), ">>") {
                    depth -= 2;
                    if depth <= 0 {
                        break;
                    }
                }
                j += 1;
            }
            j += 1;
            continue;
        }
        if is_p(Some(t), ".") && j + 1 < limit && matches!(toks[j + 1].kind, TK::Ident | TK::Num) {
            last = Some(toks[j + 1].text.clone());
            j += 2;
            continue;
        }
        if is_p(Some(t), "(") || is_p(Some(t), "[") {
            j = match_forward(toks, j) + 1;
            continue;
        }
        if is_p(Some(t), "?") {
            j += 1;
            continue;
        }
        if is_p(Some(t), "!") && j + 1 < limit && is_p(toks.get(j + 1), "(") {
            j += 1;
            continue;
        }
        break;
    }
    (j, last)
}

/// Given index p of a '.' / '[' that continues a chain, the index of the chain's base.
pub fn chain_start(toks: &[Tok], p: usize, floor: usize) -> usize {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let floor_i = floor as i64;
    let mut k = p as i64 - 1;
    while k >= floor_i {
        let t = &toks[k as usize];
        if is_p(Some(t), "?") {
            k -= 1;
            continue;
        }
        if is_p(Some(t), ")") || is_p(Some(t), "]") {
            let m = match_backward(toks, k as usize) as i64;
            if m < floor_i {
                return floor;
            }
            let before = if m > floor_i { at(toks, m - 1) } else { None };
            if let Some(b) = before {
                if b.kind == TK::Ident && !KEYWORDS.contains(&b.text.as_str()) {
                    k = m - 1;
                    continue;
                }
                if is_p(Some(b), ")") || is_p(Some(b), "]") || is_p(Some(b), "?") {
                    k = m - 1;
                    continue;
                }
                if is_p(Some(b), "!") && m - 2 >= floor_i && toks[(m - 2) as usize].kind == TK::Ident {
                    k = m - 2;
                    continue;
                }
            }
            return m as usize;
        }
        if is_p(Some(t), ">") || is_p(Some(t), ">>") {
            let mut depth = 0i64;
            let mut q = k;
            while q >= floor_i {
                let tq = at(toks, q);
                if is_p(tq, ">") {
                    depth += 1;
                } else if is_p(tq, ">>") {
                    depth += 2;
                } else if is_p(tq, "<") {
                    depth -= 1;
                    if depth <= 0 {
                        break;
                    }
                }
                q -= 1;
            }
            if q > floor_i && is_p(at(toks, q - 1), "::") {
                k = q - 2;
                continue;
            }
            return (k + 1) as usize;
        }
        if matches!(t.kind, TK::Ident | TK::Num | TK::Str | TK::Char) {
            if t.kind == TK::Ident && KEYWORDS.contains(&t.text.as_str()) {
                return (k + 1) as usize;
            }
            if k > floor_i && (is_p(at(toks, k - 1), ".") || is_p(at(toks, k - 1), "::")) {
                k -= 2;
                continue;
            }
            return k as usize;
        }
        return (k + 1) as usize;
    }
    floor
}

/// Inline format-argument names in a format string: "{x}", "{val:?}" -> [x, val].
pub fn format_idents(text: &str) -> Vec<String> {
    let s: Vec<char> = text.chars().collect();
    let n = s.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if s[i] == '{' {
            if i + 1 < n && s[i + 1] == '{' {
                i += 2;
                continue;
            }
            let mut j = i + 1;
            while j < n && s[j] != '}' && s[j] != ':' {
                j += 1;
            }
            let inner: String = s[i + 1..j.min(n)].iter().collect::<String>().trim().to_string();
            if let Some(f) = inner.chars().next() {
                if (f.is_alphabetic() || f == '_') && inner.chars().all(is_ident_char) {
                    out.push(inner);
                }
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    out
}

/// (source_line, source_desc, path of (line, var)) - ordered like the Python tuple.
pub type Info = (i64, String, Vec<(i64, String)>);

#[derive(Default)]
struct Taint {
    vars: HashMap<String, Info>,
    numeric: HashMap<String, bool>,
}

fn macro_ranges(toks: &[Tok], a: usize, b: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut k = a;
    while k + 2 < b {
        if toks[k].kind == TK::Ident && is_p(toks.get(k + 1), "!") && (is_p(toks.get(k + 2), "(") || is_p(toks.get(k + 2), "[")) {
            out.push((k + 2, match_forward(toks, k + 2)));
        }
        k += 1;
    }
    out
}

fn source_at(toks: &[Tok], k: usize, b: usize) -> Option<&'static str> {
    let t = &toks[k];
    if t.kind != TK::Ident {
        return None;
    }
    if t.text == "env" && k + 2 < b && is_p(toks.get(k + 1), "::") && toks[k + 2].kind == TK::Ident {
        let nxt = toks[k + 2].text.as_str();
        if nxt == "args" || nxt == "args_os" {
            return Some("std::env::args()");
        }
        if nxt == "var" || nxt == "var_os" {
            return Some("std::env::var()");
        }
    }
    if t.text == "stdin" && k + 1 < b && is_p(toks.get(k + 1), "(") && !(k > 0 && is_p(toks.get(k - 1), ".")) {
        return Some("std::io::stdin()");
    }
    None
}

fn expr_taint(toks: &[Tok], a: usize, b: usize, st: &Taint, macros: &[(usize, usize)]) -> Option<Info> {
    let mut best: Option<Info> = None;
    let push = |c: Info, best: &mut Option<Info>| {
        if best.as_ref().map(|b| c < *b).unwrap_or(true) {
            *best = Some(c);
        }
    };
    let mut k = a;
    while k < b {
        let t = &toks[k];
        if let Some(src) = source_at(toks, k, b) {
            push((t.line, src.to_string(), Vec::new()), &mut best);
            k += 1;
            continue;
        }
        if t.kind == TK::Ident
            && st.vars.contains_key(&t.text)
            && !(k > a && (is_p(toks.get(k - 1), ".") || is_p(toks.get(k - 1), "::")))
            && !(k + 1 < b && (is_p(toks.get(k + 1), "::") || is_p(toks.get(k + 1), "!")))
        {
            let (end, last) = chain_end(toks, k, b);
            if last.as_deref().map(is_sanitizer).unwrap_or(false) {
                k = end;
                continue;
            }
            push(st.vars[&t.text].clone(), &mut best);
        } else if t.kind == TK::Str && !t.raw && macros.iter().any(|(lo, hi)| *lo < k && k < *hi) {
            for name in format_idents(&t.text) {
                if let Some(v) = st.vars.get(&name) {
                    push(v.clone(), &mut best);
                }
            }
        }
        k += 1;
    }
    best
}

fn extend(info: &Info, line: i64, var: &str) -> Info {
    let step = (line, var.to_string());
    if info.2.contains(&step) {
        return info.clone();
    }
    let mut path = info.2.clone();
    path.push(step);
    (info.0, info.1.clone(), path)
}

fn pattern_names(toks: &[Tok]) -> Vec<String> {
    let mut out = Vec::new();
    for (k, t) in toks.iter().enumerate() {
        if t.kind != TK::Ident || ["mut", "ref", "_", "box"].contains(&t.text.as_str()) {
            continue;
        }
        let first = t.text.chars().next().unwrap_or('A');
        if !(first.is_lowercase() || first == '_') {
            continue;
        }
        let nx = toks.get(k + 1);
        if is_p(nx, "(") || is_p(nx, "::") || is_p(nx, "{") || is_p(nx, ":") {
            if is_p(nx, ":") && k > 0 && (is_p(toks.get(k - 1), "{") || is_p(toks.get(k - 1), ",")) {
                continue;
            }
            if !is_p(nx, ":") {
                continue;
            }
        }
        if k > 0 && is_p(toks.get(k - 1), "::") {
            continue;
        }
        out.push(t.text.clone());
    }
    out
}

fn find_stmt_end(toks: &[Tok], a: usize, limit: usize, stop_at_brace: bool) -> usize {
    let mut depth = 0i64;
    let mut k = a;
    while k < limit {
        let t = &toks[k];
        if t.kind == TK::Punct {
            if pin(t, "([") {
                depth += 1;
            } else if pin(t, ")]") {
                depth -= 1;
            } else if t.text == "{" {
                if stop_at_brace && depth == 0 {
                    return k;
                }
                k = match_forward(toks, k) + 1;
                continue;
            } else if (t.text == ";" && depth == 0) || (t.text == "}" && depth <= 0) {
                return k;
            }
        }
        k += 1;
    }
    limit
}

fn segments(toks: &[Tok], a: usize, b: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut s = a;
    for (k, t) in toks.iter().enumerate().take(b).skip(a) {
        if t.kind == TK::Punct && (t.text == ";" || t.text == "{" || t.text == "}") {
            if k > s {
                out.push((s, k));
            }
            s = k + 1;
        }
    }
    if b > s {
        out.push((s, b));
    }
    out
}

fn guarded(toks: &[Tok], segs: &[(usize, usize)], pos: usize, name: &str, kind: &str) -> bool {
    for &(s, e) in segs {
        if s >= pos {
            break;
        }
        let words: Vec<&str> = toks[s..e].iter().filter(|t| t.kind == TK::Ident).map(|t| t.text.as_str()).collect();
        if !words.contains(&name) {
            continue;
        }
        let has_cmp = toks[s..e].iter().any(|t| t.kind == TK::Punct && ["<", "<=", ">", ">=", "==", "!="].contains(&t.text.as_str()));
        if (words.contains(&"len") && has_cmp) || words.contains(&"is_empty") || words.contains(&"min") || words.contains(&"clamp") {
            return true;
        }
        if kind == "index" && words.contains(&"get") {
            return true;
        }
    }
    false
}

pub struct RsResult {
    pub findings: Vec<Finding>,
    pub infos: Vec<FunctionInfo>,
    pub parsed: bool,
    pub functions: usize,
    pub comments: Vec<Comment>,
}

/// Run the v2 Rust bug hunt on one file.
pub fn analyze_rust(code: &str, file: &str) -> RsResult {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let (toks, comments) = lex(code);
    let mut findings = bracket_findings(&toks, file);
    if !findings.is_empty() {
        return RsResult { findings, infos: Vec::new(), parsed: false, functions: 0, comments };
    }
    let fns = functions(&toks);
    let mut type_names: HashSet<String> = HashSet::new();
    for k in 0..toks.len() {
        let t = &toks[k];
        if t.kind == TK::Ident && ["struct", "enum", "trait", "union"].contains(&t.text.as_str()) && k + 1 < toks.len() && toks[k + 1].kind == TK::Ident {
            type_names.insert(toks[k + 1].text.clone());
        }
    }
    let fn_simple: HashSet<String> = fns.iter().map(|f| f.name.rsplit("::").next().unwrap_or("").to_string()).collect();
    let safety_lines: Vec<(i64, i64)> = comments
        .iter()
        .filter(|(_, _, txt)| {
            let u = txt.to_uppercase();
            u.contains("SAFETY:") || u.contains("# SAFETY")
        })
        .map(|(s, e, _)| (*s, *e))
        .collect();
    let has_safety = |line: i64, before: i64| safety_lines.iter().any(|&(s, e)| line - before <= e && s <= line + 1);
    let mut owner_of: HashMap<usize, String> = HashMap::new();
    for f in &fns {
        for k in f.body_start..=f.body_end {
            owner_of.insert(k, f.name.clone());
        }
    }
    for k in 0..toks.len() {
        let t = &toks[k];
        if !is_i(Some(t), "unsafe") {
            continue;
        }
        let nxt = toks.get(k + 1);
        let owner = owner_of.get(&k).cloned().unwrap_or_else(|| "<file>".to_string());
        if is_p(nxt, "{") {
            if !has_safety(t.line, 3) {
                findings.push(Finding::new(
                    "RS-UNSAFE-NO-SAFETY",
                    file,
                    t.line,
                    &owner,
                    "unsafe block without a '// SAFETY:' comment explaining why it is sound".to_string(),
                ));
            }
        } else if (is_i(nxt, "fn") || is_i(nxt, "impl") || is_i(nxt, "trait")) && !has_safety(t.line, 6) {
            findings.push(Finding::new(
                "RS-UNSAFE-NO-SAFETY",
                file,
                t.line,
                &owner,
                format!("unsafe {} without a '# Safety' / 'SAFETY:' comment stating its contract", nxt.map(|x| x.text.as_str()).unwrap_or("")),
            ));
        }
    }
    let mut infos = Vec::new();
    for f in &fns {
        let (fnd, exposed, sinks, unsafe_n) = analyze_fn(&toks, f, file);
        findings.extend(fnd);
        let (a, b) = (f.body_start + 1, f.body_end);
        let mut cx = 1i64;
        let mut calls: BTreeSet<String> = BTreeSet::new();
        let mut types: BTreeSet<String> = BTreeSet::new();
        for k in a..b {
            let t = &toks[k];
            if t.kind == TK::Ident {
                if ["if", "while", "for", "loop"].contains(&t.text.as_str()) {
                    cx += 1;
                }
                if k + 1 < b && is_p(toks.get(k + 1), "(") && fn_simple.contains(&t.text) && !is_i(toks.get(k - 1), "fn") {
                    calls.insert(t.text.clone());
                }
                if type_names.contains(&t.text) {
                    types.insert(t.text.clone());
                }
            } else if t.kind == TK::Punct && ["=>", "&&", "||", "?"].contains(&t.text.as_str()) {
                cx += 1;
            }
        }
        infos.push(FunctionInfo {
            file: file.to_string(),
            name: f.name.clone(),
            line: f.line,
            end_line: f.end_line,
            complexity: cx,
            exposed,
            sink_calls: sinks,
            unsafe_blocks: unsafe_n,
            calls: calls.into_iter().collect(),
            types: types.into_iter().collect(),
        });
    }
    let nf = fns.len();
    RsResult { findings, infos, parsed: true, functions: nf, comments }
}

struct Ctx<'t> {
    toks: &'t [Tok],
    file: String,
    func: String,
    out: Vec<Finding>,
    seen: HashSet<(String, i64, String)>,
    macros: Vec<(usize, usize)>,
    segs: Vec<(usize, usize)>,
    has_shell_flag: bool,
    has_canon: bool,
}

impl Ctx<'_> {
    #[allow(clippy::too_many_arguments)] // mirrors add() of rust_cfg.py one-to-one
    fn add(&mut self, rule: &str, line: i64, msg: String, info: Option<&Info>, status: &str, evidence: &str, sink_note: Option<&str>) {
        let key = (rule.to_string(), line, msg.clone());
        if self.seen.contains(&key) {
            return;
        }
        self.seen.insert(key);
        let mut trace = Vec::new();
        if let Some(info) = info {
            trace.push(Step { line: info.0, note: format!("untrusted input: {}", info.1) });
            for (ln, var) in &info.2 {
                trace.push(Step { line: *ln, note: format!("tainted value assigned to '{}'", var) });
            }
            trace.push(Step { line, note: sink_note.unwrap_or("reaches sink").to_string() });
        }
        let f = Finding::new(rule, &self.file, line, &self.func, msg).ev(status, evidence).tr(trace);
        self.out.push(f);
    }

    fn proven(&mut self, rule: &str, line: i64, msg: String, info: &Info, sink_note: &str) {
        self.add(rule, line, msg, Some(info), "proven", "taint-path", Some(sink_note));
    }

    fn check_range(&mut self, a: usize, b: usize, st: &Taint) {
        for k in a..b {
            self.check_at(k, a, b, st);
        }
    }

    fn check_at(&mut self, k: usize, a: usize, b: usize, st: &Taint) {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let toks = self.toks;
        let t = &toks[k];
        // unwrap / expect
        if is_p(Some(t), ".") && k + 2 < b && is_ident(toks.get(k + 1)) && (toks[k + 1].text == "unwrap" || toks[k + 1].text == "expect") && is_p(toks.get(k + 2), "(") {
            let base = chain_start(toks, k, a);
            if let Some(info) = expr_taint(toks, base, k, st, &self.macros) {
                let m = toks[k + 1].text.clone();
                self.proven(
                    "RS-TAINT-PANIC",
                    toks[k + 1].line,
                    format!(".{}() on untrusted input from {} (line {}) panics if it is missing or malformed", m, info.1, info.0),
                    &info,
                    &format!(".{}() can panic", m),
                );
            }
        }
        // indexing
        if is_p(Some(t), "[")
            && k > a
            && ((toks[k - 1].kind == TK::Ident && !["in", "return", "mut", "let"].contains(&toks[k - 1].text.as_str())) || is_p(toks.get(k - 1), ")") || is_p(toks.get(k - 1), "]"))
        {
            let close = match_forward(toks, k);
            let base = chain_start(toks, k, a);
            let idx_info = expr_taint(toks, k + 1, close, st, &self.macros);
            let base_info = expr_taint(toks, base, k, st, &self.macros);
            let idx_names: Vec<String> = toks[k + 1..close.max(k + 1)]
                .iter()
                .filter(|s| s.kind == TK::Ident && st.vars.contains_key(&s.text))
                .map(|s| s.text.clone())
                .collect();
            let base_name = toks[base].text.clone();
            if let Some(info) = idx_info {
                if !idx_names.iter().any(|nm| guarded(toks, &self.segs, k, nm, "index")) && !guarded(toks, &self.segs, k, &base_name, "index") {
                    self.proven(
                        "RS-TAINT-INDEX",
                        t.line,
                        format!("Index '{}' comes from untrusted input ({}, line {}) and is not bounds-checked", render(&toks[k + 1..close.max(k + 1)]), info.1, info.0),
                        &info,
                        "unchecked index",
                    );
                }
            } else if let Some(info) = base_info {
                if !info.1.starts_with("data read by")
                    && toks[k + 1..close.max(k + 1)].iter().all(|s| s.kind == TK::Num || is_p(Some(s), "..") || is_p(Some(s), "..="))
                    && close > k + 1
                    && !guarded(toks, &self.segs, k, &base_name, "base")
                {
                    self.proven(
                        "RS-TAINT-INDEX",
                        t.line,
                        format!(
                            "'{}' indexes untrusted data ({}, line {}) without checking its length (panics if too short)",
                            render(&toks[base..(close + 1).min(toks.len())]),
                            info.1,
                            info.0
                        ),
                        &info,
                        "unchecked index",
                    );
                }
            }
        }
        // Command::new / fs sinks
        if t.kind == TK::Ident && k + 3 < b && is_p(toks.get(k + 1), "::") && toks[k + 2].kind == TK::Ident && is_p(toks.get(k + 3), "(") {
            let (p0, p1) = (t.text.clone(), toks[k + 2].text.clone());
            let (s0, s1) = first_arg(toks, k + 3);
            if let Some(info) = expr_taint(toks, s0, s1, st, &self.macros) {
                if p0 == "Command" && p1 == "new" {
                    self.proven(
                        "RS-TAINT-CMDI",
                        t.line,
                        format!("Command::new() runs a program chosen by untrusted input ({}, line {})", info.1, info.0),
                        &info,
                        "reaches Command::new()",
                    );
                } else if is_path_sink(&p0, &p1) && !self.has_canon {
                    self.proven(
                        "RS-TAINT-PATH",
                        t.line,
                        format!(
                            "{}::{}() opens a path built from untrusted input ({}, line {}) without canonicalize + starts_with containment",
                            p0, p1, info.1, info.0
                        ),
                        &info,
                        &format!("reaches {}::{}()", p0, p1),
                    );
                }
            }
        }
        if is_p(Some(t), ".") && k + 2 < b && is_ident(toks.get(k + 1)) && is_p(toks.get(k + 2), "(") {
            let m = toks[k + 1].text.clone();
            if (m == "arg" || m == "args") && self.has_shell_flag {
                let (s0, s1) = first_arg(toks, k + 2);
                if let Some(info) = expr_taint(toks, s0, s1, st, &self.macros) {
                    self.proven(
                        "RS-TAINT-CMDI",
                        toks[k + 1].line,
                        format!("Shell command line built from untrusted input ({}, line {}) is passed to .{}()", info.1, info.0, m),
                        &info,
                        &format!("reaches .{}() of a shell", m),
                    );
                }
            }
            if SQL_METHODS.contains(&m.as_str()) {
                let (s0, s1) = first_arg(toks, k + 2);
                if let Some(info) = expr_taint(toks, s0, s1, st, &self.macros) {
                    self.proven(
                        "RS-TAINT-SQLI",
                        toks[k + 1].line,
                        format!("SQL query built from untrusted input ({}, line {}) is passed to .{}()", info.1, info.0, m),
                        &info,
                        &format!("reaches .{}()", m),
                    );
                }
            }
        }
        // arithmetic / casts on untrusted integers
        if t.kind == TK::Ident
            && st.vars.contains_key(&t.text)
            && st.numeric.get(&t.text).copied().unwrap_or(false)
            && !(k > a && (is_p(toks.get(k - 1), ".") || is_p(toks.get(k - 1), "::")))
        {
            let seg = self.segs.iter().copied().find(|&(s, e)| s <= k && k < e).unwrap_or((a, b));
            if toks[seg.0..seg.1].iter().any(|x| x.kind == TK::Ident && CHECKED_PREFIXES.iter().any(|p| x.text.starts_with(p))) {
                return;
            }
            let nxt = if k + 1 < b { toks.get(k + 1) } else { None };
            let prv = if k > a { toks.get(k - 1) } else { None };
            let info = st.vars[&t.text].clone();
            let arith_n = nxt.map(|n| n.kind == TK::Punct && ["+", "-", "*", "<<", "+=", "-=", "*="].contains(&n.text.as_str())).unwrap_or(false);
            let arith_p = prv.map(|p| p.kind == TK::Punct && ["+", "-", "*", "<<"].contains(&p.text.as_str())).unwrap_or(false);
            if arith_n && k + 2 < b && matches!(toks[k + 2].kind, TK::Ident | TK::Num | TK::Punct) && !is_p(toks.get(k + 2), ">") {
                let op = nxt.map(|n| n.text.clone()).unwrap_or_default();
                self.add(
                    "RS-INT-OVERFLOW",
                    t.line,
                    format!("Arithmetic '{} {}' on untrusted integer ({}, line {}) can overflow; use checked_/saturating_ arithmetic", t.text, op, info.1, info.0),
                    Some(&info),
                    "warning",
                    "dataflow",
                    Some("unchecked arithmetic"),
                );
            } else if arith_p && k >= a + 2 && matches!(toks[k - 2].kind, TK::Ident | TK::Num) {
                let op = prv.map(|p| p.text.clone()).unwrap_or_default();
                self.add(
                    "RS-INT-OVERFLOW",
                    t.line,
                    format!("Arithmetic '{} {}' on untrusted integer ({}, line {}) can overflow; use checked_/saturating_ arithmetic", op, t.text, info.1, info.0),
                    Some(&info),
                    "warning",
                    "dataflow",
                    Some("unchecked arithmetic"),
                );
            } else if is_i(nxt, "as") && k + 2 < b && NARROW_TYPES.contains(&toks[k + 2].text.as_str()) {
                self.add(
                    "RS-INT-OVERFLOW",
                    t.line,
                    format!("Cast '{} as {}' silently truncates an untrusted integer ({}, line {}); use try_from", t.text, toks[k + 2].text, info.1, info.0),
                    Some(&info),
                    "warning",
                    "dataflow",
                    Some("truncating cast"),
                );
            }
        }
    }
}

fn first_arg(toks: &[Tok], open_idx: usize) -> (usize, usize) {
    let close = match_forward(toks, open_idx);
    let mut depth = 0i64;
    for (q, s) in toks.iter().enumerate().take(close).skip(open_idx + 1) {
        if pin(s, "([{") {
            depth += 1;
        } else if pin(s, ")]}") {
            depth -= 1;
        } else if is_p(Some(s), ",") && depth == 0 {
            return (open_idx + 1, q);
        }
    }
    (open_idx + 1, close)
}

fn count_sinks(toks: &[Tok], a: usize, b: usize) -> i64 {
    let mut n = 0;
    for k in a..b {
        let t = &toks[k];
        if t.kind == TK::Ident && k + 3 < b && is_p(toks.get(k + 1), "::") && toks[k + 2].kind == TK::Ident && is_p(toks.get(k + 3), "(")
            && (is_path_sink(&t.text, &toks[k + 2].text) || (t.text == "Command" && toks[k + 2].text == "new"))
        {
            n += 1;
        }
        if is_p(Some(t), ".") && k + 2 < b && is_ident(toks.get(k + 1)) && SQL_METHODS.contains(&toks[k + 1].text.as_str()) && is_p(toks.get(k + 2), "(") {
            n += 1;
        }
    }
    n
}

fn idents_text(toks: &[Tok], a: usize, b: usize) -> Vec<&str> {
    toks[a.min(b)..b].iter().filter(|s| s.kind == TK::Ident).map(|s| s.text.as_str()).collect()
}

fn bind(st: &mut Taint, names: &[String], info: &Option<Info>, line: i64, numeric: bool) {
    for nm in names {
        match info {
            Some(i) => {
                st.vars.insert(nm.clone(), extend(i, line, nm));
                st.numeric.insert(nm.clone(), numeric);
            }
            None => {
                st.vars.remove(nm);
                st.numeric.remove(nm);
            }
        }
    }
}

fn analyze_fn(toks: &[Tok], f: &RustFn, file: &str) -> (Vec<Finding>, bool, i64, i64) {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let (a, b) = (f.body_start + 1, f.body_end);
    let mut st = Taint::default();
    let mut exposed = false;
    let simple = f.name.rsplit("::").next().unwrap_or("").to_string();
    if f.public && TAINT_PARAM_PREFIXES.iter().any(|p| simple.starts_with(p)) {
        for (pname, ptype) in &f.params {
            let words: HashSet<&str> = ptype.iter().filter(|t| t.kind == TK::Ident).map(|t| t.text.as_str()).collect();
            if words.iter().any(|w| TAINT_PARAM_TYPES.contains(w)) && pname != "self" {
                st.vars.insert(pname.clone(), (f.line, format!("parameter '{}' of pub fn {}", pname, simple), Vec::new()));
                st.numeric.insert(pname.clone(), words.iter().any(|w| INT_TYPES.contains(w)) && !words.contains("u8"));
                exposed = true;
            }
        }
    }
    let mut raw_ptrs: HashSet<String> = HashSet::new();
    for (pname, ptype) in &f.params {
        if ptype.iter().any(|t| is_p(Some(t), "*")) {
            raw_ptrs.insert(pname.clone());
        }
    }
    let body_words = idents_text(toks, a, b);
    let mut cx = Ctx {
        toks,
        file: file.to_string(),
        func: f.name.clone(),
        out: Vec::new(),
        seen: HashSet::new(),
        macros: macro_ranges(toks, a, b),
        segs: segments(toks, a, b),
        has_shell_flag: toks[a.min(b)..b].iter().any(|t| t.kind == TK::Str && (t.text == "-c" || t.text == "/C" || t.text == "/c")),
        has_canon: body_words.contains(&"canonicalize") && body_words.contains(&"starts_with"),
    };
    let mut unsafe_n = 0i64;
    let mut k = a;
    while k < b {
        let t = &toks[k];
        let prev = if k > a { toks.get(k - 1) } else { None };
        if source_at(toks, k, b).is_some() {
            exposed = true;
        }
        if is_i(Some(t), "unsafe") && is_p(if k + 1 < b { toks.get(k + 1) } else { None }, "{") {
            unsafe_n += 1;
        }
        // ---- bindings
        if is_i(Some(t), "let") && !is_i(prev, "if") && !is_i(prev, "while") {
            let end = find_stmt_end(toks, k, b, false);
            let mut eq: Option<usize> = None;
            let mut depth = 0i64;
            for (q, s) in toks.iter().enumerate().take(end).skip(k + 1) {
                if pin(s, "([{") {
                    depth += 1;
                } else if pin(s, ")]}") {
                    depth -= 1;
                } else if is_p(Some(s), "=") && depth == 0 {
                    eq = Some(q);
                    break;
                }
            }
            if let Some(eq) = eq {
                let mut pat_end = eq;
                for q in k + 1..eq {
                    if is_p(toks.get(q), ":") && depth == 0 {
                        pat_end = q;
                        break;
                    }
                }
                let info = expr_taint(toks, eq + 1, end, &st, &cx.macros);
                let words = idents_text(toks, eq + 1, end);
                let numeric = words.contains(&"parse");
                let ptr_cast = (eq + 1..end).any(|q| is_i(toks.get(q), "as") && q + 1 < end && is_p(toks.get(q + 1), "*"));
                if ptr_cast || words.contains(&"as_ptr") || words.contains(&"as_mut_ptr") || (words.contains(&"ptr") && (words.contains(&"null") || words.contains(&"null_mut"))) {
                    for nm in pattern_names(&toks[k + 1..pat_end]) {
                        raw_ptrs.insert(nm);
                    }
                }
                cx.check_range(eq + 1, end, &st);
                bind(&mut st, &pattern_names(&toks[k + 1..pat_end]), &info, t.line, numeric);
                k = end;
                continue;
            }
        }
        if is_i(Some(t), "let") && (is_i(prev, "if") || is_i(prev, "while")) {
            let brace = find_stmt_end(toks, k, b, true);
            let eq = (k + 1..brace).find(|&q| is_p(toks.get(q), "="));
            if let Some(eq) = eq {
                let info = expr_taint(toks, eq + 1, brace, &st, &cx.macros);
                cx.check_range(eq + 1, brace, &st);
                let numeric = idents_text(toks, eq + 1, brace).contains(&"parse");
                bind(&mut st, &pattern_names(&toks[k + 1..eq]), &info, t.line, numeric);
                k = brace;
                continue;
            }
        }
        if is_i(Some(t), "for") && !is_p(prev, "<") {
            let brace = find_stmt_end(toks, k, b, true);
            let kin = (k + 1..brace).find(|&q| is_i(toks.get(q), "in"));
            if let Some(kin) = kin {
                let info = expr_taint(toks, kin + 1, brace, &st, &cx.macros);
                cx.check_range(kin + 1, brace, &st);
                bind(&mut st, &pattern_names(&toks[k + 1..kin]), &info, t.line, false);
                k = brace;
                continue;
            }
        }
        if t.kind == TK::Ident
            && k + 1 < b
            && toks[k + 1].kind == TK::Punct
            && ["=", "+=", "-=", "*="].contains(&toks[k + 1].text.as_str())
            && prev.map(|p| p.kind == TK::Punct && [";", "{", "}"].contains(&p.text.as_str())).unwrap_or(true)
        {
            let end = find_stmt_end(toks, k, b, false);
            let info = expr_taint(toks, k + 2, end, &st, &cx.macros);
            cx.check_range(k, end, &st);
            let op = toks[k + 1].text.as_str();
            if op == "=" {
                let numeric = idents_text(toks, k + 2, end).contains(&"parse");
                bind(&mut st, std::slice::from_ref(&t.text), &info, t.line, numeric);
            } else if info.is_some() && !st.vars.contains_key(&t.text) {
                let numeric = st.numeric.get(&t.text).copied().unwrap_or(false);
                bind(&mut st, std::slice::from_ref(&t.text), &info, t.line, numeric);
            }
            k = end;
            continue;
        }
        cx.check_at(k, a, b, &st);
        // buffer-filling reads: x.read_line(&mut buf)
        if is_p(Some(t), ".") && k + 2 < b && is_ident(toks.get(k + 1)) && READ_METHODS.contains(&toks[k + 1].text.as_str()) && is_p(toks.get(k + 2), "(") {
            let close = match_forward(toks, k + 2);
            let inner = &toks[(k + 3).min(close.max(k + 3))..close.max(k + 3)];
            if inner.len() >= 3 && is_p(inner.first(), "&") && is_i(inner.get(1), "mut") && inner[2].kind == TK::Ident {
                let buf = inner[2].text.clone();
                st.vars.insert(buf.clone(), (toks[k + 1].line, format!("data read by .{}()", toks[k + 1].text), Vec::new()));
                st.numeric.insert(buf, false);
                exposed = true;
            }
        }
        k += 1;
    }
    let sinks_total = count_sinks(toks, a, b);
    for k in a..b {
        let t = &toks[k];
        if is_p(Some(t), "*") && k + 1 < b && toks[k + 1].kind == TK::Ident && raw_ptrs.contains(&toks[k + 1].text) {
            let prev = if k > a { toks.get(k - 1) } else { None };
            let unary = match prev {
                None => true,
                Some(p) => {
                    (p.kind == TK::Punct && UNARY_BEFORE.contains(&p.text.as_str()))
                        || (p.kind == TK::Ident && ["return", "let", "in", "match", "if", "unsafe"].contains(&p.text.as_str()))
                }
            };
            let nm = toks[k + 1].text.clone();
            let checked = b >= 2 && (a..b - 2).any(|q| toks[q].text == nm && is_p(toks.get(q + 1), ".") && is_i(toks.get(q + 2), "is_null"));
            if unary && !checked {
                cx.add(
                    "RS-RAW-PTR-DEREF",
                    t.line,
                    format!("Raw pointer '{}' is dereferenced without a null check", nm),
                    None,
                    "warning",
                    "pattern",
                    None,
                );
            }
        }
    }
    (cx.out, exposed, sinks_total, unsafe_n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(code: &str) -> Vec<(i64, String)> {
        let mut v: Vec<(i64, String)> = analyze_rust(code, "t.rs").findings.iter().map(|f| (f.line, f.rule_id.clone())).collect();
        v.sort();
        v
    }

    #[test]
    fn raw_strings_never_unbalance() {
        let code = "fn a() -> &'static str { let s = r#\"{ \"x\" }\"#; let t = \"stutter\"; let c = '{'; s }\nfn b(x: u8) -> u8 { x }\n";
        let r = analyze_rust(code, "t.rs");
        assert!(r.parsed);
        assert!(r.findings.iter().all(|f| f.rule_id != "SYNTAX-UNBALANCED"));
        assert_eq!(r.infos.len(), 2);
    }

    #[test]
    fn env_args_unwrap_and_index() {
        let code = "fn main() {\n    let args: Vec<String> = std::env::args().collect();\n    let n: usize = args[1].parse().unwrap();\n    let v = vec![1, 2, 3];\n    println!(\"{}\", v[n]);\n}\n";
        let r = rules(code);
        assert!(r.contains(&(3, "RS-TAINT-PANIC".to_string())), "{:?}", r);
        assert!(r.contains(&(3, "RS-TAINT-INDEX".to_string())), "{:?}", r);
        assert!(r.contains(&(5, "RS-TAINT-INDEX".to_string())), "{:?}", r);
    }

    #[test]
    fn guards_suppress_index() {
        let code = "fn main() {\n    let args: Vec<String> = std::env::args().collect();\n    if args.len() < 2 { return; }\n    println!(\"{}\", args[1]);\n}\n";
        assert!(rules(code).iter().all(|(_, r)| r != "RS-TAINT-INDEX"));
    }

    #[test]
    fn command_and_unsafe() {
        let code = "use std::process::Command;\nfn run() {\n    let prog = std::env::var(\"P\").unwrap_or_default();\n    Command::new(prog).status().ok();\n    unsafe { foo(); }\n}\nfn safe_one() {\n    // SAFETY: foo has no preconditions\n    unsafe { foo(); }\n}\n";
        let r = rules(code);
        assert!(r.contains(&(4, "RS-TAINT-CMDI".to_string())), "{:?}", r);
        assert!(r.contains(&(5, "RS-UNSAFE-NO-SAFETY".to_string())));
        assert!(!r.contains(&(9, "RS-UNSAFE-NO-SAFETY".to_string())));
    }

    #[test]
    fn test_fns_and_impl_names() {
        let toks = lex("impl Foo { pub fn parse(&self, s: &str) -> u8 { 0 } }\nimpl Display for Foo { fn fmt(&self) {} }\n#[test]\nfn t() {}\n").0;
        let fns = functions(&toks);
        let names: Vec<&str> = fns.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["Foo::parse", "Foo::fmt", "t"]);
        assert_eq!(fns[2].attrs, vec!["test".to_string()]);
        assert!(fns[0].public);
        assert_eq!(fns[0].params.len(), 1);
    }

    #[test]
    fn format_args_inline() {
        assert_eq!(format_idents("{x} {{y}} {val:?} {0}"), vec!["x".to_string(), "val".to_string()]);
    }

    #[test]
    fn unbalanced_reported() {
        let r = analyze_rust("fn a() { (\n}\n", "t.rs");
        assert!(!r.parsed);
        assert_eq!(r.findings[0].rule_id, "SYNTAX-UNBALANCED");
    }
}
