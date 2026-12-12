//! Code Cleaner v2.0 (Rust) - Python 3 tokenizer and parser producing the subset of the 'ast' module tree the v2 bug hunter needs
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! ml.innovations.research.lab@gmail.com | Pheba, Mississippi
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! The node kinds, field order and line numbers follow CPython's ast module (lineno = first token of
//! the node; a parenthesised expression takes its inner expression's line; end_lineno = last token of
//! the statement), so code_cleaner/dataflow/python_cfg.py and src/pyflow.rs walk identical trees.
//! f-strings (including 3.12 nested quotes) are split into their replacement-field expressions.
//! Match-statement patterns are kept only as "wildcard or not" (their sub-expressions are not walked).

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ctx {
    Load,
    Store,
    Del,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    None,
    True,
    False,
    Ellipsis,
    Num(String),
    Str(bool), // non-empty?
    Bytes(bool),
}

#[derive(Clone, Debug)]
pub struct Keyword {
    pub arg: Option<String>,
    pub value: Expr,
}

#[derive(Clone, Debug)]
pub struct Arg {
    pub name: String,
    pub annotation: Option<Expr>,
}

#[derive(Clone, Debug, Default)]
pub struct Arguments {
    pub posonly: Vec<Arg>,
    pub args: Vec<Arg>,
    pub vararg: Option<Arg>,
    pub kwonly: Vec<Arg>,
    pub kw_defaults: Vec<Option<Expr>>,
    pub kwarg: Option<Arg>,
    pub defaults: Vec<Expr>,
}

#[derive(Clone, Debug)]
pub struct Comp {
    pub target: Expr,
    pub iter: Expr,
    pub ifs: Vec<Expr>,
}

#[derive(Clone, Debug)]
pub struct Expr {
    pub line: u32,
    pub kind: EK,
}

#[derive(Clone, Debug)]
pub enum EK {
    Name(String, Ctx),
    Attribute(Box<Expr>, String, Ctx),
    Subscript(Box<Expr>, Box<Expr>, Ctx),
    Starred(Box<Expr>, Ctx),
    Call(Box<Expr>, Vec<Expr>, Vec<Keyword>),
    Constant(Const),
    JoinedStr(Vec<Expr>),
    FormattedValue(Box<Expr>, Option<Box<Expr>>),
    BinOp(Box<Expr>, String, Box<Expr>),
    UnaryOp(String, Box<Expr>),
    BoolOp(bool, Vec<Expr>), // true = and
    Compare(Box<Expr>, Vec<String>, Vec<Expr>),
    IfExp(Box<Expr>, Box<Expr>, Box<Expr>), // test, body, orelse
    Lambda(Box<Arguments>, Box<Expr>),
    NamedExpr(Box<Expr>, Box<Expr>),
    Tuple(Vec<Expr>, Ctx),
    List(Vec<Expr>, Ctx),
    Set(Vec<Expr>),
    Dict(Vec<Option<Expr>>, Vec<Expr>),
    ListComp(Box<Expr>, Vec<Comp>),
    SetComp(Box<Expr>, Vec<Comp>),
    GeneratorExp(Box<Expr>, Vec<Comp>),
    DictComp(Box<Expr>, Box<Expr>, Vec<Comp>),
    Slice(Option<Box<Expr>>, Option<Box<Expr>>, Option<Box<Expr>>),
    Await(Box<Expr>),
    Yield(Option<Box<Expr>>),
    YieldFrom(Box<Expr>),
}

#[derive(Clone, Debug)]
pub struct Alias {
    pub name: String,
    pub asname: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Handler {
    pub line: u32,
    pub end_line: u32,
    pub typ: Option<Expr>,
    pub name: Option<String>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug)]
pub struct Case {
    pub wildcard: bool,
    pub guard: Option<Expr>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug)]
pub struct WithItem {
    pub context: Expr,
    pub vars: Option<Expr>,
}

#[derive(Clone, Debug)]
pub struct Stmt {
    pub line: u32,
    pub end_line: u32,
    pub kind: SK,
}

#[derive(Clone, Debug)]
pub enum SK {
    FunctionDef { name: String, args: Box<Arguments>, body: Vec<Stmt>, decorators: Vec<Expr>, returns: Option<Expr> },
    ClassDef { name: String, bases: Vec<Expr>, keywords: Vec<Keyword>, body: Vec<Stmt>, decorators: Vec<Expr> },
    Return(Option<Expr>),
    Delete(Vec<Expr>),
    Assign(Vec<Expr>, Expr),
    AugAssign(Expr, String, Expr),
    AnnAssign(Expr, Expr, Option<Expr>),
    For { target: Expr, iter: Expr, body: Vec<Stmt>, orelse: Vec<Stmt> },
    While { test: Expr, body: Vec<Stmt>, orelse: Vec<Stmt> },
    If { test: Expr, body: Vec<Stmt>, orelse: Vec<Stmt> },
    With { items: Vec<WithItem>, body: Vec<Stmt> },
    Match { subject: Expr, cases: Vec<Case> },
    Raise(Option<Expr>, Option<Expr>),
    Try { body: Vec<Stmt>, handlers: Vec<Handler>, orelse: Vec<Stmt>, finalbody: Vec<Stmt> },
    Assert(Expr, Option<Expr>),
    Import(Vec<Alias>),
    ImportFrom(Vec<Alias>),
    Global,
    Expr(Expr),
    Pass,
    Break,
    Continue,
    TypeAlias,
}

// ============================================================================ tokenizer
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TK {
    Name,
    Number,
    Str,
    Op,
    Newline,
    Indent,
    Dedent,
    End,
}

#[derive(Clone, Debug)]
pub struct FField {
    pub src: String,
    pub line: u32,
    pub spec: Vec<FField>,
}

#[derive(Clone, Debug)]
pub struct PTok {
    pub kind: TK,
    pub text: String,
    pub line: u32,
    pub end_line: u32,
    pub fstring: bool,
    pub bytes: bool,
    pub nonempty: bool,
    pub fields: Vec<FField>,
}

const OPS3: [&str; 6] = ["**=", "//=", ">>=", "<<=", "...", "!="];
const OPS2: [&str; 21] = [
    "->", ":=", "==", "!=", "<=", ">=", "**", "//", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    "@=", "<>", "=>",
];

fn is_id_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || (c as u32) > 127
}
fn is_id_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || (c as u32) > 127
}

struct Lexer<'a> {
    c: &'a [char],
    i: usize,
    line: u32,
}

impl Lexer<'_> {
    fn starts(&self, at: usize, s: &str) -> bool {
        s.chars().enumerate().all(|(o, ch)| self.c.get(at + o) == Some(&ch))
    }

    /// Scan a string literal whose opening quote is at self.i; prefix flags given. Returns
    /// (nonempty, f-string fields). self.i ends after the closing quote; self.line advanced.
    fn string(&mut self, raw: bool, fstr: bool) -> Result<(bool, Vec<FField>), String> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let q = self.c[self.i];
        let triple = self.starts(self.i, &format!("{}{}{}", q, q, q));
        let qlen = if triple { 3 } else { 1 };
        let start_line = self.line;
        self.i += qlen;
        let body_start = self.i;
        let mut fields = Vec::new();
        loop {
            if self.i >= self.c.len() {
                return Err(format!("line {}: unterminated string literal", start_line));
            }
            let ch = self.c[self.i];
            if ch == q && (!triple || self.starts(self.i, &format!("{}{}{}", q, q, q))) {
                let nonempty = self.i > body_start;
                self.i += qlen;
                return Ok((nonempty, fields));
            }
            if ch == '\n' {
                if !triple && !fstr {
                    return Err(format!("line {}: unterminated string literal", start_line));
                }
                self.line += 1;
                self.i += 1;
                continue;
            }
            if ch == '\\' {
                let next = self.c.get(self.i + 1).copied();
                if fstr && (next == Some('{') || next == Some('}')) {
                    // a backslash never escapes an f-string brace: f'\{{' is a backslash + '{'
                    self.i += 1;
                    continue;
                }
                if fstr && !raw && next == Some('N') && self.c.get(self.i + 2) == Some(&'{') {
                    // \N{UNICODE NAME} escape - the braces are not a replacement field
                    let mut j = self.i + 3;
                    while j < self.c.len() && self.c[j] != '}' && self.c[j] != q && self.c[j] != '\n' {
                        j += 1;
                    }
                    self.i = if j < self.c.len() && self.c[j] == '}' { j + 1 } else { j };
                    continue;
                }
                if next == Some('\n') {
                    self.line += 1;
                }
                self.i += 2;
                continue;
            }
            if fstr && ch == '{' {
                if self.i + 1 < self.c.len() && self.c[self.i + 1] == '{' {
                    self.i += 2;
                    continue;
                }
                self.i += 1;
                fields.push(self.field(raw)?);
                continue;
            }
            if fstr && ch == '}' {
                self.i += if self.i + 1 < self.c.len() && self.c[self.i + 1] == '}' { 2 } else { 1 };
                continue;
            }
            self.i += 1;
        }
    }

    /// One replacement field; self.i is just after '{'. Ends after the matching '}'.
    #[allow(clippy::only_used_in_recursion)]
    fn field(&mut self, raw: bool) -> Result<FField, String> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let line = self.line;
        let start = self.i;
        let mut depth = 0i32;
        let mut expr_end: Option<usize> = None;
        let mut spec = Vec::new();
        loop {
            if self.i >= self.c.len() {
                return Err(format!("line {}: unterminated f-string field", line));
            }
            let ch = self.c[self.i];
            if expr_end.is_none() {
                match ch {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' => depth -= 1,
                    '}' if depth > 0 => depth -= 1,
                    '}' => {
                        let src: String = self.c[start..self.i].iter().collect();
                        self.i += 1;
                        return Ok(FField { src, line, spec });
                    }
                    '\n' => self.line += 1,
                    '\'' | '"' => {
                        // nested string literal (3.12 allows the same quote); detect its prefix
                        let mut k = self.i;
                        let mut pre = String::new();
                        while k > start && self.c[k - 1].is_ascii_alphabetic() && pre.len() < 2 {
                            k -= 1;
                            pre.insert(0, self.c[k].to_ascii_lowercase());
                        }
                        let is_prefix = k == start || !is_id_char(self.c[k - 1]);
                        let (r, f) = if is_prefix { (pre.contains('r'), pre.contains('f')) } else { (false, false) };
                        self.string(r, f)?;
                        continue;
                    }
                    '#' => return Err(format!("line {}: '#' in f-string expression", line)),
                    '!' if depth == 0 && !(self.i + 1 < self.c.len() && self.c[self.i + 1] == '=') => {
                        expr_end = Some(self.i);
                    }
                    ':' if depth == 0 => {
                        expr_end = Some(self.i);
                        self.i += 1;
                        // format spec up to the matching '}', with nested fields
                        loop {
                            if self.i >= self.c.len() {
                                return Err(format!("line {}: unterminated f-string spec", line));
                            }
                            let sc = self.c[self.i];
                            if sc == '{' {
                                self.i += 1;
                                spec.push(self.field(raw)?);
                                continue;
                            }
                            if sc == '}' {
                                let src: String = self.c[start..expr_end.unwrap_or(start)].iter().collect();
                                self.i += 1;
                                return Ok(FField { src, line, spec });
                            }
                            if sc == '\n' {
                                self.line += 1;
                            }
                            self.i += 1;
                        }
                    }
                    '=' if depth == 0 => {
                        let prev = if self.i > start { self.c[self.i - 1] } else { ' ' };
                        let next = if self.i + 1 < self.c.len() { self.c[self.i + 1] } else { ' ' };
                        if !"=!<>".contains(prev) && next != '=' {
                            let mut k = self.i + 1;
                            while k < self.c.len() && self.c[k] == ' ' {
                                k += 1;
                            }
                            if k < self.c.len() && "}!:".contains(self.c[k]) {
                                expr_end = Some(self.i);
                            }
                        }
                    }
                    _ => {}
                }
                self.i += 1;
            } else {
                // after !conversion: up to ':' or '}'
                match ch {
                    '}' => {
                        let src: String = self.c[start..expr_end.unwrap_or(start)].iter().collect();
                        self.i += 1;
                        return Ok(FField { src, line, spec });
                    }
                    ':' => {
                        self.i += 1;
                        loop {
                            if self.i >= self.c.len() {
                                return Err(format!("line {}: unterminated f-string spec", line));
                            }
                            let sc = self.c[self.i];
                            if sc == '{' {
                                self.i += 1;
                                spec.push(self.field(raw)?);
                                continue;
                            }
                            if sc == '}' {
                                let src: String = self.c[start..expr_end.unwrap_or(start)].iter().collect();
                                self.i += 1;
                                return Ok(FField { src, line, spec });
                            }
                            if sc == '\n' {
                                self.line += 1;
                            }
                            self.i += 1;
                        }
                    }
                    '\n' => {
                        self.line += 1;
                        self.i += 1;
                    }
                    _ => self.i += 1,
                }
            }
        }
    }
}

fn tok(kind: TK, text: &str, line: u32) -> PTok {
    PTok { kind, text: text.to_string(), line, end_line: line, fstring: false, bytes: false, nonempty: false, fields: Vec::new() }
}

/// Tokenize Python source. 'inner' = tokenizing an f-string field (implicit line joining everywhere).
pub fn tokenize(src: &str, first_line: u32, inner: bool) -> Result<Vec<PTok>, String> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let chars: Vec<char> = src.chars().collect();
    let mut lx = Lexer { c: &chars, i: 0, line: first_line };
    let mut out: Vec<PTok> = Vec::new();
    let mut indents: Vec<usize> = vec![0];
    let mut depth: i32 = if inner { 1 } else { 0 };
    let mut at_line_start = !inner;
    let n = chars.len();
    loop {
        if at_line_start {
            // measure indentation; skip blank / comment-only lines
            let mut col = 0usize;
            let mut k = lx.i;
            while k < n && (chars[k] == ' ' || chars[k] == '\t' || chars[k] == '\x0c') {
                col = if chars[k] == '\t' { (col / 8 + 1) * 8 } else if chars[k] == ' ' { col + 1 } else { 0 };
                k += 1;
            }
            if k >= n {
                lx.i = k;
                break;
            }
            if chars[k] == '\n' || chars[k] == '#' || (chars[k] == '\r' && k + 1 < n && chars[k + 1] == '\n') {
                while k < n && chars[k] != '\n' {
                    k += 1;
                }
                lx.i = k + 1;
                lx.line += 1;
                continue;
            }
            if chars[k] == '\\' && k + 1 < n && chars[k + 1] == '\n' {
                lx.i = k + 2;
                lx.line += 1;
                at_line_start = false;
                continue;
            }
            lx.i = k;
            at_line_start = false;
            let cur = *indents.last().unwrap_or(&0);
            match col.cmp(&cur) {
                std::cmp::Ordering::Greater => {
                    indents.push(col);
                    out.push(tok(TK::Indent, "", lx.line));
                }
                std::cmp::Ordering::Less => {
                    while col < *indents.last().unwrap_or(&0) {
                        indents.pop();
                        out.push(tok(TK::Dedent, "", lx.line));
                    }
                    if col != *indents.last().unwrap_or(&0) {
                        return Err(format!("line {}: unindent does not match any outer indentation level", lx.line));
                    }
                }
                std::cmp::Ordering::Equal => {}
            }
        }
        if lx.i >= n {
            break;
        }
        let c = chars[lx.i];
        if c == '\n' {
            if depth == 0 && !inner {
                if let Some(last) = out.last() {
                    if last.kind != TK::Newline && last.kind != TK::Indent && last.kind != TK::Dedent {
                        out.push(tok(TK::Newline, "", lx.line));
                    }
                }
                at_line_start = true;
            }
            lx.line += 1;
            lx.i += 1;
            continue;
        }
        if c == ' ' || c == '\t' || c == '\r' || c == '\x0c' {
            lx.i += 1;
            continue;
        }
        if c == '#' {
            while lx.i < n && chars[lx.i] != '\n' {
                lx.i += 1;
            }
            continue;
        }
        if c == '\\' && lx.i + 1 < n && (chars[lx.i + 1] == '\n' || chars[lx.i + 1] == '\r') {
            lx.i += 1;
            if chars[lx.i] == '\r' {
                lx.i += 1;
            }
            if lx.i < n && chars[lx.i] == '\n' {
                lx.i += 1;
            }
            lx.line += 1;
            continue;
        }
        if is_id_start(c) {
            let s = lx.i;
            let mut j = lx.i + 1;
            while j < n && is_id_char(chars[j]) {
                j += 1;
            }
            let word: String = chars[s..j].iter().collect();
            let lw = word.to_ascii_lowercase();
            let is_prefix = lw.len() <= 2
                && lw.chars().all(|ch| "rbuf".contains(ch))
                && !(lw.contains('b') && lw.contains('f'))
                && !(lw.contains('u') && lw.len() > 1);
            if is_prefix && j < n && (chars[j] == '"' || chars[j] == '\'') {
                let line = lx.line;
                lx.i = j;
                let (nonempty, fields) = lx.string(lw.contains('r'), lw.contains('f'))?;
                let mut t = tok(TK::Str, &word, line);
                t.end_line = lx.line;
                t.fstring = lw.contains('f');
                t.bytes = lw.contains('b');
                t.nonempty = nonempty;
                t.fields = fields;
                out.push(t);
                continue;
            }
            out.push(tok(TK::Name, &word, lx.line));
            lx.i = j;
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && lx.i + 1 < n && chars[lx.i + 1].is_ascii_digit()) {
            let s = lx.i;
            let mut j = lx.i + 1;
            let hex = c == '0' && j < n && (chars[j] == 'x' || chars[j] == 'X');
            while j < n {
                let d = chars[j];
                if d.is_ascii_alphanumeric() || d == '_' || d == '.' || ((d == '+' || d == '-') && !hex && (chars[j - 1] == 'e' || chars[j - 1] == 'E')) {
                    j += 1;
                } else {
                    break;
                }
            }
            let text: String = chars[s..j].iter().collect();
            out.push(tok(TK::Number, &text, lx.line));
            lx.i = j;
            continue;
        }
        if c == '"' || c == '\'' {
            let line = lx.line;
            let (nonempty, _) = lx.string(false, false)?;
            let mut t = tok(TK::Str, "", line);
            t.end_line = lx.line;
            t.nonempty = nonempty;
            out.push(t);
            continue;
        }
        let rest3: String = chars[lx.i..(lx.i + 3).min(n)].iter().collect();
        let rest2: String = chars[lx.i..(lx.i + 2).min(n)].iter().collect();
        let op = if OPS3.contains(&rest3.as_str()) && rest3.len() == 3 {
            rest3
        } else if OPS2.contains(&rest2.as_str()) && rest2.chars().count() == 2 {
            rest2
        } else {
            c.to_string()
        };
        match op.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
        if !"()[]{}:,;.+-*/%@=<>!&|^~".contains(c) && op.chars().count() == 1 {
            return Err(format!("line {}: invalid character {:?}", lx.line, c));
        }
        lx.i += op.chars().count();
        out.push(tok(TK::Op, &op, lx.line));
    }
    if !inner {
        if let Some(last) = out.last() {
            if last.kind != TK::Newline && last.kind != TK::Dedent && last.kind != TK::Indent {
                out.push(tok(TK::Newline, "", lx.line));
            }
        }
        while indents.len() > 1 {
            indents.pop();
            out.push(tok(TK::Dedent, "", lx.line));
        }
    }
    out.push(tok(TK::End, "", lx.line));
    Ok(out)
}

// ============================================================================ parser
pub struct Parser {
    t: Vec<PTok>,
    p: usize,
    last_end: u32,
}

type PR<T> = Result<T, String>;

fn ex(line: u32, kind: EK) -> Expr {
    Expr { line, kind }
}

const COMPARE_OPS: [&str; 7] = ["==", "!=", "<", "<=", ">", ">=", "<>"];
const AUG_OPS: [&str; 13] = ["+=", "-=", "*=", "/=", "//=", "%=", "@=", "&=", "|=", "^=", ">>=", "<<=", "**="];

impl Parser {
    pub fn new(t: Vec<PTok>) -> Parser {
        Parser { t, p: 0, last_end: 1 }
    }
    fn cur(&self) -> &PTok {
        &self.t[self.p.min(self.t.len() - 1)]
    }
    fn peek(&self, k: usize) -> &PTok {
        &self.t[(self.p + k).min(self.t.len() - 1)]
    }
    fn line(&self) -> u32 {
        self.cur().line
    }
    fn adv(&mut self) -> PTok {
        let t = self.cur().clone();
        if self.p < self.t.len() - 1 {
            self.p += 1;
        }
        if t.kind != TK::Newline && t.kind != TK::Indent && t.kind != TK::Dedent && t.kind != TK::End {
            self.last_end = t.end_line;
        }
        t
    }
    fn is_op(&self, s: &str) -> bool {
        self.cur().kind == TK::Op && self.cur().text == s
    }
    fn is_kw(&self, s: &str) -> bool {
        self.cur().kind == TK::Name && self.cur().text == s
    }
    fn eat_op(&mut self, s: &str) -> bool {
        if self.is_op(s) {
            self.adv();
            true
        } else {
            false
        }
    }
    fn eat_kw(&mut self, s: &str) -> bool {
        if self.is_kw(s) {
            self.adv();
            true
        } else {
            false
        }
    }
    fn expect_op(&mut self, s: &str) -> PR<()> {
        if self.eat_op(s) {
            Ok(())
        } else {
            Err(self.err(&format!("expected '{}'", s)))
        }
    }
    fn err(&self, what: &str) -> String {
        let c = self.cur();
        format!("line {}: {} (got {:?} {:?})", c.line, what, c.kind, c.text)
    }
    fn name(&mut self) -> PR<String> {
        if self.cur().kind == TK::Name && !is_keyword(&self.cur().text) {
            Ok(self.adv().text)
        } else {
            Err(self.err("expected a name"))
        }
    }

    pub fn module(&mut self) -> PR<Vec<Stmt>> {
        let mut body = Vec::new();
        while self.cur().kind != TK::End {
            if self.cur().kind == TK::Newline {
                self.adv();
                continue;
            }
            body.extend(self.statement()?);
        }
        Ok(body)
    }

    fn block(&mut self) -> PR<Vec<Stmt>> {
        self.expect_op(":")?;
        if self.cur().kind == TK::Newline {
            self.adv();
            if self.cur().kind != TK::Indent {
                return Err(self.err("expected an indented block"));
            }
            self.adv();
            let mut body = Vec::new();
            while self.cur().kind != TK::Dedent && self.cur().kind != TK::End {
                if self.cur().kind == TK::Newline {
                    self.adv();
                    continue;
                }
                body.extend(self.statement()?);
            }
            if self.cur().kind == TK::Dedent {
                self.adv();
            }
            Ok(body)
        } else {
            self.simple_stmts()
        }
    }

    fn statement(&mut self) -> PR<Vec<Stmt>> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let c = self.cur().clone();
        if c.kind == TK::Op && c.text == "@" {
            let mut decorators = Vec::new();
            while self.eat_op("@") {
                decorators.push(self.namedexpr()?);
                if self.cur().kind != TK::Newline {
                    return Err(self.err("expected newline after decorator"));
                }
                self.adv();
            }
            let mut s = if self.is_kw("async") {
                self.adv();
                self.funcdef(self.last_line_of_prev())?
            } else if self.is_kw("def") {
                self.funcdef(self.line())?
            } else if self.is_kw("class") {
                self.classdef()?
            } else {
                return Err(self.err("expected def or class after decorator"));
            };
            match &mut s.kind {
                SK::FunctionDef { decorators: d, .. } | SK::ClassDef { decorators: d, .. } => *d = decorators,
                _ => {}
            }
            return Ok(vec![s]);
        }
        if c.kind == TK::Name {
            match c.text.as_str() {
                "def" => return Ok(vec![self.funcdef(c.line)?]),
                "class" => return Ok(vec![self.classdef()?]),
                "if" => return Ok(vec![self.if_stmt()?]),
                "while" => return Ok(vec![self.while_stmt()?]),
                "for" => return Ok(vec![self.for_stmt(c.line)?]),
                "try" => return Ok(vec![self.try_stmt()?]),
                "with" => return Ok(vec![self.with_stmt(c.line)?]),
                "async" => {
                    let line = c.line;
                    self.adv();
                    if self.is_kw("def") {
                        return Ok(vec![self.funcdef(line)?]);
                    }
                    if self.is_kw("for") {
                        return Ok(vec![self.for_stmt(line)?]);
                    }
                    if self.is_kw("with") {
                        return Ok(vec![self.with_stmt(line)?]);
                    }
                    return Err(self.err("expected def/for/with after async"));
                }
                "match" if self.looks_like_match() => return Ok(vec![self.match_stmt()?]),
                _ => {}
            }
        }
        self.simple_stmts()
    }

    fn last_line_of_prev(&self) -> u32 {
        self.t[self.p.saturating_sub(1)].line
    }

    fn looks_like_match(&self) -> bool {
        // 'match' <subject> ':' NEWLINE INDENT 'case'
        let nxt = self.peek(1);
        if nxt.kind == TK::Newline || (nxt.kind == TK::Op && ["=", ".", ":", ",", ")", "]", "+=", "-="].contains(&nxt.text.as_str())) {
            return false;
        }
        let mut k = self.p + 1;
        let mut depth = 0i32;
        while k < self.t.len() {
            let t = &self.t[k];
            if t.kind == TK::Newline || t.kind == TK::End {
                break;
            }
            if t.kind == TK::Op {
                match t.text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    _ => {}
                }
            }
            k += 1;
        }
        if k >= self.t.len() || k < 1 {
            return false;
        }
        let last = &self.t[k - 1];
        let ok_colon = last.kind == TK::Op && last.text == ":" && depth == 0;
        ok_colon
            && k + 2 < self.t.len()
            && self.t[k + 1].kind == TK::Indent
            && self.t[k + 2].kind == TK::Name
            && self.t[k + 2].text == "case"
    }

    fn funcdef(&mut self, line: u32) -> PR<Stmt> {
        if !self.eat_kw("def") {
            return Err(self.err("expected def"));
        }
        let name = self.name()?;
        if self.is_op("[") {
            self.skip_brackets()?;
        }
        self.expect_op("(")?;
        let args = self.params(")", true)?;
        self.expect_op(")")?;
        let returns = if self.eat_op("->") { Some(self.expression()?) } else { None };
        let body = self.block()?;
        Ok(Stmt {
            line,
            end_line: self.last_end,
            kind: SK::FunctionDef { name, args: Box::new(args), body, decorators: Vec::new(), returns },
        })
    }

    fn skip_brackets(&mut self) -> PR<()> {
        let mut depth = 0i32;
        loop {
            if self.cur().kind == TK::End {
                return Err(self.err("unbalanced brackets"));
            }
            let t = self.adv();
            if t.kind == TK::Op {
                match t.text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn params(&mut self, close: &str, annotations: bool) -> PR<Arguments> {
        let mut a = Arguments::default();
        let mut kwonly = false;
        let mut pos: Vec<Arg> = Vec::new();
        let mut defaults: Vec<Expr> = Vec::new();
        while !self.is_op(close) {
            if self.eat_op("/") {
                a.posonly.append(&mut pos);
            } else if self.eat_op("**") {
                let name = self.name()?;
                let ann = if annotations && self.eat_op(":") { Some(self.expression()?) } else { None };
                a.kwarg = Some(Arg { name, annotation: ann });
            } else if self.eat_op("*") {
                kwonly = true;
                if self.cur().kind == TK::Name {
                    let name = self.name()?;
                    let ann = if annotations && self.eat_op(":") { Some(self.star_or_expression()?) } else { None };
                    a.vararg = Some(Arg { name, annotation: ann });
                }
            } else {
                let name = self.name()?;
                let ann = if annotations && self.eat_op(":") { Some(self.expression()?) } else { None };
                let default = if self.eat_op("=") { Some(self.expression()?) } else { None };
                let arg = Arg { name, annotation: ann };
                if kwonly {
                    a.kwonly.push(arg);
                    a.kw_defaults.push(default);
                } else {
                    pos.push(arg);
                    if let Some(d) = default {
                        defaults.push(d);
                    } else if !defaults.is_empty() {
                        return Err(self.err("non-default argument follows default argument"));
                    }
                }
            }
            if !self.eat_op(",") {
                break;
            }
        }
        a.args = pos;
        a.defaults = defaults;
        Ok(a)
    }

    fn classdef(&mut self) -> PR<Stmt> {
        let line = self.line();
        self.adv();
        let name = self.name()?;
        if self.is_op("[") {
            self.skip_brackets()?;
        }
        let (mut bases, mut keywords) = (Vec::new(), Vec::new());
        if self.eat_op("(") {
            let (b, k) = self.call_args()?;
            bases = b;
            keywords = k;
            self.expect_op(")")?;
        }
        let body = self.block()?;
        Ok(Stmt { line, end_line: self.last_end, kind: SK::ClassDef { name, bases, keywords, body, decorators: Vec::new() } })
    }

    fn if_stmt(&mut self) -> PR<Stmt> {
        let line = self.line();
        self.adv(); // if / elif
        let test = self.namedexpr()?;
        let body = self.block()?;
        let orelse = if self.is_kw("elif") {
            vec![self.if_stmt()?]
        } else if self.is_kw("else") {
            self.adv();
            self.block()?
        } else {
            Vec::new()
        };
        Ok(Stmt { line, end_line: self.last_end, kind: SK::If { test, body, orelse } })
    }

    fn while_stmt(&mut self) -> PR<Stmt> {
        let line = self.line();
        self.adv();
        let test = self.namedexpr()?;
        let body = self.block()?;
        let orelse = if self.eat_kw("else") { self.block()? } else { Vec::new() };
        Ok(Stmt { line, end_line: self.last_end, kind: SK::While { test, body, orelse } })
    }

    fn for_stmt(&mut self, line: u32) -> PR<Stmt> {
        self.adv(); // for
        let mut target = self.target_list()?;
        set_ctx(&mut target, Ctx::Store)?;
        if !self.eat_kw("in") {
            return Err(self.err("expected 'in'"));
        }
        let iter = self.star_expressions()?;
        let body = self.block()?;
        let orelse = if self.eat_kw("else") { self.block()? } else { Vec::new() };
        Ok(Stmt { line, end_line: self.last_end, kind: SK::For { target, iter, body, orelse } })
    }

    /// for-loop / comprehension targets: star_targets separated by commas (stops at 'in').
    fn target_list(&mut self) -> PR<Expr> {
        let line = self.line();
        let mut items = Vec::new();
        let mut comma = false;
        loop {
            if self.is_op("*") {
                let l = self.line();
                self.adv();
                let v = self.bitwise_or()?;
                items.push(ex(l, EK::Starred(Box::new(v), Ctx::Load)));
            } else {
                items.push(self.bitwise_or()?);
            }
            if self.is_op(",") {
                self.adv();
                comma = true;
                if self.is_kw("in") || self.is_op("=") {
                    break;
                }
                continue;
            }
            break;
        }
        if !comma && items.len() == 1 {
            return Ok(items.pop().unwrap_or_else(|| ex(line, EK::Constant(Const::None))));
        }
        Ok(ex(line, EK::Tuple(items, Ctx::Load)))
    }

    fn try_stmt(&mut self) -> PR<Stmt> {
        let line = self.line();
        self.adv();
        let body = self.block()?;
        let mut handlers = Vec::new();
        while self.is_kw("except") {
            let hline = self.line();
            self.adv();
            self.eat_op("*");
            let mut typ = None;
            let mut name = None;
            if !self.is_op(":") {
                typ = Some(self.expression_or_tuple()?);
                if self.eat_kw("as") {
                    name = Some(self.name()?);
                }
            }
            let hbody = self.block()?;
            handlers.push(Handler { line: hline, end_line: self.last_end, typ, name, body: hbody });
        }
        let orelse = if self.eat_kw("else") { self.block()? } else { Vec::new() };
        let finalbody = if self.eat_kw("finally") { self.block()? } else { Vec::new() };
        if handlers.is_empty() && finalbody.is_empty() {
            return Err(self.err("try without except or finally"));
        }
        Ok(Stmt { line, end_line: self.last_end, kind: SK::Try { body, handlers, orelse, finalbody } })
    }

    fn expression_or_tuple(&mut self) -> PR<Expr> {
        let first = self.expression()?;
        if !self.is_op(",") {
            return Ok(first);
        }
        let line = first.line;
        let mut items = vec![first];
        while self.eat_op(",") {
            if self.is_op(":") || self.is_kw("as") {
                break;
            }
            items.push(self.expression()?);
        }
        Ok(ex(line, EK::Tuple(items, Ctx::Load)))
    }

    fn with_stmt(&mut self, line: u32) -> PR<Stmt> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        self.adv(); // with
        let mut items = Vec::new();
        let paren_form = self.is_op("(") && {
            // '(' ... ')' ':' with an 'as' or a ',' at depth 1
            let mut k = self.p;
            let mut depth = 0i32;
            let mut special = false;
            let mut end = None;
            while k < self.t.len() {
                let t = &self.t[k];
                if t.kind == TK::Op {
                    match t.text.as_str() {
                        "(" | "[" | "{" => depth += 1,
                        ")" | "]" | "}" => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(k);
                                break;
                            }
                        }
                        "," if depth == 1 => special = true,
                        _ => {}
                    }
                } else if t.kind == TK::Name && t.text == "as" && depth == 1 {
                    special = true;
                } else if t.kind == TK::Newline || t.kind == TK::End {
                    break;
                }
                k += 1;
            }
            special
                && end.map(|e| e + 1 < self.t.len() && self.t[e + 1].kind == TK::Op && self.t[e + 1].text == ":").unwrap_or(false)
        };
        if paren_form {
            self.adv();
            while !self.is_op(")") {
                items.push(self.with_item()?);
                if !self.eat_op(",") {
                    break;
                }
            }
            self.expect_op(")")?;
        } else {
            loop {
                items.push(self.with_item()?);
                if !self.eat_op(",") {
                    break;
                }
            }
        }
        let body = self.block()?;
        Ok(Stmt { line, end_line: self.last_end, kind: SK::With { items, body } })
    }

    fn with_item(&mut self) -> PR<WithItem> {
        let context = self.expression()?;
        let vars = if self.eat_kw("as") {
            let mut t = self.star_target()?;
            set_ctx(&mut t, Ctx::Store)?;
            Some(t)
        } else {
            None
        };
        Ok(WithItem { context, vars })
    }

    fn star_target(&mut self) -> PR<Expr> {
        if self.is_op("*") {
            let l = self.line();
            self.adv();
            let v = self.bitwise_or()?;
            return Ok(ex(l, EK::Starred(Box::new(v), Ctx::Load)));
        }
        self.bitwise_or()
    }

    fn match_stmt(&mut self) -> PR<Stmt> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let line = self.line();
        self.adv(); // match
        let subject = self.star_expressions()?;
        self.expect_op(":")?;
        if self.cur().kind != TK::Newline {
            return Err(self.err("expected newline after match"));
        }
        self.adv();
        if self.cur().kind != TK::Indent {
            return Err(self.err("expected indented case block"));
        }
        self.adv();
        let mut cases = Vec::new();
        while self.is_kw("case") {
            self.adv();
            // pattern tokens up to depth-0 'if' or ':'
            let mut pat: Vec<PTok> = Vec::new();
            let mut depth = 0i32;
            loop {
                let t = self.cur().clone();
                if t.kind == TK::End || t.kind == TK::Newline {
                    return Err(self.err("bad case pattern"));
                }
                if t.kind == TK::Op {
                    match t.text.as_str() {
                        "(" | "[" | "{" => depth += 1,
                        ")" | "]" | "}" => depth -= 1,
                        ":" if depth == 0 => break,
                        _ => {}
                    }
                }
                if t.kind == TK::Name && t.text == "if" && depth == 0 {
                    break;
                }
                pat.push(self.adv());
            }
            let guard = if self.eat_kw("if") { Some(self.namedexpr()?) } else { None };
            let mut core: &[PTok] = &pat;
            while core.len() >= 2
                && core[0].kind == TK::Op
                && core[0].text == "("
                && core[core.len() - 1].kind == TK::Op
                && core[core.len() - 1].text == ")"
            {
                core = &core[1..core.len() - 1];
            }
            let wildcard = guard.is_none()
                && core.len() == 1
                && core[0].kind == TK::Name
                && !["True", "False", "None"].contains(&core[0].text.as_str());
            let body = self.block()?;
            cases.push(Case { wildcard, guard, body });
            while self.cur().kind == TK::Newline {
                self.adv();
            }
        }
        if self.cur().kind == TK::Dedent {
            self.adv();
        }
        Ok(Stmt { line, end_line: self.last_end, kind: SK::Match { subject, cases } })
    }

    fn simple_stmts(&mut self) -> PR<Vec<Stmt>> {
        let mut out = vec![self.small_stmt()?];
        while self.eat_op(";") {
            if self.cur().kind == TK::Newline || self.cur().kind == TK::End {
                break;
            }
            out.push(self.small_stmt()?);
        }
        if self.cur().kind == TK::Newline {
            self.adv();
        } else if self.cur().kind != TK::End && self.cur().kind != TK::Dedent {
            return Err(self.err("expected end of statement"));
        }
        Ok(out)
    }

    fn small_stmt(&mut self) -> PR<Stmt> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let line = self.line();
        let c = self.cur().clone();
        let kind = if c.kind == TK::Name {
            match c.text.as_str() {
                "pass" => {
                    self.adv();
                    SK::Pass
                }
                "break" => {
                    self.adv();
                    SK::Break
                }
                "continue" => {
                    self.adv();
                    SK::Continue
                }
                "return" => {
                    self.adv();
                    if self.at_stmt_end() {
                        SK::Return(None)
                    } else {
                        SK::Return(Some(self.star_expressions()?))
                    }
                }
                "raise" => {
                    self.adv();
                    if self.at_stmt_end() {
                        SK::Raise(None, None)
                    } else {
                        let e = self.expression()?;
                        let cause = if self.eat_kw("from") { Some(self.expression()?) } else { None };
                        SK::Raise(Some(e), cause)
                    }
                }
                "global" | "nonlocal" => {
                    self.adv();
                    self.name()?;
                    while self.eat_op(",") {
                        self.name()?;
                    }
                    SK::Global
                }
                "del" => {
                    self.adv();
                    let mut targets = Vec::new();
                    loop {
                        let mut t = self.bitwise_or()?;
                        set_ctx(&mut t, Ctx::Del)?;
                        targets.push(t);
                        if !self.eat_op(",") || self.at_stmt_end() {
                            break;
                        }
                    }
                    SK::Delete(targets)
                }
                "assert" => {
                    self.adv();
                    let t = self.expression()?;
                    let m = if self.eat_op(",") { Some(self.expression()?) } else { None };
                    SK::Assert(t, m)
                }
                "import" => {
                    self.adv();
                    let mut names = Vec::new();
                    loop {
                        let mut name = self.name()?;
                        while self.eat_op(".") {
                            name.push('.');
                            name.push_str(&self.name()?);
                        }
                        let asname = if self.eat_kw("as") { Some(self.name()?) } else { None };
                        names.push(Alias { name, asname });
                        if !self.eat_op(",") {
                            break;
                        }
                    }
                    SK::Import(names)
                }
                "from" => {
                    self.adv();
                    while self.is_op(".") || self.is_op("...") {
                        self.adv();
                    }
                    if !self.is_kw("import") {
                        self.name()?;
                        while self.eat_op(".") {
                            self.name()?;
                        }
                    }
                    if !self.eat_kw("import") {
                        return Err(self.err("expected import"));
                    }
                    let mut names = Vec::new();
                    if self.eat_op("*") {
                        names.push(Alias { name: "*".to_string(), asname: None });
                    } else {
                        let paren = self.eat_op("(");
                        loop {
                            if paren && self.is_op(")") {
                                break;
                            }
                            let name = self.name()?;
                            let asname = if self.eat_kw("as") { Some(self.name()?) } else { None };
                            names.push(Alias { name, asname });
                            if !self.eat_op(",") {
                                break;
                            }
                        }
                        if paren {
                            self.expect_op(")")?;
                        }
                    }
                    SK::ImportFrom(names)
                }
                "type" if self.peek(1).kind == TK::Name && (self.peek(2).text == "=" || self.peek(2).text == "[") => {
                    self.adv();
                    self.name()?;
                    if self.is_op("[") {
                        self.skip_brackets()?;
                    }
                    self.expect_op("=")?;
                    self.expression()?;
                    SK::TypeAlias
                }
                _ => self.expr_stmt()?,
            }
        } else {
            self.expr_stmt()?
        };
        Ok(Stmt { line, end_line: self.last_end, kind })
    }

    fn at_stmt_end(&self) -> bool {
        matches!(self.cur().kind, TK::Newline | TK::End | TK::Dedent) || self.is_op(";")
    }

    fn expr_stmt(&mut self) -> PR<SK> {
        let first = self.star_expressions_or_yield()?;
        if self.is_op(":") {
            // annotated assignment
            self.adv();
            let mut target = first;
            let simple_ok = matches!(target.kind, EK::Name(..) | EK::Attribute(..) | EK::Subscript(..));
            if !simple_ok {
                return Err(self.err("illegal target for annotation"));
            }
            set_ctx(&mut target, Ctx::Store)?;
            let ann = self.expression()?;
            let value = if self.eat_op("=") { Some(self.star_expressions_or_yield()?) } else { None };
            return Ok(SK::AnnAssign(target, ann, value));
        }
        if self.cur().kind == TK::Op && AUG_OPS.contains(&self.cur().text.as_str()) {
            let op = self.adv().text;
            let mut target = first;
            if !matches!(target.kind, EK::Name(..) | EK::Attribute(..) | EK::Subscript(..)) {
                return Err(self.err("illegal expression for augmented assignment"));
            }
            set_ctx(&mut target, Ctx::Store)?;
            let value = self.star_expressions_or_yield()?;
            return Ok(SK::AugAssign(target, op, value));
        }
        if self.is_op("=") {
            let mut parts = vec![first];
            while self.eat_op("=") {
                parts.push(self.star_expressions_or_yield()?);
            }
            let value = parts.pop().unwrap_or_else(|| ex(0, EK::Constant(Const::None)));
            for t in parts.iter_mut() {
                set_ctx(t, Ctx::Store)?;
            }
            return Ok(SK::Assign(parts, value));
        }
        Ok(SK::Expr(first))
    }

    fn star_expressions_or_yield(&mut self) -> PR<Expr> {
        if self.is_kw("yield") {
            return self.yield_expr();
        }
        self.star_expressions()
    }

    fn yield_expr(&mut self) -> PR<Expr> {
        let line = self.line();
        self.adv();
        if self.eat_kw("from") {
            let v = self.expression()?;
            return Ok(ex(line, EK::YieldFrom(Box::new(v))));
        }
        if self.at_stmt_end() || self.is_op(")") || self.is_op("=") || self.is_op("]") || self.is_op("}") {
            return Ok(ex(line, EK::Yield(None)));
        }
        let v = self.star_expressions()?;
        Ok(ex(line, EK::Yield(Some(Box::new(v)))))
    }

    /// star_expressions: a tuple when there is a top-level comma.
    fn star_expressions(&mut self) -> PR<Expr> {
        let first = self.star_or_namedexpr()?;
        if !self.is_op(",") {
            return Ok(first);
        }
        let line = first.line;
        let mut items = vec![first];
        while self.eat_op(",") {
            if self.at_expr_end() {
                break;
            }
            items.push(self.star_or_namedexpr()?);
        }
        Ok(ex(line, EK::Tuple(items, Ctx::Load)))
    }

    fn at_expr_end(&self) -> bool {
        self.at_stmt_end()
            || [")", "]", "}", "=", ":", "+=", "-=", "*=", "/=", "//=", "%=", "@=", "&=", "|=", "^=", ">>=", "<<=", "**="]
                .iter()
                .any(|o| self.is_op(o))
            || self.is_kw("in")
            || self.is_kw("for")
    }

    fn star_or_namedexpr(&mut self) -> PR<Expr> {
        if self.is_op("*") {
            let line = self.line();
            self.adv();
            let v = self.bitwise_or()?;
            return Ok(ex(line, EK::Starred(Box::new(v), Ctx::Load)));
        }
        self.namedexpr()
    }

    fn star_or_expression(&mut self) -> PR<Expr> {
        if self.is_op("*") {
            let line = self.line();
            self.adv();
            let v = self.bitwise_or()?;
            return Ok(ex(line, EK::Starred(Box::new(v), Ctx::Load)));
        }
        self.expression()
    }

    fn namedexpr(&mut self) -> PR<Expr> {
        if self.cur().kind == TK::Name && self.peek(1).kind == TK::Op && self.peek(1).text == ":=" && !is_keyword(&self.cur().text) {
            let line = self.line();
            let name = self.adv().text;
            self.adv();
            let value = self.expression()?;
            return Ok(ex(line, EK::NamedExpr(Box::new(ex(line, EK::Name(name, Ctx::Store))), Box::new(value))));
        }
        self.expression()
    }

    pub fn expression(&mut self) -> PR<Expr> {
        if self.is_kw("lambda") {
            let line = self.line();
            self.adv();
            let args = self.params(":", false)?;
            self.expect_op(":")?;
            let body = self.expression()?;
            return Ok(ex(line, EK::Lambda(Box::new(args), Box::new(body))));
        }
        let body = self.disjunction()?;
        if self.is_kw("if") {
            self.adv();
            let test = self.disjunction()?;
            if !self.eat_kw("else") {
                return Err(self.err("expected 'else' in conditional expression"));
            }
            let orelse = self.expression()?;
            let line = body.line;
            return Ok(ex(line, EK::IfExp(Box::new(test), Box::new(body), Box::new(orelse))));
        }
        Ok(body)
    }

    fn disjunction(&mut self) -> PR<Expr> {
        let first = self.conjunction()?;
        if !self.is_kw("or") {
            return Ok(first);
        }
        let line = first.line;
        let mut vals = vec![first];
        while self.eat_kw("or") {
            vals.push(self.conjunction()?);
        }
        Ok(ex(line, EK::BoolOp(false, vals)))
    }

    fn conjunction(&mut self) -> PR<Expr> {
        let first = self.inversion()?;
        if !self.is_kw("and") {
            return Ok(first);
        }
        let line = first.line;
        let mut vals = vec![first];
        while self.eat_kw("and") {
            vals.push(self.inversion()?);
        }
        Ok(ex(line, EK::BoolOp(true, vals)))
    }

    fn inversion(&mut self) -> PR<Expr> {
        if self.is_kw("not") {
            let line = self.line();
            self.adv();
            let v = self.inversion()?;
            return Ok(ex(line, EK::UnaryOp("not".to_string(), Box::new(v))));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> PR<Expr> {
        let left = self.bitwise_or()?;
        let mut ops = Vec::new();
        let mut comps = Vec::new();
        loop {
            let op = if self.cur().kind == TK::Op && COMPARE_OPS.contains(&self.cur().text.as_str()) {
                self.adv().text
            } else if self.is_kw("in") {
                self.adv();
                "in".to_string()
            } else if self.is_kw("not") && self.peek(1).kind == TK::Name && self.peek(1).text == "in" {
                self.adv();
                self.adv();
                "not in".to_string()
            } else if self.is_kw("is") {
                self.adv();
                if self.eat_kw("not") {
                    "is not".to_string()
                } else {
                    "is".to_string()
                }
            } else {
                break;
            };
            ops.push(op);
            comps.push(self.bitwise_or()?);
        }
        if ops.is_empty() {
            return Ok(left);
        }
        let line = left.line;
        Ok(ex(line, EK::Compare(Box::new(left), ops, comps)))
    }

    fn binary(&mut self, level: usize) -> PR<Expr> {
        const LEVELS: [&[&str]; 6] = [&["|"], &["^"], &["&"], &["<<", ">>"], &["+", "-"], &["*", "/", "//", "%", "@"]];
        if level == LEVELS.len() {
            return self.factor();
        }
        let mut left = self.binary(level + 1)?;
        while self.cur().kind == TK::Op && LEVELS[level].contains(&self.cur().text.as_str()) {
            let op = self.adv().text;
            let right = self.binary(level + 1)?;
            let line = left.line;
            left = ex(line, EK::BinOp(Box::new(left), op, Box::new(right)));
        }
        Ok(left)
    }

    fn bitwise_or(&mut self) -> PR<Expr> {
        self.binary(0)
    }

    fn factor(&mut self) -> PR<Expr> {
        if self.cur().kind == TK::Op && ["+", "-", "~"].contains(&self.cur().text.as_str()) {
            let line = self.line();
            let op = self.adv().text;
            let v = self.factor()?;
            return Ok(ex(line, EK::UnaryOp(op, Box::new(v))));
        }
        self.power()
    }

    fn power(&mut self) -> PR<Expr> {
        let base = if self.is_kw("await") {
            let line = self.line();
            self.adv();
            let v = self.primary()?;
            ex(line, EK::Await(Box::new(v)))
        } else {
            self.primary()?
        };
        if self.eat_op("**") {
            let right = self.factor()?;
            let line = base.line;
            return Ok(ex(line, EK::BinOp(Box::new(base), "**".to_string(), Box::new(right))));
        }
        Ok(base)
    }

    fn primary(&mut self) -> PR<Expr> {
        let mut e = self.atom()?;
        loop {
            if self.is_op(".") {
                self.adv();
                let name = if self.cur().kind == TK::Name { self.adv().text } else { return Err(self.err("expected attribute name")) };
                let line = e.line;
                e = ex(line, EK::Attribute(Box::new(e), name, Ctx::Load));
            } else if self.is_op("(") {
                self.adv();
                let (args, kws) = self.call_args()?;
                self.expect_op(")")?;
                let line = e.line;
                e = ex(line, EK::Call(Box::new(e), args, kws));
            } else if self.is_op("[") {
                self.adv();
                let s = self.slices()?;
                self.expect_op("]")?;
                let line = e.line;
                e = ex(line, EK::Subscript(Box::new(e), Box::new(s), Ctx::Load));
            } else {
                break;
            }
        }
        Ok(e)
    }

    fn call_args(&mut self) -> PR<(Vec<Expr>, Vec<Keyword>)> {
        let mut args = Vec::new();
        let mut kws = Vec::new();
        while !self.is_op(")") {
            if self.is_op("**") {
                self.adv();
                let v = self.expression()?;
                kws.push(Keyword { arg: None, value: v });
            } else if self.is_op("*") {
                let line = self.line();
                self.adv();
                let v = self.expression()?;
                args.push(ex(line, EK::Starred(Box::new(v), Ctx::Load)));
            } else if self.cur().kind == TK::Name && self.peek(1).kind == TK::Op && self.peek(1).text == "=" {
                let name = self.adv().text;
                self.adv();
                let v = self.expression()?;
                kws.push(Keyword { arg: Some(name), value: v });
            } else {
                let start_line = self.line();
                let v = self.namedexpr()?;
                if self.is_kw("for") || self.is_kw("async") {
                    let comps = self.comprehension()?;
                    args.push(ex(start_line, EK::GeneratorExp(Box::new(v), comps)));
                } else {
                    args.push(v);
                }
            }
            if !self.eat_op(",") {
                break;
            }
        }
        Ok((args, kws))
    }

    fn slices(&mut self) -> PR<Expr> {
        let first = self.slice()?;
        if !self.is_op(",") {
            return Ok(first);
        }
        let line = first.line;
        let mut items = vec![first];
        while self.eat_op(",") {
            if self.is_op("]") {
                break;
            }
            items.push(self.slice()?);
        }
        Ok(ex(line, EK::Tuple(items, Ctx::Load)))
    }

    fn slice(&mut self) -> PR<Expr> {
        let line = self.line();
        let lower = if self.is_op(":") {
            None
        } else {
            let e = self.star_or_namedexpr()?;
            if !self.is_op(":") {
                return Ok(e);
            }
            Some(Box::new(e))
        };
        self.expect_op(":")?;
        let upper = if self.is_op(":") || self.is_op("]") || self.is_op(",") { None } else { Some(Box::new(self.expression()?)) };
        let step = if self.eat_op(":") {
            if self.is_op("]") || self.is_op(",") {
                None
            } else {
                Some(Box::new(self.expression()?))
            }
        } else {
            None
        };
        let l = lower.as_ref().map(|e| e.line).unwrap_or(line);
        Ok(ex(l, EK::Slice(lower, upper, step)))
    }

    fn comprehension(&mut self) -> PR<Vec<Comp>> {
        let mut out = Vec::new();
        loop {
            self.eat_kw("async");
            if !self.eat_kw("for") {
                break;
            }
            let mut target = self.target_list()?;
            set_ctx(&mut target, Ctx::Store)?;
            if !self.eat_kw("in") {
                return Err(self.err("expected 'in' in comprehension"));
            }
            let iter = self.disjunction()?;
            let mut ifs = Vec::new();
            while self.eat_kw("if") {
                ifs.push(self.disjunction()?);
            }
            out.push(Comp { target, iter, ifs });
            if !(self.is_kw("for") || self.is_kw("async")) {
                break;
            }
        }
        Ok(out)
    }

    fn atom(&mut self) -> PR<Expr> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let c = self.cur().clone();
        let line = c.line;
        match c.kind {
            TK::Name => {
                if is_keyword(&c.text) && !["True", "False", "None"].contains(&c.text.as_str()) {
                    return Err(self.err("unexpected keyword"));
                }
                self.adv();
                Ok(match c.text.as_str() {
                    "True" => ex(line, EK::Constant(Const::True)),
                    "False" => ex(line, EK::Constant(Const::False)),
                    "None" => ex(line, EK::Constant(Const::None)),
                    _ => ex(line, EK::Name(c.text, Ctx::Load)),
                })
            }
            TK::Number => {
                self.adv();
                Ok(ex(line, EK::Constant(Const::Num(c.text))))
            }
            TK::Str => {
                let mut fields: Vec<Expr> = Vec::new();
                let mut any_f = false;
                let mut bytes = false;
                let mut nonempty = false;
                while self.cur().kind == TK::Str {
                    let t = self.adv();
                    bytes |= t.bytes;
                    nonempty |= t.nonempty;
                    if t.fstring {
                        any_f = true;
                        for f in &t.fields {
                            fields.push(fstring_field(f)?);
                        }
                    }
                }
                if any_f {
                    Ok(ex(line, EK::JoinedStr(fields)))
                } else if bytes {
                    Ok(ex(line, EK::Constant(Const::Bytes(nonempty))))
                } else {
                    Ok(ex(line, EK::Constant(Const::Str(nonempty))))
                }
            }
            TK::Op => match c.text.as_str() {
                "..." => {
                    self.adv();
                    Ok(ex(line, EK::Constant(Const::Ellipsis)))
                }
                "(" => {
                    self.adv();
                    if self.eat_op(")") {
                        return Ok(ex(line, EK::Tuple(Vec::new(), Ctx::Load)));
                    }
                    if self.is_kw("yield") {
                        let y = self.yield_expr()?;
                        self.expect_op(")")?;
                        return Ok(y);
                    }
                    let first = self.star_or_namedexpr()?;
                    if self.is_kw("for") || self.is_kw("async") {
                        let comps = self.comprehension()?;
                        self.expect_op(")")?;
                        return Ok(ex(line, EK::GeneratorExp(Box::new(first), comps)));
                    }
                    if self.eat_op(")") {
                        if let EK::Starred(..) = first.kind {
                            return Err(self.err("cannot use starred expression here"));
                        }
                        return Ok(first); // parenthesised: keeps the inner expression's position
                    }
                    let mut items = vec![first];
                    while self.eat_op(",") {
                        if self.is_op(")") {
                            break;
                        }
                        items.push(self.star_or_namedexpr()?);
                    }
                    self.expect_op(")")?;
                    Ok(ex(line, EK::Tuple(items, Ctx::Load)))
                }
                "[" => {
                    self.adv();
                    if self.eat_op("]") {
                        return Ok(ex(line, EK::List(Vec::new(), Ctx::Load)));
                    }
                    let first = self.star_or_namedexpr()?;
                    if self.is_kw("for") || self.is_kw("async") {
                        let comps = self.comprehension()?;
                        self.expect_op("]")?;
                        return Ok(ex(line, EK::ListComp(Box::new(first), comps)));
                    }
                    let mut items = vec![first];
                    while self.eat_op(",") {
                        if self.is_op("]") {
                            break;
                        }
                        items.push(self.star_or_namedexpr()?);
                    }
                    self.expect_op("]")?;
                    Ok(ex(line, EK::List(items, Ctx::Load)))
                }
                "{" => {
                    self.adv();
                    if self.eat_op("}") {
                        return Ok(ex(line, EK::Dict(Vec::new(), Vec::new())));
                    }
                    if self.is_op("**") {
                        return self.dict_rest(line, None);
                    }
                    let first = self.star_or_namedexpr()?;
                    if self.eat_op(":") {
                        let v = self.expression()?;
                        if self.is_kw("for") || self.is_kw("async") {
                            let comps = self.comprehension()?;
                            self.expect_op("}")?;
                            return Ok(ex(line, EK::DictComp(Box::new(first), Box::new(v), comps)));
                        }
                        return self.dict_rest(line, Some((first, v)));
                    }
                    if self.is_kw("for") || self.is_kw("async") {
                        let comps = self.comprehension()?;
                        self.expect_op("}")?;
                        return Ok(ex(line, EK::SetComp(Box::new(first), comps)));
                    }
                    let mut items = vec![first];
                    while self.eat_op(",") {
                        if self.is_op("}") {
                            break;
                        }
                        items.push(self.star_or_namedexpr()?);
                    }
                    self.expect_op("}")?;
                    Ok(ex(line, EK::Set(items)))
                }
                _ => Err(self.err("unexpected token")),
            },
            _ => Err(self.err("unexpected token")),
        }
    }

    fn dict_rest(&mut self, line: u32, first: Option<(Expr, Expr)>) -> PR<Expr> {
        let mut keys = Vec::new();
        let mut vals = Vec::new();
        let mut need_comma = false;
        if let Some((k, v)) = first {
            keys.push(Some(k));
            vals.push(v);
            need_comma = true;
        }
        loop {
            if need_comma {
                if !self.eat_op(",") {
                    break;
                }
                if self.is_op("}") {
                    break;
                }
            }
            need_comma = true;
            if self.eat_op("**") {
                keys.push(None);
                vals.push(self.bitwise_or()?);
            } else {
                let k = self.expression()?;
                self.expect_op(":")?;
                let v = self.expression()?;
                keys.push(Some(k));
                vals.push(v);
            }
        }
        self.expect_op("}")?;
        Ok(ex(line, EK::Dict(keys, vals)))
    }
}

fn fstring_field(f: &FField) -> PR<Expr> {
    let toks = tokenize(&f.src, f.line, true)?;
    let mut p = Parser::new(toks);
    let e = p.star_expressions_or_yield()?;
    if p.cur().kind != TK::End {
        return Err(p.err("bad f-string expression"));
    }
    let line = e.line;
    let spec = if f.spec.is_empty() {
        None
    } else {
        let mut parts = Vec::new();
        for s in &f.spec {
            parts.push(fstring_field(s)?);
        }
        Some(Box::new(ex(line, EK::JoinedStr(parts))))
    };
    Ok(ex(line, EK::FormattedValue(Box::new(e), spec)))
}

pub fn is_keyword(s: &str) -> bool {
    matches!(
        s,
        "False" | "None" | "True" | "and" | "as" | "assert" | "async" | "await" | "break" | "class" | "continue" | "def"
            | "del" | "elif" | "else" | "except" | "finally" | "for" | "from" | "global" | "if" | "import" | "in"
            | "is" | "lambda" | "nonlocal" | "not" | "or" | "pass" | "raise" | "return" | "try" | "while" | "with"
            | "yield"
    )
}

/// Set the context of an assignment target (and validate it like CPython does).
pub fn set_ctx(e: &mut Expr, ctx: Ctx) -> PR<()> {
    let line = e.line;
    match &mut e.kind {
        EK::Name(_, c) | EK::Attribute(_, _, c) | EK::Subscript(_, _, c) => {
            *c = ctx;
            Ok(())
        }
        EK::Starred(v, c) => {
            *c = ctx;
            set_ctx(v, ctx)
        }
        EK::Tuple(items, c) | EK::List(items, c) => {
            *c = ctx;
            for it in items.iter_mut() {
                set_ctx(it, ctx)?;
            }
            Ok(())
        }
        _ => Err(format!("line {}: cannot assign to expression", line)),
    }
}

/// Parse a whole module.
pub fn parse_module(src: &str) -> PR<Vec<Stmt>> {
    if src.contains('\0') {
        return Err("source code string cannot contain null bytes".to_string());
    }
    let toks = tokenize(src, 1, false)?;
    let mut p = Parser::new(toks);
    p.module()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_python() {
        let src = "import os\nfrom a.b import (c as d, e)\n\n@app.route('/x')\ndef f(a, /, b=1, *args, c, d=2, **kw) -> int:\n    x = [i for i in range(3) if i]\n    y = {k: v for k, v in kw.items()}\n    z = f\"{a!r:>{b}} {x['k']}\"\n    if (m := len(x)) > 2 and not y:\n        return lambda q, *r: q\n    elif a is not None:\n        pass\n    else:\n        del x[0], y\n    try:\n        with open(a) as fh, open(b) as g:\n            print(fh.read(), sep='')\n    except (OSError, ValueError) as e:\n        raise RuntimeError() from e\n    finally:\n        a += 1\n    return x[1:2, ::3]\n";
        let body = parse_module(src).expect("parse");
        assert_eq!(body.len(), 3);
        match &body[2].kind {
            SK::FunctionDef { name, args, decorators, .. } => {
                assert_eq!(name, "f");
                assert_eq!(args.posonly.len(), 1);
                assert_eq!(args.kwonly.len(), 2);
                assert_eq!(decorators.len(), 1);
                assert_eq!(body[2].line, 5);
                assert_eq!(body[2].end_line, 22);
            }
            _ => panic!("expected def"),
        }
    }

    #[test]
    fn fstring_nested_quotes() {
        let body = parse_module("x = f\"{d[\"k\"]} {y:{w}}\"\n").expect("parse");
        match &body[0].kind {
            SK::Assign(_, v) => match &v.kind {
                EK::JoinedStr(parts) => assert_eq!(parts.len(), 2),
                _ => panic!("expected JoinedStr"),
            },
            _ => panic!(),
        }
    }

    #[test]
    fn fstring_backslash_brace_and_named_escape() {
        assert!(parse_module("P = rf'`[^`]*{K}[^`]*\\$\\{{'\nQ = f'\\N{EM DASH} {x}'\n").is_ok());
    }

    #[test]
    fn rejects_invalid() {
        assert!(parse_module("def f(:\n  pass\n").is_err());
        assert!(parse_module("f() = 1\n").is_err());
        assert!(parse_module("if x:\npass\n").is_err());
    }

    #[test]
    fn match_statement() {
        let body = parse_module("match cmd:\n    case [x, y]:\n        pass\n    case _:\n        pass\n").expect("parse");
        match &body[0].kind {
            SK::Match { cases, .. } => {
                assert_eq!(cases.len(), 2);
                assert!(!cases[0].wildcard);
                assert!(cases[1].wildcard);
            }
            _ => panic!(),
        }
    }
}
