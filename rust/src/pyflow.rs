//! Code Cleaner v2.0 (Rust) - Python control-flow graph, taint engine and bug hunter (port of code_cleaner/dataflow/python_cfg.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! Statement-level CFG with labelled branch edges, loop back edges, exception edges and match
//! fan-out; a forward fixpoint computing reaching definitions, taint (first source, shortest step
//! list) and "may be None" facts with guard refinement on branch edges; then the bug checks.

use crate::findings::{step, Finding, FunctionInfo, Step};
use crate::pyast::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const SOURCE_ATTRS: [&str; 17] = [
    "sys.argv", "sys.stdin", "os.environ", "os.getenv", "request.args", "request.form", "request.values",
    "request.json", "request.data", "request.cookies", "request.headers", "request.files", "request.GET",
    "request.POST", "request.body", "request.query_params", "request.path_params",
];
const SOURCE_METHODS: [&str; 2] = ["recv", "recvfrom"];
const SANITIZERS: [&str; 19] = [
    "int", "float", "bool", "len", "abs", "round", "ord", "shlex.quote", "pipes.quote", "os.path.basename",
    "secure_filename", "werkzeug.utils.secure_filename", "html.escape", "re.escape", "urllib.parse.quote",
    "urllib.parse.quote_plus", "ipaddress.ip_address", "uuid.UUID", "",
];
const VALIDATOR_METHODS: [&str; 7] = ["isdigit", "isalnum", "isnumeric", "isdecimal", "isidentifier", "isalpha", "startswith"];
const VALIDATOR_FUNCS: [&str; 2] = ["re.fullmatch", "re.match"];
const ROUTE_SUFFIXES: [&str; 7] = [".route", ".get", ".post", ".put", ".delete", ".patch", ".websocket"];
// (rule, kind, name, positional index, keyword, condition)
const SINKS: &[(&str, &str, &str, usize, &str, &str)] = &[
    ("PY-TAINT-SQLI", "method", "execute", 0, "sql", ""),
    ("PY-TAINT-SQLI", "method", "executemany", 0, "sql", ""),
    ("PY-TAINT-SQLI", "method", "executescript", 0, "sql", ""),
    ("PY-TAINT-CMDI", "func", "os.system", 0, "command", ""),
    ("PY-TAINT-CMDI", "func", "os.popen", 0, "cmd", ""),
    ("PY-TAINT-CMDI", "func", "subprocess.getoutput", 0, "cmd", ""),
    ("PY-TAINT-CMDI", "func", "subprocess.getstatusoutput", 0, "cmd", ""),
    ("PY-TAINT-CMDI", "func", "subprocess.run", 0, "args", "shell"),
    ("PY-TAINT-CMDI", "func", "subprocess.call", 0, "args", "shell"),
    ("PY-TAINT-CMDI", "func", "subprocess.check_call", 0, "args", "shell"),
    ("PY-TAINT-CMDI", "func", "subprocess.check_output", 0, "args", "shell"),
    ("PY-TAINT-CMDI", "func", "subprocess.Popen", 0, "args", "shell"),
    ("PY-TAINT-PATH", "func", "open", 0, "file", ""),
    ("PY-TAINT-PATH", "func", "io.open", 0, "file", ""),
    ("PY-TAINT-PATH", "func", "os.remove", 0, "path", ""),
    ("PY-TAINT-PATH", "func", "os.unlink", 0, "path", ""),
    ("PY-TAINT-PATH", "func", "os.rmdir", 0, "path", ""),
    ("PY-TAINT-PATH", "func", "os.listdir", 0, "path", ""),
    ("PY-TAINT-PATH", "func", "os.makedirs", 0, "name", ""),
    ("PY-TAINT-PATH", "func", "shutil.rmtree", 0, "path", ""),
    ("PY-TAINT-PATH", "func", "shutil.copy", 0, "src", ""),
    ("PY-TAINT-PATH", "func", "shutil.copyfile", 0, "src", ""),
    ("PY-TAINT-PATH", "func", "shutil.move", 0, "src", ""),
    ("PY-TAINT-PATH", "func", "send_file", 0, "path_or_file", ""),
    ("PY-TAINT-PATH", "func", "flask.send_file", 0, "path_or_file", ""),
    ("PY-TAINT-DESER", "func", "pickle.loads", 0, "data", ""),
    ("PY-TAINT-DESER", "func", "pickle.load", 0, "file", ""),
    ("PY-TAINT-DESER", "func", "marshal.loads", 0, "data", ""),
    ("PY-TAINT-DESER", "func", "marshal.load", 0, "file", ""),
    ("PY-TAINT-DESER", "func", "dill.loads", 0, "str", ""),
    ("PY-TAINT-DESER", "func", "yaml.unsafe_load", 0, "stream", ""),
    ("PY-TAINT-DESER", "func", "yaml.load", 0, "stream", "unsafe_yaml"),
    ("PY-TAINT-DESER", "func", "jsonpickle.decode", 0, "string", ""),
    ("PY-TAINT-EVAL", "func", "eval", 0, "source", ""),
    ("PY-TAINT-EVAL", "func", "exec", 0, "source", ""),
    ("PY-TAINT-SSRF", "func", "requests.get", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "requests.post", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "requests.put", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "requests.delete", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "requests.head", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "requests.patch", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "requests.request", 1, "url", ""),
    ("PY-TAINT-SSRF", "func", "urllib.request.urlopen", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "urlopen", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "httpx.get", 0, "url", ""),
    ("PY-TAINT-SSRF", "func", "httpx.post", 0, "url", ""),
];
const OPTIONAL_METHODS: [&str; 3] = ["match", "search", "fullmatch"];
const OPTIONAL_FUNCS: [&str; 2] = ["os.getenv", "shutil.which"];
const GET_NOT_OPTIONAL: [&str; 8] = ["requests", "httpx", "session", "client", "self", "app", "router", "api"];
const OPENERS: [&str; 15] = [
    "open", "io.open", "codecs.open", "socket.socket", "socket.create_connection", "sqlite3.connect",
    "urllib.request.urlopen", "urlopen", "tempfile.NamedTemporaryFile", "tempfile.TemporaryFile", "zipfile.ZipFile",
    "tarfile.open", "gzip.open", "bz2.open", "lzma.open",
];
const STR_PURE: [&str; 17] = [
    "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "casefold", "swapcase", "zfill",
    "removeprefix", "removesuffix", "center", "ljust", "rjust", "expandtabs", "format",
];
const MUTATORS: [&str; 13] = [
    "append", "extend", "insert", "update", "add", "setdefault", "pop", "remove", "clear", "discard", "popitem",
    "sort", "reverse",
];

fn sink_kind(rule: &str) -> &'static str {
    match rule {
        "PY-TAINT-SQLI" => "SQL injection",
        "PY-TAINT-CMDI" => "Command injection",
        "PY-TAINT-PATH" => "Path traversal",
        "PY-TAINT-DESER" => "Unsafe deserialization",
        "PY-TAINT-EVAL" => "Code injection",
        _ => "SSRF",
    }
}

/// TaintInfo = (source line, source description, path of (line, var)). Ordering = Python tuple order.
pub type TaintInfo = (u32, String, Vec<(u32, String)>);
type NoneInfo = (u32, String);

// ----------------------------------------------------------------------------- generic tree walking
#[derive(Clone, Copy)]
pub enum N<'a> {
    E(&'a Expr),
    S(&'a Stmt),
    H(&'a Handler),
    C(&'a Comp),
    K(&'a Keyword),
    A(&'a Arguments),
    G(&'a Arg),
    W(&'a WithItem),
    M(&'a Case),
}

impl N<'_> {
    pub fn id(&self) -> usize {
        match self {
            N::E(x) => *x as *const Expr as usize,
            N::S(x) => *x as *const Stmt as usize,
            N::H(x) => *x as *const Handler as usize,
            N::C(x) => *x as *const Comp as usize,
            N::K(x) => *x as *const Keyword as usize,
            N::A(x) => *x as *const Arguments as usize,
            N::G(x) => *x as *const Arg as usize,
            N::W(x) => *x as *const WithItem as usize,
            N::M(x) => *x as *const Case as usize,
        }
    }
    fn is_scope(&self) -> bool {
        matches!(self, N::S(Stmt { kind: SK::FunctionDef { .. } | SK::ClassDef { .. }, .. }))
    }
}

fn push_e<'a>(out: &mut Vec<N<'a>>, e: &'a Expr) {
    out.push(N::E(e));
}
fn push_oe<'a>(out: &mut Vec<N<'a>>, e: &'a Option<Expr>) {
    if let Some(x) = e {
        out.push(N::E(x));
    }
}
fn push_ob<'a>(out: &mut Vec<N<'a>>, e: &'a Option<Box<Expr>>) {
    if let Some(x) = e {
        out.push(N::E(x));
    }
}
fn push_body<'a>(out: &mut Vec<N<'a>>, b: &'a [Stmt]) {
    for s in b {
        out.push(N::S(s));
    }
}
fn push_comps<'a>(out: &mut Vec<N<'a>>, cs: &'a [Comp]) {
    for c in cs {
        out.push(N::C(c));
    }
}

/// ast.iter_child_nodes, in field order.
pub fn children(n: N<'_>) -> Vec<N<'_>> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut o = Vec::new();
    match n {
        N::S(s) => match &s.kind {
            SK::FunctionDef { args, body, decorators, returns, .. } => {
                o.push(N::A(args));
                push_body(&mut o, body);
                for d in decorators {
                    push_e(&mut o, d);
                }
                push_oe(&mut o, returns);
            }
            SK::ClassDef { bases, keywords, body, decorators, .. } => {
                for b in bases {
                    push_e(&mut o, b);
                }
                for k in keywords {
                    o.push(N::K(k));
                }
                push_body(&mut o, body);
                for d in decorators {
                    push_e(&mut o, d);
                }
            }
            SK::Return(v) => push_oe(&mut o, v),
            SK::Delete(ts) => {
                for t in ts {
                    push_e(&mut o, t);
                }
            }
            SK::Assign(ts, v) => {
                for t in ts {
                    push_e(&mut o, t);
                }
                push_e(&mut o, v);
            }
            SK::AugAssign(t, _, v) => {
                push_e(&mut o, t);
                push_e(&mut o, v);
            }
            SK::AnnAssign(t, a, v) => {
                push_e(&mut o, t);
                push_e(&mut o, a);
                push_oe(&mut o, v);
            }
            SK::For { target, iter, body, orelse } => {
                push_e(&mut o, target);
                push_e(&mut o, iter);
                push_body(&mut o, body);
                push_body(&mut o, orelse);
            }
            SK::While { test, body, orelse } | SK::If { test, body, orelse } => {
                push_e(&mut o, test);
                push_body(&mut o, body);
                push_body(&mut o, orelse);
            }
            SK::With { items, body } => {
                for it in items {
                    o.push(N::W(it));
                }
                push_body(&mut o, body);
            }
            SK::Match { subject, cases } => {
                push_e(&mut o, subject);
                for c in cases {
                    o.push(N::M(c));
                }
            }
            SK::Raise(e, c) => {
                push_oe(&mut o, e);
                push_oe(&mut o, c);
            }
            SK::Try { body, handlers, orelse, finalbody } => {
                push_body(&mut o, body);
                for h in handlers {
                    o.push(N::H(h));
                }
                push_body(&mut o, orelse);
                push_body(&mut o, finalbody);
            }
            SK::Assert(t, m) => {
                push_e(&mut o, t);
                push_oe(&mut o, m);
            }
            SK::Expr(e) => push_e(&mut o, e),
            _ => {}
        },
        N::H(h) => {
            push_oe(&mut o, &h.typ);
            push_body(&mut o, &h.body);
        }
        N::M(c) => {
            push_oe(&mut o, &c.guard);
            push_body(&mut o, &c.body);
        }
        N::W(w) => {
            push_e(&mut o, &w.context);
            push_oe(&mut o, &w.vars);
        }
        N::C(c) => {
            push_e(&mut o, &c.target);
            push_e(&mut o, &c.iter);
            for i in &c.ifs {
                push_e(&mut o, i);
            }
        }
        N::K(k) => push_e(&mut o, &k.value),
        N::A(a) => {
            for x in &a.posonly {
                o.push(N::G(x));
            }
            for x in &a.args {
                o.push(N::G(x));
            }
            if let Some(x) = &a.vararg {
                o.push(N::G(x));
            }
            for x in &a.kwonly {
                o.push(N::G(x));
            }
            for d in a.kw_defaults.iter().flatten() {
                push_e(&mut o, d);
            }
            if let Some(x) = &a.kwarg {
                o.push(N::G(x));
            }
            for d in &a.defaults {
                push_e(&mut o, d);
            }
        }
        N::G(g) => push_oe(&mut o, &g.annotation),
        N::E(e) => match &e.kind {
            EK::Attribute(v, _, _) | EK::Starred(v, _) | EK::Await(v) | EK::YieldFrom(v) | EK::UnaryOp(_, v) => {
                push_e(&mut o, v)
            }
            EK::Subscript(v, s, _) => {
                push_e(&mut o, v);
                push_e(&mut o, s);
            }
            EK::Call(f, args, kws) => {
                push_e(&mut o, f);
                for a in args {
                    push_e(&mut o, a);
                }
                for k in kws {
                    o.push(N::K(k));
                }
            }
            EK::JoinedStr(vs) | EK::Set(vs) | EK::Tuple(vs, _) | EK::List(vs, _) | EK::BoolOp(_, vs) => {
                for v in vs {
                    push_e(&mut o, v);
                }
            }
            EK::FormattedValue(v, spec) => {
                push_e(&mut o, v);
                push_ob(&mut o, spec);
            }
            EK::BinOp(l, _, r) => {
                push_e(&mut o, l);
                push_e(&mut o, r);
            }
            EK::Compare(l, _, cs) => {
                push_e(&mut o, l);
                for c in cs {
                    push_e(&mut o, c);
                }
            }
            EK::IfExp(t, b, x) => {
                push_e(&mut o, t);
                push_e(&mut o, b);
                push_e(&mut o, x);
            }
            EK::Lambda(a, b) => {
                o.push(N::A(a));
                push_e(&mut o, b);
            }
            EK::NamedExpr(t, v) => {
                push_e(&mut o, t);
                push_e(&mut o, v);
            }
            EK::Dict(ks, vs) => {
                for k in ks.iter().flatten() {
                    push_e(&mut o, k);
                }
                for v in vs {
                    push_e(&mut o, v);
                }
            }
            EK::ListComp(e1, cs) | EK::SetComp(e1, cs) | EK::GeneratorExp(e1, cs) => {
                push_e(&mut o, e1);
                push_comps(&mut o, cs);
            }
            EK::DictComp(k, v, cs) => {
                push_e(&mut o, k);
                push_e(&mut o, v);
                push_comps(&mut o, cs);
            }
            EK::Slice(a, b, c) => {
                push_ob(&mut o, a);
                push_ob(&mut o, b);
                push_ob(&mut o, c);
            }
            EK::Yield(v) => push_ob(&mut o, v),
            EK::Name(..) | EK::Constant(_) => {}
        },
    }
    o
}

/// ast.walk (breadth-first, every node).
fn walk_all<'a>(roots: Vec<N<'a>>) -> Vec<N<'a>> {
    let mut out = Vec::new();
    let mut q: std::collections::VecDeque<N<'a>> = roots.into_iter().collect();
    while let Some(n) = q.pop_front() {
        out.push(n);
        for c in children(n) {
            q.push_back(c);
        }
    }
    out
}

/// Nodes of a unit (pre-order), not descending into nested function/class definitions.
pub fn iter_scope<'a>(roots: &[N<'a>]) -> Vec<N<'a>> {
    let mut out = Vec::new();
    let mut stack: Vec<N<'a>> = roots.iter().rev().copied().collect();
    while let Some(n) = stack.pop() {
        out.push(n);
        if n.is_scope() {
            continue;
        }
        let ch = children(n);
        for c in ch.into_iter().rev() {
            stack.push(c);
        }
    }
    out
}

// ----------------------------------------------------------------------------- helpers
pub fn dotted(e: &Expr) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let mut cur = e;
    loop {
        match &cur.kind {
            EK::Attribute(v, a, _) => {
                parts.push(a);
                cur = v;
            }
            EK::Name(n, _) => {
                parts.push(n);
                parts.reverse();
                return Some(parts.join("."));
            }
            _ => return None,
        }
    }
}

fn call_desc(func: &Expr) -> String {
    if let Some(d) = dotted(func) {
        return d + "()";
    }
    if let EK::Attribute(_, a, _) = &func.kind {
        return format!(".{}()", a);
    }
    "<call>()".to_string()
}

fn is_sanitizer(e: &Expr) -> bool {
    if let EK::Call(f, _, _) = &e.kind {
        if let Some(d) = dotted(f) {
            return !d.is_empty() && SANITIZERS.contains(&d.as_str());
        }
    }
    false
}

fn walk_taint_nodes(n: N, names: &mut Vec<String>, sources: &mut Vec<(u32, String)>) {
    if let N::E(e) = n {
        if is_sanitizer(e) {
            return;
        }
        match &e.kind {
            EK::Name(id, _) => names.push(id.clone()),
            EK::Attribute(_, attr, _) => {
                let d = dotted(e);
                if d.as_ref().map(|d| SOURCE_ATTRS.contains(&d.as_str())).unwrap_or(false) {
                    sources.push((e.line, d.unwrap_or_default()));
                } else if SOURCE_METHODS.contains(&attr.as_str()) {
                    sources.push((e.line, format!("network data (.{})", attr)));
                }
            }
            EK::Call(f, _, _) => {
                if let EK::Name(id, _) = &f.kind {
                    if id == "input" {
                        sources.push((e.line, "input()".to_string()));
                    }
                }
            }
            _ => {}
        }
    }
    for c in children(n) {
        walk_taint_nodes(c, names, sources);
    }
}

fn taint_of(e: Option<&Expr>, state: &BTreeMap<String, TaintInfo>) -> Option<TaintInfo> {
    let e = e?;
    let mut names = Vec::new();
    let mut sources = Vec::new();
    walk_taint_nodes(N::E(e), &mut names, &mut sources);
    let mut best: Option<TaintInfo> = None;
    let mut consider = |c: TaintInfo| {
        if best.as_ref().map(|b| c < *b).unwrap_or(true) {
            best = Some(c);
        }
    };
    for n in &names {
        if let Some(v) = state.get(n) {
            consider(v.clone());
        }
    }
    for (ln, desc) in sources {
        consider((ln, desc, Vec::new()));
    }
    best
}

fn extend(info: &TaintInfo, line: u32, var: &str) -> TaintInfo {
    if info.2.iter().any(|(l, v)| *l == line && v == var) {
        return info.clone();
    }
    let mut p = info.2.clone();
    p.push((line, var.to_string()));
    (info.0, info.1.clone(), p)
}

fn target_names(t: &Expr) -> Vec<(String, bool)> {
    match &t.kind {
        EK::Name(id, _) => vec![(id.clone(), true)],
        EK::Starred(v, _) => target_names(v),
        EK::Tuple(es, _) | EK::List(es, _) => es.iter().flat_map(target_names).collect(),
        EK::Attribute(v, _, _) | EK::Subscript(v, _, _) => {
            let mut base: &Expr = v;
            while let EK::Attribute(b, _, _) | EK::Subscript(b, _, _) = &base.kind {
                base = b;
            }
            if let EK::Name(id, _) = &base.kind {
                vec![(id.clone(), false)]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn optional_call_desc(v: &Expr) -> Option<String> {
    if let EK::Call(func, args, kws) = &v.kind {
        let d = dotted(func);
        if let Some(d) = &d {
            if OPTIONAL_FUNCS.contains(&d.as_str()) && args.len() == 1 && kws.is_empty() {
                return Some(format!("{}()", d));
            }
        }
        if let EK::Attribute(recv, attr, _) = &func.kind {
            if OPTIONAL_METHODS.contains(&attr.as_str()) {
                return Some(call_desc(func));
            }
            if attr == "get" && args.len() == 1 && kws.is_empty() {
                if let Some(r) = dotted(recv) {
                    let last = r.rsplit('.').next().unwrap_or("");
                    if !GET_NOT_OPTIONAL.contains(&last) {
                        return Some(call_desc(func));
                    }
                }
            }
        }
    }
    None
}

fn opt_info(v: &Expr) -> Option<NoneInfo> {
    optional_call_desc(v).map(|d| (v.line, d))
}

fn guard_var(e: &Expr) -> Option<String> {
    if let EK::Name(id, _) = &e.kind {
        Some(id.clone())
    } else {
        None
    }
}

fn combine(parts: Vec<BTreeSet<String>>, conj: bool) -> BTreeSet<String> {
    if conj {
        let mut out = BTreeSet::new();
        for p in parts {
            out.extend(p);
        }
        out
    } else {
        let mut it = parts.into_iter();
        let mut out = it.next().unwrap_or_default();
        for p in it {
            out = out.intersection(&p).cloned().collect();
        }
        out
    }
}

/// Names whose taint is cleared on the edge where 'test' evaluates to 'branch'.
pub fn cleared_by(test: &Expr, branch: bool) -> BTreeSet<String> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut out = BTreeSet::new();
    match &test.kind {
        EK::UnaryOp(op, v) if op == "not" => return cleared_by(v, !branch),
        EK::BoolOp(and, vals) => {
            let parts = vals.iter().map(|v| cleared_by(v, branch)).collect();
            return combine(parts, *and == branch);
        }
        EK::Compare(left, ops, _) if ops.len() == 1 => {
            if let Some(v) = guard_var(left) {
                if (ops[0] == "in" && branch) || (ops[0] == "not in" && !branch) {
                    out.insert(v);
                }
            }
        }
        EK::Call(func, args, _) if branch => {
            let d = dotted(func);
            if let EK::Attribute(recv, attr, _) = &func.kind {
                if VALIDATOR_METHODS.contains(&attr.as_str()) {
                    if let Some(v) = guard_var(recv) {
                        out.insert(v);
                        return out;
                    }
                }
            }
            let dv = d.as_deref().unwrap_or("\u{0}");
            if VALIDATOR_FUNCS.contains(&dv) && args.len() >= 2 {
                if let Some(v) = guard_var(&args[1]) {
                    out.insert(v);
                    return out;
                }
            }
            if let EK::Attribute(_, attr, _) = &func.kind {
                if (attr == "fullmatch" || attr == "match") && !VALIDATOR_FUNCS.contains(&dv) && !args.is_empty() {
                    if let Some(v) = guard_var(&args[0]) {
                        out.insert(v);
                        return out;
                    }
                }
            }
            if let EK::Name(id, _) = &func.kind {
                if id == "isinstance" && !args.is_empty() {
                    if let Some(v) = guard_var(&args[0]) {
                        out.insert(v);
                        return out;
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Names known not to be None on the edge where 'test' evaluates to 'branch'.
pub fn nonnone_by(test: &Expr, branch: bool) -> BTreeSet<String> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut out = BTreeSet::new();
    match &test.kind {
        EK::UnaryOp(op, v) if op == "not" => return nonnone_by(v, !branch),
        EK::BoolOp(and, vals) => {
            let parts = vals.iter().map(|v| nonnone_by(v, branch)).collect();
            return combine(parts, *and == branch);
        }
        EK::Name(id, _) => {
            if branch {
                out.insert(id.clone());
            }
        }
        EK::NamedExpr(t, _) => {
            if let EK::Name(id, _) = &t.kind {
                if branch {
                    out.insert(id.clone());
                }
            }
        }
        EK::Compare(left, ops, comps) if ops.len() == 1 && matches!(comps[0].kind, EK::Constant(Const::None)) => {
            let name = match &left.kind {
                EK::Name(id, _) => Some(id.clone()),
                EK::NamedExpr(t, _) => guard_var(t),
                _ => None,
            };
            if let Some(nm) = name {
                if (ops[0] == "is not" && branch) || (ops[0] == "is" && !branch) {
                    out.insert(nm);
                }
            }
        }
        EK::Call(func, args, _) => {
            if let EK::Name(id, _) = &func.kind {
                if id == "isinstance" && branch {
                    if let Some(a0) = args.first() {
                        if let EK::Name(v, _) = &a0.kind {
                            out.insert(v.clone());
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

fn const_truthy(c: &Const) -> bool {
    match c {
        Const::True | Const::Ellipsis => true,
        Const::False | Const::None => false,
        Const::Str(ne) | Const::Bytes(ne) => *ne,
        Const::Num(t) => {
            let s: String = t.chars().filter(|c| *c != '_').collect::<String>().to_ascii_lowercase();
            let s = s.trim_end_matches('j');
            if let Some(h) = s.strip_prefix("0x") {
                return u128::from_str_radix(h, 16).map(|v| v != 0).unwrap_or(true);
            }
            if let Some(h) = s.strip_prefix("0o") {
                return u128::from_str_radix(h, 8).map(|v| v != 0).unwrap_or(true);
            }
            if let Some(h) = s.strip_prefix("0b") {
                return u128::from_str_radix(h, 2).map(|v| v != 0).unwrap_or(true);
            }
            s.parse::<f64>().map(|v| v != 0.0).unwrap_or(true)
        }
    }
}

// ----------------------------------------------------------------------------- CFG
type Guard<'a> = Option<(&'a Expr, bool)>;

#[derive(Clone, Copy)]
pub enum NS<'a> {
    None,
    S(&'a Stmt),
    H(&'a Handler),
}

pub struct Node<'a> {
    pub idx: usize,
    pub kind: &'static str,
    pub line: u32,
    pub stmt: NS<'a>,
    pub exprs: Vec<&'a Expr>,
    pub succ: Vec<(usize, Guard<'a>)>,
    pub pred: Vec<(usize, Guard<'a>)>,
}

fn same_guard(a: &Guard, b: &Guard) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some((x, bx)), Some((y, by))) => std::ptr::eq(*x, *y) && bx == by,
        _ => false,
    }
}

pub struct Cfg<'a> {
    pub nodes: Vec<Node<'a>>,
    pub entry: usize,
    pub exit: usize,
    loops: Vec<(usize, Vec<usize>)>,
    handlers: Vec<Vec<usize>>,
}

type Preds<'a> = Vec<(usize, Guard<'a>)>;

impl<'a> Cfg<'a> {
    pub fn build(body: &'a [Stmt], line: u32) -> Cfg<'a> {
        let mut c = Cfg { nodes: Vec::new(), entry: 0, exit: 1, loops: Vec::new(), handlers: Vec::new() };
        c.entry = c.new_node("entry", line, NS::None, Vec::new());
        c.exit = c.new_node("exit", line, NS::None, Vec::new());
        let exits = c.seq(body, vec![(c.entry, None)]);
        let ex = c.exit;
        for (n, g) in exits {
            c.edge(n, ex, g);
        }
        c
    }

    fn new_node(&mut self, kind: &'static str, line: u32, stmt: NS<'a>, exprs: Vec<&'a Expr>) -> usize {
        let idx = self.nodes.len();
        self.nodes.push(Node { idx, kind, line, stmt, exprs, succ: Vec::new(), pred: Vec::new() });
        idx
    }

    fn edge(&mut self, a: usize, b: usize, g: Guard<'a>) {
        self.nodes[a].succ.push((b, g));
        self.nodes[b].pred.push((a, g));
    }

    fn link(&mut self, preds: &Preds<'a>, node: usize) {
        for (p, g) in preds.clone() {
            self.edge(p, node, g);
        }
    }

    fn raise_targets(&self) -> Vec<usize> {
        self.handlers.last().cloned().unwrap_or_else(|| vec![self.exit])
    }

    fn seq(&mut self, stmts: &'a [Stmt], mut preds: Preds<'a>) -> Preds<'a> {
        for s in stmts {
            preds = self.stmt(s, preds);
        }
        preds
    }

    fn stmt(&mut self, s: &'a Stmt, preds: Preds<'a>) -> Preds<'a> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        let line = s.line;
        match &s.kind {
            SK::If { test, body, orelse } => {
                let t = self.new_node("test", line, NS::S(s), vec![test]);
                self.link(&preds, t);
                let mut out = self.seq(body, vec![(t, Some((test, true)))]);
                if !orelse.is_empty() {
                    out.extend(self.seq(orelse, vec![(t, Some((test, false)))]));
                } else {
                    out.push((t, Some((test, false))));
                }
                out
            }
            SK::While { test, body, orelse } => {
                let t = self.new_node("test", line, NS::S(s), vec![test]);
                self.link(&preds, t);
                self.loops.push((t, Vec::new()));
                let body_out = self.seq(body, vec![(t, Some((test, true)))]);
                let (_, breaks) = self.loops.pop().unwrap_or((t, Vec::new()));
                for (n, g) in body_out {
                    self.edge(n, t, g);
                }
                let always = matches!(&test.kind, EK::Constant(c) if const_truthy(c));
                let mut out = if always { Vec::new() } else { self.seq(orelse, vec![(t, Some((test, false)))]) };
                out.extend(breaks.into_iter().map(|b| (b, None)));
                out
            }
            SK::For { iter, body, orelse, .. } => {
                let f = self.new_node("for", line, NS::S(s), vec![iter]);
                self.link(&preds, f);
                self.loops.push((f, Vec::new()));
                let body_out = self.seq(body, vec![(f, None)]);
                let (_, breaks) = self.loops.pop().unwrap_or((f, Vec::new()));
                for (n, g) in body_out {
                    self.edge(n, f, g);
                }
                let mut out = self.seq(orelse, vec![(f, None)]);
                out.extend(breaks.into_iter().map(|b| (b, None)));
                out
            }
            SK::With { items, body } => {
                let w = self.new_node("with", line, NS::S(s), items.iter().map(|it| &it.context).collect());
                self.link(&preds, w);
                self.seq(body, vec![(w, None)])
            }
            SK::Try { .. } => self.try_stmt(s, preds),
            SK::Match { subject, cases } => {
                let m = self.new_node("match", line, NS::S(s), vec![subject]);
                self.link(&preds, m);
                let mut out = Vec::new();
                let mut wildcard = false;
                for c in cases {
                    if c.wildcard {
                        wildcard = true;
                    }
                    out.extend(self.seq(&c.body, vec![(m, None)]));
                }
                if !wildcard {
                    out.push((m, None));
                }
                out
            }
            SK::FunctionDef { .. } | SK::ClassDef { .. } => {
                let n = self.new_node("def", line, NS::S(s), Vec::new());
                self.link(&preds, n);
                vec![(n, None)]
            }
            _ => {
                let n = self.new_node("stmt", line, NS::S(s), simple_exprs(s));
                self.link(&preds, n);
                match &s.kind {
                    SK::Return(_) => {
                        let ex = self.exit;
                        self.edge(n, ex, None);
                        Vec::new()
                    }
                    SK::Raise(..) => {
                        for h in self.raise_targets() {
                            self.edge(n, h, None);
                        }
                        Vec::new()
                    }
                    SK::Break if !self.loops.is_empty() => {
                        if let Some(l) = self.loops.last_mut() {
                            l.1.push(n);
                        }
                        Vec::new()
                    }
                    SK::Continue if !self.loops.is_empty() => {
                        let head = self.loops.last().map(|l| l.0).unwrap_or(self.exit);
                        self.edge(n, head, None);
                        Vec::new()
                    }
                    SK::Assert(test, _) => {
                        for h in self.raise_targets() {
                            self.edge(n, h, Some((test, false)));
                        }
                        vec![(n, Some((test, true)))]
                    }
                    _ => vec![(n, None)],
                }
            }
        }
    }

    fn try_stmt(&mut self, s: &'a Stmt, preds: Preds<'a>) -> Preds<'a> {
        let (body, handlers, orelse, finalbody) = match &s.kind {
            SK::Try { body, handlers, orelse, finalbody } => (body, handlers, orelse, finalbody),
            _ => return preds,
        };
        let mut handler_nodes = Vec::new();
        for h in handlers {
            let exprs = h.typ.iter().collect();
            handler_nodes.push(self.new_node("handler", h.line, NS::H(h), exprs));
        }
        let fin = if finalbody.is_empty() { None } else { Some(self.new_node("nop", finalbody[0].line, NS::S(s), Vec::new())) };
        let targets: Vec<usize> = if !handler_nodes.is_empty() {
            handler_nodes.clone()
        } else if let Some(f) = fin {
            vec![f]
        } else {
            self.raise_targets()
        };
        let first = self.nodes.len();
        self.handlers.push(targets.clone());
        let body_out = self.seq(body, preds);
        self.handlers.pop();
        let last = self.nodes.len();
        for k in first..last {
            if self.nodes[k].kind != "handler" && !targets.contains(&k) {
                for &t in &targets {
                    let exists = self.nodes[k].succ.iter().any(|(b, g)| *b == t && same_guard(g, &None));
                    if !exists {
                        self.edge(k, t, None);
                    }
                }
            }
        }
        let mut out = self.seq(orelse, body_out);
        for (h, hn) in handlers.iter().zip(handler_nodes.iter()) {
            if let Some(f) = fin {
                self.handlers.push(vec![f]);
            }
            out.extend(self.seq(&h.body, vec![(*hn, None)]));
            if fin.is_some() {
                self.handlers.pop();
            }
        }
        if let Some(f) = fin {
            self.link(&out, f);
            out = self.seq(finalbody, vec![(f, None)]);
        }
        out
    }

    /// Maximal chains of nodes with a single predecessor/successor.
    pub fn basic_blocks(&self) -> Vec<Vec<usize>> {
        let mut blocks = Vec::new();
        let mut seen = HashSet::new();
        for n in &self.nodes {
            if seen.contains(&n.idx) {
                continue;
            }
            if n.pred.len() == 1 && self.nodes[n.pred[0].0].succ.len() == 1 && !seen.contains(&n.pred[0].0) && n.pred[0].0 != n.idx {
                continue;
            }
            let mut block = vec![n.idx];
            seen.insert(n.idx);
            let mut cur = n;
            while cur.succ.len() == 1 {
                let nxt = &self.nodes[cur.succ[0].0];
                if nxt.pred.len() != 1 || seen.contains(&nxt.idx) {
                    break;
                }
                block.push(nxt.idx);
                seen.insert(nxt.idx);
                cur = nxt;
            }
            blocks.push(block);
        }
        for n in &self.nodes {
            if !seen.contains(&n.idx) {
                blocks.push(vec![n.idx]);
                seen.insert(n.idx);
            }
        }
        blocks
    }
}

fn simple_exprs(s: &Stmt) -> Vec<&Expr> {
    match &s.kind {
        SK::Assign(ts, v) => {
            let mut o: Vec<&Expr> = ts.iter().collect();
            o.push(v);
            o
        }
        SK::AugAssign(t, _, v) => vec![t, v],
        SK::AnnAssign(t, _, v) => {
            let mut o = vec![t];
            if let Some(x) = v {
                o.push(x);
            }
            o
        }
        SK::Expr(v) => vec![v],
        SK::Return(v) => v.iter().collect(),
        SK::Raise(e, c) => e.iter().chain(c.iter()).collect(),
        SK::Assert(t, m) => {
            let mut o = vec![t];
            if let Some(x) = m {
                o.push(x);
            }
            o
        }
        SK::Delete(ts) => ts.iter().collect(),
        _ => Vec::new(),
    }
}

// ----------------------------------------------------------------------------- dataflow state
#[derive(Clone, Default, PartialEq)]
pub struct State {
    pub taint: BTreeMap<String, TaintInfo>,
    pub none: BTreeMap<String, NoneInfo>,
    pub rd: BTreeSet<(String, u32)>,
}

fn merge(states: &[State]) -> State {
    let mut out = State::default();
    for st in states {
        for (k, v) in &st.taint {
            if out.taint.get(k).map(|o| v < o).unwrap_or(true) {
                out.taint.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in &st.none {
            if out.none.get(k).map(|o| v < o).unwrap_or(true) {
                out.none.insert(k.clone(), v.clone());
            }
        }
        out.rd.extend(st.rd.iter().cloned());
    }
    out
}

fn refine(st: &State, g: &Guard) -> State {
    let (test, branch) = match g {
        None => return st.clone(),
        Some((t, b)) => (*t, *b),
    };
    let clear = cleared_by(test, branch);
    let nn = nonnone_by(test, branch);
    if clear.is_empty() && nn.is_empty() {
        return st.clone();
    }
    let mut st = st.clone();
    for v in clear {
        st.taint.remove(&v);
    }
    for v in nn {
        st.none.remove(&v);
    }
    st
}

fn bind(st: &mut State, name: &str, info: Option<TaintInfo>, none_info: Option<NoneInfo>, line: u32, strong: bool) {
    if strong {
        st.rd.retain(|d| d.0 != name);
    }
    st.rd.insert((name.to_string(), line));
    if let Some(info) = info {
        let new = extend(&info, line, name);
        if strong || st.taint.get(name).map(|o| new < *o).unwrap_or(true) {
            st.taint.insert(name.to_string(), new);
        }
    } else if strong {
        st.taint.remove(name);
    }
    if strong {
        if let Some(ni) = none_info {
            st.none.insert(name.to_string(), ni);
        } else {
            st.none.remove(name);
        }
    }
}

fn named_exprs(e: &Expr) -> Vec<&Expr> {
    walk_all(vec![N::E(e)])
        .into_iter()
        .filter_map(|n| match n {
            N::E(x) if matches!(x.kind, EK::NamedExpr(..)) => Some(x),
            _ => None,
        })
        .collect()
}

fn transfer(node: &Node, st: &State) -> State {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    if ["entry", "exit", "nop", "test", "match"].contains(&node.kind) && node.exprs.is_empty() {
        return st.clone();
    }
    let mut st = st.clone();
    for e in &node.exprs {
        for ne in named_exprs(e) {
            if let EK::NamedExpr(t, v) = &ne.kind {
                if let EK::Name(id, _) = &t.kind {
                    let info = taint_of(Some(v), &st.taint);
                    bind(&mut st, id, info, opt_info(v), ne.line, true);
                }
            }
        }
    }
    match (node.kind, node.stmt) {
        ("stmt", NS::S(s)) => match &s.kind {
            SK::Assign(targets, value) => {
                let info = taint_of(Some(value), &st.taint);
                let none_info = opt_info(value);
                for t in targets {
                    for (name, strong) in target_names(t) {
                        let ni = if strong && matches!(t.kind, EK::Name(..)) { none_info.clone() } else { None };
                        bind(&mut st, &name, info.clone(), ni, s.line, strong);
                    }
                }
            }
            SK::AnnAssign(target, _, Some(value)) => {
                for (name, strong) in target_names(target) {
                    let info = taint_of(Some(value), &st.taint);
                    let ni = if strong { opt_info(value) } else { None };
                    bind(&mut st, &name, info, ni, s.line, strong);
                }
            }
            SK::AugAssign(target, _, value) => {
                let info = taint_of(Some(value), &st.taint);
                for (name, _strong) in target_names(target) {
                    let old = st.taint.get(&name).cloned();
                    st.rd.insert((name.clone(), s.line));
                    if let Some(i) = &info {
                        let new = extend(i, s.line, &name);
                        let keep = match &old {
                            None => new,
                            Some(o) => {
                                if new < *o {
                                    new
                                } else {
                                    o.clone()
                                }
                            }
                        };
                        st.taint.insert(name.clone(), keep);
                    }
                    st.none.remove(&name);
                }
            }
            SK::Import(names) | SK::ImportFrom(names) => {
                for a in names {
                    let full = a.asname.clone().unwrap_or_else(|| a.name.clone());
                    let name = full.split('.').next().unwrap_or("").to_string();
                    bind(&mut st, &name, None, None, s.line, true);
                }
            }
            SK::Delete(targets) => {
                for t in targets {
                    for (name, strong) in target_names(t) {
                        if strong {
                            st.taint.remove(&name);
                            st.none.remove(&name);
                        }
                    }
                }
            }
            _ => {}
        },
        ("for", NS::S(s)) => {
            if let SK::For { target, iter, .. } = &s.kind {
                let info = taint_of(Some(iter), &st.taint);
                for (name, strong) in target_names(target) {
                    bind(&mut st, &name, info.clone(), None, s.line, strong);
                }
            }
        }
        ("with", NS::S(s)) => {
            if let SK::With { items, .. } = &s.kind {
                for it in items {
                    if let Some(vars) = &it.vars {
                        let info = taint_of(Some(&it.context), &st.taint);
                        for (name, strong) in target_names(vars) {
                            bind(&mut st, &name, info.clone(), None, s.line, strong);
                        }
                    }
                }
            }
        }
        ("handler", NS::H(h)) => {
            if let Some(n) = &h.name {
                bind(&mut st, n, None, None, h.line, true);
            }
        }
        ("def", NS::S(s)) => match &s.kind {
            SK::FunctionDef { name, .. } | SK::ClassDef { name, .. } => bind(&mut st, name, None, None, s.line, true),
            _ => {}
        },
        _ => {}
    }
    st
}

// ----------------------------------------------------------------------------- units
pub struct Unit<'a> {
    pub name: String,
    pub node: Option<&'a Stmt>,
    pub body: &'a [Stmt],
    pub line: u32,
    pub end_line: u32,
    pub params_tainted: BTreeMap<String, TaintInfo>,
    pub walk_roots: Vec<N<'a>>,
}

fn route_handler(decorators: &[Expr]) -> bool {
    for dec in decorators {
        let target = match &dec.kind {
            EK::Call(f, _, _) => &**f,
            _ => dec,
        };
        if let Some(d) = dotted(target) {
            if ROUTE_SUFFIXES.iter().any(|s| d.ends_with(s)) {
                return true;
            }
        }
    }
    false
}

fn visit_units<'a>(body: &'a [Stmt], prefix: &str, units: &mut Vec<Unit<'a>>) {
    for s in body {
        match &s.kind {
            SK::FunctionDef { name, args, body: fbody, decorators, .. } => {
                let full = format!("{}{}", prefix, name);
                let mut tainted = BTreeMap::new();
                if route_handler(decorators) {
                    for a in args.posonly.iter().chain(args.args.iter()).chain(args.kwonly.iter()) {
                        if a.name == "self" || a.name == "cls" {
                            continue;
                        }
                        tainted.insert(a.name.clone(), (s.line, format!("route parameter '{}'", a.name), Vec::new()));
                    }
                }
                units.push(Unit {
                    name: full.clone(),
                    node: Some(s),
                    body: fbody,
                    line: s.line,
                    end_line: s.end_line,
                    params_tainted: tainted,
                    walk_roots: fbody.iter().map(N::S).collect(),
                });
                visit_units(fbody, &format!("{}.", full), units);
            }
            SK::ClassDef { name, body: cbody, .. } => visit_units(cbody, &format!("{}{}.", prefix, name), units),
            _ => {
                let subs: Vec<&'a [Stmt]> = match &s.kind {
                    SK::If { body, orelse, .. } | SK::While { body, orelse, .. } | SK::For { body, orelse, .. } => {
                        vec![body, orelse]
                    }
                    SK::With { body, .. } => vec![body],
                    SK::Try { body, handlers, orelse, finalbody } => {
                        let mut v: Vec<&'a [Stmt]> = vec![body];
                        let mut inner: Vec<&'a [Stmt]> = handlers.iter().map(|h| &h.body[..]).collect();
                        v.push(orelse);
                        v.push(finalbody);
                        // field order: body, orelse, finalbody, handlers
                        let hs = std::mem::take(&mut inner);
                        v.extend(hs);
                        v
                    }
                    SK::Match { cases, .. } => cases.iter().map(|c| &c.body[..]).collect(),
                    _ => Vec::new(),
                };
                for sub in subs {
                    visit_units(sub, prefix, units);
                }
            }
        }
    }
}

pub fn collect_units(top: &[Stmt]) -> Vec<Unit<'_>> {
    let mut units = Vec::new();
    let end = top.iter().map(|s| s.end_line).max().unwrap_or(1);
    let roots = top
        .iter()
        .filter(|s| !matches!(s.kind, SK::FunctionDef { .. } | SK::ClassDef { .. }))
        .map(N::S)
        .collect();
    units.push(Unit { name: "<module>".to_string(), node: None, body: top, line: 1, end_line: end, params_tainted: BTreeMap::new(), walk_roots: roots });
    visit_units(top, "", &mut units);
    units.sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
    units
}

pub fn complexity_of(roots: &[N], include_nested: bool) -> i64 {
    let mut cx = 1i64;
    let mut stack: Vec<N> = roots.to_vec();
    while let Some(n) = stack.pop() {
        if !include_nested && n.is_scope() {
            continue;
        }
        match n {
            N::S(s) => {
                if matches!(s.kind, SK::If { .. } | SK::For { .. } | SK::While { .. }) {
                    cx += 1;
                }
            }
            N::H(_) => cx += 1,
            N::M(_) => cx += 1,
            N::C(c) => cx += 1 + c.ifs.len() as i64,
            N::E(e) => match &e.kind {
                EK::IfExp(..) => cx += 1,
                EK::BoolOp(_, vals) => cx += vals.len() as i64 - 1,
                _ => {}
            },
            _ => {}
        }
        stack.extend(children(n));
    }
    cx
}

// ----------------------------------------------------------------------------- checks
fn sink_hits<'a>(func: &'a Expr, args: &'a [Expr], kws: &'a [Keyword]) -> Vec<(&'static str, Option<&'a Expr>, String)> {
    let mut out = Vec::new();
    let d = dotted(func);
    let attr = match &func.kind {
        EK::Attribute(_, a, _) => Some(a.as_str()),
        _ => None,
    };
    for (rule, kind, name, pos, kw, cond) in SINKS {
        if *kind == "func" && d.as_deref() != Some(*name) {
            continue;
        }
        if *kind == "method" && attr != Some(*name) {
            continue;
        }
        if *cond == "shell"
            && !kws.iter().any(|k| k.arg.as_deref() == Some("shell") && matches!(k.value.kind, EK::Constant(Const::True)))
        {
            continue;
        }
        if *cond == "unsafe_yaml" {
            let mut safe = false;
            for k in kws {
                if k.arg.as_deref() == Some("Loader") {
                    let ld = dotted(&k.value).unwrap_or_default();
                    if ld.contains("Safe") || ld.contains("BaseLoader") {
                        safe = true;
                    }
                }
            }
            if args.len() >= 2 {
                let ld = dotted(&args[1]).unwrap_or_default();
                if ld.contains("Safe") || ld.contains("BaseLoader") {
                    safe = true;
                }
            }
            if safe {
                continue;
            }
        }
        let mut arg = None;
        if args.len() > *pos && !matches!(args[*pos].kind, EK::Starred(..)) {
            arg = Some(&args[*pos]);
        } else {
            for k in kws {
                if k.arg.as_deref() == Some(*kw) {
                    arg = Some(&k.value);
                }
            }
        }
        out.push((*rule, arg, call_desc(func)));
    }
    out
}

fn calls_in(e: &Expr) -> Vec<&Expr> {
    iter_scope(&[N::E(e)])
        .into_iter()
        .filter_map(|n| match n {
            N::E(x) if matches!(x.kind, EK::Call(..)) => Some(x),
            _ => None,
        })
        .collect()
}

fn deref_check(n: N, none: &BTreeMap<String, NoneInfo>, safe: &BTreeSet<String>, hits: &mut Vec<(u32, String, NoneInfo)>) {
    if let N::E(e) = n {
        match &e.kind {
            EK::Lambda(..) => return,
            EK::BoolOp(and, vals) => {
                let mut cur = safe.clone();
                for v in vals {
                    deref_check(N::E(v), none, &cur, hits);
                    cur.extend(nonnone_by(v, *and));
                }
                return;
            }
            EK::IfExp(t, b, o) => {
                deref_check(N::E(t), none, safe, hits);
                let mut sb = safe.clone();
                sb.extend(nonnone_by(t, true));
                deref_check(N::E(b), none, &sb, hits);
                let mut so = safe.clone();
                so.extend(nonnone_by(t, false));
                deref_check(N::E(o), none, &so, hits);
                return;
            }
            EK::Attribute(v, _, _) | EK::Subscript(v, _, _) => {
                if let EK::Name(id, _) = &v.kind {
                    if let Some(info) = none.get(id) {
                        if !safe.contains(id) {
                            hits.push((e.line, id.clone(), info.clone()));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if n.is_scope() {
        return;
    }
    for c in children(n) {
        deref_check(c, none, safe, hits);
    }
}

pub struct PyResult {
    pub findings: Vec<Finding>,
    pub infos: Vec<FunctionInfo>,
    pub parsed: bool,
    pub cfg_nodes: usize,
    pub basic_blocks: usize,
}

/// Run the v2 Python bug hunt on one file.
// ----------------------------------------------------------------------------- one-level interprocedural taint
const PARAM_MARK: &str = "parameter '";

type SinkSummary = (String, u32, String, String);

fn fn_params(node: &Stmt) -> (Vec<String>, Vec<String>) {
    match &node.kind {
        SK::FunctionDef { args, .. } => (
            args.posonly.iter().chain(args.args.iter()).map(|a| a.name.clone()).collect(),
            args.kwonly.iter().map(|a| a.name.clone()).collect(),
        ),
        _ => (Vec::new(), Vec::new()),
    }
}

fn bound_argument<'a>(args: &'a [Expr], kws: &'a [Keyword], pos: &[String], kwonly: &[String], param: &str) -> Option<&'a Expr> {
    if let Some(idx) = pos.iter().position(|p| p == param) {
        if idx < args.len() {
            return if matches!(args[idx].kind, EK::Starred(..)) { None } else { Some(&args[idx]) };
        }
    }
    if pos.iter().any(|p| p == param) || kwonly.iter().any(|p| p == param) {
        for k in kws {
            if k.arg.as_deref() == Some(param) {
                return Some(&k.value);
            }
        }
    }
    None
}

fn unit_states(cfg: &Cfg, params_tainted: &BTreeMap<String, TaintInfo>) -> Vec<Option<State>> {
    let nodes = &cfg.nodes;
    let entry = State { taint: params_tainted.clone(), ..Default::default() };
    let mut outs: Vec<Option<State>> = vec![None; nodes.len()];
    let mut ins: Vec<Option<State>> = vec![None; nodes.len()];
    for _ in 0..100 {
        let mut changed = false;
        for n in nodes {
            let st_in = if n.idx == cfg.entry {
                entry.clone()
            } else {
                let preds: Vec<State> = n.pred.iter().filter_map(|(p, g)| outs[*p].as_ref().map(|o| refine(o, g))).collect();
                if preds.is_empty() {
                    continue;
                }
                merge(&preds)
            };
            let st_out = transfer(n, &st_in);
            if outs[n.idx].as_ref() != Some(&st_out) || ins[n.idx].as_ref() != Some(&st_in) {
                changed = true;
            }
            ins[n.idx] = Some(st_in);
            outs[n.idx] = Some(st_out);
        }
        if !changed {
            break;
        }
    }
    ins
}

fn param_sinks(u: &Unit, param: &str) -> Vec<SinkSummary> {
    let mut seeded = u.params_tainted.clone();
    seeded.insert(param.to_string(), (0, format!("{}{}'", PARAM_MARK, param), Vec::new()));
    let cfg = Cfg::build(u.body, u.line);
    let ins = unit_states(&cfg, &seeded);
    let mut out = Vec::new();
    let mut seen: HashSet<(String, u32, String)> = HashSet::new();
    for n in &cfg.nodes {
        let st = match ins[n.idx].as_ref() {
            Some(s) => s,
            None => continue,
        };
        for e in &n.exprs {
            for call in calls_in(e) {
                if let EK::Call(func, args, kws) = &call.kind {
                    for (rule, arg, desc) in sink_hits(func, args, kws) {
                        let arg = match arg {
                            Some(a) => a,
                            None => continue,
                        };
                        let info = match taint_of(Some(arg), &st.taint) {
                            Some(i) => i,
                            None => continue,
                        };
                        if !info.1.starts_with(PARAM_MARK) {
                            continue;
                        }
                        let key = (rule.to_string(), call.line, desc.clone());
                        if !seen.insert(key) {
                            continue;
                        }
                        out.push((rule.to_string(), call.line, desc, u.name.rsplit('.').next().unwrap_or("").to_string()));
                    }
                }
            }
        }
    }
    out
}

struct Summaries {
    by_name: BTreeMap<String, Vec<usize>>,
    methods: BTreeMap<(String, String), usize>,
    cache: HashMap<(usize, String), Vec<SinkSummary>>,
}

impl Summaries {
    fn new(units: &[Unit]) -> Summaries {
        let mut s = Summaries { by_name: BTreeMap::new(), methods: BTreeMap::new(), cache: HashMap::new() };
        for (i, u) in units.iter().enumerate() {
            if u.node.is_none() {
                continue;
            }
            let parts: Vec<&str> = u.name.split('.').collect();
            s.by_name.entry(parts[parts.len() - 1].to_string()).or_default().push(i);
            if parts.len() >= 2 {
                s.methods.insert((parts[parts.len() - 2].to_string(), parts[parts.len() - 1].to_string()), i);
            }
        }
        s
    }

    fn resolve(&self, call: &Expr, u: &Unit, units: &[Unit]) -> Option<usize> {
        if let EK::Call(f, _, _) = &call.kind {
            match &f.kind {
                EK::Name(id, _) => {
                    let empty = Vec::new();
                    let cands = self.by_name.get(id).unwrap_or(&empty);
                    if cands.len() == 1 {
                        return Some(cands[0]);
                    }
                    let top: Vec<usize> = cands.iter().copied().filter(|&c| !units[c].name.contains('.')).collect();
                    return if top.len() == 1 { Some(top[0]) } else { None };
                }
                EK::Attribute(v, attr, _) => {
                    if let EK::Name(recv, _) = &v.kind {
                        if recv == "self" || recv == "cls" {
                            let parts: Vec<&str> = u.name.split('.').collect();
                            if parts.len() >= 2 {
                                return self.methods.get(&(parts[parts.len() - 2].to_string(), attr.clone())).copied();
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn sinks(&mut self, callee: usize, param: &str, units: &[Unit]) -> Vec<SinkSummary> {
        let key = (callee, param.to_string());
        if !self.cache.contains_key(&key) {
            let v = param_sinks(&units[callee], param);
            self.cache.insert(key.clone(), v);
        }
        self.cache[&key].clone()
    }
}

fn interproc_findings(units: &[Unit], file: &str) -> Vec<Finding> {
    let mut summ = Summaries::new(units);
    let mut findings = Vec::new();
    for (ui, u) in units.iter().enumerate() {
        let cfg = Cfg::build(u.body, u.line);
        let ins = unit_states(&cfg, &u.params_tainted);
        let mut seen: HashSet<(String, u32, String, String, String)> = HashSet::new();
        for n in &cfg.nodes {
            let st = match ins[n.idx].as_ref() {
                Some(s) => s,
                None => continue,
            };
            for e in &n.exprs {
                for call in calls_in(e) {
                    let ci = match summ.resolve(call, u, units) {
                        Some(c) => c,
                        None => continue,
                    };
                    let callee = &units[ci];
                    let node = match callee.node {
                        Some(nd) => nd,
                        None => continue,
                    };
                    let (pos, kwonly) = fn_params(node);
                    let (cargs, ckws) = match &call.kind {
                        EK::Call(_, a, k) => (a, k),
                        _ => continue,
                    };
                    for param in pos.iter().chain(kwonly.iter()) {
                        if param == "self" || param == "cls" {
                            continue;
                        }
                        let arg = match bound_argument(cargs, ckws, &pos, &kwonly, param) {
                            Some(a) => a,
                            None => continue,
                        };
                        let info = match taint_of(Some(arg), &st.taint) {
                            Some(i) => i,
                            None => continue,
                        };
                        for (rule, sink_line, desc, cname) in summ.sinks(ci, param, units) {
                            let key = (rule.clone(), call.line, desc.clone(), cname.clone(), param.clone());
                            if !seen.insert(key) {
                                continue;
                            }
                            let mut trace: Vec<Step> = vec![step(info.0 as i64, &format!("untrusted input: {}", info.1))];
                            for (ln, var) in &info.2 {
                                trace.push(step(*ln as i64, &format!("tainted value assigned to '{}'", var)));
                            }
                            trace.push(step(call.line as i64, &format!("passed to {}() parameter '{}'", cname, param)));
                            trace.push(step(sink_line as i64, &format!("reaches sink {} in {}()", desc, cname)));
                            let msg = format!("{}: untrusted data from {} (line {}) reaches {} in {}()", sink_kind(&rule), info.1, info.0, desc, cname);
                            findings.push(Finding::new(&rule, file, call.line as i64, &u.name, msg).ev("proven", "taint-path").tr(trace));
                        }
                    }
                    let _ = ui;
                }
            }
        }
    }
    findings
}

pub fn analyze_python(code: &str, file: &str) -> PyResult {
    let tree = match parse_module(code) {
        Ok(t) => t,
        Err(_) => return PyResult { findings: Vec::new(), infos: Vec::new(), parsed: false, cfg_nodes: 0, basic_blocks: 0 },
    };
    let units = collect_units(&tree);
    let mut class_names: BTreeSet<String> = BTreeSet::new();
    for n in walk_all(tree.iter().map(N::S).collect()) {
        if let N::S(Stmt { kind: SK::ClassDef { name, .. }, .. }) = n {
            class_names.insert(name.clone());
        }
    }
    let func_names: BTreeSet<String> = units.iter().map(|u| u.name.rsplit('.').next().unwrap_or("").to_string()).collect();
    let mut findings = Vec::new();
    let mut infos = Vec::new();
    let (mut total_nodes, mut total_blocks) = (0, 0);
    for u in &units {
        let cfg = Cfg::build(u.body, u.line);
        total_nodes += cfg.nodes.len();
        total_blocks += cfg.basic_blocks().len();
        let (fnd, exposed, sinks) = analyze_unit(&cfg, u, file);
        findings.extend(fnd);
        if u.node.is_some() {
            findings.extend(resource_leaks(u, file));
            findings.extend(mutable_defaults(u, file));
        }
        findings.extend(swallowed_and_unchecked(u, file));
        let mut calls = BTreeSet::new();
        let mut types = BTreeSet::new();
        for n in iter_scope(&u.walk_roots) {
            if let N::E(e) = n {
                match &e.kind {
                    EK::Call(f, _, _) => match &f.kind {
                        EK::Name(id, _) => {
                            calls.insert(id.clone());
                        }
                        EK::Attribute(_, a, _) => {
                            calls.insert(a.clone());
                        }
                        _ => {}
                    },
                    EK::Name(id, _) if class_names.contains(id) => {
                        types.insert(id.clone());
                    }
                    _ => {}
                }
            }
        }
        let cx = complexity_of(&u.walk_roots, u.node.is_some());
        infos.push(FunctionInfo {
            file: file.to_string(),
            name: u.name.clone(),
            line: u.line as i64,
            end_line: u.end_line as i64,
            complexity: cx,
            exposed,
            sink_calls: sinks,
            unsafe_blocks: 0,
            calls: calls.into_iter().filter(|c| func_names.contains(c)).collect(),
            types: types.into_iter().collect(),
        });
    }
    findings.extend(interproc_findings(&units, file));
    PyResult { findings, infos, parsed: true, cfg_nodes: total_nodes, basic_blocks: total_blocks }
}

fn analyze_unit(cfg: &Cfg, u: &Unit, file: &str) -> (Vec<Finding>, bool, i64) {
    let nodes = &cfg.nodes;
    let mut entry = State { taint: u.params_tainted.clone(), ..Default::default() };
    for p in u.params_tainted.keys() {
        entry.rd.insert((p.clone(), u.line));
    }
    let mut outs: Vec<Option<State>> = vec![None; nodes.len()];
    let mut ins: Vec<Option<State>> = vec![None; nodes.len()];
    for _ in 0..100 {
        let mut changed = false;
        for n in nodes {
            let st_in = if n.idx == cfg.entry {
                entry.clone()
            } else {
                let preds: Vec<State> = n.pred.iter().filter_map(|(p, g)| outs[*p].as_ref().map(|o| refine(o, g))).collect();
                if preds.is_empty() {
                    continue;
                }
                merge(&preds)
            };
            let st_out = transfer(n, &st_in);
            if outs[n.idx].as_ref() != Some(&st_out) || ins[n.idx].as_ref() != Some(&st_in) {
                changed = true;
            }
            ins[n.idx] = Some(st_in);
            outs[n.idx] = Some(st_out);
        }
        if !changed {
            break;
        }
    }
    let mut findings = Vec::new();
    let mut exposed = !u.params_tainted.is_empty();
    let mut sinks = 0i64;
    let mut seen: HashSet<(String, u32, String)> = HashSet::new();
    for n in nodes {
        let st = ins[n.idx].as_ref();
        for e in &n.exprs {
            let mut names = Vec::new();
            let mut srcs = Vec::new();
            walk_taint_nodes(N::E(e), &mut names, &mut srcs);
            if !srcs.is_empty() {
                exposed = true;
            }
            for call in calls_in(e) {
                if let EK::Call(func, args, kws) = &call.kind {
                    for (rule, arg, desc) in sink_hits(func, args, kws) {
                        sinks += 1;
                        let (st, arg) = match (st, arg) {
                            (Some(s), Some(a)) => (s, a),
                            _ => continue,
                        };
                        let info = match taint_of(Some(arg), &st.taint) {
                            Some(i) => i,
                            None => continue,
                        };
                        let key = (rule.to_string(), call.line, desc.clone());
                        if seen.contains(&key) {
                            continue;
                        }
                        seen.insert(key);
                        let mut trace: Vec<Step> = vec![step(info.0 as i64, &format!("untrusted input: {}", info.1))];
                        for (ln, var) in &info.2 {
                            trace.push(step(*ln as i64, &format!("tainted value assigned to '{}'", var)));
                        }
                        trace.push(step(call.line as i64, &format!("reaches sink {}", desc)));
                        let msg = format!("{}: untrusted data from {} (line {}) reaches {}", sink_kind(rule), info.1, info.0, desc);
                        findings.push(Finding::new(rule, file, call.line as i64, &u.name, msg).ev("proven", "taint-path").tr(trace));
                    }
                }
            }
            if let Some(st) = st {
                if !st.none.is_empty() {
                    let mut hits = Vec::new();
                    deref_check(N::E(e), &st.none, &BTreeSet::new(), &mut hits);
                    for (ln, v, (aline, desc)) in hits {
                        let key = ("PY-NONE-DEREF".to_string(), ln, v.clone());
                        if seen.contains(&key) {
                            continue;
                        }
                        seen.insert(key);
                        let msg = format!("'{}' may be None here (from {} on line {}) and is dereferenced without a check", v, desc, aline);
                        let trace = vec![
                            step(aline as i64, &format!("'{}' assigned from {}", v, desc)),
                            step(ln as i64, "dereferenced without a None check"),
                        ];
                        findings.push(Finding::new("PY-NONE-DEREF", file, ln as i64, &u.name, msg).ev("warning", "dataflow").tr(trace));
                    }
                }
            }
        }
    }
    (findings, exposed, sinks)
}

/// Reaching definitions (var, def line) at each statement line's entry, for one unit.
pub fn reaching_definitions(code: &str, function: &str) -> Option<BTreeMap<u32, Vec<(String, u32)>>> {
    let tree = parse_module(code).ok()?;
    let units = collect_units(&tree);
    let u = units.iter().find(|u| u.name == function)?;
    let cfg = Cfg::build(u.body, u.line);
    let mut outs: Vec<Option<State>> = vec![None; cfg.nodes.len()];
    let mut ins: Vec<Option<State>> = vec![None; cfg.nodes.len()];
    for _ in 0..100 {
        let mut changed = false;
        for n in &cfg.nodes {
            let st_in = if n.idx == cfg.entry {
                State::default()
            } else {
                let preds: Vec<State> = n.pred.iter().filter_map(|(p, _)| outs[*p].clone()).collect();
                if preds.is_empty() {
                    continue;
                }
                merge(&preds)
            };
            let st_out = transfer(n, &st_in);
            if outs[n.idx].as_ref() != Some(&st_out) {
                changed = true;
            }
            ins[n.idx] = Some(st_in);
            outs[n.idx] = Some(st_out);
        }
        if !changed {
            break;
        }
    }
    let mut result = BTreeMap::new();
    for n in &cfg.nodes {
        if ["stmt", "test", "for", "with"].contains(&n.kind) {
            if let Some(i) = &ins[n.idx] {
                result.entry(n.line).or_insert_with(|| i.rd.iter().cloned().collect());
            }
        }
    }
    Some(result)
}

fn in_finally_ids(roots: &[N]) -> HashSet<usize> {
    let mut out = HashSet::new();
    for n in iter_scope(roots) {
        if let N::S(Stmt { kind: SK::Try { finalbody, .. }, .. }) = n {
            for s in finalbody {
                for m in walk_all(vec![N::S(s)]) {
                    out.insert(m.id());
                }
            }
        }
    }
    out
}

fn resource_leaks(u: &Unit, file: &str) -> Vec<Finding> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut out = Vec::new();
    let scope = iter_scope(&u.walk_roots);
    let mut parents: HashMap<usize, N> = HashMap::new();
    for n in &scope {
        for c in children(*n) {
            parents.insert(c.id(), *n);
        }
    }
    let fin = in_finally_ids(&u.walk_roots);
    for s in &scope {
        let (st, tgt, value) = match s {
            N::S(st) => match &st.kind {
                SK::Assign(ts, v) if ts.len() == 1 && matches!(ts[0].kind, EK::Name(..)) => (*st, &ts[0], v),
                _ => continue,
            },
            _ => continue,
        };
        let func = match &value.kind {
            EK::Call(f, _, _) => f,
            _ => continue,
        };
        let opener = match dotted(func) {
            Some(d) if OPENERS.contains(&d.as_str()) => d,
            _ => continue,
        };
        let v = match &tgt.kind {
            EK::Name(id, _) => id.clone(),
            _ => continue,
        };
        let mut escapes = false;
        let mut closes: Vec<&Expr> = Vec::new();
        for n in &scope {
            let e = match n {
                N::E(e) => *e,
                _ => continue,
            };
            let (id, ctx) = match &e.kind {
                EK::Name(id, ctx) => (id, *ctx),
                _ => continue,
            };
            if id != &v || std::ptr::eq(e, tgt) {
                continue;
            }
            let par = parents.get(&n.id()).copied();
            if let Some(N::E(pe)) = par {
                if let EK::Attribute(pv, attr, _) = &pe.kind {
                    if std::ptr::eq(&**pv, e) {
                        if attr == "close" {
                            if let Some(N::E(ce)) = parents.get(&N::E(pe).id()).copied() {
                                if let EK::Call(cf, _, _) = &ce.kind {
                                    if std::ptr::eq(&**cf, pe) {
                                        closes.push(ce);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
            }
            if ctx == Ctx::Store {
                continue;
            }
            escapes = true;
        }
        if escapes {
            continue;
        }
        let desc = format!("{}()", opener);
        if closes.is_empty() {
            out.push(Finding::new(
                "PY-RESOURCE-LEAK",
                file,
                st.line as i64,
                &u.name,
                format!("'{}' from {} on line {} is never closed (use a with-block)", v, desc, st.line),
            )
            .ev("warning", "dataflow"));
            continue;
        }
        if closes.iter().any(|c| fin.contains(&N::E(c).id())) {
            continue;
        }
        let first_close = closes.iter().map(|c| c.line).min().unwrap_or(0);
        let risky: Vec<u32> = scope
            .iter()
            .filter_map(|n| match n {
                N::E(e) if matches!(e.kind, EK::Call(..)) && st.line < e.line && e.line < first_close => Some(e.line),
                _ => None,
            })
            .collect();
        if !risky.is_empty() {
            let r0 = *risky.iter().min().unwrap_or(&0);
            out.push(
                Finding::new(
                    "PY-RESOURCE-LEAK",
                    file,
                    st.line as i64,
                    &u.name,
                    format!(
                        "'{}' from {} on line {} is not closed if an exception is raised before line {} (use a with-block or try/finally)",
                        v, desc, st.line, first_close
                    ),
                )
                .ev("warning", "dataflow")
                .tr(vec![
                    step(st.line as i64, "resource acquired"),
                    step(r0 as i64, "call that may raise"),
                    step(first_close as i64, "close() not in finally"),
                ]),
            );
        }
    }
    out
}

fn mutable_defaults(u: &Unit, file: &str) -> Vec<Finding> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut out = Vec::new();
    let fnode = match u.node {
        Some(s) => s,
        None => return out,
    };
    let args = match &fnode.kind {
        SK::FunctionDef { args, .. } => args,
        _ => return out,
    };
    let positional: Vec<&Arg> = args.posonly.iter().chain(args.args.iter()).collect();
    let mut pairs: Vec<(&Arg, &Expr)> = Vec::new();
    let skip = positional.len().saturating_sub(args.defaults.len());
    for (a, d) in positional[skip..].iter().zip(args.defaults.iter()) {
        pairs.push((a, d));
    }
    for (a, d) in args.kwonly.iter().zip(args.kw_defaults.iter()) {
        if let Some(d) = d {
            pairs.push((a, d));
        }
    }
    let scope = iter_scope(&u.walk_roots);
    for (a, d) in pairs {
        let kind = match &d.kind {
            EK::List(..) => Some("list".to_string()),
            EK::Dict(..) => Some("dict".to_string()),
            EK::Set(..) => Some("set".to_string()),
            EK::Call(f, cargs, kws) if cargs.is_empty() && kws.is_empty() => match &f.kind {
                EK::Name(id, _) if id == "list" || id == "dict" || id == "set" => Some(id.clone()),
                _ => None,
            },
            _ => None,
        };
        let kind = match kind {
            Some(k) => k,
            None => continue,
        };
        let p = &a.name;
        let mut mutated = false;
        for n in &scope {
            match n {
                N::E(e) => match &e.kind {
                    EK::Call(f, _, _) => {
                        if let EK::Attribute(v, attr, _) = &f.kind {
                            if MUTATORS.contains(&attr.as_str()) {
                                if let EK::Name(id, _) = &v.kind {
                                    if id == p {
                                        mutated = true;
                                    }
                                }
                            }
                        }
                    }
                    EK::Subscript(v, _, ctx) if *ctx == Ctx::Store || *ctx == Ctx::Del => {
                        if let EK::Name(id, _) = &v.kind {
                            if id == p {
                                mutated = true;
                            }
                        }
                    }
                    _ => {}
                },
                N::S(Stmt { kind: SK::AugAssign(t, _, _), .. }) => {
                    if let EK::Name(id, _) = &t.kind {
                        if id == p {
                            mutated = true;
                        }
                    }
                }
                _ => {}
            }
        }
        if mutated {
            out.push(Finding::new(
                "PY-MUTABLE-DEFAULT",
                file,
                fnode.line as i64,
                &u.name,
                format!("Default value of parameter '{}' is a mutable {} that the function mutates (shared between calls)", p, kind),
            ));
        }
    }
    out
}

fn swallowed_and_unchecked(u: &Unit, file: &str) -> Vec<Finding> {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut out = Vec::new();
    for n in iter_scope(&u.walk_roots) {
        match n {
            N::H(h) => {
                let label = match &h.typ {
                    None => Some("except:".to_string()),
                    Some(Expr { kind: EK::Name(id, _), .. }) if id == "Exception" || id == "BaseException" => Some(format!("except {}:", id)),
                    _ => None,
                };
                if let Some(label) = label {
                    let all_trivial = h.body.iter().all(|b| matches!(&b.kind, SK::Pass | SK::Continue | SK::Expr(Expr { kind: EK::Constant(Const::Ellipsis), .. })));
                    if all_trivial {
                        out.push(Finding::new("PY-SWALLOWED-EXC", file, h.line as i64, &u.name, format!("'{}' swallows every error silently", label)));
                    }
                }
            }
            N::S(Stmt { kind: SK::Expr(c), .. }) => {
                if let EK::Call(f, args, kws) = &c.kind {
                    let d = dotted(f);
                    let recv_name = match &f.kind {
                        EK::Attribute(v, attr, _) => match &v.kind {
                            EK::Name(id, _) if id != "self" && id != "cls" => Some((id.clone(), attr.clone())),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some((rid, attr)) = recv_name.clone().filter(|(_, a)| STR_PURE.contains(&a.as_str()))
                        .filter(|_| !kws.iter().any(|k| k.arg.as_deref() == Some("inplace")))
                    {
                        out.push(Finding::new(
                            "PY-UNCHECKED-RETURN",
                            file,
                            c.line as i64,
                            &u.name,
                            format!("Return value of {}.{}() is discarded (strings are immutable; the result is lost)", rid, attr),
                        ));
                    } else if let Some((rid, _)) = recv_name.filter(|(_, a)| a == "replace").filter(|_| args.len() >= 2) {
                        out.push(Finding::new(
                            "PY-UNCHECKED-RETURN",
                            file,
                            c.line as i64,
                            &u.name,
                            format!("Return value of {}.replace() is discarded (strings are immutable; the result is lost)", rid),
                        ));
                    } else if d.as_deref() == Some("sorted") || d.as_deref() == Some("reversed") {
                        out.push(Finding::new(
                            "PY-UNCHECKED-RETURN",
                            file,
                            c.line as i64,
                            &u.name,
                            format!("Return value of {}() is discarded (it does not modify its argument)", d.clone().unwrap_or_default()),
                        ));
                    } else if (d.as_deref() == Some("subprocess.run") || d.as_deref() == Some("subprocess.call"))
                        && !kws.iter().any(|k| k.arg.as_deref() == Some("check") && matches!(k.value.kind, EK::Constant(Const::True)))
                    {
                        out.push(Finding::new(
                            "PY-UNCHECKED-RETURN",
                            file,
                            c.line as i64,
                            &u.name,
                            format!("Exit status of {}() is ignored (use check=True or inspect returncode)", d.clone().unwrap_or_default()),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(code: &str) -> Vec<(i64, String)> {
        let mut v: Vec<(i64, String)> = analyze_python(code, "t.py").findings.iter().map(|f| (f.line, f.rule_id.clone())).collect();
        v.sort();
        v
    }

    #[test]
    fn sqli_path_and_guard() {
        let code = "import sqlite3, os\ndef h(request):\n    name = request.args.get('n')\n    q = \"SELECT '%s'\" % name\n    sqlite3.connect('x').execute(q)\ndef g():\n    v = input()\n    if not v.isdigit():\n        return\n    os.system('kill ' + v)\n";
        let r = analyze_python(code, "t.py");
        let sqli: Vec<&Finding> = r.findings.iter().filter(|f| f.rule_id == "PY-TAINT-SQLI").collect();
        assert_eq!(sqli.len(), 1);
        assert_eq!(sqli[0].line, 5);
        assert_eq!(sqli[0].trace.iter().map(|t| t.line).collect::<Vec<_>>(), vec![3, 3, 4, 5]);
        assert!(!r.findings.iter().any(|f| f.rule_id == "PY-TAINT-CMDI"));
    }

    #[test]
    fn none_deref_walrus() {
        let code = "import re\ndef a(s):\n    m = re.match('x', s)\n    return m.group(0)\ndef c(s):\n    if (m := re.match('x', s)) is not None:\n        return m.group(0)\n    return ''\n";
        assert_eq!(rules(code), vec![(4, "PY-NONE-DEREF".to_string())]);
    }

    #[test]
    fn leaks_defaults_swallowed() {
        let code = "def a(p):\n    fh = open(p)\n    return fh.read()\ndef c(x, acc=[]):\n    acc.append(x)\ndef d():\n    try:\n        pass\n    except Exception:\n        pass\n";
        let r = rules(code);
        assert!(r.contains(&(2, "PY-RESOURCE-LEAK".to_string())));
        assert!(r.contains(&(4, "PY-MUTABLE-DEFAULT".to_string())));
        assert!(r.contains(&(9, "PY-SWALLOWED-EXC".to_string())));
    }

    #[test]
    fn reaching_defs() {
        let rd = reaching_definitions("x = 1\nif x:\n    x = 2\ny = x\n", "<module>").unwrap();
        assert_eq!(rd[&4], vec![("x".to_string(), 1), ("x".to_string(), 3)]);
    }
}
