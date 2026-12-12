//! Code Cleaner v2.0 (Rust) - SCRAWL v1.4.0 rule-graph and policy-flow verifier (port of code_cleaner/dataflow/scrawl_graph.py)
//! ML Innovations Research Lab - Michael L. McKnight (ML)
//! ml.innovations.research.lab@gmail.com | Pheba, Mississippi
//! Co-author: Korg (AI assistant, Grok Bot)
//!
//! Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
//! Free, open source and offline-first for every company and individual.
//!
//! Parses the ROSETTA v1.4 control subset, finds the policy inputs, executes the program on a
//! model of the SCRAWL v1.4 VM for EVERY input combination and reports unreachable rules,
//! shadowed branches, conflicting verdicts, non-termination, paths without a verdict, traps,
//! fail-open defaults and privilege-escalation paths - each with its witness input combination.

use crate::findings::{Finding, FunctionInfo, Step};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{Hash, Hasher};

const KEYWORDS: [&str; 11] = ["if", "else", "goto", "loop", "call", "return", "yield", "halt", "nop", "abort", "trap"];
const MACROS: [&str; 4] = ["lex.call", "state_checkpoint", "fused_attention", "identity_check"];
pub const MAX_RUNS: usize = 1024;
pub const MAX_STEPS: usize = 200000;

/// A parsed integer literal: value masked to u64 (Python 'x & U64') and the exact value when it fits.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Num {
    pub masked: u64,
    pub exact: Option<i128>,
}

/// Register number (saturating: anything above 255 is rejected by rosetta anyway).
pub type Reg = u64;

#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    Cas { d: Reg, r: Reg, e: Num, nv: Num },
    If { r: Reg, t: Option<usize>, e: Option<usize> },
    Loop { r: Reg, t: Option<usize> },
    Call { t: Option<usize> },
    Return(Option<Reg>),
    Yield(Reg),
    Halt,
    Nop,
    Trap(String),
    Load { d: Reg, a: Reg },
    Store { a: Reg, s: Reg },
    Opaque,
}

#[derive(Clone, Debug)]
pub struct Instr {
    pub op: Op,
    pub line: i64,
    pub text: String,
    /// unresolved label names for if/loop/call (target, else)
    labels: (Option<String>, Option<String>),
}

// ------------------------------------------------------------------ tiny matcher for the regexes
struct Cur<'a> {
    s: &'a [char],
    i: usize,
}

impl Cur<'_> {
    fn ws(&mut self) -> usize {
        let st = self.i;
        while self.i < self.s.len() && self.s[self.i].is_whitespace() {
            self.i += 1;
        }
        self.i - st
    }
    fn ws1(&mut self) -> bool {
        self.ws() > 0
    }
    fn lit(&mut self, p: &str) -> bool {
        let mut k = self.i;
        for c in p.chars() {
            if k >= self.s.len() || self.s[k] != c {
                return false;
            }
            k += 1;
        }
        self.i = k;
        true
    }
    fn opt(&mut self, c: char) {
        if self.i < self.s.len() && self.s[self.i] == c {
            self.i += 1;
        }
    }
    fn digits(&mut self) -> Option<String> {
        let st = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i > st {
            Some(self.s[st..self.i].iter().collect())
        } else {
            None
        }
    }
    fn reg(&mut self) -> Option<Reg> {
        self.opt('R');
        self.digits().map(|d| sat_u64(&d))
    }
    fn word(&mut self) -> Option<String> {
        let st = self.i;
        while self.i < self.s.len() && (self.s[self.i].is_ascii_alphanumeric() || self.s[self.i] == '_') {
            self.i += 1;
        }
        if self.i > st {
            Some(self.s[st..self.i].iter().collect())
        } else {
            None
        }
    }
    /// NUM = -?(?:0[xX][0-9a-fA-F]+|\d+)
    fn num(&mut self) -> Option<Num> {
        let st = self.i;
        let neg = self.lit("-");
        let s = self.s;
        if self.i + 2 < s.len() && s[self.i] == '0' && (s[self.i + 1] == 'x' || s[self.i + 1] == 'X') && self.i + 2 < s.len() && s[self.i + 2].is_ascii_hexdigit() {
            self.i += 2;
            let hs = self.i;
            while self.i < s.len() && s[self.i].is_ascii_hexdigit() {
                self.i += 1;
            }
            let h: String = s[hs..self.i].iter().collect();
            return Some(make_num(&h, 16, neg));
        }
        match self.digits() {
            Some(d) => Some(make_num(&d, 10, neg)),
            None => {
                self.i = st;
                None
            }
        }
    }
    fn end(&self) -> bool {
        self.i == self.s.len()
    }
}

fn sat_u64(d: &str) -> u64 {
    let mut v: u64 = 0;
    for c in d.chars() {
        v = v.saturating_mul(10).saturating_add(c.to_digit(10).unwrap_or(0) as u64);
    }
    v
}

fn make_num(digits: &str, radix: u32, neg: bool) -> Num {
    let mut m: u64 = 0;
    let mut ex: Option<i128> = Some(0);
    for c in digits.chars() {
        let d = c.to_digit(radix).unwrap_or(0);
        m = m.wrapping_mul(radix as u64).wrapping_add(d as u64);
        ex = ex.and_then(|v| v.checked_mul(radix as i128)).and_then(|v| v.checked_add(d as i128));
    }
    if neg {
        m = m.wrapping_neg();
        ex = ex.map(|v| -v);
    }
    Num { masked: m, exact: ex }
}

fn cur(s: &[char]) -> Cur<'_> {
    Cur { s, i: 0 }
}

/// '# @policy key=v1,v2 ...' anywhere in a raw line (first match), returns the text after '@policy'.
fn policy_tail(raw: &str) -> Option<String> {
    let s: Vec<char> = raw.chars().collect();
    for (p, c) in s.iter().enumerate() {
        if *c != '#' {
            continue;
        }
        let mut cu = Cur { s: &s, i: p + 1 };
        cu.ws();
        if cu.lit("@policy") {
            let nxt = s.get(cu.i);
            if nxt.map(|c| !(c.is_alphanumeric() || *c == '_')).unwrap_or(true) {
                return Some(s[cu.i..].iter().collect());
            }
        }
    }
    None
}

pub fn strip_comment(line: &str) -> String {
    let mut out = String::new();
    let mut in_str = false;
    for c in line.chars() {
        if c == '"' {
            in_str = !in_str;
        }
        if c == '#' && !in_str {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

fn is_label(text: &str) -> Option<String> {
    let s: Vec<char> = text.chars().collect();
    if s.is_empty() || !(s[0].is_ascii_alphabetic() || s[0] == '_') {
        return None;
    }
    let mut c = cur(&s);
    let w = c.word()?;
    c.ws();
    if c.lit(":") && c.end() {
        Some(w)
    } else {
        None
    }
}

fn parse_instr_raw(text: &str, line: i64, exact: &mut bool) -> Instr {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let s: Vec<char> = text.chars().collect();
    let mk = |op: Op| Instr { op, line, text: text.to_string(), labels: (None, None) };
    // CAS
    {
        let mut c = cur(&s);
        if let Some(d) = c.reg() {
            c.ws();
            if c.lit("=") {
                c.ws();
                if c.lit("state.compare_and_swap(") {
                    c.ws();
                    let save = c.i;
                    if let Some(r) = c.reg() {
                        c.ws();
                        if c.lit(",") {
                            c.ws();
                            let after_comma = c.i;
                            if c.lit("expected") {
                                c.ws();
                                if c.lit("=") {
                                    c.ws();
                                    if let Some(e) = c.num() {
                                        c.ws();
                                        if c.lit(",") {
                                            c.ws();
                                            if c.lit("new") {
                                                c.ws();
                                                if c.lit("=") {
                                                    c.ws();
                                                    if let Some(nv) = c.num() {
                                                        c.ws();
                                                        if c.lit(")") && c.end() {
                                                            return mk(Op::Cas { d, r, e, nv });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            // legacy 3-register form
                            c.i = after_comma;
                            if c.reg().is_some() {
                                c.ws();
                                if c.lit(")") && c.end() {
                                    return mk(Op::Trap("S_CAS requires (reg, expected, new, result_reg)".into()));
                                }
                            }
                        }
                    }
                    let _ = save;
                }
            }
        }
    }
    // if
    {
        let mut c = cur(&s);
        if c.lit("if") && c.ws1() {
            if let Some(r) = c.reg() {
                c.ws();
                if c.lit(":") {
                    c.ws();
                    if c.lit("goto") && c.ws1() {
                        if let Some(t) = c.word() {
                            if c.end() {
                                return Instr { op: Op::If { r, t: None, e: None }, line, text: text.into(), labels: (Some(t), None) };
                            }
                            let mut c2 = Cur { s: &s, i: c.i };
                            if c2.ws1() && c2.lit("else") {
                                c2.ws();
                                if c2.lit(":") {
                                    c2.ws();
                                    if c2.lit("goto") && c2.ws1() {
                                        if let Some(e) = c2.word() {
                                            if c2.end() {
                                                return Instr { op: Op::If { r, t: None, e: None }, line, text: text.into(), labels: (Some(t), Some(e)) };
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // loop
    {
        let mut c = cur(&s);
        if c.lit("loop") && c.ws1() {
            if let Some(r) = c.reg() {
                c.ws();
                if c.lit(":") {
                    c.ws();
                    if c.lit("goto") && c.ws1() {
                        if let Some(t) = c.word() {
                            if c.end() {
                                return Instr { op: Op::Loop { r, t: None }, line, text: text.into(), labels: (Some(t), None) };
                            }
                        }
                    }
                }
            }
        }
    }
    // call: ^(?:R?(\d+)\s*=\s*)?call\s+([A-Za-z_0-9]+)(?:\s*\(([^)]*)\))?$
    {
        for with_prefix in [true, false] {
            let mut c = cur(&s);
            if with_prefix {
                if c.reg().is_none() {
                    continue;
                }
                c.ws();
                if !c.lit("=") {
                    continue;
                }
                c.ws();
            }
            if c.lit("call") && c.ws1() {
                if let Some(t) = c.word() {
                    let ok = if c.end() {
                        true
                    } else {
                        c.ws();
                        if c.lit("(") {
                            while c.i < s.len() && s[c.i] != ')' {
                                c.i += 1;
                            }
                            c.lit(")") && c.end()
                        } else {
                            false
                        }
                    };
                    if ok {
                        return Instr { op: Op::Call { t: None }, line, text: text.into(), labels: (Some(t), None) };
                    }
                }
            }
        }
    }
    // return
    {
        let mut c = cur(&s);
        if c.lit("return") {
            if c.end() {
                return mk(Op::Return(None));
            }
            if c.ws1() {
                if let Some(r) = c.reg() {
                    if c.end() {
                        return mk(Op::Return(Some(r)));
                    }
                }
            }
        }
    }
    // yield
    {
        let mut c = cur(&s);
        if c.lit("yield") && c.ws1() {
            if let Some(r) = c.reg() {
                if c.end() {
                    return mk(Op::Yield(r));
                }
            }
        }
    }
    if text == "halt" {
        return mk(Op::Halt);
    }
    if text == "nop" {
        return mk(Op::Nop);
    }
    // trap
    {
        let mut c = cur(&s);
        if c.lit("trap") {
            if c.end() {
                return mk(Op::Trap("X_TRAP".into()));
            }
            c.ws();
            if c.lit("(") {
                c.ws();
                if let Some(n) = c.num() {
                    c.ws();
                    if c.lit(")") && c.end() {
                        let shown = match n.exact {
                            Some(v) => v.to_string(),
                            None => n.masked.to_string(),
                        };
                        return mk(Op::Trap(format!("X_TRAP code={}", shown)));
                    }
                }
            }
        }
    }
    // abort
    {
        let mut c = cur(&s);
        if c.lit("abort") {
            if c.end() {
                return mk(Op::Trap("X_ABORT".into()));
            }
            c.ws();
            if c.lit("(") && s.last() == Some(&')') && c.i < s.len() {
                return mk(Op::Trap("X_ABORT".into()));
            }
        }
    }
    // load
    {
        let mut c = cur(&s);
        if let Some(d) = c.reg() {
            c.ws();
            if c.lit("=") {
                c.ws();
                if c.lit("state.load(") {
                    c.ws();
                    if c.lit("addr") {
                        c.ws();
                        if c.lit("=") {
                            c.ws();
                            if let Some(a) = c.digits() {
                                c.ws();
                                if c.lit(")") && c.end() {
                                    return mk(Op::Load { d, a: sat_u64(&a) });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // store
    {
        let mut c = cur(&s);
        if c.lit("state.store(") {
            c.ws();
            if c.lit("addr") {
                c.ws();
                if c.lit("=") {
                    c.ws();
                    if let Some(a) = c.digits() {
                        c.ws();
                        if c.lit(",") {
                            c.ws();
                            if let Some(r) = c.reg() {
                                c.ws();
                                if c.lit(")") && c.end() {
                                    return mk(Op::Store { a: sat_u64(&a), s: r });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let writes_r = {
        let mut c = cur(&s);
        c.lit("R") && c.digits().is_some() && {
            c.ws();
            c.lit("=")
        }
    };
    if MACROS.iter().any(|m| text.starts_with(m)) || writes_r || text.starts_with("consensus.reject") {
        *exact = false;
    }
    mk(Op::Opaque)
}

fn parse_instr(text: &str, line: i64, exact: &mut bool) -> Instr {
    let ins = parse_instr_raw(text, line, exact);
    let regs: Vec<Reg> = match &ins.op {
        Op::Cas { d, r, .. } => vec![*d, *r],
        Op::If { r, .. } | Op::Loop { r, .. } | Op::Yield(r) => vec![*r],
        Op::Load { d, .. } => vec![*d],
        Op::Return(Some(r)) => vec![*r],
        Op::Store { s, .. } => vec![*s],
        _ => vec![],
    };
    if regs.iter().any(|r| *r > 255) {
        *exact = false;
        return Instr { op: Op::Opaque, line, text: text.to_string(), labels: (None, None) };
    }
    ins
}

pub type Input = (Reg, Option<usize>, Option<Vec<u64>>);

#[derive(Clone, Debug)]
pub struct Program {
    pub source: String,
    pub instrs: Vec<Instr>,
    pub labels: BTreeMap<String, usize>,
    pub exact: bool,
    pub numeric_targets: bool,
    pub policy: Vec<(String, Vec<String>)>,
    pub errors: Vec<(i64, String)>,
}

fn full_digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

/// fullmatch R?(\d+)
fn reg_name(s: &str) -> Option<Reg> {
    let t = s.strip_prefix('R').unwrap_or(s);
    if full_digits(t) {
        Some(sat_u64(t))
    } else {
        None
    }
}

impl Program {
    pub fn new(source: &str) -> Program {
        let mut p = Program {
            source: source.to_string(),
            instrs: Vec::new(),
            labels: BTreeMap::new(),
            exact: true,
            numeric_targets: false,
            policy: Vec::new(),
            errors: Vec::new(),
        };
        p.parse();
        p
    }

    fn set_policy(&mut self, k: String, v: Vec<String>) {
        for it in self.policy.iter_mut() {
            if it.0 == k {
                it.1 = v;
                return;
            }
        }
        self.policy.push((k, v));
    }

    pub fn policy_get(&self, k: &str) -> Vec<String> {
        self.policy.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    fn parse(&mut self) {
        for (n0, raw) in self.source.clone().split('\n').enumerate() {
            let n = n0 as i64 + 1;
            if let Some(tail) = policy_tail(raw) {
                for part in tail.split_whitespace() {
                    if let Some((k, v)) = part.split_once('=') {
                        let vals: Vec<String> = v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
                        self.set_policy(k.trim().to_string(), vals);
                    }
                }
            }
            let text = strip_comment(raw);
            if text.is_empty() {
                continue;
            }
            if let Some(l) = is_label(&text) {
                if !KEYWORDS.contains(&l.as_str()) {
                    self.labels.insert(l, self.instrs.len());
                    continue;
                }
            }
            let mut exact = self.exact;
            let ins = parse_instr(&text, n, &mut exact);
            self.exact = exact;
            self.instrs.push(ins);
        }
        let labels = self.labels.clone();
        let mut numeric = false;
        let mut errors = Vec::new();
        for ins in self.instrs.iter_mut() {
            let resolve = |t: &Option<String>, numeric: &mut bool, errors: &mut Vec<(i64, String)>| -> Option<usize> {
                let t = t.as_ref()?;
                if let Some(v) = labels.get(t) {
                    Some(*v)
                } else if full_digits(t) {
                    *numeric = true;
                    Some(sat_u64(t) as usize)
                } else {
                    errors.push((ins.line, format!("undefined label '{}'", t)));
                    None
                }
            };
            match ins.op.clone() {
                Op::If { r, .. } => {
                    let t = resolve(&ins.labels.0, &mut numeric, &mut errors);
                    let e = resolve(&ins.labels.1, &mut numeric, &mut errors);
                    ins.op = Op::If { r, t, e };
                }
                Op::Loop { r, .. } => {
                    let t = resolve(&ins.labels.0, &mut numeric, &mut errors);
                    ins.op = Op::Loop { r, t };
                }
                Op::Call { .. } => {
                    let t = resolve(&ins.labels.0, &mut numeric, &mut errors);
                    ins.op = Op::Call { t };
                }
                _ => {}
            }
        }
        if numeric {
            self.numeric_targets = true;
        }
        self.errors.extend(errors);
    }

    pub fn tested_registers(&self) -> Vec<Reg> {
        let s: BTreeSet<Reg> = self.instrs.iter().filter_map(|i| if let Op::If { r, .. } = i.op { Some(r) } else { None }).collect();
        s.into_iter().collect()
    }

    pub fn prologue_len(&self) -> usize {
        self.instrs.iter().take_while(|i| matches!(i.op, Op::Cas { .. })).count()
    }

    pub fn domains(&self) -> BTreeMap<Reg, Vec<u64>> {
        let mut out = BTreeMap::new();
        for (key, vals) in &self.policy {
            if let Some(rest) = key.strip_prefix("values.") {
                if let Some(r) = reg_name(rest) {
                    let mut dom: Vec<u64> = Vec::new();
                    for v in vals {
                        if full_digits(v) {
                            let x = sat_u64(v);
                            if !dom.contains(&x) {
                                dom.push(x);
                            }
                        }
                    }
                    if !dom.is_empty() {
                        out.insert(r, dom);
                    }
                }
            }
        }
        out
    }

    /// [(register, prologue instruction index or None, value domain or None for boolean)].
    pub fn inputs(&self) -> Vec<Input> {
        let tested: HashSet<Reg> = self.tested_registers().into_iter().collect();
        let doms = self.domains();
        let pro = self.prologue_len();
        let mut written_later: HashSet<Reg> = HashSet::new();
        for ins in &self.instrs[pro..] {
            match ins.op {
                Op::Cas { d, r, .. } => {
                    written_later.insert(r);
                    written_later.insert(d);
                }
                Op::Load { d, .. } => {
                    written_later.insert(d);
                }
                Op::Store { a, .. } => {
                    written_later.insert(a);
                }
                _ => {}
            }
        }
        let mut out: Vec<Input> = Vec::new();
        let mut seen: HashSet<Reg> = HashSet::new();
        for (idx, ins) in self.instrs.iter().enumerate().take(pro) {
            if let Op::Cas { r, e, nv, .. } = ins.op {
                if seen.contains(&r) {
                    continue;
                }
                if doms.contains_key(&r) && e.exact == Some(0) {
                    out.push((r, Some(idx), doms.get(&r).cloned()));
                    seen.insert(r);
                } else if e.exact == Some(0) && nv.exact == Some(1) && tested.contains(&r) && !written_later.contains(&r) {
                    out.push((r, Some(idx), None));
                    seen.insert(r);
                }
            }
        }
        for name in self.policy_get("inputs") {
            if let Some(reg) = reg_name(&name) {
                if !seen.contains(&reg) && !self.numeric_targets {
                    out.push((reg, None, doms.get(&reg).cloned()));
                    seen.insert(reg);
                }
            }
        }
        let mut kept = Vec::new();
        let mut total = 1usize;
        for inp in out {
            let size = inp.2.as_ref().map(|d| d.len()).unwrap_or(2);
            if total * size > MAX_RUNS {
                break;
            }
            total *= size;
            kept.push(inp);
        }
        kept
    }

    /// Every input combination (values), first input varying fastest.
    pub fn assignments(&self) -> Vec<Vec<u64>> {
        let doms: Vec<Vec<u64>> = self.inputs().into_iter().map(|i| i.2.unwrap_or_else(|| vec![0, 1])).collect();
        let total: usize = doms.iter().map(|d| d.len()).product();
        let mut result = Vec::new();
        for i in 0..total {
            let mut vals = Vec::new();
            let mut rem = i;
            for dom in &doms {
                vals.push(dom[rem % dom.len()]);
                rem /= dom.len();
            }
            result.push(vals);
        }
        result
    }

    pub fn flag_register(&self) -> Reg {
        if let Some(ins) = self.instrs.first() {
            if let Op::Cas { d, .. } = ins.op {
                return d;
            }
        }
        let mut used: HashSet<i128> = HashSet::new();
        for ins in &self.instrs {
            match &ins.op {
                Op::Cas { d, r, e, nv } => {
                    used.insert(*d as i128);
                    used.insert(*r as i128);
                    if let Some(x) = e.exact {
                        used.insert(x);
                    }
                    if let Some(x) = nv.exact {
                        used.insert(x);
                    }
                }
                Op::If { r, t, e } => {
                    used.insert(*r as i128);
                    if let Some(t) = t {
                        used.insert(*t as i128);
                    }
                    if let Some(e) = e {
                        used.insert(*e as i128);
                    }
                }
                Op::Loop { r, t } => {
                    used.insert(*r as i128);
                    if let Some(t) = t {
                        used.insert(*t as i128);
                    }
                }
                Op::Call { t: Some(t) } => {
                    used.insert(*t as i128);
                }
                Op::Return(Some(r)) | Op::Yield(r) => {
                    used.insert(*r as i128);
                }
                Op::Load { d, a } => {
                    used.insert(*d as i128);
                    used.insert(*a as i128);
                }
                Op::Store { a, s } => {
                    used.insert(*a as i128);
                    used.insert(*s as i128);
                }
                _ => {}
            }
        }
        for r in (1..=255i128).rev() {
            if !used.contains(&r) {
                return r as Reg;
            }
        }
        255
    }

    fn input_line(flag: Reg, reg: Reg, value: u64, domain: bool) -> (String, Op) {
        let n = |v: u64| Num { masked: v, exact: Some(v as i128) };
        if domain {
            return (
                format!("R{} = state.compare_and_swap(R{}, expected=0, new={})", flag, reg, value),
                Op::Cas { d: flag, r: reg, e: n(0), nv: n(value) },
            );
        }
        if value != 0 {
            return (format!("R{} = state.compare_and_swap(R{}, expected=0, new=1)", flag, reg), Op::Cas { d: flag, r: reg, e: n(0), nv: n(1) });
        }
        (format!("R{} = state.compare_and_swap(R{}, expected=1, new=0)", flag, reg), Op::Cas { d: flag, r: reg, e: n(1), nv: n(0) })
    }

    /// ROSETTA text + instruction list with the input lines set to 'assignment'.
    pub fn render(&self, assignment: &[u64]) -> (String, Vec<Instr>) {
        let inputs = self.inputs();
        let flag = self.flag_register();
        let mut by_idx: BTreeMap<usize, (Reg, u64, bool)> = BTreeMap::new();
        let mut extra: Vec<(Reg, u64, bool)> = Vec::new();
        for (inp, v) in inputs.iter().zip(assignment.iter()) {
            match inp.1 {
                Some(idx) => {
                    by_idx.insert(idx, (inp.0, *v, inp.2.is_some()));
                }
                None => extra.push((inp.0, *v, inp.2.is_some())),
            }
        }
        let mut lines: Vec<String> = Vec::new();
        let mut instrs: Vec<Instr> = Vec::new();
        for (r, v, dom) in &extra {
            let (txt, op) = Self::input_line(flag, *r, *v, *dom);
            lines.push(txt.clone());
            instrs.push(Instr { op, line: 0, text: txt, labels: (None, None) });
        }
        let shift = extra.len();
        let mut label_at: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for (name, idx) in &self.labels {
            label_at.entry(*idx).or_default().push(name.clone());
        }
        for v in label_at.values_mut() {
            v.sort();
        }
        for (idx, ins) in self.instrs.iter().enumerate() {
            if let Some(names) = label_at.get(&idx) {
                for name in names {
                    lines.push(format!("{}:", name));
                }
            }
            if let Some((r, v, dom)) = by_idx.get(&idx) {
                let d = if let Op::Cas { d, .. } = ins.op { d } else { flag };
                let (txt, op) = Self::input_line(d, *r, *v, *dom);
                lines.push(txt.clone());
                instrs.push(Instr { op, line: ins.line, text: txt, labels: (None, None) });
            } else {
                lines.push(ins.text.clone());
                let sh = |t: Option<usize>| t.map(|x| x + shift);
                let op = if shift > 0 {
                    match ins.op.clone() {
                        Op::If { r, t, e } => Op::If { r, t: sh(t), e: sh(e) },
                        Op::Loop { r, t } => Op::Loop { r, t: sh(t) },
                        Op::Call { t } => Op::Call { t: sh(t) },
                        o => o,
                    }
                } else {
                    ins.op.clone()
                };
                instrs.push(Instr { op, line: ins.line, text: ins.text.clone(), labels: (None, None) });
            }
        }
        if let Some(names) = label_at.get(&self.instrs.len()) {
            for name in names {
                lines.push(format!("{}:", name));
            }
        }
        (lines.join("\n") + "\n", instrs)
    }
}

#[derive(Clone, Debug, Default)]
pub struct RunResult {
    pub yields: Vec<(Reg, u64, i64)>,
    pub outcome: String,
    pub message: String,
    pub executed: BTreeSet<i64>,
    pub branches: BTreeMap<i64, BTreeSet<bool>>,
    pub conflicts: Vec<(i64, Reg, u64, u64, i64)>,
    pub last_line: i64,
    pub steps: usize,
}

impl RunResult {
    pub fn yielded_values(&self) -> Vec<u64> {
        self.yields.iter().map(|y| y.1).collect()
    }
}

/// Execute on a model of the SCRAWL v1.4 VM. 'offset' = number of inserted instructions at the top.
pub fn run_model(instrs: &[Instr], offset: usize) -> RunResult {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let mut regs = [0u64; 256];
    let mut writer: BTreeMap<Reg, i64> = BTreeMap::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut pc = 0usize;
    let mut res = RunResult { outcome: "end".into(), ..Default::default() };
    let mut seen: HashSet<u64> = HashSet::new();
    let n = instrs.len();
    let off = offset as i64;
    while pc < n {
        let ins = &instrs[pc];
        let mut h = DefaultHasher::new();
        pc.hash(&mut h);
        regs.hash(&mut h);
        stack.hash(&mut h);
        let state = h.finish();
        if seen.contains(&state) || res.steps >= MAX_STEPS {
            res.outcome = "nonterm".into();
            res.last_line = ins.line;
            return res;
        }
        seen.insert(state);
        res.steps += 1;
        let rel = pc as i64 - off;
        res.executed.insert(rel);
        res.last_line = ins.line;
        let mut nxt: Option<usize> = Some(pc + 1);
        match &ins.op {
            Op::Cas { d, r, e, nv } => {
                let (d, r) = (*d as usize, *r as usize);
                if regs[r] == e.masked {
                    regs[r] = nv.masked;
                    regs[d] = 1;
                    writer.insert(r as Reg, ins.line);
                } else {
                    if writer.contains_key(&(r as Reg)) && rel >= 0 && regs[r] != nv.masked {
                        res.conflicts.push((rel, r as Reg, regs[r], nv.masked, writer[&(r as Reg)]));
                    }
                    regs[d] = 0;
                }
                writer.entry(d as Reg).or_insert(ins.line);
            }
            Op::If { r, t, e } => {
                let taken = regs[*r as usize] != 0;
                res.branches.entry(rel).or_default().insert(taken);
                if taken {
                    nxt = *t;
                } else if e.is_some() {
                    nxt = *e;
                }
            }
            Op::Loop { r, t } => {
                let r = *r as usize;
                if regs[r] > 0 {
                    regs[r] -= 1;
                    if regs[r] > 0 {
                        nxt = *t;
                    }
                }
            }
            Op::Call { t } => {
                stack.push(pc + 1);
                nxt = *t;
            }
            Op::Return(r) => {
                if let Some(r) = r {
                    res.yields.push((*r, regs[*r as usize], ins.line));
                }
                match stack.pop() {
                    Some(p) => nxt = Some(p),
                    None => {
                        res.outcome = "halt".into();
                        return res;
                    }
                }
            }
            Op::Yield(r) => res.yields.push((*r, regs[*r as usize], ins.line)),
            Op::Halt => {
                res.outcome = "halt".into();
                return res;
            }
            Op::Trap(m) => {
                res.outcome = "trap".into();
                res.message = m.clone();
                return res;
            }
            Op::Load { d, a } => {
                // the model treats the address as a register index (same as the Python model)
                let a = (*a as usize).min(255);
                regs[*d as usize] = regs[a];
            }
            Op::Store { a, s } => {
                let a = (*a as usize).min(255);
                regs[a] = regs[*s as usize];
            }
            Op::Nop | Op::Opaque => {}
        }
        match nxt {
            Some(p) => pc = p,
            None => {
                res.outcome = "trap".into();
                res.message = "jump to an undefined target".into();
                return res;
            }
        }
    }
    res.outcome = "end".into();
    res
}

pub fn assign_text(inputs: &[Input], values: &[u64]) -> String {
    let parts: Vec<String> = inputs.iter().zip(values.iter()).map(|(i, v)| format!("R{}={}", i.0, v)).collect();
    if parts.is_empty() {
        "(no inputs)".into()
    } else {
        parts.join(" ")
    }
}

fn regs_of(names: &[String]) -> Vec<Reg> {
    names.iter().filter_map(|n| reg_name(n)).collect()
}

fn ints_of(names: &[String]) -> Vec<i128> {
    names
        .iter()
        .filter_map(|n| {
            let t = n.strip_prefix('-').unwrap_or(n);
            if full_digits(t) {
                t.parse::<i128>().ok().map(|v| if n.starts_with('-') { -v } else { v })
            } else {
                None
            }
        })
        .collect()
}

pub fn all_runs(prog: &Program) -> Vec<(Vec<u64>, RunResult)> {
    let inputs = prog.inputs();
    let extra = inputs.iter().filter(|i| i.1.is_none()).count();
    prog.assignments()
        .into_iter()
        .map(|vals| {
            let (_, instrs) = prog.render(&vals);
            let r = run_model(&instrs, extra);
            (vals, r)
        })
        .collect()
}

pub struct ScResult {
    pub findings: Vec<Finding>,
    pub infos: Vec<FunctionInfo>,
    pub exact: bool,
    pub runs: usize,
}

fn plural(total: usize) -> &'static str {
    if total == 1 {
        "input combination"
    } else {
        "input combinations"
    }
}

/// Run the v2 SCRAWL rule-graph bug hunt on one program.
pub fn analyze_scrawl(code: &str, file: &str) -> ScResult {  // code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    let prog = Program::new(code);
    let n_lines = code.split('\n').count() as i64;
    let cx = 1 + prog.instrs.iter().filter(|i| matches!(i.op, Op::If { .. } | Op::Loop { .. })).count() as i64;
    let inputs = prog.inputs();
    let info = FunctionInfo {
        file: file.to_string(),
        name: "<program>".into(),
        line: 1,
        end_line: n_lines.max(1),
        complexity: cx,
        exposed: !inputs.is_empty(),
        sink_calls: prog.instrs.iter().filter(|i| matches!(i.op, Op::Yield(_) | Op::Return(_))).count() as i64,
        unsafe_blocks: 0,
        calls: vec![],
        types: vec![],
    };
    let mut findings: Vec<Finding> = Vec::new();
    if !prog.errors.is_empty() || prog.instrs.is_empty() || !prog.exact {
        return ScResult { findings, infos: vec![info], exact: false, runs: 0 };
    }
    let runs = all_runs(&prog);
    let input_idx: HashSet<usize> = inputs.iter().filter_map(|i| i.1).collect();
    let mut executed: BTreeSet<i64> = BTreeSet::new();
    for (_, r) in &runs {
        executed.extend(r.executed.iter().copied());
    }
    let total = runs.len();
    let combos = plural(total);
    let mut add = |rule: &str, line: i64, msg: String, witness: Option<String>| {
        let mut f = Finding::new(rule, file, line, "<program>", msg).ev("warning", "model");
        if let Some(w) = witness {
            f.trace = vec![Step { line, note: format!("witness: {}", w) }];
        }
        findings.push(f);
    };
    // unreachable rules
    let dead: Vec<usize> = (0..prog.instrs.len()).filter(|k| !executed.contains(&(*k as i64)) && !input_idx.contains(k)).collect();
    let mut k = 0;
    while k < dead.len() {
        let mut j = k;
        while j + 1 < dead.len() && dead[j + 1] == dead[j] + 1 {
            j += 1;
        }
        let (a, b) = (prog.instrs[dead[k]].line, prog.instrs[dead[j]].line);
        if dead[k] > 0 && matches!(prog.instrs[dead[k] - 1].op, Op::Trap(_)) && executed.contains(&(dead[k] as i64 - 1)) {
            k = j + 1;
            continue;
        }
        let wh = if a == b { format!("Rule on line {} is", a) } else { format!("Rules on lines {}-{} are", a, b) };
        add("SC-UNREACHABLE", a, format!("{} never executed for any of the {} {} (dead code / shadowed rule)", wh, total, combos), None);
        k = j + 1;
    }
    // shadowed branches
    if !inputs.is_empty() {
        for (idx, ins) in prog.instrs.iter().enumerate() {
            if let Op::If { r, .. } = ins.op {
                let mut dirs: BTreeSet<bool> = BTreeSet::new();
                for (_, run) in &runs {
                    if let Some(d) = run.branches.get(&(idx as i64)) {
                        dirs.extend(d.iter().copied());
                    }
                }
                if dirs.len() == 1 {
                    let way = if dirs.contains(&true) { "taken" } else { "not taken" };
                    add(
                        "SC-SHADOWED-BRANCH",
                        ins.line,
                        format!("Branch on R{} always goes the same way ({}) across all {} {} - the rule is decided by an earlier one", r, way, total, combos),
                        None,
                    );
                }
            }
        }
    }
    let out_reg = regs_of(&prog.policy_get("output"));
    let allow: BTreeSet<i128> = ints_of(&prog.policy_get("allow")).into_iter().collect();
    let deny: BTreeSet<i128> = ints_of(&prog.policy_get("deny")).into_iter().collect();
    let auth = regs_of(&prog.policy_get("auth"));
    let any_yield = runs.iter().any(|(_, r)| !r.yields.is_empty());
    let mut reported: HashSet<String> = HashSet::new();
    for (bits, r) in &runs {
        let w = assign_text(&inputs, bits);
        for &(idx, reg, held, nv, set_line) in &r.conflicts {
            let ins = &prog.instrs[idx as usize];
            if reported.insert(format!("conflict:{}", idx)) {
                add(
                    "SC-CONFLICT-VERDICT",
                    ins.line,
                    format!(
                        "R{} already holds {} (set on line {}), so 'new={}' on line {} is silently discarded - two rules write conflicting values",
                        reg, held, set_line, nv, ins.line
                    ),
                    Some(w.clone()),
                );
            }
        }
        if let Some(&o) = out_reg.first() {
            let vals: BTreeSet<u64> = r.yields.iter().filter(|y| y.0 == o).map(|y| y.1).collect();
            if vals.len() > 1 && reported.insert(format!("multi:{}", o)) {
                let line = r.yields.iter().filter(|y| y.0 == o).map(|y| y.2).nth(1).unwrap_or(0);
                let vs: Vec<String> = vals.iter().map(|v| v.to_string()).collect();
                add(
                    "SC-CONFLICT-VERDICT",
                    line,
                    format!("One input combination yields {} different verdicts on R{}: {}", vals.len(), o, vs.join(", ")),
                    Some(w.clone()),
                );
            }
        }
        if r.outcome == "nonterm" && reported.insert("nonterm".into()) {
            add(
                "SC-NONTERMINATION",
                r.last_line,
                format!("Input combination {} never terminates (the VM state repeats at line {})", w, r.last_line),
                Some(w.clone()),
            );
        }
        if r.outcome == "trap" && reported.insert(format!("trap:{}", r.last_line)) {
            add("SC-TRAP-PATH", r.last_line, format!("Input combination {} traps at line {} ({})", w, r.last_line, r.message), Some(w.clone()));
        }
        if any_yield && r.yields.is_empty() && (r.outcome == "halt" || r.outcome == "end") && reported.insert(format!("noverdict:{}", r.last_line)) {
            add(
                "SC-NO-VERDICT",
                r.last_line,
                format!("Input combination {} ends at line {} without yielding a verdict (not fail-closed)", w, r.last_line),
                Some(w.clone()),
            );
        }
    }
    let verdict = |r: &RunResult| -> Option<(u64, i64)> {
        r.yields.iter().find(|y| out_reg.is_empty() || y.0 == out_reg[0]).map(|y| (y.1, y.2))
    };
    if !allow.is_empty() || !deny.is_empty() {
        let (bits0, r0) = &runs[0];
        if let Some(v0) = verdict(r0) {
            let v = v0.0 as i128;
            if allow.contains(&v) || (!deny.is_empty() && !deny.contains(&v)) {
                add(
                    "SC-FAIL-OPEN-DEFAULT",
                    v0.1,
                    format!("With every input false the program yields {}, which is not a deny verdict (the default must fail closed)", v0.0),
                    Some(assign_text(&inputs, bits0)),
                );
            }
        }
    }
    if !auth.is_empty() && !allow.is_empty() {
        let auth_set: HashSet<Reg> = auth.iter().copied().collect();
        for (bits, r) in &runs {
            if inputs.iter().zip(bits.iter()).any(|(i, v)| auth_set.contains(&i.0) && *v != 0) {
                continue;
            }
            if let Some(v) = verdict(r) {
                if allow.contains(&(v.0 as i128)) {
                    let names: Vec<String> = auth.iter().map(|a| format!("R{}", a)).collect();
                    let at = assign_text(&inputs, bits);
                    add(
                        "SC-PRIV-ESC",
                        v.1,
                        format!("Allow verdict {} is reachable with every auth input ({}) false: {}", v.0, names.join(", "), at),
                        Some(at.clone()),
                    );
                    break;
                }
            }
        }
    }
    ScResult { findings, infos: vec![info], exact: true, runs: total }
}

/// Comments of a SCRAWL file as (line, text) - the same rule as hunt.py.
pub fn comments(code: &str) -> Vec<(i64, String)> {
    let mut out = Vec::new();
    for (n0, raw) in code.split('\n').enumerate() {
        let stripped = strip_comment(raw);
        let rc: Vec<char> = raw.chars().collect();
        let trimmed_len = raw.trim().chars().count();
        let sl = stripped.chars().count();
        if sl < trimmed_len {
            let lead = rc.len() - raw.trim_start().chars().count();
            let from = lead + sl;
            if let Some(p) = (from..rc.len()).find(|&q| rc[q] == '#') {
                out.push((n0 as i64 + 1, rc[p..].iter().collect()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(code: &str) -> Vec<(i64, String)> {
        let mut v: Vec<(i64, String)> = analyze_scrawl(code, "t.scrawl").findings.iter().map(|f| (f.line, f.rule_id.clone())).collect();
        v.sort();
        v
    }

    #[test]
    fn fail_open_and_priv_esc() {
        let code = "# @policy allow=1 deny=2 auth=R1 output=R5\nR9 = state.compare_and_swap(R1, expected=0, new=1)\nR9 = state.compare_and_swap(R2, expected=0, new=1)\nif R2: goto ok else: goto chk\nchk:\nif R1: goto ok else: goto ok\nok:\nR8 = state.compare_and_swap(R5, expected=0, new=1)\nyield R5\nhalt\n";
        let r = rules(code);
        assert!(r.iter().any(|x| x.1 == "SC-FAIL-OPEN-DEFAULT"), "{:?}", r);
        assert!(r.iter().any(|x| x.1 == "SC-PRIV-ESC"), "{:?}", r);
    }

    #[test]
    fn nontermination_and_unreachable() {
        let code = "R9 = state.compare_and_swap(R1, expected=0, new=1)\nif R1: goto spin else: goto done\nspin:\nnop\nif R1: goto spin\ndone:\nyield R1\nhalt\ntrap(3)\nnop\n";
        let r = rules(code);
        assert!(r.iter().any(|x| x.1 == "SC-NONTERMINATION"), "{:?}", r);
        assert!(r.contains(&(9, "SC-UNREACHABLE".to_string())), "{:?}", r);
    }

    #[test]
    fn parser_shapes() {
        let p = Program::new("start:\nR3 = state.compare_and_swap(R1, expected=0x0, new=-1)\nreturn\nreturn R4\ncall start (x)\nabort(\"why\")\nR300 = state.load(addr=2)\nloop R2: goto start\n");
        assert!(matches!(p.instrs[0].op, Op::Cas { .. }));
        if let Op::Cas { nv, .. } = p.instrs[0].op {
            assert_eq!(nv.masked, u64::MAX);
        }
        assert_eq!(p.instrs[1].op, Op::Return(None));
        assert_eq!(p.instrs[2].op, Op::Return(Some(4)));
        assert_eq!(p.instrs[3].op, Op::Call { t: Some(0) });
        assert!(matches!(p.instrs[4].op, Op::Trap(_)));
        assert_eq!(p.instrs[5].op, Op::Opaque);
        assert!(!p.exact);
        assert_eq!(p.instrs[6].op, Op::Loop { r: 2, t: Some(0) });
    }
}
