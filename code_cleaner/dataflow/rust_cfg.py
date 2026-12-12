"""
Code Cleaner v2.0 - Rust lexer, per-function token flow and bug hunter
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

A deterministic analyzer that needs nothing but the standard library (so the Python package and
the standalone Rust binary, rust/src/rsflow.rs, run byte-for-byte the same algorithm):

  lex()        one left-to-right lexer for comments (nested block comments), strings, raw strings
               (r"..", r#".."#, br"..", cr".."), byte/char literals and lifetimes. Because a raw
               string can only start at a token boundary, words that merely END in 'r' ("stutter",
               "x-forwarded-for") can never open one - the v1 RAW_STR bug cannot occur here.
  functions    every 'fn' with a body, with its attributes (#[test]), modifiers and enclosing
               impl / trait / mod context.
  taint        a single, order-aware pass over each function body: let / if let / while let / for
               bindings and plain assignments propagate taint from untrusted sources
               (std::env::args, std::env::var, stdin, bytes read by .read/.read_line/...,
               parameters of pub parse*/decode*/handle*/... functions) to sinks.
  bug checks   unwrap()/expect() on untrusted data, unchecked indexing, Command / file-system /
               SQL sinks, unchecked arithmetic and truncating casts on untrusted integers,
               unsafe blocks without SAFETY justification, raw pointer dereference without a
               null check.

Taint here is path-insensitive inside a function (branches are not separated); guards that are
recognised (length checks, canonicalize + starts_with) suppress the finding for the whole function.
"""

from typing import Any, Dict, List, Optional, Tuple

from .findings import Finding, FunctionInfo

PUNCT3 = ("<<=", ">>=", "...", "..=")
PUNCT2 = ("::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=",
          "<<", ">>", "..")


class Tok:
    __slots__ = ("kind", "text", "line", "raw")

    def __init__(self, kind: str, text: str, line: int, raw: bool = False):
        self.kind = kind      # ident lifetime num str char punct
        self.text = text      # for str: the string *content*
        self.line = line
        self.raw = raw

    def __repr__(self):
        return "Tok(%s,%r,%d)" % (self.kind, self.text, self.line)


def _is_ident_start(c: str) -> bool:
    return c.isalpha() or c == "_" or ord(c) > 127


def _is_ident_char(c: str) -> bool:
    return c.isalnum() or c == "_" or ord(c) > 127


def lex(code: str):  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    """Return (tokens, comments, spans). comments: (start_line, end_line, text).
    spans: (kind, start_offset, end_offset) for strings ('str'/'raw') and chars ('char')."""
    toks: List[Tok] = []
    comments: List[Tuple[int, int, str]] = []
    spans: List[Tuple[str, int, int, int, int]] = []   # kind, start, end, body start, body end
    i, n, line = 0, len(code), 1
    while i < n:
        c = code[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v":
            i += 1
            continue
        if code.startswith("//", i):
            j = code.find("\n", i)
            j = n if j == -1 else j
            comments.append((line, line, code[i:j]))
            i = j
            continue
        if code.startswith("/*", i):
            depth, j, start_line = 1, i + 2, line
            while j < n and depth:
                if code.startswith("/*", j):
                    depth += 1
                    j += 2
                elif code.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    if code[j] == "\n":
                        line += 1
                    j += 1
            comments.append((start_line, line, code[i:j]))
            i = j
            continue
        if _is_ident_start(c):
            j = i + 1
            while j < n and _is_ident_char(code[j]):
                j += 1
            word = code[i:j]
            # raw strings: r"..", r#".."#, br"..", cr".."
            if word in ("r", "br", "cr") and j < n and code[j] in "\"#":
                k = j
                while k < n and code[k] == "#":
                    k += 1
                if k < n and code[k] == '"':
                    hashes = k - j
                    close = '"' + "#" * hashes
                    end = code.find(close, k + 1)
                    end = n if end == -1 else end
                    body = code[k + 1:end]
                    toks.append(Tok("str", body, line, raw=True))
                    spans.append(("raw", i, min(n, end + len(close)), k + 1, end))
                    line += body.count("\n")
                    i = min(n, end + len(close))
                    continue
            if word in ("b", "c") and j < n and code[j] == '"':
                i = j  # byte / C string: lex the string next round, prefix dropped
                continue
            if word == "b" and j < n and code[j] == "'":
                i = j
                continue
            toks.append(Tok("ident", word, line))
            i = j
            continue
        if c.isdigit():
            j = i + 1
            while j < n and (_is_ident_char(code[j]) or (code[j] == "." and j + 1 < n and code[j + 1].isdigit()
                                                          and code[j - 1] != ".")):
                j += 1
            toks.append(Tok("num", code[i:j], line))
            i = j
            continue
        if c == '"':
            j = i + 1
            start_line = line
            while j < n and code[j] != '"':
                if code[j] == "\\":
                    if j + 1 < n and code[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if code[j] == "\n":
                    line += 1
                j += 1
            toks.append(Tok("str", code[i + 1:j], start_line))
            spans.append(("str", i, min(n, j + 1), i + 1, j))
            i = j + 1
            continue
        if c == "'":
            # char literal or lifetime
            if i + 1 < n and code[i + 1] == "\\":
                j = i + 2
                while j < n and code[j] != "'" and code[j] != "\n":
                    j += 1
                toks.append(Tok("char", code[i + 1:j], line))
                spans.append(("char", i, min(n, j + 1), i + 1, j))
                i = j + 1
                continue
            if i + 2 < n and code[i + 2] == "'" and code[i + 1] != "\n":
                toks.append(Tok("char", code[i + 1], line))
                spans.append(("char", i, i + 3, i + 1, i + 2))
                i += 3
                continue
            j = i + 1
            while j < n and _is_ident_char(code[j]):
                j += 1
            toks.append(Tok("lifetime", code[i:j], line))
            i = max(j, i + 1)
            continue
        three = code[i:i + 3]
        two = code[i:i + 2]
        if three in PUNCT3:
            toks.append(Tok("punct", three, line))
            i += 3
        elif two in PUNCT2:
            toks.append(Tok("punct", two, line))
            i += 2
        else:
            toks.append(Tok("punct", c, line))
            i += 1
    return toks, comments, spans


def normalize_for_v1(code: str) -> str:
    """v1 RustParser helper: raw strings rewritten as plain "..." literals with quote/backslash
    characters in the body blanked, and char literals blanked - same length, same line breaks - so
    the v1 comment/string stripper can never be confused by '"', r#".."# or a word like "stutter"."""
    _, _, spans = lex(code)
    out = list(code)

    def blank(a: int, b: int):
        for k in range(a, min(b, len(out))):
            if out[k] != "\n":
                out[k] = " "

    for kind, start, end, body_start, body_end in spans:
        if kind == "raw":
            blank(start, body_start - 1)
            out[body_start - 1] = '"'
            for k in range(body_start, min(body_end, len(out))):
                if out[k] in "\"\\":
                    out[k] = " "
            if body_end < len(out):
                out[body_end] = '"'
                blank(body_end + 1, end)
        elif kind == "char":
            blank(start + 1, end - 1)
    return "".join(out)


def bracket_findings(toks: List[Tok], file: str) -> List[Finding]:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: List[Tok] = []
    for t in toks:
        if t.kind != "punct":
            continue
        if t.text in "([{":
            stack.append(t)
        elif t.text in ")]}":
            if not stack or stack[-1].text != pairs[t.text]:
                return [Finding("SYNTAX-UNBALANCED", file, t.line, "<file>", "Unexpected '" + t.text + "'")]
            stack.pop()
    if stack:
        t = stack[-1]
        return [Finding("SYNTAX-UNBALANCED", file, t.line, "<file>", "Unclosed '" + t.text + "'")]
    return []


def match_forward(toks: List[Tok], i: int) -> int:
    """Index of the bracket closing toks[i] (len(toks)-1 if unbalanced)."""
    o = toks[i].text
    c = {"(": ")", "[": "]", "{": "}"}[o]
    depth = 0
    for k in range(i, len(toks)):
        t = toks[k]
        if t.kind == "punct":
            if t.text == o:
                depth += 1
            elif t.text == c:
                depth -= 1
                if depth == 0:
                    return k
    return len(toks) - 1


def match_backward(toks: List[Tok], i: int) -> int:
    c = toks[i].text
    o = {")": "(", "]": "[", "}": "{"}[c]
    depth = 0
    for k in range(i, -1, -1):
        t = toks[k]
        if t.kind == "punct":
            if t.text == c:
                depth += 1
            elif t.text == o:
                depth -= 1
                if depth == 0:
                    return k
    return 0


def is_p(t: Optional[Tok], text: str) -> bool:
    return t is not None and t.kind == "punct" and t.text == text


def is_i(t: Optional[Tok], text: Optional[str] = None) -> bool:
    return t is not None and t.kind == "ident" and (text is None or t.text == text)


def render(toks: List[Tok]) -> str:
    out = []
    prev = None
    for t in toks:
        txt = '"' + t.text + '"' if t.kind == "str" else ("'" + t.text + "'" if t.kind == "char" else t.text)
        if prev is not None and prev.kind in ("ident", "num", "lifetime") and t.kind in ("ident", "num"):
            out.append(" ")
        out.append(txt)
        prev = t
    return "".join(out)


class RustFn:
    def __init__(self, name, line, end_line, body_start, body_end, header_start, attrs, public, context, params):
        self.name = name
        self.line = line
        self.end_line = end_line
        self.body_start = body_start   # index of '{'
        self.body_end = body_end       # index of '}'
        self.header_start = header_start
        self.attrs = attrs             # list of attribute texts, e.g. ['test']
        self.public = public
        self.context = context         # list of (kind, name): impl / trait_impl / trait / mod / test_mod / fn
        self.params = params           # list of (name, type tokens)


MODIFIERS = {"pub", "const", "async", "unsafe", "extern", "default", "crate", "super", "self", "in"}


def _block_kinds(toks: List[Tok]) -> Dict[int, Tuple[str, str]]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    """For every '{' token: (kind, name) of the construct it opens."""
    kinds: Dict[int, Tuple[str, str]] = {}
    seg_start = 0
    for i, t in enumerate(toks):
        if t.kind == "punct" and t.text in (";", "}"):
            seg_start = i + 1
            continue
        if t.kind == "punct" and t.text == "{":
            seg = toks[seg_start:i]
            words = [s.text for s in seg if s.kind == "ident"]
            kind, name = "block", ""
            # only the last item header in the segment matters
            if "fn" in words:
                kind = "fn"
                k = max(idx for idx, s in enumerate(seg) if is_i(s, "fn"))
                name = seg[k + 1].text if k + 1 < len(seg) and seg[k + 1].kind == "ident" else ""
            elif "impl" in words:
                k = max(idx for idx, s in enumerate(seg) if is_i(s, "impl"))
                rest = seg[k + 1:]
                depth = 0
                idents = []
                has_for = False
                for s in rest:
                    if is_p(s, "<"):
                        depth += 1
                    elif is_p(s, ">"):
                        depth -= 1
                    elif is_p(s, ">>"):
                        depth -= 2
                    elif depth == 0 and is_i(s, "for"):
                        has_for = True
                        idents = []
                    elif depth == 0 and is_i(s, "where"):
                        break
                    elif depth == 0 and s.kind == "ident":
                        idents.append(s.text)
                kind = "trait_impl" if has_for else "impl"
                name = idents[-1] if idents else ""
            elif "trait" in words:
                k = max(idx for idx, s in enumerate(seg) if is_i(s, "trait"))
                kind = "trait"
                name = seg[k + 1].text if k + 1 < len(seg) else ""
            elif "mod" in words:
                k = max(idx for idx, s in enumerate(seg) if is_i(s, "mod"))
                name = seg[k + 1].text if k + 1 < len(seg) else ""
                text = render(seg)
                kind = "test_mod" if "cfg(test)" in text.replace(" ", "") else "mod"
            elif words and words[0] in ("struct", "enum", "union"):
                kind = "type"
            kinds[i] = (kind, name)
            seg_start = i + 1
    return kinds


def functions(toks: List[Tok]) -> List[RustFn]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    kinds = _block_kinds(toks)
    out: List[RustFn] = []
    stack: List[Tuple[int, str, str]] = []   # (open index, kind, name)
    for i, t in enumerate(toks):
        if t.kind == "punct" and t.text == "{":
            k, nm = kinds.get(i, ("block", ""))
            stack.append((i, k, nm))
        elif t.kind == "punct" and t.text == "}":
            if stack:
                stack.pop()
        elif is_i(t, "fn") and i + 1 < len(toks) and toks[i + 1].kind == "ident" and not is_p(toks[i - 1] if i else None, "."):
            name_tok = toks[i + 1]
            # find body '{' or ';'
            j = i + 2
            depth = 0
            body = None
            while j < len(toks):
                s = toks[j]
                if s.kind == "punct":
                    if s.text in "([":
                        depth += 1
                    elif s.text in ")]":
                        depth -= 1
                    elif s.text == ";" and depth == 0:
                        break
                    elif s.text == "{" and depth == 0:
                        body = j
                        break
                j += 1
            if body is None:
                continue
            end = match_forward(toks, body)
            # walk back over modifiers and attributes
            h = i - 1
            public = False
            while h >= 0:
                s = toks[h]
                if s.kind == "ident" and s.text in MODIFIERS:
                    if s.text == "pub":
                        public = True
                    h -= 1
                elif s.kind == "str" and h > 0 and is_i(toks[h - 1], "extern"):
                    h -= 1
                elif is_p(s, ")") and h > 0:
                    m = match_backward(toks, h)
                    if m > 0 and is_i(toks[m - 1], "pub"):
                        h = m - 1
                    else:
                        break
                else:
                    break
            attrs = []
            while h >= 0 and is_p(toks[h], "]"):
                m = match_backward(toks, h)
                if m > 0 and is_p(toks[m - 1], "#"):
                    attrs.insert(0, render(toks[m + 1:h]))
                    h = m - 2
                elif m > 1 and is_p(toks[m - 1], "!") and is_p(toks[m - 2], "#"):
                    h = m - 3
                else:
                    break
            header_start = h + 1
            # params
            params = []
            p = i + 2
            while p < body and not is_p(toks[p], "("):
                p += 1
            if p < body:
                close = match_forward(toks, p)
                depth = 0
                cur: List[Tok] = []
                for s in toks[p + 1:close] + [Tok("punct", ",", 0)]:
                    if s.kind == "punct" and s.text in "([{<":
                        depth += 1
                    elif s.kind == "punct" and s.text in ")]}>":
                        depth -= 1
                    if s.kind == "punct" and s.text == "," and depth == 0:
                        if cur:
                            colon = next((x for x, c in enumerate(cur) if is_p(c, ":")), None)
                            if colon is not None:
                                names = [c.text for c in cur[:colon] if c.kind == "ident" and c.text not in ("mut", "ref")]
                                if names:
                                    params.append((names[-1], cur[colon + 1:]))
                        cur = []
                    else:
                        cur.append(s)
            context = [(k, nm) for _, k, nm in stack]
            owner = ""
            for k, nm in reversed(context):
                if k in ("impl", "trait_impl", "trait"):
                    owner = nm
                    break
                if k == "fn":
                    break
            name = owner + "::" + name_tok.text if owner else name_tok.text
            out.append(RustFn(name, toks[i].line, toks[end].line, body, end, header_start, attrs, public, context,
                              params))
    return out


SANITIZE_METHODS = {"len", "is_empty", "contains", "starts_with", "ends_with", "is_some", "is_none", "is_ok",
                    "is_err", "eq", "ne", "is_ascii_digit", "is_ascii_alphanumeric", "is_ascii", "count"}
READ_METHODS = {"read_line", "read_to_string", "read_to_end", "read", "read_exact"}
TAINT_PARAM_PREFIXES = ("parse", "decode", "handle", "deserialize", "from_bytes", "read")
TAINT_PARAM_TYPES = {"str", "String", "u8", "Request", "Bytes"}
PATH_SINKS = {("File", "open"), ("File", "create"), ("fs", "read"), ("fs", "read_to_string"), ("fs", "write"),
              ("fs", "remove_file"), ("fs", "remove_dir_all"), ("fs", "create_dir_all"), ("fs", "copy"),
              ("fs", "rename"), ("fs", "read_dir")}
SQL_METHODS = {"query", "execute", "prepare", "query_row", "batch_execute", "query_as"}
INT_TYPES = {"u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"}
NARROW_TYPES = {"u8", "u16", "u32", "i8", "i16", "i32"}
CHECKED_PREFIXES = ("checked_", "wrapping_", "saturating_", "overflowing_")
UNARY_BEFORE = {"(", "[", "{", ",", "=", ";", "!", "+", "-", "==", "&", "=>", ":", "&&", "||", "<", ">", "<=", ">="}


def chain_end(toks: List[Tok], k: int, limit: int) -> Tuple[int, Optional[str]]:
    """From the base token at k, the index just past its postfix chain, and the last method name."""
    j = k + 1
    last = None
    while j < limit:
        t = toks[j]
        if is_p(t, "::") and j + 1 < limit and toks[j + 1].kind == "ident":
            j += 2
            continue
        if is_p(t, "::") and j + 1 < limit and is_p(toks[j + 1], "<"):
            depth = 0
            while j < limit:
                if is_p(toks[j], "<"):
                    depth += 1
                elif is_p(toks[j], ">"):
                    depth -= 1
                    if depth == 0:
                        break
                elif is_p(toks[j], ">>"):
                    depth -= 2
                    if depth <= 0:
                        break
                j += 1
            j += 1
            continue
        if is_p(t, ".") and j + 1 < limit and toks[j + 1].kind in ("ident", "num"):
            last = toks[j + 1].text
            j += 2
            continue
        if is_p(t, "(") or is_p(t, "["):
            j = match_forward(toks, j) + 1
            continue
        if is_p(t, "?"):
            j += 1
            continue
        if is_p(t, "!") and j + 1 < limit and is_p(toks[j + 1], "("):
            j += 1
            continue
        break
    return j, last


KEYWORDS = {"return", "if", "while", "match", "in", "let", "else", "mut", "ref", "move", "as", "for", "loop",
            "unsafe", "break", "continue", "fn", "where", "impl", "dyn"}


def chain_start(toks: List[Tok], p: int, floor: int) -> int:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    """Given index p of a '.' / '[' that continues a chain, the index of the chain's base."""
    k = p - 1
    while k >= floor:
        t = toks[k]
        if is_p(t, "?"):
            k -= 1
            continue
        if is_p(t, ")") or is_p(t, "]"):
            m = match_backward(toks, k)
            if m < floor:
                return floor
            before = toks[m - 1] if m - 1 >= floor else None
            if before is not None and before.kind == "ident" and before.text not in KEYWORDS:
                k = m - 1
                continue
            if before is not None and (is_p(before, ")") or is_p(before, "]") or is_p(before, "?")):
                k = m - 1
                continue
            if before is not None and is_p(before, "!") and m - 2 >= floor and toks[m - 2].kind == "ident":
                k = m - 2
                continue
            return m
        if is_p(t, ">") or is_p(t, ">>"):
            depth = 0
            q = k
            while q >= floor:
                if is_p(toks[q], ">"):
                    depth += 1
                elif is_p(toks[q], ">>"):
                    depth += 2
                elif is_p(toks[q], "<"):
                    depth -= 1
                    if depth <= 0:
                        break
                q -= 1
            if q - 1 >= floor and is_p(toks[q - 1], "::"):
                k = q - 2
                continue
            return k + 1
        if t.kind in ("ident", "num", "str", "char"):
            if t.kind == "ident" and t.text in KEYWORDS:
                return k + 1
            if k - 1 >= floor and (is_p(toks[k - 1], ".") or is_p(toks[k - 1], "::")):
                k -= 2
                continue
            return k
        return k + 1
    return max(floor, 0)


def format_idents(text: str) -> List[str]:
    """Inline format-argument names in a format string: "{x}", "{val:?}" -> ['x', 'val']."""
    out = []
    i, n = 0, len(text)
    while i < n:
        if text[i] == "{":
            if i + 1 < n and text[i + 1] == "{":
                i += 2
                continue
            j = i + 1
            while j < n and text[j] not in "}:":
                j += 1
            inner = text[i + 1:j].strip()
            if inner and (inner[0].isalpha() or inner[0] == "_") and all(_is_ident_char(c) for c in inner):
                out.append(inner)
            i = j + 1
            continue
        i += 1
    return out


class _Taint:
    """Per-function taint state: name -> (source_line, source_desc, path)."""

    def __init__(self):
        self.vars: Dict[str, tuple] = {}
        self.numeric: Dict[str, bool] = {}


def _macro_ranges(toks: List[Tok], a: int, b: int) -> List[Tuple[int, int]]:
    out = []
    for k in range(a, b - 2):
        if toks[k].kind == "ident" and is_p(toks[k + 1], "!") and (is_p(toks[k + 2], "(") or is_p(toks[k + 2], "[")):
            out.append((k + 2, match_forward(toks, k + 2)))
    return out


def source_at(toks: List[Tok], k: int, b: int) -> Optional[str]:
    t = toks[k]
    if t.kind != "ident":
        return None
    if t.text == "env" and k + 2 < b and is_p(toks[k + 1], "::") and toks[k + 2].kind == "ident":
        nxt = toks[k + 2].text
        if nxt in ("args", "args_os"):
            return "std::env::args()"
        if nxt in ("var", "var_os"):
            return "std::env::var()"
    if t.text == "stdin" and k + 1 < b and is_p(toks[k + 1], "(") and not (k > 0 and is_p(toks[k - 1], ".")):
        return "std::io::stdin()"
    return None


def expr_taint(toks: List[Tok], a: int, b: int, st: _Taint, macros: List[Tuple[int, int]]):
    cands = []
    k = a
    while k < b:
        t = toks[k]
        src = source_at(toks, k, b)
        if src is not None:
            cands.append((t.line, src, ()))
            k += 1
            continue
        if t.kind == "ident" and t.text in st.vars and not (k > a and (is_p(toks[k - 1], ".") or is_p(toks[k - 1], "::"))) \
                and not (k + 1 < b and (is_p(toks[k + 1], "::") or is_p(toks[k + 1], "!"))):
            end, last = chain_end(toks, k, b)
            if last in SANITIZE_METHODS:
                k = end
                continue
            cands.append(st.vars[t.text])
        elif t.kind == "str" and not t.raw:
            if any(lo < k < hi for lo, hi in macros):
                for name in format_idents(t.text):
                    if name in st.vars:
                        cands.append(st.vars[name])
        k += 1
    return min(cands) if cands else None


def _extend(info, line: int, var: str):
    step = (line, var)
    if step in info[2]:
        return info
    return (info[0], info[1], info[2] + (step,))


def _pattern_names(toks: List[Tok]) -> List[str]:
    out = []
    for k, t in enumerate(toks):
        if t.kind != "ident" or t.text in ("mut", "ref", "_", "box") or not (t.text[0].islower() or t.text[0] == "_"):
            continue
        if k + 1 < len(toks) and (is_p(toks[k + 1], "(") or is_p(toks[k + 1], "::") or is_p(toks[k + 1], "{")
                                  or is_p(toks[k + 1], ":")):
            if is_p(toks[k + 1], ":") and k > 0 and (is_p(toks[k - 1], "{") or is_p(toks[k - 1], ",")):
                continue
            if not is_p(toks[k + 1], ":"):
                continue
        if k > 0 and is_p(toks[k - 1], "::"):
            continue
        out.append(t.text)
    return out


def _find_stmt_end(toks: List[Tok], a: int, limit: int, stop_at_brace: bool) -> int:
    depth = 0
    k = a
    while k < limit:
        t = toks[k]
        if t.kind == "punct":
            if t.text in "([":
                depth += 1
            elif t.text in ")]":
                depth -= 1
            elif t.text == "{":
                if stop_at_brace and depth == 0:
                    return k
                k = match_forward(toks, k) + 1
                continue
            elif t.text == ";" and depth == 0:
                return k
            elif t.text == "}" and depth <= 0:
                return k
        k += 1
    return limit


def _segments(toks: List[Tok], a: int, b: int) -> List[Tuple[int, int]]:
    """Statement-ish segments split at ';', '{' and '}'."""
    out = []
    s = a
    for k in range(a, b):
        if toks[k].kind == "punct" and toks[k].text in (";", "{", "}"):
            if k > s:
                out.append((s, k))
            s = k + 1
    if b > s:
        out.append((s, b))
    return out


def _guarded(toks: List[Tok], segs, pos: int, name: str, kind: str) -> bool:
    for s, e in segs:
        if s >= pos:
            break
        words = [t.text for t in toks[s:e] if t.kind == "ident"]
        if name not in words:
            continue
        has_cmp = any(t.kind == "punct" and t.text in ("<", "<=", ">", ">=", "==", "!=") for t in toks[s:e])
        if ("len" in words and has_cmp) or "is_empty" in words or "min" in words or "clamp" in words:
            return True
        if kind == "index" and "get" in words:
            return True
    return False


def analyze_rust(code: str, file: str) -> Tuple[List[Finding], List[FunctionInfo], Dict[str, Any]]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    toks, comments, _ = lex(code)
    findings: List[Finding] = bracket_findings(toks, file)
    if findings:
        return findings, [], {"parsed": False}
    fns = functions(toks)
    type_names = set()
    for k, t in enumerate(toks):
        if t.kind == "ident" and t.text in ("struct", "enum", "trait", "union") and k + 1 < len(toks) \
                and toks[k + 1].kind == "ident":
            type_names.add(toks[k + 1].text)
    fn_simple = {f.name.split("::")[-1] for f in fns}
    infos: List[FunctionInfo] = []
    # unsafe blocks / unsafe fn anywhere in the file
    safety_lines = [(s, e) for s, e, txt in comments if "SAFETY:" in txt.upper() or "# SAFETY" in txt.upper()]

    def has_safety(line: int, before: int) -> bool:
        return any(line - before <= e and s <= line + 1 for s, e in safety_lines)

    owner_of: Dict[int, str] = {}
    for f in fns:
        for k in range(f.body_start, f.body_end + 1):
            owner_of[k] = f.name
    for k, t in enumerate(toks):
        if not is_i(t, "unsafe"):
            continue
        nxt = toks[k + 1] if k + 1 < len(toks) else None
        if is_p(nxt, "{"):
            if not has_safety(t.line, 3):
                findings.append(Finding("RS-UNSAFE-NO-SAFETY", file, t.line, owner_of.get(k, "<file>"),
                                        "unsafe block without a '// SAFETY:' comment explaining why it is sound"))
        elif is_i(nxt, "fn") or is_i(nxt, "impl") or is_i(nxt, "trait"):
            if not has_safety(t.line, 6):
                findings.append(Finding("RS-UNSAFE-NO-SAFETY", file, t.line, owner_of.get(k, "<file>"),
                                        "unsafe " + nxt.text + " without a '# Safety' / 'SAFETY:' comment stating its contract"))
    for f in fns:
        fnd, exposed, sinks, unsafe_n = _analyze_fn(toks, f, file)
        findings += fnd
        a, b = f.body_start + 1, f.body_end
        cx = 1
        calls = set()
        types = set()
        for k in range(a, b):
            t = toks[k]
            if t.kind == "ident":
                if t.text in ("if", "while", "for", "loop"):
                    cx += 1
                if k + 1 < b and is_p(toks[k + 1], "(") and t.text in fn_simple and not is_i(toks[k - 1], "fn"):
                    calls.add(t.text)
                if t.text in type_names:
                    types.add(t.text)
            elif t.kind == "punct" and t.text in ("=>", "&&", "||", "?"):
                cx += 1
        infos.append(FunctionInfo(file=file, name=f.name, line=f.line, end_line=f.end_line, complexity=cx,
                                  exposed=exposed, sink_calls=sinks, unsafe_blocks=unsafe_n,
                                  calls=sorted(calls), types=sorted(types)))
    return findings, infos, {"parsed": True, "functions": len(fns)}


def _analyze_fn(toks: List[Tok], f: RustFn, file: str):  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    a, b = f.body_start + 1, f.body_end
    st = _Taint()
    out: List[Finding] = []
    seen = set()
    exposed = False
    simple = f.name.split("::")[-1]
    if f.public and simple.startswith(TAINT_PARAM_PREFIXES):
        for pname, ptype in f.params:
            words = {t.text for t in ptype if t.kind == "ident"}
            if words & TAINT_PARAM_TYPES and pname != "self":
                st.vars[pname] = (f.line, "parameter '" + pname + "' of pub fn " + simple, ())
                st.numeric[pname] = bool(words & INT_TYPES) and "u8" not in words
                exposed = True
    raw_ptrs = set()
    for pname, ptype in f.params:
        if any(is_p(t, "*") for t in ptype):
            raw_ptrs.add(pname)
    macros = _macro_ranges(toks, a, b)
    segs = _segments(toks, a, b)
    body_words = [t.text for t in toks[a:b] if t.kind == "ident"]
    has_shell_flag = any(t.kind == "str" and t.text in ("-c", "/C", "/c") for t in toks[a:b])
    has_canon = "canonicalize" in body_words and "starts_with" in body_words
    unsafe_n = 0

    def add(rule, line, msg, info, status="proven", evidence="taint-path", sink_note=None):
        key = (rule, line, msg)
        if key in seen:
            return
        seen.add(key)
        trace = []
        if info is not None:
            trace.append({"line": info[0], "note": "untrusted input: " + info[1]})
            for ln, var in info[2]:
                trace.append({"line": ln, "note": "tainted value assigned to '" + var + "'"})
            trace.append({"line": line, "note": sink_note or "reaches sink"})
        out.append(Finding(rule, file, line, f.name, msg, status=status, evidence=evidence, trace=trace))

    def bind(names, info, line, numeric):
        for nm in names:
            if info is not None:
                st.vars[nm] = _extend(info, line, nm)
                st.numeric[nm] = numeric
            else:
                st.vars.pop(nm, None)
                st.numeric.pop(nm, None)

    k = a
    while k < b:
        t = toks[k]
        prev = toks[k - 1] if k > a else None
        if source_at(toks, k, b) is not None:
            exposed = True
        if is_i(t, "unsafe") and is_p(toks[k + 1] if k + 1 < b else None, "{"):
            unsafe_n += 1
        # ---- bindings
        if is_i(t, "let") and not is_i(prev, "if") and not is_i(prev, "while"):
            end = _find_stmt_end(toks, k, b, False)
            eq = None
            depth = 0
            for q in range(k + 1, end):
                s = toks[q]
                if s.kind == "punct" and s.text in "([{":
                    depth += 1
                elif s.kind == "punct" and s.text in ")]}":
                    depth -= 1
                elif is_p(s, "=") and depth == 0:
                    eq = q
                    break
            if eq is not None:
                pat_end = eq
                for q in range(k + 1, eq):
                    if is_p(toks[q], ":") and depth == 0:
                        pat_end = q
                        break
                info = expr_taint(toks, eq + 1, end, st, macros)
                words = [s.text for s in toks[eq + 1:end] if s.kind == "ident"]
                numeric = "parse" in words
                if (any(is_i(toks[q], "as") and q + 1 < end and is_p(toks[q + 1], "*") for q in range(eq + 1, end))
                        or "as_ptr" in words or "as_mut_ptr" in words or ("ptr" in words and ("null" in words or "null_mut" in words))):
                    for nm in _pattern_names(toks[k + 1:pat_end]):
                        raw_ptrs.add(nm)
                _check_sinks_range(toks, eq + 1, end, st, macros, add, segs, has_shell_flag, has_canon)
                bind(_pattern_names(toks[k + 1:pat_end]), info, t.line, numeric)
                k = end
                continue
        if (is_i(t, "let") and (is_i(prev, "if") or is_i(prev, "while"))):
            brace = _find_stmt_end(toks, k, b, True)
            eq = None
            for q in range(k + 1, brace):
                if is_p(toks[q], "="):
                    eq = q
                    break
            if eq is not None:
                info = expr_taint(toks, eq + 1, brace, st, macros)
                _check_sinks_range(toks, eq + 1, brace, st, macros, add, segs, has_shell_flag, has_canon)
                words = [s.text for s in toks[eq + 1:brace] if s.kind == "ident"]
                bind(_pattern_names(toks[k + 1:eq]), info, t.line, "parse" in words)
                k = brace
                continue
        if is_i(t, "for") and not is_p(prev, "<"):
            brace = _find_stmt_end(toks, k, b, True)
            kin = None
            for q in range(k + 1, brace):
                if is_i(toks[q], "in"):
                    kin = q
                    break
            if kin is not None:
                info = expr_taint(toks, kin + 1, brace, st, macros)
                _check_sinks_range(toks, kin + 1, brace, st, macros, add, segs, has_shell_flag, has_canon)
                bind(_pattern_names(toks[k + 1:kin]), info, t.line, False)
                k = brace
                continue
        if t.kind == "ident" and k + 1 < b and toks[k + 1].kind == "punct" and toks[k + 1].text in ("=", "+=", "-=", "*=") \
                and (prev is None or (prev.kind == "punct" and prev.text in (";", "{", "}"))):
            end = _find_stmt_end(toks, k, b, False)
            info = expr_taint(toks, k + 2, end, st, macros)
            _check_sinks_range(toks, k, end, st, macros, add, segs, has_shell_flag, has_canon)
            op = toks[k + 1].text
            if op == "=":
                words = [s.text for s in toks[k + 2:end] if s.kind == "ident"]
                bind([t.text], info, t.line, "parse" in words)
            elif info is not None and t.text not in st.vars:
                bind([t.text], info, t.line, st.numeric.get(t.text, False))
            k = end
            continue
        _check_at(toks, k, a, b, st, macros, add, segs, has_shell_flag, has_canon)
        # buffer-filling reads: x.read_line(&mut buf)
        if is_p(t, ".") and k + 2 < b and is_i(toks[k + 1]) and toks[k + 1].text in READ_METHODS and is_p(toks[k + 2], "("):
            close = match_forward(toks, k + 2)
            inner = toks[k + 3:close]
            if len(inner) >= 3 and is_p(inner[0], "&") and is_i(inner[1], "mut") and inner[2].kind == "ident":
                buf = inner[2].text
                st.vars[buf] = (toks[k + 1].line, "data read by ." + toks[k + 1].text + "()", ())
                st.numeric[buf] = False
                exposed = True
        k += 1
    sinks_total = _count_sinks(toks, a, b)
    # raw pointer derefs
    for k in range(a, b):
        t = toks[k]
        if is_p(t, "*") and k + 1 < b and toks[k + 1].kind == "ident" and toks[k + 1].text in raw_ptrs:
            prev = toks[k - 1] if k > a else None
            unary = prev is None or (prev.kind == "punct" and prev.text in UNARY_BEFORE) or \
                (prev.kind == "ident" and prev.text in ("return", "let", "in", "match", "if", "unsafe"))
            nm = toks[k + 1].text
            if unary and not any(toks[q].text == nm and is_p(toks[q + 1], ".") and is_i(toks[q + 2], "is_null")
                                 for q in range(a, b - 2)):
                add("RS-RAW-PTR-DEREF", t.line, "Raw pointer '" + nm + "' is dereferenced without a null check",
                    None, status="warning", evidence="pattern")
    return out, exposed, sinks_total, unsafe_n


def _count_sinks(toks: List[Tok], a: int, b: int) -> int:
    n = 0
    for k in range(a, b):
        t = toks[k]
        if t.kind == "ident" and k + 3 < b and is_p(toks[k + 1], "::") and toks[k + 2].kind == "ident" \
                and is_p(toks[k + 3], "("):
            if (t.text, toks[k + 2].text) in PATH_SINKS or (t.text == "Command" and toks[k + 2].text == "new"):
                n += 1
        if is_p(t, ".") and k + 2 < b and is_i(toks[k + 1]) and toks[k + 1].text in SQL_METHODS and is_p(toks[k + 2], "("):
            n += 1
    return n


def _first_arg(toks: List[Tok], open_idx: int) -> Tuple[int, int]:
    close = match_forward(toks, open_idx)
    depth = 0
    for q in range(open_idx + 1, close):
        s = toks[q]
        if s.kind == "punct" and s.text in "([{":
            depth += 1
        elif s.kind == "punct" and s.text in ")]}":
            depth -= 1
        elif is_p(s, ",") and depth == 0:
            return open_idx + 1, q
    return open_idx + 1, close


def _check_sinks_range(toks, a, b, st: _Taint, macros, add, segs, has_shell_flag, has_canon):
    for k in range(a, b):
        _check_at(toks, k, a, b, st, macros, add, segs, has_shell_flag, has_canon)


def _check_at(toks, k, a, b, st: _Taint, macros, add, segs, has_shell_flag, has_canon):  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    if True:
        t = toks[k]
        # unwrap / expect
        if is_p(t, ".") and k + 2 < b and is_i(toks[k + 1]) and toks[k + 1].text in ("unwrap", "expect") \
                and is_p(toks[k + 2], "("):
            base = chain_start(toks, k, a)
            info = expr_taint(toks, base, k, st, macros)
            if info is not None:
                m = toks[k + 1].text
                add("RS-TAINT-PANIC", toks[k + 1].line,
                    "." + m + "() on untrusted input from " + info[1] + " (line " + str(info[0])
                    + ") panics if it is missing or malformed", info, sink_note="." + m + "() can panic")
        # indexing
        if is_p(t, "[") and k > a and (toks[k - 1].kind == "ident" and toks[k - 1].text not in ("in", "return", "mut", "let")
                                       or is_p(toks[k - 1], ")") or is_p(toks[k - 1], "]")):
            close = match_forward(toks, k)
            base = chain_start(toks, k, a)
            idx_info = expr_taint(toks, k + 1, close, st, macros)
            base_info = expr_taint(toks, base, k, st, macros)
            idx_names = [s.text for s in toks[k + 1:close] if s.kind == "ident" and s.text in st.vars]
            base_name = toks[base].text
            if idx_info is not None:
                if not any(_guarded(toks, segs, k, nm, "index") for nm in idx_names) and not \
                        _guarded(toks, segs, k, base_name, "index"):
                    add("RS-TAINT-INDEX", t.line,
                        "Index '" + render(toks[k + 1:close]) + "' comes from untrusted input (" + idx_info[1]
                        + ", line " + str(idx_info[0]) + ") and is not bounds-checked", idx_info,
                        sink_note="unchecked index")
            elif base_info is not None and not base_info[1].startswith("data read by") and all(s.kind == "num" or is_p(s, "..") or is_p(s, "..=")
                                               for s in toks[k + 1:close]) and close > k + 1:
                if not _guarded(toks, segs, k, base_name, "base"):
                    add("RS-TAINT-INDEX", t.line,
                        "'" + render(toks[base:close + 1]) + "' indexes untrusted data (" + base_info[1] + ", line "
                        + str(base_info[0]) + ") without checking its length (panics if too short)", base_info,
                        sink_note="unchecked index")
        # Command::new / fs sinks
        if t.kind == "ident" and k + 3 < b and is_p(toks[k + 1], "::") and toks[k + 2].kind == "ident" \
                and is_p(toks[k + 3], "("):
            pair = (t.text, toks[k + 2].text)
            s0, s1 = _first_arg(toks, k + 3)
            info = expr_taint(toks, s0, s1, st, macros)
            if info is not None and pair == ("Command", "new"):
                add("RS-TAINT-CMDI", t.line, "Command::new() runs a program chosen by untrusted input (" + info[1]
                    + ", line " + str(info[0]) + ")", info, sink_note="reaches Command::new()")
            elif info is not None and pair in PATH_SINKS and not has_canon:
                add("RS-TAINT-PATH", t.line, pair[0] + "::" + pair[1] + "() opens a path built from untrusted input ("
                    + info[1] + ", line " + str(info[0]) + ") without canonicalize + starts_with containment", info,
                    sink_note="reaches " + pair[0] + "::" + pair[1] + "()")
        if is_p(t, ".") and k + 2 < b and is_i(toks[k + 1]) and is_p(toks[k + 2], "("):
            m = toks[k + 1].text
            if m in ("arg", "args") and has_shell_flag:
                s0, s1 = _first_arg(toks, k + 2)
                info = expr_taint(toks, s0, s1, st, macros)
                if info is not None:
                    add("RS-TAINT-CMDI", toks[k + 1].line, "Shell command line built from untrusted input ("
                        + info[1] + ", line " + str(info[0]) + ") is passed to ." + m + "()", info,
                        sink_note="reaches ." + m + "() of a shell")
            if m in SQL_METHODS:
                s0, s1 = _first_arg(toks, k + 2)
                info = expr_taint(toks, s0, s1, st, macros)
                if info is not None:
                    add("RS-TAINT-SQLI", toks[k + 1].line, "SQL query built from untrusted input (" + info[1]
                        + ", line " + str(info[0]) + ") is passed to ." + m + "()", info,
                        sink_note="reaches ." + m + "()")
        # arithmetic / casts on untrusted integers
        if t.kind == "ident" and t.text in st.vars and st.numeric.get(t.text) and \
                not (k > a and (is_p(toks[k - 1], ".") or is_p(toks[k - 1], "::"))):
            seg = next(((s, e) for s, e in segs if s <= k < e), (a, b))
            seg_words = [x.text for x in toks[seg[0]:seg[1]] if x.kind == "ident"]
            if any(w.startswith(CHECKED_PREFIXES) for w in seg_words):
                return
            nxt = toks[k + 1] if k + 1 < b else None
            prv = toks[k - 1] if k > a else None
            info = st.vars[t.text]
            if nxt is not None and nxt.kind == "punct" and nxt.text in ("+", "-", "*", "<<", "+=", "-=", "*=") \
                    and k + 2 < b and toks[k + 2].kind in ("ident", "num", "punct") and not is_p(toks[k + 2], ">"):
                add("RS-INT-OVERFLOW", t.line, "Arithmetic '" + t.text + " " + nxt.text + "' on untrusted integer ("
                    + info[1] + ", line " + str(info[0]) + ") can overflow; use checked_/saturating_ arithmetic",
                    info, status="warning", evidence="dataflow", sink_note="unchecked arithmetic")
            elif prv is not None and prv.kind == "punct" and prv.text in ("+", "-", "*", "<<") and k - 2 >= a \
                    and toks[k - 2].kind in ("ident", "num"):
                add("RS-INT-OVERFLOW", t.line, "Arithmetic '" + prv.text + " " + t.text + "' on untrusted integer ("
                    + info[1] + ", line " + str(info[0]) + ") can overflow; use checked_/saturating_ arithmetic",
                    info, status="warning", evidence="dataflow", sink_note="unchecked arithmetic")
            elif is_i(nxt, "as") and k + 2 < b and toks[k + 2].text in NARROW_TYPES:
                add("RS-INT-OVERFLOW", t.line, "Cast '" + t.text + " as " + toks[k + 2].text
                    + "' silently truncates an untrusted integer (" + info[1] + ", line " + str(info[0])
                    + "); use try_from", info, status="warning", evidence="dataflow", sink_note="truncating cast")
