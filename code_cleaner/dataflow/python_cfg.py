"""
Code Cleaner v2.0 - Python control-flow graph, taint engine and bug hunter
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

Zero dependencies (standard library 'ast' only). For every function (and the module body):

  1. ast -> statement-level control-flow graph with labelled branch edges, loop back edges,
     exception edges (try body -> handlers / finally) and match/case fan-out; basic blocks are
     derived from it (maximal single-entry/single-exit chains).
  2. A forward fixpoint over the CFG computing, per node: reaching definitions, taint
     (source -> assignments -> sink, with the first source and the shortest step list kept
     deterministically) and "may be None" facts. Branch edges refine the state: a validator
     guard ('if x in ALLOWED', 'if x.isdigit()', 'if re.fullmatch(p, x)', 'if not p.startswith(base)'
     followed by an early exit, ...) clears taint on the edge where it holds; 'if x is None',
     'if x', 'and'/'or' short-circuits and ternaries clear None facts the same way.
  3. Bug checks: SQL/command/path/deserialization/eval/SSRF injection (Proven Bug with the full
     taint trace), None dereference on unchecked paths, resources not released on exception
     paths, broad swallowed exceptions, discarded return values, and mutated mutable defaults.

The same semantics are implemented token-by-token in rust/src/pyflow.rs (the standalone Rust
binary); tests/test_parity_v2.py checks both produce identical findings on the shared corpus.
"""

import ast
import io
import tokenize
from typing import Any, Dict, List, Optional, Set, Tuple

from .findings import Finding, FunctionInfo

# ----------------------------------------------------------------------------- tables
SOURCE_ATTRS = {
    "sys.argv", "sys.stdin", "os.environ", "os.getenv",
    "request.args", "request.form", "request.values", "request.json", "request.data",
    "request.cookies", "request.headers", "request.files", "request.GET", "request.POST",
    "request.body", "request.query_params", "request.path_params",
}
SOURCE_METHODS = {"recv", "recvfrom"}
SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "ord", "shlex.quote", "pipes.quote",
    "os.path.basename", "secure_filename", "werkzeug.utils.secure_filename", "html.escape",
    "re.escape", "urllib.parse.quote", "urllib.parse.quote_plus", "ipaddress.ip_address", "uuid.UUID",
}
VALIDATOR_METHODS = {"isdigit", "isalnum", "isnumeric", "isdecimal", "isidentifier", "isalpha", "startswith"}
VALIDATOR_FUNCS = {"re.fullmatch", "re.match"}
ROUTE_DECORATOR_SUFFIXES = (".route", ".get", ".post", ".put", ".delete", ".patch", ".websocket")
# rule -> list of (match kind, name, positional index, keyword, extra condition)
SINKS = [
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
]
SINK_KIND = {"PY-TAINT-SQLI": "SQL injection", "PY-TAINT-CMDI": "Command injection",
             "PY-TAINT-PATH": "Path traversal", "PY-TAINT-DESER": "Unsafe deserialization",
             "PY-TAINT-EVAL": "Code injection", "PY-TAINT-SSRF": "SSRF"}
OPTIONAL_METHODS = {"match", "search", "fullmatch"}
OPTIONAL_FUNCS = {"os.getenv", "shutil.which"}
GET_NOT_OPTIONAL_RECEIVERS = {"requests", "httpx", "session", "client", "self", "app", "router", "api"}
OPENERS = {"open", "io.open", "codecs.open", "socket.socket", "socket.create_connection", "sqlite3.connect",
           "urllib.request.urlopen", "urlopen", "tempfile.NamedTemporaryFile", "tempfile.TemporaryFile",
           "zipfile.ZipFile", "tarfile.open", "gzip.open", "bz2.open", "lzma.open"}
STR_PURE = {"strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "casefold", "swapcase",
            "zfill", "removeprefix", "removesuffix", "center", "ljust", "rjust", "expandtabs", "format"}
MUTATORS = {"append", "extend", "insert", "update", "add", "setdefault", "pop", "remove", "clear", "discard",
            "popitem", "sort", "reverse"}


def dotted(node: ast.AST) -> Optional[str]:
    """'a.b.c' for a pure Name/Attribute chain, else None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def call_desc(call: ast.Call) -> str:
    d = dotted(call.func)
    if d is not None:
        return d + "()"
    if isinstance(call.func, ast.Attribute):
        return "." + call.func.attr + "()"
    return "<call>()"


def is_sanitizer(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and dotted(node.func) in SANITIZERS


def child_nodes(node: ast.AST):
    """Children in source order (ast.iter_child_nodes order) - skipped: nested scopes' bodies."""
    return ast.iter_child_nodes(node)


def walk_taint_nodes(node: ast.AST, out_names: List[ast.Name], out_sources: List[Tuple[int, str]]):
    """Collect Name nodes and untrusted-source hits, not descending into sanitizer calls."""
    if is_sanitizer(node):
        return
    if isinstance(node, ast.Name):
        out_names.append(node)
    elif isinstance(node, ast.Attribute):
        d = dotted(node)
        if d is not None and d in SOURCE_ATTRS:
            out_sources.append((node.lineno, d))
        elif node.attr in SOURCE_METHODS:
            out_sources.append((node.lineno, "network data (." + node.attr + ")"))
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "input":
        out_sources.append((node.lineno, "input()"))
    for c in child_nodes(node):
        walk_taint_nodes(c, out_names, out_sources)


# TaintInfo = (source_line, source_desc, path)   path = tuple of (line, var)
def taint_of(expr: Optional[ast.AST], state: Dict[str, tuple]):
    if expr is None:
        return None
    names: List[ast.Name] = []
    sources: List[Tuple[int, str]] = []
    walk_taint_nodes(expr, names, sources)
    cands = [state[n.id] for n in names if n.id in state]
    cands += [(ln, desc, ()) for ln, desc in sources]
    return min(cands) if cands else None


def extend(info, line: int, var: str):
    step = (line, var)
    if step in info[2]:
        return info
    return (info[0], info[1], info[2] + (step,))


def target_names(t: ast.AST) -> List[Tuple[str, bool]]:
    """(name, strong) bound by an assignment target; attribute/subscript targets bind their base weakly."""
    if isinstance(t, ast.Name):
        return [(t.id, True)]
    if isinstance(t, ast.Starred):
        return target_names(t.value)
    if isinstance(t, (ast.Tuple, ast.List)):
        out = []
        for e in t.elts:
            out += target_names(e)
        return out
    if isinstance(t, (ast.Attribute, ast.Subscript)):
        base = t.value
        while isinstance(base, (ast.Attribute, ast.Subscript)):
            base = base.value
        if isinstance(base, ast.Name):
            return [(base.id, False)]
    return []


def optional_call_desc(value: ast.AST) -> Optional[str]:
    """Description if 'value' is a call that may return None."""
    if not isinstance(value, ast.Call):
        return None
    d = dotted(value.func)
    if d in OPTIONAL_FUNCS and len(value.args) == 1 and not value.keywords:
        return d + "()"
    if isinstance(value.func, ast.Attribute):
        attr = value.func.attr
        if attr in OPTIONAL_METHODS:
            return call_desc(value)
        if attr == "get" and len(value.args) == 1 and not value.keywords:
            recv = dotted(value.func.value)
            if recv is not None and recv.split(".")[-1] not in GET_NOT_OPTIONAL_RECEIVERS:
                return call_desc(value)
    return None


# ----------------------------------------------------------------------------- guards
def _guard_var(node: ast.AST) -> Optional[str]:
    return node.id if isinstance(node, ast.Name) else None


def cleared_by(test: ast.AST, branch: bool) -> Set[str]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    """Names whose taint is cleared on the edge where 'test' evaluates to 'branch'."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return cleared_by(test.operand, not branch)
    if isinstance(test, ast.BoolOp):
        parts = [cleared_by(v, branch) for v in test.values]
        conj = isinstance(test.op, ast.And) == branch
        if conj:
            out: Set[str] = set()
            for p in parts:
                out |= p
            return out
        out = parts[0]
        for p in parts[1:]:
            out = out & p
        return out
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        v = _guard_var(test.left)
        if v and isinstance(test.ops[0], ast.In) and branch:
            return {v}
        if v and isinstance(test.ops[0], ast.NotIn) and not branch:
            return {v}
        return set()
    if isinstance(test, ast.Call) and branch:
        if isinstance(test.func, ast.Attribute) and test.func.attr in VALIDATOR_METHODS:
            v = _guard_var(test.func.value)
            if v:
                return {v}
        d = dotted(test.func)
        if d in VALIDATOR_FUNCS and len(test.args) >= 2:
            v = _guard_var(test.args[1])
            if v:
                return {v}
        if isinstance(test.func, ast.Attribute) and test.func.attr in ("fullmatch", "match") and d not in VALIDATOR_FUNCS \
                and len(test.args) >= 1:
            v = _guard_var(test.args[0])
            if v:
                return {v}
        if isinstance(test.func, ast.Name) and test.func.id == "isinstance" and test.args:
            v = _guard_var(test.args[0])
            if v:
                return {v}
    return set()


def nonnone_by(test: ast.AST, branch: bool) -> Set[str]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    """Names known not to be None on the edge where 'test' evaluates to 'branch'."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return nonnone_by(test.operand, not branch)
    if isinstance(test, ast.BoolOp):
        parts = [nonnone_by(v, branch) for v in test.values]
        conj = isinstance(test.op, ast.And) == branch
        if conj:
            out: Set[str] = set()
            for p in parts:
                out |= p
            return out
        out = parts[0]
        for p in parts[1:]:
            out = out & p
        return out
    if isinstance(test, ast.Name):
        return {test.id} if branch else set()
    if isinstance(test, ast.NamedExpr) and isinstance(test.target, ast.Name):
        return {test.target.id} if branch else set()
    if isinstance(test, ast.Compare) and len(test.ops) == 1 \
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None:
        left = test.left
        name = left.id if isinstance(left, ast.Name) else (
            left.target.id if isinstance(left, ast.NamedExpr) and isinstance(left.target, ast.Name) else None)
        op = test.ops[0]
        if name and isinstance(op, ast.IsNot) and branch:
            return {name}
        if name and isinstance(op, ast.Is) and not branch:
            return {name}
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance" \
            and test.args and isinstance(test.args[0], ast.Name) and branch:
        return {test.args[0].id}
    return set()


# ----------------------------------------------------------------------------- CFG
class Node:
    __slots__ = ("idx", "kind", "line", "stmt", "exprs", "succ", "pred", "in_finally")

    def __init__(self, idx: int, kind: str, line: int, stmt: Any = None, exprs: Optional[list] = None):
        self.idx = idx
        self.kind = kind          # entry exit stmt test for with handler def match nop
        self.line = line
        self.stmt = stmt
        self.exprs = exprs or []
        self.succ: List[Tuple[int, Optional[Tuple[ast.AST, bool]]]] = []
        self.pred: List[Tuple[int, Optional[Tuple[ast.AST, bool]]]] = []
        self.in_finally = False


class CFG:
    """Statement-level CFG of one function body; basic_blocks() groups it into basic blocks."""

    def __init__(self, body: List[ast.stmt], line: int):
        self.nodes: List[Node] = []
        self.entry = self._new("entry", line)
        self.exit = self._new("exit", line)
        self._loops: List[Tuple[int, List[int]]] = []
        self._handlers: List[List[int]] = []
        self._finally_depth = 0
        exits = self._seq(body, [(self.entry.idx, None)])
        for n, g in exits:
            self._edge(n, self.exit.idx, g)

    def _new(self, kind, line, stmt=None, exprs=None) -> Node:
        n = Node(len(self.nodes), kind, line, stmt, exprs)
        n.in_finally = self._finally_depth > 0 if hasattr(self, "_finally_depth") else False
        self.nodes.append(n)
        return n

    def _edge(self, a: int, b: int, guard=None):
        self.nodes[a].succ.append((b, guard))
        self.nodes[b].pred.append((a, guard))

    def _link(self, preds, node: Node):
        for p, g in preds:
            self._edge(p, node.idx, g)

    def _raise_targets(self) -> List[int]:
        return self._handlers[-1] if self._handlers else [self.exit.idx]

    def _seq(self, stmts, preds):
        for s in stmts:
            preds = self._stmt(s, preds)
        return preds

    def _stmt(self, s: ast.stmt, preds):  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
        line = s.lineno
        if isinstance(s, ast.If):
            t = self._new("test", line, s, [s.test])
            self._link(preds, t)
            out = self._seq(s.body, [(t.idx, (s.test, True))])
            if s.orelse:
                out = out + self._seq(s.orelse, [(t.idx, (s.test, False))])
            else:
                out = out + [(t.idx, (s.test, False))]
            return out
        if isinstance(s, ast.While):
            t = self._new("test", line, s, [s.test])
            self._link(preds, t)
            breaks: List[int] = []
            self._loops.append((t.idx, breaks))
            body_out = self._seq(s.body, [(t.idx, (s.test, True))])
            self._loops.pop()
            for n, g in body_out:
                self._edge(n, t.idx, g)
            always = isinstance(s.test, ast.Constant) and bool(s.test.value) is True
            out = [] if always else self._seq(s.orelse, [(t.idx, (s.test, False))])
            return out + [(b, None) for b in breaks]
        if isinstance(s, (ast.For, ast.AsyncFor)):
            f = self._new("for", line, s, [s.iter])
            self._link(preds, f)
            breaks = []
            self._loops.append((f.idx, breaks))
            body_out = self._seq(s.body, [(f.idx, None)])
            self._loops.pop()
            for n, g in body_out:
                self._edge(n, f.idx, g)
            return self._seq(s.orelse, [(f.idx, None)]) + [(b, None) for b in breaks]
        if isinstance(s, (ast.With, ast.AsyncWith)):
            w = self._new("with", line, s, [it.context_expr for it in s.items])
            self._link(preds, w)
            return self._seq(s.body, [(w.idx, None)])
        if isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            return self._try(s, preds)
        if isinstance(s, ast.Match):
            m = self._new("match", line, s, [s.subject])
            self._link(preds, m)
            out = []
            wildcard = False
            for case in s.cases:
                if isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None and case.guard is None:
                    wildcard = True
                out += self._seq(case.body, [(m.idx, None)])
            if not wildcard:
                out.append((m.idx, None))
            return out
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            n = self._new("def", line, s, [])
            self._link(preds, n)
            return [(n.idx, None)]
        # simple statements
        n = self._new("stmt", line, s, simple_exprs(s))
        self._link(preds, n)
        if isinstance(s, ast.Return):
            self._edge(n.idx, self.exit.idx)
            return []
        if isinstance(s, ast.Raise):
            for h in self._raise_targets():
                self._edge(n.idx, h)
            return []
        if isinstance(s, ast.Break) and self._loops:
            self._loops[-1][1].append(n.idx)
            return []
        if isinstance(s, ast.Continue) and self._loops:
            self._edge(n.idx, self._loops[-1][0])
            return []
        if isinstance(s, ast.Assert):
            for h in self._raise_targets():
                self._edge(n.idx, h, (s.test, False))
            return [(n.idx, (s.test, True))]
        return [(n.idx, None)]

    def _try(self, s, preds):
        handler_nodes = [self._new("handler", h.lineno, h, [h.type] if h.type is not None else [])
                         for h in s.handlers]
        fin = self._new("nop", s.finalbody[0].lineno, s, []) if s.finalbody else None
        targets = [h.idx for h in handler_nodes] or ([fin.idx] if fin else self._raise_targets())
        first = len(self.nodes)
        self._handlers.append(targets)
        body_out = self._seq(s.body, preds)
        self._handlers.pop()
        last = len(self.nodes)
        for k in range(first, last):
            if self.nodes[k].kind != "handler" and k not in targets:
                for t in targets:
                    if (t, None) not in self.nodes[k].succ:
                        self._edge(k, t)
        out = self._seq(s.orelse, body_out)
        for h, hn in zip(s.handlers, handler_nodes):
            if fin is not None:
                self._handlers.append([fin.idx])
            out += self._seq(h.body, [(hn.idx, None)])
            if fin is not None:
                self._handlers.pop()
        if fin is not None:
            self._link(out, fin)
            self._finally_depth += 1
            out = self._seq(s.finalbody, [(fin.idx, None)])
            self._finally_depth -= 1
        return out

    def basic_blocks(self) -> List[List[int]]:
        """Maximal chains of nodes with a single predecessor/successor."""
        blocks, seen = [], set()
        for n in self.nodes:
            if n.idx in seen:
                continue
            if len(n.pred) == 1 and len(self.nodes[n.pred[0][0]].succ) == 1 and n.pred[0][0] not in seen \
                    and n.pred[0][0] != n.idx:
                continue
            block = [n.idx]
            seen.add(n.idx)
            cur = n
            while len(cur.succ) == 1:
                nxt = self.nodes[cur.succ[0][0]]
                if len(nxt.pred) != 1 or nxt.idx in seen:
                    break
                block.append(nxt.idx)
                seen.add(nxt.idx)
                cur = nxt
            blocks.append(block)
        for n in self.nodes:
            if n.idx not in seen:
                blocks.append([n.idx])
                seen.add(n.idx)
        return blocks


def simple_exprs(s: ast.stmt) -> List[ast.AST]:
    if isinstance(s, ast.Assign):
        return list(s.targets) + [s.value]
    if isinstance(s, ast.AugAssign):
        return [s.target, s.value]
    if isinstance(s, ast.AnnAssign):
        return [s.target] + ([s.value] if s.value is not None else [])
    if isinstance(s, (ast.Expr, ast.Return)):
        return [s.value] if s.value is not None else []
    if isinstance(s, ast.Raise):
        return [e for e in (s.exc, s.cause) if e is not None]
    if isinstance(s, ast.Assert):
        return [s.test] + ([s.msg] if s.msg is not None else [])
    if isinstance(s, ast.Delete):
        return list(s.targets)
    return []


# ----------------------------------------------------------------------------- analysis
class _State:
    __slots__ = ("taint", "none", "rd")

    def __init__(self, taint=None, none=None, rd=None):
        self.taint: Dict[str, tuple] = taint or {}
        self.none: Dict[str, tuple] = none or {}
        self.rd: Set[Tuple[str, int]] = rd or set()

    def copy(self):
        return _State(dict(self.taint), dict(self.none), set(self.rd))

    def key(self):
        return (tuple(sorted(self.taint.items())), tuple(sorted(self.none.items())), tuple(sorted(self.rd)))


def _merge(states: List[_State]) -> _State:
    out = _State()
    for st in states:
        for k, v in st.taint.items():
            if k not in out.taint or v < out.taint[k]:
                out.taint[k] = v
        for k, v in st.none.items():
            if k not in out.none or v < out.none[k]:
                out.none[k] = v
        out.rd |= st.rd
    return out


def _refine(st: _State, guard) -> _State:
    if guard is None:
        return st
    test, branch = guard
    clear = cleared_by(test, branch)
    nn = nonnone_by(test, branch)
    if not clear and not nn:
        return st
    st = st.copy()
    for v in clear:
        st.taint.pop(v, None)
    for v in nn:
        st.none.pop(v, None)
    return st


def _named_exprs(node: ast.AST) -> List[ast.NamedExpr]:
    return [n for n in ast.walk(node) if isinstance(n, ast.NamedExpr)]


def _bind(st: _State, name: str, info, none_info, line: int, strong: bool = True):
    if strong:
        st.rd = {d for d in st.rd if d[0] != name}
    st.rd.add((name, line))
    if info is not None:
        new = extend(info, line, name)
        if strong or name not in st.taint or new < st.taint[name]:
            st.taint[name] = new
    elif strong:
        st.taint.pop(name, None)
    if strong:
        if none_info is not None:
            st.none[name] = none_info
        else:
            st.none.pop(name, None)


def transfer(node: Node, st: _State) -> _State:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    s = node.stmt
    if node.kind in ("entry", "exit", "nop", "test", "match") and not node.exprs:
        return st
    st = st.copy()
    for e in node.exprs:
        if e is None:
            continue
        for ne in _named_exprs(e):
            if isinstance(ne.target, ast.Name):
                _bind(st, ne.target.id, taint_of(ne.value, st.taint), _opt_info(ne.value), ne.lineno)
    if node.kind == "stmt":
        if isinstance(s, ast.Assign):
            info = taint_of(s.value, st.taint)
            none_info = _opt_info(s.value)
            for t in s.targets:
                for name, strong in target_names(t):
                    _bind(st, name, info, none_info if strong and isinstance(t, ast.Name) else None, s.lineno, strong)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            for name, strong in target_names(s.target):
                _bind(st, name, taint_of(s.value, st.taint), _opt_info(s.value) if strong else None, s.lineno, strong)
        elif isinstance(s, ast.AugAssign):
            info = taint_of(s.value, st.taint)
            for name, strong in target_names(s.target):
                old = st.taint.get(name)
                st.rd.add((name, s.lineno))
                if info is not None:
                    new = extend(info, s.lineno, name)
                    st.taint[name] = new if old is None or new < old else old
                st.none.pop(name, None)
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            for a in s.names:
                name = (a.asname or a.name).split(".")[0]
                _bind(st, name, None, None, s.lineno)
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                for name, strong in target_names(t):
                    if strong:
                        st.taint.pop(name, None)
                        st.none.pop(name, None)
    elif node.kind == "for":
        info = taint_of(s.iter, st.taint)
        for name, strong in target_names(s.target):
            _bind(st, name, info, None, s.lineno, strong)
    elif node.kind == "with":
        for it in s.items:
            if it.optional_vars is not None:
                info = taint_of(it.context_expr, st.taint)
                for name, strong in target_names(it.optional_vars):
                    _bind(st, name, info, None, s.lineno, strong)
    elif node.kind == "handler":
        if s.name:
            _bind(st, s.name, None, None, s.lineno)
    elif node.kind == "def":
        _bind(st, s.name, None, None, s.lineno)
    return st


def _opt_info(value: ast.AST):
    d = optional_call_desc(value)
    return (value.lineno, d) if d else None


class _Unit:
    def __init__(self, name: str, node: Optional[ast.AST], body: List[ast.stmt], line: int, end_line: int,
                 params_tainted: Dict[str, tuple], walk_roots: List[ast.AST]):
        self.name = name
        self.node = node
        self.body = body
        self.line = line
        self.end_line = end_line
        self.params_tainted = params_tainted
        self.walk_roots = walk_roots


def _route_handler(fn: ast.AST) -> bool:
    for dec in getattr(fn, "decorator_list", []):
        target = dec.func if isinstance(dec, ast.Call) else dec
        d = dotted(target)
        if d and d.endswith(ROUTE_DECORATOR_SUFFIXES):
            return True
    return False


def _strip_defs(body: List[ast.stmt]) -> List[ast.stmt]:
    return body


def collect_units(tree: ast.Module, n_lines: int) -> List[_Unit]:
    units: List[_Unit] = []
    top = tree.body
    end = max([getattr(s, "end_lineno", s.lineno) or s.lineno for s in top], default=1)
    module_roots = [s for s in top if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    units.append(_Unit("<module>", None, top, 1, end, {}, module_roots))

    def visit(body, prefix):
        for s in body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + s.name
                tainted = {}
                if _route_handler(s):
                    args = s.args.posonlyargs + s.args.args + s.args.kwonlyargs
                    for a in args:
                        if a.arg in ("self", "cls"):
                            continue
                        tainted[a.arg] = (s.lineno, "route parameter '" + a.arg + "'", ())
                units.append(_Unit(name, s, s.body, s.lineno, s.end_lineno or s.lineno, tainted, list(s.body)))
                visit(s.body, name + ".")
            elif isinstance(s, ast.ClassDef):
                visit(s.body, prefix + s.name + ".")
            else:
                for field in ("body", "orelse", "finalbody", "handlers", "cases"):
                    sub = getattr(s, field, None)
                    if isinstance(sub, list):
                        inner = []
                        for x in sub:
                            if isinstance(x, (ast.ExceptHandler, getattr(ast, "match_case", ast.ExceptHandler))):
                                inner += x.body
                            elif isinstance(x, ast.stmt):
                                inner.append(x)
                        visit(inner, prefix)
    visit(top, "")
    units.sort(key=lambda u: (u.line, u.name))
    return units


def _iter_scope(roots: List[ast.AST]):
    """Nodes of a unit, not descending into nested function/class definitions."""
    stack = list(reversed(roots))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(n))))


def complexity_of(roots: List[ast.AST], include_nested: bool) -> int:
    cx = 1
    stack = list(roots)
    while stack:
        n = stack.pop()
        if not include_nested and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            cx += 1
        elif isinstance(n, ast.BoolOp):
            cx += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            cx += 1 + len(n.ifs)
        elif n.__class__.__name__ == "match_case":
            cx += 1
        stack.extend(ast.iter_child_nodes(n))
    return cx


def _sink_hits(call: ast.Call):  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    """(rule, arg expression, sink description) for every sink spec this call matches."""
    out = []
    d = dotted(call.func)
    attr = call.func.attr if isinstance(call.func, ast.Attribute) else None
    for rule, kind, name, pos, kw, cond in SINKS:
        if kind == "func" and d != name:
            continue
        if kind == "method" and attr != name:
            continue
        if cond == "shell" and not any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                                       for k in call.keywords):
            continue
        if cond == "unsafe_yaml":
            safe = False
            for k in call.keywords:
                if k.arg == "Loader":
                    ld = dotted(k.value) or ""
                    if "Safe" in ld or "BaseLoader" in ld:
                        safe = True
            if len(call.args) >= 2:
                ld = dotted(call.args[1]) or ""
                if "Safe" in ld or "BaseLoader" in ld:
                    safe = True
            if safe:
                continue
        arg = None
        if len(call.args) > pos and not isinstance(call.args[pos], ast.Starred):
            arg = call.args[pos]
        else:
            for k in call.keywords:
                if k.arg == kw:
                    arg = k.value
        out.append((rule, arg, call_desc(call)))
    return out


def _calls_in(node: ast.AST) -> List[ast.Call]:
    return [n for n in _iter_scope([node]) if isinstance(n, ast.Call)]


def _deref_check(expr: ast.AST, none_state: Dict[str, tuple], safe: Set[str], hits: List[Tuple[int, str, tuple]]):
    """Find v.attr / v[...] where v may be None, honouring and/or/ternary short-circuits."""
    if isinstance(expr, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    if isinstance(expr, ast.BoolOp):
        cur = set(safe)
        for v in expr.values:
            _deref_check(v, none_state, cur, hits)
            cur = cur | nonnone_by(v, isinstance(expr.op, ast.And))
        return
    if isinstance(expr, ast.IfExp):
        _deref_check(expr.test, none_state, safe, hits)
        _deref_check(expr.body, none_state, safe | nonnone_by(expr.test, True), hits)
        _deref_check(expr.orelse, none_state, safe | nonnone_by(expr.test, False), hits)
        return
    if isinstance(expr, (ast.Attribute, ast.Subscript)) and isinstance(expr.value, ast.Name):
        v = expr.value.id
        if v in none_state and v not in safe:
            hits.append((expr.lineno, v, none_state[v]))
    for c in ast.iter_child_nodes(expr):
        _deref_check(c, none_state, safe, hits)


# ----------------------------------------------------------------------------- one-level interprocedural taint
PARAM_MARK = "parameter '"


def _fn_params(fn: ast.AST) -> Tuple[List[str], List[str]]:
    """(positional parameter names in order, keyword-only parameter names); self/cls kept for positions."""
    a = fn.args
    return [x.arg for x in a.posonlyargs + a.args], [x.arg for x in a.kwonlyargs]


def _bound_argument(call: ast.Call, pos: List[str], kwonly: List[str], param: str) -> Optional[ast.AST]:
    if param in pos:
        idx = pos.index(param)
        if idx < len(call.args):
            a = call.args[idx]
            return None if isinstance(a, ast.Starred) else a
    if param in pos or param in kwonly:
        for k in call.keywords:
            if k.arg == param:
                return k.value
    return None


def _unit_states(cfg: CFG, u: _Unit) -> List[Optional[_State]]:
    """In-states of the forward fixpoint (same computation as _analyze_unit)."""
    nodes = cfg.nodes
    entry_state = _State(taint=dict(u.params_tainted))
    outs: List[Optional[_State]] = [None] * len(nodes)
    ins: List[Optional[_State]] = [None] * len(nodes)
    for _ in range(100):
        changed = False
        for n in nodes:
            if n.idx == cfg.entry.idx:
                st_in = entry_state
            else:
                preds = [_refine(outs[p], g) for p, g in n.pred if outs[p] is not None]
                if not preds:
                    continue
                st_in = _merge(preds)
            st_out = transfer(n, st_in)
            if outs[n.idx] is None or outs[n.idx].key() != st_out.key() or ins[n.idx].key() != st_in.key():
                changed = True
            ins[n.idx], outs[n.idx] = st_in, st_out
        if not changed:
            break
    return ins


def _param_sinks(u: _Unit, param: str) -> List[Tuple[str, int, str, str]]:
    """Sinks inside function unit 'u' that the parameter reaches when it is tainted:
    (rule, sink line, sink description, callee display name), in source order."""
    saved = u.params_tainted
    seeded = dict(saved)
    seeded[param] = (0, PARAM_MARK + param + "'", ())
    u.params_tainted = seeded
    try:
        cfg = CFG(u.body, u.line)
        ins = _unit_states(cfg, u)
    finally:
        u.params_tainted = saved
    out: List[Tuple[str, int, str, str]] = []
    seen = set()
    for n in cfg.nodes:
        st = ins[n.idx]
        if st is None:
            continue
        for e in n.exprs:
            if e is None:
                continue
            for call in _calls_in(e):
                for rule, arg, desc in _sink_hits(call):
                    if arg is None:
                        continue
                    info = taint_of(arg, st.taint)
                    if info is None or not info[1].startswith(PARAM_MARK):
                        continue
                    key = (rule, call.lineno, desc)
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append((rule, call.lineno, desc, u.name.split(".")[-1]))
    return out


class _Summaries:
    def __init__(self, units: List[_Unit]):
        self.by_name: Dict[str, List[_Unit]] = {}
        self.methods: Dict[Tuple[str, str], _Unit] = {}
        self.cache: Dict[Tuple[int, str], List[Tuple[str, int, str, str]]] = {}
        for u in units:
            if u.node is None:
                continue
            parts = u.name.split(".")
            self.by_name.setdefault(parts[-1], []).append(u)
            if len(parts) >= 2:
                self.methods[(parts[-2], parts[-1])] = u

    def resolve(self, call: ast.Call, u: _Unit) -> Optional[_Unit]:
        f = call.func
        if isinstance(f, ast.Name):
            cands = self.by_name.get(f.id, [])
            if len(cands) == 1:
                return cands[0]
            top = [c for c in cands if "." not in c.name]
            return top[0] if len(top) == 1 else None
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls"):
            parts = u.name.split(".")
            if len(parts) >= 2:
                return self.methods.get((parts[-2], f.attr))
        return None

    def sinks(self, callee: _Unit, param: str) -> List[Tuple[str, int, str, str]]:
        key = (id(callee), param)
        if key not in self.cache:
            self.cache[key] = _param_sinks(callee, param)
        return self.cache[key]


def _interproc_findings(units: List[_Unit], file: str) -> List[Finding]:
    """Calls that pass untrusted data into a same-file function parameter which reaches a sink
    inside that function (one call level). Reported at the call site, as analyze does."""
    summ = _Summaries(units)
    findings: List[Finding] = []
    for u in units:
        cfg = CFG(u.body if u.node is not None else list(u.body), u.line)
        ins = _unit_states(cfg, u)
        seen = set()
        for n in cfg.nodes:
            st = ins[n.idx]
            if st is None:
                continue
            for e in n.exprs:
                if e is None:
                    continue
                for call in _calls_in(e):
                    callee = summ.resolve(call, u)
                    if callee is None:
                        continue
                    pos, kwonly = _fn_params(callee.node)
                    for param in pos + kwonly:
                        if param in ("self", "cls"):
                            continue
                        arg = _bound_argument(call, pos, kwonly, param)
                        if arg is None:
                            continue
                        info = taint_of(arg, st.taint)
                        if info is None:
                            continue
                        for rule, sink_line, desc, cname in summ.sinks(callee, param):
                            key = (rule, call.lineno, desc, cname, param)
                            if key in seen:
                                continue
                            seen.add(key)
                            trace = [{"line": info[0], "note": "untrusted input: " + info[1]}]
                            for ln, var in info[2]:
                                trace.append({"line": ln, "note": "tainted value assigned to '" + var + "'"})
                            trace.append({"line": call.lineno, "note": "passed to " + cname + "() parameter '"
                                          + param + "'"})
                            trace.append({"line": sink_line, "note": "reaches sink " + desc + " in " + cname + "()"})
                            findings.append(Finding(rule, file, call.lineno, u.name,
                                                    SINK_KIND[rule] + ": untrusted data from " + info[1] + " (line "
                                                    + str(info[0]) + ") reaches " + desc + " in " + cname + "()",
                                                    status="proven", evidence="taint-path", trace=trace))
    return findings


def analyze_python(code: str, file: str) -> Tuple[List[Finding], List[FunctionInfo], Dict[str, Any]]:
    """Run the v2 Python bug hunt on one file. Returns (findings, units, metrics)."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return [], [], {"parsed": False}
    lines = code.split("\n")
    units = collect_units(tree, len(lines))
    class_names = sorted({n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)})
    func_names = {u.name.split(".")[-1] for u in units}
    findings: List[Finding] = []
    infos: List[FunctionInfo] = []
    total_nodes = total_blocks = 0
    for u in units:
        body = u.body if u.node is not None else [s for s in u.body]
        cfg = CFG(body, u.line)
        total_nodes += len(cfg.nodes)
        total_blocks += len(cfg.basic_blocks())
        fnd, exposed, sinks = _analyze_unit(cfg, u, file)
        findings += fnd
        if u.node is not None:
            findings += _resource_leaks(u, file)
            findings += _mutable_defaults(u, file)
        findings += _swallowed_and_unchecked(u, file)
        calls = set()
        types = set()
        for n in _iter_scope(u.walk_roots):
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Name):
                    calls.add(n.func.id)
                elif isinstance(n.func, ast.Attribute):
                    calls.add(n.func.attr)
            elif isinstance(n, ast.Name) and n.id in class_names:
                types.add(n.id)
        cx = complexity_of(u.walk_roots, include_nested=u.node is not None)
        infos.append(FunctionInfo(file=file, name=u.name, line=u.line, end_line=u.end_line, complexity=cx,
                                  exposed=exposed, sink_calls=sinks, unsafe_blocks=0,
                                  calls=sorted(c for c in calls if c in func_names),
                                  types=sorted(types)))
    findings += _interproc_findings(units, file)
    return findings, infos, {"parsed": True, "cfg_nodes": total_nodes, "basic_blocks": total_blocks}


def _analyze_unit(cfg: CFG, u: _Unit, file: str):  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    nodes = cfg.nodes
    entry_state = _State(taint=dict(u.params_tainted))
    for p in u.params_tainted:
        entry_state.rd.add((p, u.line))
    outs: List[Optional[_State]] = [None] * len(nodes)
    ins: List[Optional[_State]] = [None] * len(nodes)
    for _ in range(100):
        changed = False
        for n in nodes:
            if n.idx == cfg.entry.idx:
                st_in = entry_state
            else:
                preds = [_refine(outs[p], g) for p, g in n.pred if outs[p] is not None]
                if not preds:
                    continue
                st_in = _merge(preds)
            st_out = transfer(n, st_in)
            if outs[n.idx] is None or outs[n.idx].key() != st_out.key() or ins[n.idx].key() != st_in.key():
                changed = True
            ins[n.idx], outs[n.idx] = st_in, st_out
        if not changed:
            break
    findings: List[Finding] = []
    exposed = bool(u.params_tainted)
    sinks = 0
    seen = set()
    for n in nodes:
        st = ins[n.idx]
        for e in n.exprs:
            if e is None:
                continue
            names: List[ast.Name] = []
            srcs: List[Tuple[int, str]] = []
            walk_taint_nodes(e, names, srcs)
            if srcs:
                exposed = True
            for call in _calls_in(e):
                for rule, arg, desc in _sink_hits(call):
                    sinks += 1
                    if st is None or arg is None:
                        continue
                    info = taint_of(arg, st.taint)
                    if info is None:
                        continue
                    key = (rule, call.lineno, desc)
                    if key in seen:
                        continue
                    seen.add(key)
                    trace = [{"line": info[0], "note": "untrusted input: " + info[1]}]
                    for ln, var in info[2]:
                        trace.append({"line": ln, "note": "tainted value assigned to '" + var + "'"})
                    trace.append({"line": call.lineno, "note": "reaches sink " + desc})
                    findings.append(Finding(rule, file, call.lineno, u.name,
                                            SINK_KIND[rule] + ": untrusted data from " + info[1] + " (line "
                                            + str(info[0]) + ") reaches " + desc,
                                            status="proven", evidence="taint-path", trace=trace))
            if st is not None and st.none:
                hits: List[Tuple[int, str, tuple]] = []
                _deref_check(e, st.none, set(), hits)
                for ln, v, (aline, desc) in hits:
                    key = ("PY-NONE-DEREF", ln, v)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(Finding("PY-NONE-DEREF", file, ln, u.name,
                                            "'" + v + "' may be None here (from " + desc + " on line " + str(aline)
                                            + ") and is dereferenced without a check", evidence="dataflow",
                                            trace=[{"line": aline, "note": "'" + v + "' assigned from " + desc},
                                                   {"line": ln, "note": "dereferenced without a None check"}]))
    return findings, exposed, sinks


def reaching_definitions(code: str, function: str = "<module>") -> Dict[int, List[Tuple[str, int]]]:
    """Public helper: node line -> sorted reaching definitions (var, def line) at that node's entry."""
    tree = ast.parse(code)
    for u in collect_units(tree, len(code.split("\n"))):
        if u.name != function:
            continue
        cfg = CFG(u.body, u.line)
        outs: List[Optional[_State]] = [None] * len(cfg.nodes)
        ins: List[Optional[_State]] = [None] * len(cfg.nodes)
        for _ in range(100):
            changed = False
            for n in cfg.nodes:
                if n.idx == cfg.entry.idx:
                    st_in = _State()
                else:
                    preds = [outs[p] for p, g in n.pred if outs[p] is not None]
                    if not preds:
                        continue
                    st_in = _merge(preds)
                st_out = transfer(n, st_in)
                if outs[n.idx] is None or outs[n.idx].key() != st_out.key():
                    changed = True
                ins[n.idx], outs[n.idx] = st_in, st_out
            if not changed:
                break
        result: Dict[int, List[Tuple[str, int]]] = {}
        for n in cfg.nodes:
            if n.kind in ("stmt", "test", "for", "with") and ins[n.idx] is not None:
                result.setdefault(n.line, sorted(ins[n.idx].rd))
        return result
    raise KeyError(function)


def _in_finally_map(roots: List[ast.AST]) -> Set[int]:
    """ids of nodes located inside a 'finally' block of this function."""
    out: Set[int] = set()
    for n in _iter_scope(roots):
        if isinstance(n, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            for s in n.finalbody:
                for m in ast.walk(s):
                    out.add(id(m))
    return out


def _resource_leaks(u: _Unit, file: str) -> List[Finding]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    out = []
    scope = list(_iter_scope(u.walk_roots))
    parents: Dict[int, ast.AST] = {}
    for n in scope:
        for c in ast.iter_child_nodes(n):
            parents[id(c)] = n
    fin = _in_finally_map(u.walk_roots)
    for s in scope:
        if not (isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
                and isinstance(s.value, ast.Call) and dotted(s.value.func) in OPENERS):
            continue
        v = s.targets[0].id
        tgt = s.targets[0]
        escapes = False
        closes = []
        for n in scope:
            if isinstance(n, ast.Name) and n.id == v and n is not tgt:
                par = parents.get(id(n))
                if isinstance(par, ast.Attribute) and par.value is n:
                    if par.attr == "close" and isinstance(parents.get(id(par)), ast.Call) \
                            and parents[id(par)].func is par:
                        closes.append(parents[id(par)])
                    continue
                if isinstance(n.ctx, ast.Store):
                    continue
                escapes = True
        if escapes:
            continue
        desc = dotted(s.value.func) + "()"
        if not closes:
            out.append(Finding("PY-RESOURCE-LEAK", file, s.lineno, u.name,
                               "'" + v + "' from " + desc + " on line " + str(s.lineno)
                               + " is never closed (use a with-block)", evidence="dataflow"))
            continue
        if any(id(c) in fin for c in closes):
            continue
        first_close = min(c.lineno for c in closes)
        risky = [c for c in scope if isinstance(c, ast.Call) and s.lineno < c.lineno < first_close]
        if risky:
            out.append(Finding("PY-RESOURCE-LEAK", file, s.lineno, u.name,
                               "'" + v + "' from " + desc + " on line " + str(s.lineno)
                               + " is not closed if an exception is raised before line " + str(first_close)
                               + " (use a with-block or try/finally)", evidence="dataflow",
                               trace=[{"line": s.lineno, "note": "resource acquired"},
                                      {"line": min(c.lineno for c in risky), "note": "call that may raise"},
                                      {"line": first_close, "note": "close() not in finally"}]))
    return out


def _mutable_defaults(u: _Unit, file: str) -> List[Finding]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    fn = u.node
    args = fn.args
    positional = args.posonlyargs + args.args
    pairs = list(zip(positional[len(positional) - len(args.defaults):], args.defaults))
    pairs += [(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
    out = []
    for a, d in pairs:
        kind = None
        if isinstance(d, ast.List):
            kind = "list"
        elif isinstance(d, ast.Dict):
            kind = "dict"
        elif isinstance(d, ast.Set):
            kind = "set"
        elif isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in ("list", "dict", "set") \
                and not d.args and not d.keywords:
            kind = d.func.id
        if kind is None:
            continue
        p = a.arg
        mutated = False
        for n in _iter_scope(u.walk_roots):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in MUTATORS \
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == p:
                mutated = True
            elif isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)) \
                    and isinstance(n.value, ast.Name) and n.value.id == p:
                mutated = True
            elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == p:
                mutated = True
        if mutated:
            out.append(Finding("PY-MUTABLE-DEFAULT", file, fn.lineno, u.name,
                               "Default value of parameter '" + p + "' is a mutable " + kind
                               + " that the function mutates (shared between calls)"))
    return out


def _swallowed_and_unchecked(u: _Unit, file: str) -> List[Finding]:  # code-cleaner: ignore[architecture/high-cyclomatic-complexity-in]
    out = []
    for n in _iter_scope(u.walk_roots):
        if isinstance(n, ast.ExceptHandler):
            label = None
            if n.type is None:
                label = "except:"
            elif isinstance(n.type, ast.Name) and n.type.id in ("Exception", "BaseException"):
                label = "except " + n.type.id + ":"
            if label and all(isinstance(b, (ast.Pass, ast.Continue)) or
                             (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant) and b.value.value is Ellipsis)
                             for b in n.body):
                out.append(Finding("PY-SWALLOWED-EXC", file, n.lineno, u.name,
                                   "'" + label + "' swallows every error silently"))
        elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Call):
            c = n.value
            d = dotted(c.func)
            if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name) \
                    and c.func.value.id not in ("self", "cls") and c.func.attr in STR_PURE \
                    and not any(k.arg == "inplace" for k in c.keywords):
                out.append(Finding("PY-UNCHECKED-RETURN", file, c.lineno, u.name,
                                   "Return value of " + c.func.value.id + "." + c.func.attr
                                   + "() is discarded (strings are immutable; the result is lost)"))
            elif isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name) \
                    and c.func.value.id not in ("self", "cls") and c.func.attr == "replace" and len(c.args) >= 2:
                out.append(Finding("PY-UNCHECKED-RETURN", file, c.lineno, u.name,
                                   "Return value of " + c.func.value.id
                                   + ".replace() is discarded (strings are immutable; the result is lost)"))
            elif d in ("sorted", "reversed"):
                out.append(Finding("PY-UNCHECKED-RETURN", file, c.lineno, u.name,
                                   "Return value of " + d + "() is discarded (it does not modify its argument)"))
            elif d in ("subprocess.run", "subprocess.call") and not any(
                    k.arg == "check" and isinstance(k.value, ast.Constant) and k.value.value is True for k in c.keywords):
                out.append(Finding("PY-UNCHECKED-RETURN", file, c.lineno, u.name,
                                   "Exit status of " + d + "() is ignored (use check=True or inspect returncode)"))
    return out


def python_comments(code: str) -> List[Tuple[int, str]]:
    """(line, text) of every comment, via the standard tokenizer."""
    out = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(code).readline):
            if tok.type == tokenize.COMMENT:
                out.append((tok.start[0], tok.string))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        pass
    return out
