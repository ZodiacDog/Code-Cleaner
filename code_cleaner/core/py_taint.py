"""
Code Cleaner - Python taint tracking (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Intra-procedural data-flow on the stdlib `ast`: values from untrusted sources (input(),
sys.argv, os.environ, file/socket reads, Flask/Django/FastAPI request data and web-handler
parameters) are followed through assignments, augmented assignments, f-strings, %, .format,
concatenation, containers, attribute/method access, for-loops, `with ... as` and walrus,
to dangerous sinks. Sanitizers (int(), shlex.quote(), html.escape(), ...) stop the flow.
Each function is its own scope; module-level code is one more scope.
"""

import ast
from typing import Any, Dict, List, Optional, Set, Tuple

from .base import Issue, IssueSeverity, IssueCategory
from .ts_engine import TAINT_KINDS, taint_issue, merge_taint

Taint = Tuple[str, int, bool]      # (label, line, local source?)
Trace = List[Dict[str, Any]]
SummaryEntry = Tuple[Optional[int], Optional[str], str, str, str, int]


def dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = dotted(node.func)
        if inner:
            parts.append(inner + '()')
            return '.'.join(reversed(parts))
    return ''


# ---- sources -------------------------------------------------------------
REMOTE_CALLS = {'input': 'input()', 'raw_input': 'raw_input()', 'sys.stdin.read': 'sys.stdin',
                'sys.stdin.readline': 'sys.stdin', 'sys.stdin.readlines': 'sys.stdin',
                'request.get_json': 'HTTP request data', 'request.get_data': 'HTTP request data',
                'flask.request.get_json': 'HTTP request data'}
LOCAL_CALLS = {'os.getenv': 'environment', 'os.environ.get': 'environment', 'os.getenvb': 'environment',
               'open': 'file contents', 'io.open': 'file contents', 'codecs.open': 'file contents'}
REMOTE_ATTRS = ('request.args', 'request.form', 'request.values', 'request.json', 'request.data',
                'request.cookies', 'request.headers', 'request.files', 'request.GET', 'request.POST',
                'request.body', 'request.query_params', 'request.path_params', 'request.FILES',
                'request.COOKIES', 'request.META', 'sys.stdin')
LOCAL_ATTRS = ('sys.argv', 'os.environ')
READ_METHODS = {'read', 'readline', 'readlines', 'read_text', 'read_bytes', 'recv', 'recvfrom', 'recv_into'}
REMOTE_METHOD_SUFFIX = {'recv': 'socket data', 'recvfrom': 'socket data'}
ROUTE_DECOS = ('route', 'get', 'post', 'put', 'delete', 'patch', 'api_view', 'websocket', 'api_route')

SANITIZERS = {'int', 'float', 'bool', 'len', 'abs', 'round', 'ord', 'hash', 'id', 'isinstance',
              'shlex.quote', 'pipes.quote', 'html.escape', 'cgi.escape', 'markupsafe.escape', 'escape',
              're.escape', 'urllib.parse.quote', 'urllib.parse.quote_plus', 'quote', 'quote_plus',
              'bleach.clean', 'secure_filename', 'werkzeug.utils.secure_filename', 'os.path.basename',
              'uuid.UUID', 'ipaddress.ip_address', 'json.dumps', 'str.isdigit', 'Decimal',
              'datetime.fromisoformat', 'date.fromisoformat'}

# ---- sinks: dotted call name -> (kind, dangerous arg positions or None=all) ----
SINKS: Dict[str, Tuple[str, Optional[Tuple[int, ...]]]] = {
    'eval': ('code-injection', (0,)), 'exec': ('code-injection', (0,)), 'compile': ('code-injection', (0,)),
    '__import__': ('code-injection', (0,)), 'importlib.import_module': ('code-injection', (0,)),
    'os.system': ('command-injection', (0,)), 'os.popen': ('command-injection', (0,)),
    'commands.getoutput': ('command-injection', (0,)), 'subprocess.getoutput': ('command-injection', (0,)),
    'subprocess.getstatusoutput': ('command-injection', (0,)),
    'pickle.loads': ('deserialization', (0,)), 'pickle.load': ('deserialization', (0,)),
    'cPickle.loads': ('deserialization', (0,)), 'marshal.loads': ('deserialization', (0,)),
    'dill.loads': ('deserialization', (0,)), 'jsonpickle.decode': ('deserialization', (0,)),
    'yaml.load': ('deserialization', (0,)), 'yaml.unsafe_load': ('deserialization', (0,)),
    'shelve.open': ('deserialization', (0,)),
    'open': ('path-traversal', (0,)), 'io.open': ('path-traversal', (0,)), 'os.remove': ('path-traversal', (0,)),
    'os.unlink': ('path-traversal', (0,)), 'os.rmdir': ('path-traversal', (0,)),
    'os.makedirs': ('path-traversal', (0,)), 'os.listdir': ('path-traversal', (0,)),
    'os.rename': ('path-traversal', (0, 1)), 'shutil.rmtree': ('path-traversal', (0,)),
    'shutil.copy': ('path-traversal', (0, 1)), 'shutil.copyfile': ('path-traversal', (0, 1)),
    'shutil.move': ('path-traversal', (0, 1)), 'pathlib.Path': ('path-traversal', (0,)), 'Path': ('path-traversal', (0,)),
    'send_file': ('path-traversal', (0,)), 'flask.send_file': ('path-traversal', (0,)),
    'send_from_directory': ('path-traversal', (1,)), 'FileResponse': ('path-traversal', (0,)),
    'requests.get': ('ssrf', (0,)), 'requests.post': ('ssrf', (0,)), 'requests.put': ('ssrf', (0,)),
    'requests.delete': ('ssrf', (0,)), 'requests.head': ('ssrf', (0,)), 'requests.request': ('ssrf', (1,)),
    'urllib.request.urlopen': ('ssrf', (0,)), 'urlopen': ('ssrf', (0,)), 'httpx.get': ('ssrf', (0,)),
    'httpx.post': ('ssrf', (0,)), 'urllib.request.Request': ('ssrf', (0,)),
    'render_template_string': ('template-injection', (0,)), 'flask.render_template_string': ('template-injection', (0,)),
    'jinja2.Template': ('template-injection', (0,)), 'Template': ('template-injection', (0,)),
    'Markup': ('xss', (0,)), 'markupsafe.Markup': ('xss', (0,)), 'mark_safe': ('xss', (0,)),
    'HttpResponse': ('xss', (0,)), 'make_response': ('xss', (0,)),
    'redirect': ('open-redirect', (0,)), 'flask.redirect': ('open-redirect', (0,)),
    'HttpResponseRedirect': ('open-redirect', (0,)),
    'getattr': ('dynamic-dispatch', (1,)),
}
REMOTE_ONLY = {'path-traversal', 'ssrf', 'xss', 'open-redirect', 'dynamic-dispatch', 'template-injection'}
SUBPROCESS = {'call', 'run', 'Popen', 'check_call', 'check_output'}
SQL_METHODS = {'execute', 'executemany', 'executescript', 'raw', 'extra', 'mogrify'}
SPAWN = ('os.execl', 'os.execlp', 'os.execv', 'os.execvp', 'os.execve', 'os.spawnl', 'os.spawnv', 'os.spawnlp')


class _Scope:
    def __init__(self, env: Dict[str, Taint]):
        self.env = dict(env)


def _name_key(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        d = dotted(node)
        return d or None
    return None


class PyTaint:
    def __init__(self, tree: ast.AST):
        self.tree = tree
        self.findings: List[Tuple[str, str, int, Taint, Optional[Trace]]] = []
        self._seen: Set[Tuple[str, int]] = set()
        self._module_funcs: Dict[str, ast.AST] = {}
        self._class_methods: Dict[ast.ClassDef, Dict[str, ast.AST]] = {}
        self._nested_funcs: Dict[ast.AST, Dict[str, ast.AST]] = {}
        self._all_funcs: List[Tuple[ast.AST, Optional[ast.ClassDef]]] = []
        self._summaries: Dict[ast.AST, List[SummaryEntry]] = {}

    # ---- expression taint ----
    def source_of(self, node: ast.AST) -> Optional[Taint]:
        line = getattr(node, 'lineno', 1)
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name in REMOTE_CALLS:
                return (REMOTE_CALLS[name], line, False)
            if name in LOCAL_CALLS:
                return (LOCAL_CALLS[name], line, True)
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in REMOTE_METHOD_SUFFIX:
                    return (REMOTE_METHOD_SUFFIX[attr], line, False)
                if attr in READ_METHODS and isinstance(node.func.value, ast.Call):
                    inner = dotted(node.func.value.func)
                    if inner in ('open', 'io.open', 'codecs.open') or inner.endswith('Path'):
                        return ('file contents', line, True)
                    if inner.endswith('urlopen'):
                        return ('network response', line, False)
                if attr == 'parse_args':
                    return ('command-line arguments', line, True)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            d = dotted(node if isinstance(node, ast.Attribute) else node.value)
            for a in REMOTE_ATTRS:
                if d == a or d.startswith(a + '.'):
                    return ('HTTP request data' if a.startswith('request') else a, line, False)
            for a in LOCAL_ATTRS:
                if d == a or d.startswith(a + '.'):
                    return (a, line, True)
        return None

    def taint_of(self, node: Optional[ast.AST], env: Dict[str, Taint]) -> Optional[Taint]:
        if node is None:
            return None
        stack = [node]
        count = 0
        while stack:
            n = stack.pop()
            count += 1
            if count > 50000:
                return None
            if isinstance(n, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(n, ast.Call):
                name = dotted(n.func)
                if name in SANITIZERS or (isinstance(n.func, ast.Attribute) and n.func.attr in (
                        'isdigit', 'isnumeric', 'isalnum', 'count', 'startswith', 'endswith')):
                    continue
            src = self.source_of(n)
            if src:
                return src
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(getattr(n, 'ctx', None), ast.Load):
                k = _name_key(n)
                if k and k in env:
                    return env[k]
                if isinstance(n, ast.Name):
                    continue
            stack.extend(ast.iter_child_nodes(n))
        return None

    # ---- binding ----
    @staticmethod
    def targets(node: ast.AST) -> List[str]:
        out = []
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.Tuple, ast.List)):
                stack.extend(n.elts)
            elif isinstance(n, ast.Starred):
                stack.append(n.value)
            elif isinstance(n, ast.Subscript):
                k = _name_key(n.value)
                if k:
                    out.append(k)      # d[k] = tainted -> d tainted
            else:
                k = _name_key(n)
                if k:
                    out.append(k)
        return out

    def bind(self, targets: List[str], t: Optional[Taint], env: Dict[str, Taint], kill: bool = True):
        for k in targets:
            if t is not None:
                env[k] = t
            elif kill:
                env.pop(k, None)

    # ---- scopes ----
    def handler_params(self, fn) -> Dict[str, Taint]:
        out: Dict[str, Taint] = {}
        is_route = False
        for d in fn.decorator_list:
            target = d.func if isinstance(d, ast.Call) else d
            name = dotted(target)
            if name.split('.')[-1] in ROUTE_DECOS and '.' in name or name in ('api_view',):
                is_route = True
        args = [a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs]
        if is_route:
            for a in args:
                if a not in ('self', 'cls'):
                    out[a] = (f"web handler parameter '{a}'", fn.lineno, False)
        for a in args:
            if a in ('request', 'req'):
                out[a] = (f"request parameter '{a}'", fn.lineno, False)
        return out

    def _index_functions(self) -> None:
        """Index module functions, class methods, and nested functions for one-level call resolution."""
        stack: List[Tuple[ast.AST, Optional[ast.AST], Optional[ast.ClassDef]]] = [
            (child, None, None) for child in ast.iter_child_nodes(self.tree)
        ]
        while stack:
            node, enc_fn, enc_cls = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._all_funcs.append((node, enc_cls))
                if enc_fn is not None:
                    self._nested_funcs.setdefault(enc_fn, {})[node.name] = node
                elif enc_cls is not None:
                    self._class_methods.setdefault(enc_cls, {})[node.name] = node
                else:
                    self._module_funcs[node.name] = node
                for child in node.body:
                    stack.append((child, node, enc_cls))
            elif isinstance(node, ast.ClassDef):
                for child in node.body:
                    stack.append((child, enc_fn, node))
            elif not isinstance(node, ast.Lambda):
                for child in ast.iter_child_nodes(node):
                    stack.append((child, enc_fn, enc_cls))

    def _param_specs(
        self, fn: ast.AST, enc_cls: Optional[ast.ClassDef]
    ) -> List[Tuple[Optional[int], Optional[str], str]]:
        """Return (pos_index, kw_name, param_name) tuples for parameters of `fn`."""
        is_method = enc_cls is not None and not any(
            dotted(d.func if isinstance(d, ast.Call) else d) == 'staticmethod'
            for d in fn.decorator_list
        )
        posonly = [a.arg for a in fn.args.posonlyargs]
        reg_args = [a.arg for a in fn.args.args]
        kwonly = [a.arg for a in fn.args.kwonlyargs]
        pos_all = posonly + reg_args
        skip_first = is_method and bool(pos_all) and pos_all[0] in ('self', 'cls')
        call_pos = pos_all[1:] if skip_first else pos_all
        offset = 1 if skip_first else 0
        specs: List[Tuple[Optional[int], Optional[str], str]] = [
            (idx, None if (idx + offset) < len(posonly) else p, p)
            for idx, p in enumerate(call_pos)
        ]
        specs.extend((None, p, p) for p in kwonly)
        return specs

    def _compute_summaries(self) -> None:
        """Compute one-level parameter->sink summaries for each function in the file."""
        for fn, enc_cls in self._all_funcs:
            used_names = {
                n.id for n in self._own(fn)
                if isinstance(n, ast.Name) and isinstance(getattr(n, 'ctx', None), ast.Load)
            }
            if not used_names:
                continue
            entries: List[SummaryEntry] = []
            for pos_idx, kw_name, p in self._param_specs(fn, enc_cls):
                if p not in used_names:
                    continue
                marker = f'__param__:{p}'
                local_findings: List[Tuple[str, str, int, Taint, Optional[Trace]]] = []
                self._run_scope(fn, {p: (marker, fn.lineno, False)}, sink_collector=local_findings)
                entries.extend(
                    (pos_idx, kw_name, p, kind, sink_name, sink_line)
                    for kind, sink_name, sink_line, t, _ in local_findings
                    if t[0] == marker
                )
            if entries:
                self._summaries[fn] = entries

    def run(self) -> None:
        self._index_functions()
        self._compute_summaries()
        # module scope first, then every function with the module's final env as closure env
        module_env = self._run_scope(
            self.tree, {}, caller_label='<module>', caller_scope=self.tree, enclosing_class=None
        )
        stack: List[Tuple[ast.AST, Dict[str, Taint], Optional[ast.ClassDef]]] = [
            (self.tree, module_env, None)
        ]
        while stack:
            parent, env, enc_cls = stack.pop()
            for node in ast.iter_child_nodes(parent):
                self._collect_functions(node, env, stack, enc_cls)

    def _collect_functions(self, node, env, stack, enclosing_class=None):
        todo = [(node, enclosing_class)]
        while todo:
            n, cls = todo.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = dict(env)
                start.update(self.handler_params(n))
                fenv = self._run_scope(
                    n, start, caller_label=f"{n.name}()", caller_scope=n, enclosing_class=cls
                )
                stack.append((n, fenv, cls))
                continue
            if isinstance(n, ast.ClassDef):
                for child in ast.iter_child_nodes(n):
                    todo.append((child, n))
                continue
            if isinstance(n, ast.Lambda):
                continue
            for child in ast.iter_child_nodes(n):
                todo.append((child, cls))

    def _own(self, scope):
        """Statements/expressions of a scope, not descending into nested functions/classes' bodies."""
        out = []
        stack = list(ast.iter_child_nodes(scope)) if not isinstance(scope, ast.Module) else list(scope.body)
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack = list(scope.body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            out.append(n)
            stack.extend(ast.iter_child_nodes(n))
        out.sort(key=lambda n: (getattr(n, 'lineno', 0), getattr(n, 'col_offset', 0)))
        return out

    def _apply_binding(self, n: ast.AST, env: Dict[str, Taint]) -> None:
        """Update `env` for one assignment-like node (Assign, AnnAssign, AugAssign, for, with, walrus)."""
        if isinstance(n, ast.Assign):
            t = self.taint_of(n.value, env)
            for tg in n.targets:
                kill = not any(isinstance(x, ast.Subscript) for x in ast.walk(tg))
                self.bind(self.targets(tg), t, env, kill=kill)
        elif isinstance(n, ast.AnnAssign) and n.value is not None:
            self.bind(self.targets(n.target), self.taint_of(n.value, env), env)
        elif isinstance(n, ast.AugAssign):
            t = self.taint_of(n.value, env)
            if t:
                self.bind(self.targets(n.target), t, env, kill=False)
        elif isinstance(n, ast.NamedExpr):
            self.bind(self.targets(n.target), self.taint_of(n.value, env), env)
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            t = self.taint_of(n.iter, env)
            if t:
                self.bind(self.targets(n.target), t, env, kill=False)
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            self.bind(self.targets(n.optional_vars), self._with_taint(n, env), env)

    def _with_taint(self, n: ast.withitem, env: Dict[str, Taint]) -> Optional[Taint]:
        """Taint of the `as` target of a with-item (an opened file counts as local file contents)."""
        t = self.taint_of(n.context_expr, env)
        if t is None and isinstance(n.context_expr, ast.Call) and dotted(n.context_expr.func) in ('open', 'io.open'):
            t = ('file contents', n.context_expr.lineno, True)
        return t

    def _apply_container_mutation(self, n: ast.Call, env: Dict[str, Taint]) -> None:
        """Container mutation: lst.append(tainted), d.update(tainted) taints the container."""
        if not (isinstance(n.func, ast.Attribute)
                and n.func.attr in ('append', 'extend', 'insert', 'update', 'add', 'setdefault')):
            return
        t = None
        for a in n.args:
            t = t or self.taint_of(a, env)
        k = _name_key(n.func.value)
        if t and k:
            env[k] = t

    def _run_scope(
        self,
        scope,
        env: Dict[str, Taint],
        caller_label: str = '<module>',
        caller_scope: Optional[ast.AST] = None,
        enclosing_class: Optional[ast.ClassDef] = None,
        sink_collector: Optional[List[Tuple[str, str, int, Taint, Optional[Trace]]]] = None,
    ) -> Dict[str, Taint]:
        nodes = self._own(scope)
        env = dict(env)
        for rnd in (0, 1):
            record = rnd == 1
            for n in nodes:
                if not isinstance(n, ast.Call):
                    self._apply_binding(n, env)
                    continue
                self._apply_container_mutation(n, env)
                if record:
                    self._check_sink(n, env, sink_collector=sink_collector)
                    if sink_collector is None:
                        self._check_interproc(n, env, caller_label, caller_scope, enclosing_class)
        return env

    def _resolve_callee(
        self,
        call: ast.Call,
        caller_scope: Optional[ast.AST],
        enclosing_class: Optional[ast.ClassDef],
    ) -> Optional[ast.AST]:
        """Resolve a same-file call target to its FunctionDef/AsyncFunctionDef node."""
        if isinstance(call.func, ast.Name):
            name = call.func.id
            if caller_scope is not None:
                fn = self._nested_funcs.get(caller_scope, {}).get(name)
                if fn is not None:
                    return fn
            return self._module_funcs.get(name)
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in ('self', 'cls')
            and enclosing_class is not None
        ):
            return self._class_methods.get(enclosing_class, {}).get(call.func.attr)
        return None

    @staticmethod
    def _summary_arg(call: ast.Call, entry: SummaryEntry) -> Optional[ast.AST]:
        """The call-site argument node bound to the summarized parameter, if the call supplies it."""
        pos_idx, kw_name = entry[0], entry[1]
        first_starred = next(
            (i for i, a in enumerate(call.args) if isinstance(a, ast.Starred)),
            len(call.args),
        )
        if pos_idx is not None and pos_idx < first_starred:
            return call.args[pos_idx]
        if kw_name is not None:
            for k in call.keywords:
                if k.arg == kw_name:
                    return k.value
        return None

    def _check_interproc(
        self,
        call: ast.Call,
        env: Dict[str, Taint],
        caller_label: str,
        caller_scope: Optional[ast.AST],
        enclosing_class: Optional[ast.ClassDef],
    ) -> None:
        """Report a call site that passes tainted data into a summarized parameter."""
        fn = self._resolve_callee(call, caller_scope, enclosing_class)
        if fn is None or fn not in self._summaries:
            return
        for entry in self._summaries[fn]:
            _, _, param_name, kind, sink_name, sink_line = entry
            arg_node = self._summary_arg(call, entry)
            if arg_node is None:
                continue
            t = self.taint_of(arg_node, env)
            if t is None or (kind in REMOTE_ONLY and t[2]):
                continue
            trace: Trace = [
                {'line': t[1], 'note': f"untrusted source: {t[0]}"},
                {'line': call.lineno, 'note': f"passed from {caller_label} to {fn.name}() parameter '{param_name}'"},
                {'line': sink_line, 'note': f"reaches sink {sink_name}() in {fn.name}()"},
            ]
            self._add(kind, f"{sink_name}() in {fn.name}()", call.lineno, t, trace=trace)
            return

    # ---- sinks ----
    @staticmethod
    def _safe_yaml_loader(call: ast.Call) -> bool:
        """True for yaml.load(..., Loader=SafeLoader/BaseLoader-style)."""
        loader = [k for k in call.keywords if k.arg == 'Loader']
        return bool(loader) and ('Safe' in dotted(loader[0].value) or 'Base' in dotted(loader[0].value))

    def _subprocess_spec(
        self,
        call: ast.Call,
        env: Dict[str, Taint],
        name: str,
        sink_collector: Optional[List[Tuple[str, str, int, Taint, Optional[Trace]]]],
    ) -> Optional[Tuple[str, Optional[Tuple[int, ...]]]]:
        """(kind, positions) for a subprocess call, or None when it was handled here or is not injectable."""
        shell = any(k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in call.keywords)
        if not shell and call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
            # argument list without a shell: only a tainted program name is injection
            elts = call.args[0].elts
            t = self.taint_of(elts[0], env) if elts else None
            if t:
                self._add('command-injection', name, call.lineno, t, sink_collector=sink_collector)
            return None
        if not shell and call.args and _fixed_program(call.args[0]):
            # shlex.split("prog --flag " + x): the program is a literal, no shell is
            # involved, so input can only add arguments (not reported as injection)
            return None
        return 'command-injection', (0,)

    def _sink_spec(
        self,
        call: ast.Call,
        env: Dict[str, Taint],
        name: str,
        sink_collector: Optional[List[Tuple[str, str, int, Taint, Optional[Trace]]]],
    ) -> Optional[Tuple[str, Optional[Tuple[int, ...]]]]:
        """(kind, tainted argument positions) when `call` is a sink worth checking, else None."""
        if name in SINKS:
            if name == 'yaml.load' and self._safe_yaml_loader(call):
                return None
            return SINKS[name]
        if name.startswith('subprocess.') and name.split('.')[-1] in SUBPROCESS:
            return self._subprocess_spec(call, env, name, sink_collector)
        if name in SPAWN:
            return 'command-injection', (0, 1)
        if isinstance(call.func, ast.Attribute) and call.func.attr in SQL_METHODS:
            # execute("... %s", (param,)) is parameterized: only arg 0 matters, and a bare
            # tainted name passed as the whole query still counts
            return 'sql-injection', (0,)
        return None

    @staticmethod
    def _sink_candidates(call: ast.Call, kind: str, positions: Optional[Tuple[int, ...]]) -> List[ast.AST]:
        """Argument nodes of `call` that can carry taint for a sink of this kind."""
        args = list(call.args)
        cands = args if positions is None else [args[i] for i in positions if i < len(args)]
        if kind == 'ssrf':
            cands += [k.value for k in call.keywords if k.arg in ('url',)]
        if kind == 'path-traversal':
            cands += [k.value for k in call.keywords if k.arg in ('file', 'path', 'filename', 'path_or_file')]
        return cands

    def _check_sink(
        self,
        call: ast.Call,
        env: Dict[str, Taint],
        sink_collector: Optional[List[Tuple[str, str, int, Taint, Optional[Trace]]]] = None,
    ) -> None:
        name = dotted(call.func)
        spec = self._sink_spec(call, env, name, sink_collector)
        if spec is None:
            return
        kind, positions = spec
        for a in self._sink_candidates(call, kind, positions):
            t = self.taint_of(a, env)
            if t is None:
                continue
            if kind in REMOTE_ONLY and t[2]:
                continue
            if kind == 'path-traversal' and name in ('open', 'io.open') and isinstance(a, ast.Constant):
                continue
            self._add(kind, name, call.lineno, t, sink_collector=sink_collector)
            return

    def _add(
        self,
        kind: str,
        name: str,
        line: int,
        t: Taint,
        trace: Optional[Trace] = None,
        sink_collector: Optional[List[Tuple[str, str, int, Taint, Optional[Trace]]]] = None,
    ) -> None:
        if sink_collector is not None:
            sink_collector.append((kind, name, line, t, trace))
            return
        key = (kind, line)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append((kind, name, line, t, trace))


def python_taint(tree: ast.AST, code: str, issues: List[Issue]) -> List[Issue]:
    eng = PyTaint(tree)
    eng.run()
    lines = code.split('\n')
    for kind, name, line, t, trace in eng.findings:
        src = lines[line - 1].strip() if 0 < line <= len(lines) else ''
        sink_display = name if trace is not None else f"{name}()"
        iss = taint_issue(kind, sink_display, line, t, src)
        if trace is not None:
            iss.trace = trace
        merge_taint(issues, iss)
    return issues


def _fixed_program(arg: ast.AST) -> bool:
    """True for shlex.split(<expr>) whose text starts with a literal 'program ' prefix."""
    if not (isinstance(arg, ast.Call) and dotted(arg.func) in ('shlex.split', 'split') and arg.args):
        return False
    e = arg.args[0]
    while isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
        e = e.left
    if isinstance(e, ast.JoinedStr) and e.values:
        e = e.values[0]
    return (isinstance(e, ast.Constant) and isinstance(e.value, str)
            and bool(e.value.strip()) and ' ' in e.value.lstrip())
