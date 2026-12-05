"""
Code Cleaner - tree-sitter language specs (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Per-language node types, untrusted sources, sanitizers and sinks for the generic engine in
ts_engine.py. Sink `report` functions reproduce the v1.1 pattern-rule messages so results are
comparable on both paths; on the tree-sitter path they only fire on real call nodes.
"""

import dataclasses
import re
from typing import Dict, List, Optional, Set, Tuple

from .base import IssueSeverity as S
from .ts_engine import LangSpec, Sink, CallInfo, squeeze, default_callee_text, EXTRA_SCOPE_TYPES
from .treesitter import walk

C = re.compile


def _strip_quotes(txt: str) -> str:
    txt = txt.strip()
    if len(txt) >= 2 and txt[0] in '"\'`' and txt[-1] == txt[0]:
        return txt[1:-1]
    return txt


def _params_generic(t, fn, field='parameters', name_fields=('name', 'pattern', 'declarator')):
    """[(name, type text)] for a function node's parameter list."""
    plist = fn.child_by_field_name(field)
    out = []
    if plist is None:
        return out
    for p in plist.named_children:
        if p.type in ('comment', 'line_comment', 'block_comment'):
            continue
        name_node = None
        for f in name_fields:
            name_node = p.child_by_field_name(f)
            if name_node is not None:
                break
        if name_node is None:
            if p.type == 'identifier':
                name_node = p
            else:
                for d in walk(p):
                    if d.type == 'identifier':
                        name_node = d
                        break
        if name_node is None:
            continue
        # strip pointer/reference declarators down to the identifier
        ident = name_node
        if ident.type != 'identifier':
            for d in walk(ident):
                if d.type == 'identifier':
                    ident = d
                    break
        type_node = p.child_by_field_name('type')
        out.append((t.text(ident), t.text(type_node) if type_node is not None else t.text(p)))
    return out


# ==========================================================================
# C++
# ==========================================================================

def _cpp_name(t, fn):
    d = fn.child_by_field_name('declarator')
    guard = 0
    while d is not None and d.type != 'function_declarator' and guard < 20:
        d = d.child_by_field_name('declarator')
        guard += 1
    if d is None:
        return '', None
    n = d.child_by_field_name('declarator')
    return (squeeze(t.text(n)), n) if n is not None else ('', None)


def _cpp_params(t, fn):
    d = fn.child_by_field_name('declarator')
    guard = 0
    while d is not None and d.type != 'function_declarator' and guard < 20:
        d = d.child_by_field_name('declarator')
        guard += 1
    return _params_generic(t, d) if d is not None else []


def _cpp_handler(t, fn, params):
    name, _ = _cpp_name(t, fn)
    if name in ('main', 'wmain', '_tmain') and len(params) >= 2:
        return {params[1][0]}
    return set()


def _cpp_cmd(ci: CallInfo):
    name = ci.callee.split('::')[-1]
    if ci.all_literal():
        return S.HIGH, f"Shell command execution ({name})", None
    return S.CRITICAL, f"Command injection risk ({name} with non-literal arguments)", None


def _cpp_fmt(pos):
    def rep(ci: CallInfo):
        if len(ci.args) == pos + 1 and not ci.is_literal(pos):
            return S.HIGH, "Format string vulnerability - non-literal format string", 'Use printf("%s", value)'
        return None
    return rep


def _cpp_scanf(ci: CallInfo):
    if ci.args and ci.is_literal(0) and re.search(r'%s', ci.arg_text(0)):
        return S.MEDIUM, 'scanf("%s") without width - buffer overflow risk', None
    return None


def _cpp_cin(engine, node, env):
    """std::cin >> x >> y taints x and y."""
    op = node.child_by_field_name('operator')
    if op is None or engine.t.text(op) != '>>':
        return
    left = node.child_by_field_name('left')
    right = node.child_by_field_name('right')
    lt = squeeze(engine.t.text(left)) if left is not None else ''
    if re.match(r'^(std::)?(cin|wcin)\b', lt) or lt in env:
        for name in engine.lhs_names(right):
            env[name] = ('std::cin', engine.t.line(node), False)


def _const(sev, msg, sugg=None):
    return lambda ci: (sev, msg, sugg)


CPP = LangSpec(
    lang='cpp',
    function_types={'function_definition'},
    decision_types={'if_statement', 'for_statement', 'for_range_loop', 'while_statement', 'do_statement',
                    'case_statement', 'catch_clause', 'conditional_expression'},
    binary_types={'binary_expression'}, bool_ops={'&&', '||', 'and', 'or'},
    call_types={'call_expression': (('function',), 'arguments')},
    assign_types={'init_declarator': ('declarator', 'value'), 'assignment_expression': ('left', 'right'),
                  'for_range_loop': ('declarator', 'right')},
    ident_types={'identifier'},
    source_node_types={'field_expression', 'subscript_expression', 'qualified_identifier'},
    string_types={'string_literal', 'raw_string_literal', 'concatenated_string'},
    interp_types=set(),
    literal_types={'number_literal', 'char_literal', 'true', 'false', 'null', 'nullptr'},
    sources=[(C(r'^(std::)?(cin|wcin)$'), 'std::cin')],
    local_sources=[(C(r'^(std::)?(getenv|secure_getenv)\('), 'getenv()'), (C(r'^argv$'), 'argv')],
    out_arg_sources=[(C(r'^(std::)?(fgets|gets|fgetws)$'), 0), (C(r'^(std::)?(scanf|wscanf)$'), -1),
                     (C(r'^(std::)?(fscanf|sscanf)$'), -1), (C(r'^(recv|recvfrom|read|fread)$'), 1),
                     (C(r'^(std::)?getline$'), 1)],
    sanitizers=C(r'(std::)?(atoi|atol|atoll|atof|strtol|strtoul|strtoll|strtod|stoi|stol|stoul|stod)'),
    sinks=[
        Sink('command-injection', C(r'(std::)?(system|popen|_popen|wsystem|_wsystem|execl|execlp|execle|execv|execvp|execve|ShellExecute\w*|WinExec|CreateProcess\w*)'),
             report=_cpp_cmd, report_cwe='CWE-78'),
        Sink(None, C(r'(std::)?gets'), report=_const(S.CRITICAL, 'gets() cannot be used safely - use fgets()'), report_cwe='CWE-242'),
        Sink(None, C(r'(std::)?strcpy'), report=_const(S.HIGH, 'Buffer overflow risk: strcpy() - use strncpy/strlcpy or std::string'), report_cwe='CWE-120'),
        Sink(None, C(r'(std::)?strcat'), report=_const(S.HIGH, 'Buffer overflow risk: strcat() - use strncat/strlcat or std::string'), report_cwe='CWE-120'),
        Sink(None, C(r'(std::)?v?sprintf'), report=_const(S.MEDIUM, 'Unbounded sprintf - use snprintf'), report_cwe='CWE-120'),
        Sink(None, C(r'(std::)?scanf'), report=_cpp_scanf, report_cwe='CWE-120'),
        Sink('format-string', C(r'(std::)?printf'), args=(0,), report=_cpp_fmt(0), report_cwe='CWE-134'),
        Sink('format-string', C(r'(std::)?(fprintf|syslog|dprintf)'), args=(1,), report=_cpp_fmt(1), report_cwe='CWE-134'),
        Sink('path-traversal', C(r'(std::)?(fopen|open|remove|unlink|rename)'), args=(0,), remote_only=True),
        Sink('sql-injection', C(r'(sqlite3_exec|mysql_query|mysql_real_query|PQexec)'), args=(1,)),
    ],
    binding_hooks={'binary_expression': _cpp_cin},
    name_of=_cpp_name, params_of=_cpp_params, handler_params=_cpp_handler,
)
CPP_REPLACED = C(r"^(gets\(\) cannot|Buffer overflow risk: str(cpy|cat)|Unbounded sprintf|scanf\(\"%s\"\)|"
                 r"Format string vulnerability|Shell command execution \(|Command injection risk \()")


# ==========================================================================
# C#
# ==========================================================================

def _cs_callee(t, node):
    if node.type == 'object_creation_expression':
        ty = node.child_by_field_name('type')
        return 'new' + squeeze(t.text(ty)) if ty is not None else 'new'
    fn = node.child_by_field_name('function')
    return squeeze(t.text(fn)) if fn is not None else ''


def _cs_handler(t, fn, params):
    names = set()
    attrs = ' '.join(t.text(c) for c in fn.children if c.type == 'attribute_list')
    name = fn.child_by_field_name('name')
    mods = ' '.join(t.text(c) for c in fn.children if c.type == 'modifier')
    cls = fn.parent
    while cls is not None and cls.type != 'class_declaration':
        cls = cls.parent
    cls_name = t.text(cls.child_by_field_name('name')) if cls is not None and cls.child_by_field_name('name') else ''
    web = re.search(r'\b(Http(Get|Post|Put|Delete|Patch)|Route|AcceptVerbs)\b', attrs) or (
        cls_name.endswith('Controller') and 'public' in mods)
    if web:
        for pname, ptype in params:
            if not re.search(r'CancellationToken|ILogger|IFormatProvider', ptype):
                names.add(pname)
    elif name is not None and t.text(name) == 'Main':
        names.update(p for p, ty in params if '[]' in ty)
    return names


def _cs_process(ci: CallInfo):
    if ci.all_literal():
        return S.HIGH, "Process execution (Process.Start)", None
    return S.CRITICAL, "Command injection risk (Process.Start with non-literal arguments)", None


def _sqldyn0(msg, sugg):
    def rep(ci: CallInfo):
        if ci.states and ci.states[0].sqldyn:
            return S.CRITICAL, msg, sugg
        return None
    return rep


CSHARP = LangSpec(
    lang='csharp',
    function_types={'method_declaration', 'constructor_declaration', 'local_function_statement',
                    'destructor_declaration'},
    decision_types={'if_statement', 'for_statement', 'foreach_statement', 'while_statement', 'do_statement',
                    'switch_section', 'catch_clause', 'conditional_expression', 'switch_expression_arm'},
    binary_types={'binary_expression'}, bool_ops={'&&', '||', '??'},
    call_types={'invocation_expression': (('function',), 'arguments'),
                'object_creation_expression': (('type',), 'arguments')},
    assign_types={'variable_declarator': ('name', None), 'assignment_expression': ('left', 'right'),
                  'foreach_statement': ('left', 'right')},
    ident_types={'identifier'},
    source_node_types={'member_access_expression', 'element_access_expression'},
    string_types={'string_literal', 'verbatim_string_literal', 'raw_string_literal', 'interpolated_string_expression'},
    interp_types={'interpolation'},
    literal_types={'integer_literal', 'real_literal', 'boolean_literal', 'null_literal', 'character_literal'},
    sources=[(C(r'^(HttpContext\.)?Request\.(Query|Form|Cookies|Headers|Body|QueryString|Params|RouteValues|Files)'), 'HTTP request data'),
             (C(r'^Console\.(ReadLine|Read|In\.ReadToEnd)\('), 'Console.ReadLine()')],
    local_sources=[(C(r'^Environment\.(GetEnvironmentVariable|GetCommandLineArgs)\('), 'environment'),
                   (C(r'^File\.ReadAll(Text|Lines|Bytes)\('), 'file contents')],
    sanitizers=C(r'(int|long|double|decimal|bool|Int32|Int64|Guid|DateTime)\.(Parse|TryParse)|'
                 r'(System\.Web\.)?(HttpUtility|WebUtility)\.(HtmlEncode|UrlEncode)|HtmlEncoder\.Default\.Encode|'
                 r'Path\.GetFileName|Uri\.EscapeDataString|Convert\.ToInt\d+'),
    sinks=[
        Sink('command-injection', C(r'(System\.Diagnostics\.)?Process\.Start'), report=_cs_process, report_cwe='CWE-78'),
        Sink('command-injection', C(r'new(System\.Diagnostics\.)?ProcessStartInfo')),
        Sink(None, C(r'new(BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)'),
             report=_const(S.HIGH, 'Unsafe deserialization (insecure formatter)'), report_cwe='CWE-502'),
        Sink('sql-injection', C(r'new(Sql|Sqlite|Npgsql|MySql|OleDb|Odbc|Oracle)Command'), args=(0,),
             report=_sqldyn0("SQL injection risk - use parameters", "Use SqlParameter"), report_cwe='CWE-89'),
        Sink('sql-injection', C(r'.*\.(ExecuteSqlRaw|ExecuteSqlRawAsync|FromSqlRaw|ExecuteQuery|ExecuteSqlCommand|SqlQuery)'), args=(0,),
             report=_sqldyn0("SQL injection risk - use parameters", "Use SqlParameter"), report_cwe='CWE-89'),
        Sink('path-traversal', C(r'(System\.IO\.)?(File|Directory)\.\w+|newFileStream|newStreamReader|newStreamWriter'), args=(0,), remote_only=True),
        Sink('open-redirect', C(r'(Response\.)?Redirect(Permanent)?'), args=(0,), remote_only=True),
        Sink('xss', C(r'Html\.Raw|newHtmlString'), args=(0,), remote_only=True),
        Sink('dynamic-dispatch', C(r'Type\.GetType|Activator\.CreateInstance|Assembly\.Load\w*'), args=(0,), remote_only=True),
        Sink('ssrf', C(r'.*\.(GetAsync|GetStringAsync|PostAsync|SendAsync|DownloadString|OpenRead)'), args=(0,), remote_only=True),
    ],
    assign_sinks=[(C(r'\.CommandText$'), Sink('sql-injection', C(r'.*'),
                   report=lambda ci: None)),
                  (C(r'\.(InnerHtml|OuterHtml)$'), Sink('xss', C(r'.*'), remote_only=True))],
    handler_params=_cs_handler, params_of=lambda t, fn: _params_generic(t, fn),
    callee_text=_cs_callee,
)
CSHARP_REPLACED = C(r"^(Command injection risk \(Process\.Start|Process execution \(Process\.Start\)|"
                    r"Unsafe deserialization \(insecure formatter\))")


# ==========================================================================
# Go
# ==========================================================================

def _go_handler(t, fn, params):
    return {p for p, ty in params if re.search(r'http\.Request|gin\.Context|echo\.Context|fiber\.Ctx|\bRequest\b', ty)}


SHELLS = {'sh', 'bash', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh', '/bin/sh', '/bin/bash'}


def _go_exec(ci: CallInfo):
    off = 1 if ci.callee.endswith('CommandContext') else 0
    a = ci.args[off:]
    st = ci.states[off:]
    shell = (len(a) >= 3 and st[0].literal and st[1].literal
             and _strip_quotes(ci.t.text(a[0])) in SHELLS and _strip_quotes(ci.t.text(a[1])) in ('-c', '/c', '/C')
             and not st[2].literal)
    if shell:
        return S.CRITICAL, "Command injection risk", "Validate and sanitize command inputs"
    if all(s.literal for s in st):
        return S.MEDIUM, "Command execution detected", "Validate and sanitize command inputs"
    return S.HIGH, "Command injection risk", "Validate and sanitize command inputs"


_GO_SQL_MSG = "SQL injection risk - query built with concatenation/Sprintf"


def _go_sql(pos):
    def rep(ci: CallInfo):
        if len(ci.states) > pos and ci.states[pos].sqldyn:
            return S.CRITICAL, _GO_SQL_MSG, "Use parameterized queries with $1, ?"
        return None
    return rep


GO = LangSpec(
    lang='go',
    function_types={'function_declaration', 'method_declaration', 'func_literal'},
    decision_types={'if_statement', 'for_statement', 'expression_case', 'type_case', 'communication_case'},
    binary_types={'binary_expression'}, bool_ops={'&&', '||'},
    call_types={'call_expression': (('function',), 'arguments')},
    assign_types={'short_var_declaration': ('left', 'right'), 'assignment_statement': ('left', 'right'),
                  'var_spec': ('name', 'value'), 'range_clause': ('left', 'right')},
    ident_types={'identifier'},
    source_node_types={'selector_expression', 'index_expression'},
    string_types={'interpreted_string_literal', 'raw_string_literal'},
    interp_types=set(),
    literal_types={'int_literal', 'float_literal', 'rune_literal', 'true', 'false', 'nil'},
    sources=[(C(r'^os\.Stdin'), 'os.Stdin'), (C(r'^bufio\.NewReader\(os\.Stdin\)'), 'os.Stdin')],
    local_sources=[(C(r'^os\.Args'), 'os.Args'), (C(r'^os\.(Getenv|LookupEnv)\('), 'environment'),
                   (C(r'^(ioutil|os)\.ReadFile\('), 'file contents'), (C(r'^flag\.(Arg|Args|String)\('), 'command-line flags')],
    out_arg_sources=[(C(r'^fmt\.(Scan|Scanln|Scanf)$'), -1), (C(r'^fmt\.(Fscan|Fscanln|Fscanf|Sscan|Sscanf)$'), -1)],
    sanitizers=C(r'strconv\.(Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)|filepath\.Base|html\.EscapeString|'
                 r'url\.(QueryEscape|PathEscape)|template\.(HTMLEscapeString|JSEscapeString)'),
    sinks=[
        Sink('command-injection', C(r'exec\.Command(Context)?'), report=_go_exec, report_cwe='CWE-78'),
        Sink('sql-injection', C(r'.*\.(QueryContext|QueryRowContext|ExecContext|PrepareContext|SelectContext|GetContext)'), args=(1,),
             report=_go_sql(1), report_cwe='CWE-89'),
        Sink('sql-injection', C(r'.*\.(Query|QueryRow|Exec|Prepare|Raw|Queryx|QueryRowx|MustExec)'), args=(0,),
             report=_go_sql(0), report_cwe='CWE-89'),
        Sink('path-traversal', C(r'(os|ioutil)\.(Open|OpenFile|Create|ReadFile|WriteFile|Remove|RemoveAll|Mkdir|MkdirAll|ReadDir)'), args=(0,), remote_only=True),
        Sink('path-traversal', C(r'http\.ServeFile'), args=(2,), remote_only=True),
        Sink('ssrf', C(r'http\.(Get|Post|Head|PostForm)'), args=(0,), remote_only=True),
        Sink('ssrf', C(r'http\.NewRequest(WithContext)?'), args=(1, 2), remote_only=True),
        Sink('open-redirect', C(r'http\.Redirect'), args=(2,), remote_only=True),
        Sink('xss', C(r'template\.(HTML|JS|URL)'), args=(0,), remote_only=True),
    ],
    handler_params=_go_handler, params_of=lambda t, fn: _params_generic(t, fn),
)
GO_REPLACED = C(r"^(Command injection risk|Command execution detected)$")


# ==========================================================================
# Ruby
# ==========================================================================

def _rb_callee(t, node):
    if node.type == 'subshell':
        return '`'
    m = node.child_by_field_name('method')
    r = node.child_by_field_name('receiver')
    if m is None:
        return ''
    return (squeeze(t.text(r)) + '.' if r is not None else '') + t.text(m)


def _rb_args(t, node):
    if node.type == 'subshell':
        return [node]
    a = node.child_by_field_name('arguments')
    out = []
    if a is None:
        return out
    for c in a.named_children:
        if c.type == 'comment':
            continue
        if c.type == 'pair':
            v = c.child_by_field_name('value')
            out.append(v if v is not None else c)
        else:
            out.append(c)
    return out


def _rb_interp(ci: CallInfo, i: int) -> bool:
    """Argument i is a string literal with #{...} interpolation of non-literal code."""
    if i >= len(ci.args):
        return False
    a = ci.args[i]
    return a.type in ('string', 'subshell', 'heredoc_body') and any(c.type == 'interpolation' for c in a.children) \
        and ci.states[i].dynamic


def _rb_cmd_name(ci: CallInfo) -> str:
    if ci.callee == '`':
        return 'backticks'
    c = ci.callee
    return c[len('Kernel.'):] if c.startswith('Kernel.') else c


def _rb_cmd(ci: CallInfo):
    name = _rb_cmd_name(ci)
    multi = name != 'backticks' and len(ci.args) > 1 and ci.is_literal(0)
    if not multi and (_rb_interp(ci, 0) or (name == 'backticks' and ci.states and ci.states[0].dynamic)):
        return S.CRITICAL, f"Command execution with {name} - injection risk", "Pass arguments separately: system('cmd', arg)"
    if not multi and ci.args and not ci.is_literal(0) and ci.args[0].type not in ('string',):
        return S.HIGH, f"Command execution with {name} - non-literal command string", "Pass arguments separately: system('cmd', arg)"
    return S.MEDIUM, f"Command execution with {name}", "Pass arguments separately: system('cmd', arg)"


def _rb_eval(ci: CallInfo):
    lit = bool(ci.args) and ci.is_literal(0)
    return (S.HIGH if lit else S.CRITICAL), "eval() is extremely dangerous", "Avoid eval - use safer alternatives"


def _rb_sql_guard(ci: CallInfo) -> bool:
    return bool(ci.args) and (_rb_interp(ci, 0) or ci.states[0].sqldyn or ci.args[0].type == 'binary')


RUBY = LangSpec(
    lang='ruby',
    function_types={'method', 'singleton_method'},
    decision_types={'if', 'unless', 'elsif', 'while', 'until', 'for', 'when', 'rescue', 'conditional',
                    'if_modifier', 'unless_modifier', 'while_modifier', 'until_modifier', 'rescue_modifier'},
    binary_types={'binary'}, bool_ops={'&&', '||', 'and', 'or'},
    call_types={'call': (('receiver', 'method'), 'arguments'), 'subshell': ((), None)},
    assign_types={'assignment': ('left', 'right'), 'operator_assignment': ('left', 'right')},
    ident_types={'identifier', 'instance_variable', 'constant', 'global_variable', 'class_variable'},
    source_node_types={'element_reference', 'scope_resolution'},
    string_types={'string', 'heredoc_body', 'string_content'},
    interp_types={'interpolation'},
    literal_types={'integer', 'float', 'true', 'false', 'nil', 'simple_symbol', 'hash_key_symbol'},
    sources=[(C(r'^(params|cookies|request|session)$'), 'request params'), (C(r'^(gets|STDIN|\$stdin|readline)$'), 'stdin'),
             (C(r'^(STDIN|\$stdin)\.(gets|read|readline)'), 'stdin')],
    local_sources=[(C(r'^(ARGV|ENV)$'), 'ARGV/ENV'), (C(r'^(File|IO)\.(read|readlines)\('), 'file contents')],
    sanitizers=C(r'.*\.(to_i|to_f|to_r|to_c|shellescape)|Integer|Float|Shellwords\.(escape|shellescape)|'
                 r'(ERB::Util\.)?(h|html_escape)|CGI\.escape(HTML)?|sanitize|File\.basename|.*\.(quote|sanitize_sql\w*)'),
    sinks=[
        Sink('code-injection', C(r'(Kernel\.)?(eval|instance_eval|class_eval|module_eval)|.+\.(instance_eval|class_eval|module_eval)'),
             args=(0,), report=_rb_eval, report_cwe='CWE-95'),
        Sink('command-injection', C(r'(Kernel\.)?(system|exec|spawn)|IO\.popen|Open3\.\w+|`'), args=(0,),
             report=_rb_cmd, report_cwe='CWE-78'),
        Sink('command-injection', C(r'(Kernel\.|URI\.)?open'), args=(0,)),
        Sink('sql-injection', C(r'.+\.(where|find_by_sql|order|having|joins|execute|exec_query|select|pluck|group|from|exists\?|select_all|select_value)'),
             args=(0,), only_if=_rb_sql_guard),
        Sink('deserialization', C(r'YAML\.(load|unsafe_load)|Psych\.load|Marshal\.(load|restore)'), args=(0,)),
        Sink('dynamic-dispatch', C(r'.+\.(send|public_send|__send__|constantize|safe_constantize)|Object\.const_get|.+\.const_get'), args=(0,),
             check_receiver=True, remote_only=True),
        Sink('path-traversal', C(r'(File|IO)\.(open|read|write|readlines|delete|unlink|binread|foreach)|send_file|FileUtils\.\w+|Dir\.\w+'),
             args=(0,), remote_only=True),
        Sink('open-redirect', C(r'redirect_to'), args=(0,), remote_only=True),
        Sink('xss', C(r'.+\.html_safe|raw'), args=(0,), check_receiver=True, remote_only=True),
        Sink('ssrf', C(r'(Net::HTTP\.(get|get_response|post_form)|HTTParty\.(get|post)|RestClient\.(get|post)|Faraday\.get|URI\.parse)'),
             args=(0,), remote_only=True),
    ],
    callee_text=_rb_callee, args_of=_rb_args,
    name_of=lambda t, fn: ((t.text(fn.child_by_field_name('name')), fn.child_by_field_name('name'))
                           if fn.child_by_field_name('name') is not None else ('', None)),
)
RUBY_REPLACED = C(r"^(eval\(\) is extremely dangerous|Command execution with )")


# ==========================================================================
# Rust
# ==========================================================================

def _rs_callee(t, node):
    if node.type == 'macro_invocation':
        m = node.child_by_field_name('macro')
        return (squeeze(t.text(m)) + '!') if m is not None else ''
    fn = node.child_by_field_name('function')
    return squeeze(t.text(fn)) if fn is not None else ''


def _rs_args(t, node):
    if node.type == 'macro_invocation':
        return [c for c in node.named_children if c.type == 'token_tree']
    a = node.child_by_field_name('arguments')
    return [c for c in a.named_children if c.type not in ('line_comment', 'block_comment')] if a is not None else []


def _rs_chain_text(ci: CallInfo) -> str:
    n = ci.node
    while n.parent is not None and n.parent.type in ('field_expression', 'call_expression', 'try_expression'):
        n = n.parent
    return squeeze(ci.t.text(n))


def _rs_command(ci: CallInfo):
    chain = _rs_chain_text(ci)
    shell = re.match(r'(std::process::)?Command::new\("(sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)"\)', chain) and \
        re.search(r'\.args?\(&?\[?"(-c|/C|/c)"', chain)
    if shell:
        return S.HIGH, "Shell command execution - injection risk", None
    return S.MEDIUM, "Command execution - validate inputs", None


def _rs_handler(t, fn, params):
    return {p for p, ty in params if re.search(r'(web::)?(Query|Json|Form|Path)\s*<|HttpRequest|Request\s*<|Multipart|\bBytes\b', ty)}


RUST = LangSpec(
    lang='rust',
    function_types={'function_item'},
    decision_types={'if_expression', 'while_expression', 'for_expression', 'loop_expression', 'match_arm',
                    'try_expression'},
    binary_types={'binary_expression'}, bool_ops={'&&', '||'},
    call_types={'call_expression': (('function',), 'arguments'), 'macro_invocation': (('macro',), None)},
    assign_types={'let_declaration': ('pattern', 'value'), 'assignment_expression': ('left', 'right'),
                  'compound_assignment_expr': ('left', 'right'), 'for_expression': ('pattern', 'value')},
    ident_types={'identifier'},
    source_node_types={'field_expression', 'index_expression', 'scoped_identifier'},
    string_types={'string_literal', 'raw_string_literal'},
    interp_types=set(),
    literal_types={'integer_literal', 'float_literal', 'boolean_literal', 'char_literal'},
    sources=[(C(r'^(std::)?(io::)?stdin\(\)'), 'stdin')],
    local_sources=[(C(r'^(std::)?env::args(_os)?\(\)'), 'env::args()'), (C(r'^(std::)?env::var(_os)?\('), 'environment'),
                   (C(r'^(std::)?fs::read(_to_string)?\('), 'file contents')],
    out_arg_sources=[(C(r'.*\.(read_line|read_to_string)$'), -1)],
    sanitizers=C(r'.*\.parse(::<.*>)?|.*\.file_name|html_escape::\w+|.*::escape\w*'),
    sinks=[
        Sink('command-injection', C(r'(std::process::)?Command::new'), args=(0,), report=_rs_command, report_cwe='CWE-78'),
        Sink('command-injection', C(r'(std::process::)?Command::new\(.*\)(\..*)?\.(arg|args)')),
        Sink('sql-injection', C(r'.*\.(execute|query|query_row|query_map|prepare|batch_execute|simple_query|query_one|query_opt)|sqlx::query(_as|_scalar)?'),
             args=(0,), report=lambda ci: (S.CRITICAL, "SQL injection risk - query built with format!", "Use bind parameters")
             if ci.states and ci.states[0].sqldyn else None, report_cwe='CWE-89'),
        Sink('path-traversal', C(r'(std::)?(fs::(read|read_to_string|write|remove_file|remove_dir_all|create_dir_all|read_dir)|(fs::)?File::(open|create))'),
             args=(0,), remote_only=True),
        Sink('ssrf', C(r'reqwest::(blocking::)?get'), args=(0,), remote_only=True),
    ],
    callee_text=_rs_callee, args_of=_rs_args, handler_params=_rs_handler,
    params_of=lambda t, fn: _params_generic(t, fn),
)
RUST_REPLACED = C(r"^(Shell command execution - injection risk|Command execution - validate inputs)$")


# ==========================================================================
# JavaScript (taint + AI checks only; rules stay on esprima / fallback; TypeScript reuses it below)
# ==========================================================================

JS_FUNCS = {'function_declaration', 'function_expression', 'arrow_function', 'method_definition',
            'generator_function_declaration', 'generator_function', 'function'}
ROUTE_CALL = C(r'^(app|router|server|api|route|r)\.(get|post|put|delete|patch|all|use|options|head)$')


def _js_name(t, fn):
    n = fn.child_by_field_name('name')
    if n is not None:
        return t.text(n), n
    p = fn.parent
    if p is not None and p.type == 'variable_declarator':
        n = p.child_by_field_name('name')
        return (t.text(n), n) if n is not None and n.type == 'identifier' else ('', None)
    if p is not None and p.type == 'pair':
        n = p.child_by_field_name('key')
        return (t.text(n), n) if n is not None else ('', None)
    return '', None


def _js_params(t, fn):
    ps = fn.child_by_field_name('parameters') or fn.child_by_field_name('parameter')
    if ps is None:
        return []
    if ps.type == 'identifier':
        return [(t.text(ps), '')]
    out = []
    for c in ps.named_children:
        if c.type == 'identifier':
            out.append((t.text(c), ''))
        elif c.type in ('assignment_pattern',):
            l = c.child_by_field_name('left')
            if l is not None and l.type == 'identifier':
                out.append((t.text(l), ''))
        elif c.type in ('object_pattern', 'array_pattern'):
            for d in walk(c):
                if d.type in ('shorthand_property_identifier_pattern', 'identifier'):
                    out.append((t.text(d), 'destructured'))
    return out


def _js_handler(t, fn, params):
    names = {p for p, _ in params if p in ('req', 'request', 'ctx')}
    p = fn.parent
    if p is not None and p.type == 'arguments' and p.parent is not None and p.parent.type == 'call_expression':
        callee = squeeze(t.text(p.parent.child_by_field_name('function')))
        if ROUTE_CALL.match(callee) and params:
            names.add(params[0][0])
    name, _ = _js_name(t, fn)
    if name == 'handler' and params and params[0][0] in ('event', 'evt'):
        names.add(params[0][0])
    return names


DB_RECEIVER = C(r'^(db|conn|connection|pool|client|knex|sequelize|prisma|pg|mysql|sql|database|tx|trx|this\.db|this\.pool)\.')


def _js_sql_guard(ci: CallInfo) -> bool:
    return bool(ci.states) and (ci.states[0].sql or ci.states[0].sqldyn or bool(DB_RECEIVER.match(ci.callee)))


JAVASCRIPT = LangSpec(
    lang='javascript',
    function_types=JS_FUNCS,
    decision_types={'if_statement', 'for_statement', 'for_in_statement', 'while_statement', 'do_statement',
                    'switch_case', 'catch_clause', 'ternary_expression'},
    binary_types={'binary_expression'}, bool_ops={'&&', '||', '??'},
    call_types={'call_expression': (('function',), 'arguments'), 'new_expression': (('constructor',), 'arguments')},
    assign_types={'variable_declarator': ('name', 'value'), 'assignment_expression': ('left', 'right'),
                  'augmented_assignment_expression': ('left', 'right'), 'for_in_statement': ('left', 'right')},
    ident_types={'identifier', 'shorthand_property_identifier'},
    source_node_types={'member_expression', 'subscript_expression'},
    string_types={'string', 'template_string'},
    interp_types={'template_substitution'},
    literal_types={'number', 'true', 'false', 'null', 'undefined', 'regex'},
    sources=[(C(r'^(req|request|ctx)\.(query|params|body|cookies|headers|url|originalUrl|path|files?|hostname)\b'), 'HTTP request data'),
             (C(r'^(window\.|document\.)?location\.(search|hash|href|pathname)\b'), 'location'),
             (C(r'^document\.(URL|documentURI|referrer|cookie|baseURI)\b'), 'document URL/cookie'),
             (C(r'^window\.name\b'), 'window.name'), (C(r'^(window\.)?prompt\('), 'prompt()'),
             (C(r'^(local|session)Storage\.getItem\('), 'web storage'),
             (C(r'^event\.(data|body|queryStringParameters|pathParameters)\b'), 'event data'),
             (C(r'^document\.(getElementById|querySelector)\(.*\)\.value$'), 'form input'),
             (C(r'^newURLSearchParams\((window\.)?location'), 'location')],
    local_sources=[(C(r'^process\.argv\b'), 'process.argv'), (C(r'^process\.env\b'), 'process.env'),
                   (C(r'^fs\.readFileSync\('), 'file contents')],
    sanitizers=C(r'parseInt|parseFloat|Number|Boolean|encodeURIComponent|encodeURI|escape|.*\.escape(Id|HTML|Html)?|'
                 r'escapeHtml|DOMPurify\.sanitize|validator\.\w+|path\.basename|Math\.\w+|.*\.(length|indexOf)|'
                 r'String\(Number\(.*\)\)'),
    sinks=[
        Sink('code-injection', C(r'(window\.|global\.)?eval|Function|newFunction|vm\.(runInNewContext|runInThisContext|runInContext|compileFunction)|newvm\.Script|setTimeout|setInterval|setImmediate|execScript'),
             args=(0,)),
        Sink('code-injection', C(r'require'), args=(0,), remote_only=True),
        Sink('command-injection', C(r'((child_process|cp|childProcess)\.)?(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)'), args=(0,)),
        Sink('sql-injection', C(r'.*\.(query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|exec|run|all|get|prepare)'), args=(0,),
             only_if=_js_sql_guard),
        Sink('path-traversal', C(r'(fs|fsp|fs\.promises)\.(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream|createWriteStream|unlink|unlinkSync|readdir|readdirSync|rm|rmSync|open|openSync|stat|statSync|access)|res\.(sendFile|download)'),
             args=(0,), remote_only=True),
        Sink('xss', C(r'document\.(write|writeln)|\$\(.*\)\.(html|append|prepend|after|before)|.*\.html'), args=(0,), remote_only=True),
        Sink('xss', C(r'.*\.insertAdjacentHTML'), args=(1,), remote_only=True),
        Sink('xss', C(r'res\.(send|write|end)'), args=(0,), remote_only=True, severity=S.MEDIUM),
        Sink('open-redirect', C(r'res\.redirect|(window\.)?location\.(assign|replace)'), remote_only=True),
        Sink('ssrf', C(r'axios(\.(get|post|put|delete|request|head|patch))?|fetch|https?\.(get|request)|got|needle|superagent\.get'),
             args=(0,), remote_only=True),
    ],
    assign_sinks=[(C(r'\.(innerHTML|outerHTML)$'), Sink('xss', C(r'.*'), remote_only=True)),
                  (C(r'^(window\.|document\.)?location(\.href)?$'), Sink('open-redirect', C(r'.*'), remote_only=True)),
                  (C(r'\.src$'), Sink('xss', C(r'.*'), remote_only=True, severity=S.MEDIUM))],
    handler_params=_js_handler, name_of=_js_name, params_of=_js_params,
    callee_text=lambda t, n: (('new' if n.type == 'new_expression' else '') +
                              squeeze(t.text(n.child_by_field_name('function' if n.type == 'call_expression' else 'constructor')))),
)


# ==========================================================================
# TypeScript / TSX: the JavaScript spec (the grammars share its node types); parameters are
# wrapped in required_parameter / optional_parameter nodes, and type nodes are never identifiers.
# ==========================================================================

def _ts_params(t, fn):
    ps = fn.child_by_field_name('parameters') or fn.child_by_field_name('parameter')
    if ps is None:
        return []
    if ps.type == 'identifier':
        return [(t.text(ps), '')]
    out = []
    for c in ps.named_children:
        if c.type not in ('required_parameter', 'optional_parameter'):
            continue
        pat = c.child_by_field_name('pattern')
        ty = c.child_by_field_name('type')
        ty_text = t.text(ty).lstrip(':').strip() if ty is not None else ''
        if pat is None:
            continue
        if pat.type == 'identifier':
            out.append((t.text(pat), ty_text))
        elif pat.type == 'rest_pattern':
            out += [(t.text(d), ty_text) for d in pat.named_children if d.type == 'identifier']
        elif pat.type in ('object_pattern', 'array_pattern'):
            for d in walk(pat):
                if d.type in ('shorthand_property_identifier_pattern', 'identifier'):
                    out.append((t.text(d), 'destructured'))
    return out


TYPESCRIPT = dataclasses.replace(JAVASCRIPT, lang='typescript', params_of=_ts_params)
TSX = dataclasses.replace(TYPESCRIPT, lang='tsx')


# ==========================================================================
# Java (taint only; the rules stay on javalang / the pattern-based analyzer)
# ==========================================================================

# Spring MVC and JAX-RS annotations that bind request data to a parameter
JAVA_PARAM_ANNOTATIONS = C(r'@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|MatrixVariable|'
                           r'ModelAttribute|RequestPart|QueryParam|PathParam|FormParam|HeaderParam|CookieParam|'
                           r'MatrixParam|BeanParam)\b')
JAVA_MAPPING = C(r'@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b')
# without an annotation, Spring binds simple parameters of a mapped method from the query string
JAVA_IMPLICIT_TYPES = C(r'^(String|String\[\]|List<String>|Map<String,String>|MultiValueMap<String,String>)$')
JAVA_DB_RECEIVER = C(r'^(\w*(stmt|statement|Statement|conn|connection|Connection|jdbc|Jdbc|template|Template|'
                     r'em|entityManager|EntityManager|session|Session|db|Db|dataSource))\.')


def _java_modifiers(t, node) -> str:
    mods = next((c for c in node.children if c.type == 'modifiers'), None)
    return t.text(mods) if mods is not None else ''


def _java_request_param(t, p, mapped: bool) -> bool:
    """A parameter bound from the request: annotated, or a simple type on a @*Mapping method."""
    if JAVA_PARAM_ANNOTATIONS.search(_java_modifiers(t, p)):
        return True
    ptype = p.child_by_field_name('type')
    return mapped and ptype is not None and bool(JAVA_IMPLICIT_TYPES.match(squeeze(t.text(ptype))))


def _java_handler(t, fn, params):
    """Spring / JAX-RS controller parameters that carry request data."""
    plist = fn.child_by_field_name('parameters')
    if plist is None:
        return set()
    mapped = bool(JAVA_MAPPING.search(_java_modifiers(t, fn)))
    names = set()
    for p in plist.named_children:
        if p.type not in ('formal_parameter', 'spread_parameter'):
            continue
        name = p.child_by_field_name('name') or next((d for d in walk(p) if d.type == 'identifier'), None)
        if name is not None and _java_request_param(t, p, mapped):
            names.add(t.text(name))
    return names


def _java_sql_guard(ci: CallInfo) -> bool:
    """Generic method names (execute, query, update) count only on a SQL string or a database receiver."""
    return bool(ci.states) and (ci.states[0].sql or ci.states[0].sqldyn or bool(JAVA_DB_RECEIVER.match(ci.callee)))


JAVA = LangSpec(
    lang='java',
    function_types={'method_declaration', 'constructor_declaration', 'lambda_expression'},
    decision_types={'if_statement', 'for_statement', 'enhanced_for_statement', 'while_statement', 'do_statement',
                    'switch_label', 'catch_clause', 'ternary_expression'},
    binary_types={'binary_expression'}, bool_ops={'&&', '||'},
    call_types={'method_invocation': (('object', 'name'), 'arguments'),
                'object_creation_expression': (('type',), 'arguments')},
    assign_types={'variable_declarator': ('name', 'value'), 'assignment_expression': ('left', 'right'),
                  'enhanced_for_statement': ('name', 'value')},
    ident_types={'identifier'},
    source_node_types={'field_access', 'array_access'},
    string_types={'string_literal', 'text_block'},
    interp_types=set(),
    literal_types={'decimal_integer_literal', 'hex_integer_literal', 'octal_integer_literal', 'binary_integer_literal',
                   'decimal_floating_point_literal', 'true', 'false', 'null_literal', 'character_literal'},
    sources=[(C(r'^\w+\.(getParameter|getParameterValues|getParameterMap|getParameterNames|getQueryString)\('),
              'HTTP request data'),
             (C(r'^(req|request|\w*Request)\.(getHeader|getHeaders|getCookies|getPathInfo|getRequestURI|getRequestURL|'
                r'getInputStream|getReader|getPart|getParts|getServletPath)\('), 'HTTP request data'),
             (C(r'^System\.in$'), 'System.in')],
    local_sources=[(C(r'^System\.(getenv|getProperty)\('), 'environment'),
                   (C(r'^Files\.(readString|readAllLines|readAllBytes|lines)\('), 'file contents')],
    sanitizers=C(r'(Integer|Long|Short|Byte|Double|Float|Boolean)\.(parse\w+|valueOf)|UUID\.fromString|'
                 r'(.*\.)?(escapeHtml4|escapeHtml|escapeEcmaScript|escapeXml\w*|htmlEscape|forHtml\w*|forUriComponent)|'
                 r'URLEncoder\.encode|FilenameUtils\.getName|ESAPI\.encoder\(\)\.\w+|(.*\.)?(length|size|hashCode)'),
    sinks=[
        Sink('sql-injection', C(r'.*\.(executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall|'
                                r'createQuery|createNativeQuery|createSQLQuery|queryForObject|queryForList|queryForMap|'
                                r'queryForRowSet|batchUpdate|nativeQuery)'), args=(0,)),
        Sink('sql-injection', C(r'.*\.(execute|query|update)'), args=(0,), only_if=_java_sql_guard),
        Sink('command-injection', C(r'(.*\.)?Runtime\.getRuntime\(\)\.exec|\w*[Rr]untime\.exec'), args=(0,)),
        Sink('command-injection', C(r'new(java\.lang\.)?ProcessBuilder|.*\.command')),
        Sink('code-injection', C(r'\w*([Ee]ngine|[Ss]cript\w*)\.eval'), args=(0,)),
        Sink('deserialization', C(r'new(java\.io\.)?ObjectInputStream|newXMLDecoder'), args=(0,)),
        Sink('path-traversal', C(r'new(java\.io\.)?(File|FileInputStream|FileOutputStream|FileReader|FileWriter|'
                                 r'RandomAccessFile|PrintWriter)|(java\.nio\.file\.)?(Paths\.get|Path\.of|Files\.\w+)'),
             args=(0,), remote_only=True),
        Sink('xss', C(r'(.*\.)?getWriter\(\)\.(print|println|write|append|format)|out\.(print|println|write)'),
             name='the servlet response writer', remote_only=True, severity=S.MEDIUM),
        Sink('open-redirect', C(r'\w+\.sendRedirect'), args=(0,), remote_only=True),
        Sink('ssrf', C(r'new(java\.net\.)?URL|URI\.create|.*\.(getForObject|getForEntity|postForObject|exchange)'),
             args=(0,), remote_only=True),
        Sink('dynamic-dispatch', C(r'Class\.forName'), args=(0,), remote_only=True),
    ],
    handler_params=_java_handler,
    params_of=lambda t, fn: _params_generic(t, fn),
    callee_text=lambda t, n: ('new' + squeeze(t.text(n.child_by_field_name('type')))
                              if n.type == 'object_creation_expression'
                              else default_callee_text(t, n, JAVA)),
)


SPECS: Dict[str, LangSpec] = {s.lang: s for s in (CPP, CSHARP, GO, RUBY, RUST, JAVASCRIPT, TYPESCRIPT, TSX, JAVA)}
REPLACED = {'cpp': CPP_REPLACED, 'csharp': CSHARP_REPLACED, 'go': GO_REPLACED,
            'ruby': RUBY_REPLACED, 'rust': RUST_REPLACED}
