"""
Code Cleaner - pattern-based taint fallback (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Used for JavaScript, TypeScript, Java, C#, C++, Go, Ruby and Rust when tree-sitter is NOT installed.
Line-oriented and approximate: tracks `name = <expr>` assignments inside each function
(comments removed), marks names whose right-hand side mentions an untrusted source or an
already tainted name, and reports sink calls whose argument text mentions a tainted name
or a source. Install the [treesitter] extra for the AST-based engine.
"""

import re
from typing import Dict, List, Optional, Pattern, Sequence, Tuple

from .base import Issue
from .textutils import strip_code
from .ts_engine import taint_issue, merge_taint

C = re.compile
Taint = Tuple[str, int, bool]

# language -> (strip style, [(source regex, label, local)], [(sink regex ending at '(', kind, remote_only)],
#              sanitizer regex, handler-param regex on function header)
CONFIG = {
    'javascript': ('js',
        [(C(r'\b(?:req|request|ctx)\.(?:query|params|body|cookies|headers|url|originalUrl|path|files?)\b'), 'HTTP request data', False),
         (C(r'\b(?:window\.|document\.)?location\.(?:search|hash|href|pathname)\b'), 'location', False),
         (C(r'\bdocument\.(?:URL|documentURI|referrer|cookie)\b'), 'document URL/cookie', False),
         (C(r'\b(?:window\.)?prompt\s*\('), 'prompt()', False),
         (C(r'\b(?:local|session)Storage\.getItem\s*\('), 'web storage', False),
         (C(r'\bevent\.(?:data|body|queryStringParameters)\b'), 'event data', False),
         (C(r'\bprocess\.argv\b'), 'process.argv', True), (C(r'\bprocess\.env\b'), 'process.env', True),
         (C(r'\bfs\.readFileSync\s*\('), 'file contents', True)],
        [(C(r'(?<![\w.$])(?:window\.)?eval\s*\('), 'code-injection', False),
         (C(r'\bnew\s+Function\s*\(|(?<![\w.$])Function\s*\('), 'code-injection', False),
         (C(r'(?<![\w.$])(?:setTimeout|setInterval)\s*\(\s*(?![\w$]+\s*=>|function|\()'), 'code-injection', False),
         (C(r'\bvm\.(?:runInNewContext|runInThisContext|runInContext)\s*\('), 'code-injection', False),
         (C(r'(?<![\w$])(?:(?:child_process|cp)\.)?(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\('), 'command-injection', False),
         (C(r'\b(?:db|conn|connection|pool|client|knex|sequelize|mysql|pg)\.(?:query|execute|raw)\s*\('), 'sql-injection', False),
         (C(r'\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|unlinkSync|readdir)\s*\(|\bres\.(?:sendFile|download)\s*\('), 'path-traversal', True),
         (C(r'\bdocument\.(?:write|writeln)\s*\(|\.insertAdjacentHTML\s*\('), 'xss', True),
         (C(r'\.(?:innerHTML|outerHTML)\s*\+?=(?!=)'), 'xss', True),
         (C(r'\bres\.redirect\s*\('), 'open-redirect', True),
         (C(r'(?<![\w.$])(?:fetch|axios(?:\.(?:get|post))?|https?\.(?:get|request))\s*\('), 'ssrf', True)],
        C(r'\b(?:parseInt|parseFloat|Number|encodeURIComponent|escape\w*|DOMPurify\.sanitize|path\.basename)\s*\('),
        C(r'\(\s*(req|request|ctx)\b')),
    'go': ('go',
        [(C(r'\bos\.Stdin\b'), 'os.Stdin', False), (C(r'\bos\.Args\b'), 'os.Args', True),
         (C(r'\bos\.(?:Getenv|LookupEnv)\s*\('), 'environment', True),
         (C(r'\b\w+\.(?:FormValue|PostFormValue|URL\.Query\(\)|Query|Param|PostForm)\b'), 'HTTP request data', False)],
        [(C(r'\bexec\.Command(?:Context)?\s*\('), 'command-injection', False),
         (C(r'\.(?:Query|QueryRow|Exec|QueryContext|ExecContext)\s*\('), 'sql-injection', False),
         (C(r'\bos\.(?:Open|OpenFile|Create|ReadFile|WriteFile|Remove|RemoveAll)\s*\('), 'path-traversal', True),
         (C(r'\bhttp\.(?:Get|Post)\s*\('), 'ssrf', True)],
        C(r'\bstrconv\.(?:Atoi|Parse\w+)\s*\(|\bfilepath\.Base\s*\('), C(r'(\w+)\s+\*http\.Request')),
    'ruby': ('ruby',
        [(C(r'\b(?:params|cookies)\b'), 'request params', False), (C(r'(?<![\w.])gets\b|\bSTDIN\b|\$stdin\b'), 'stdin', False),
         (C(r'\bARGV\b|\bENV\['), 'ARGV/ENV', True)],
        [(C(r'(?<![\w.:])(?:instance_|class_|module_)?eval\b'), 'code-injection', False),
         (C(r'(?<![\w.:])(?:system|exec|spawn)\b|\bIO\.popen\b|\bOpen3\.\w+|`'), 'command-injection', False),
         (C(r'\.(?:where|find_by_sql|execute|exec_query|order)\s*\(?\s*["\']'), 'sql-injection', False),
         (C(r'\b(?:YAML|Psych)\.load\b|\bMarshal\.load\b'), 'deserialization', False),
         (C(r'\bFile\.(?:open|read|write|delete)\b|\bsend_file\b'), 'path-traversal', True),
         (C(r'\bredirect_to\b'), 'open-redirect', True)],
        C(r'\.to_i\b|\.to_f\b|Shellwords\.escape|\.shellescape|\bInteger\('), None),
    'rust': ('rust',
        [(C(r'\bstdin\(\)'), 'stdin', False), (C(r'\benv::args'), 'env::args()', True), (C(r'\benv::var'), 'environment', True)],
        [(C(r'\bCommand::new\s*\(|\.args?\s*\('), 'command-injection', False),
         (C(r'\.(?:execute|query|query_row|prepare)\s*\('), 'sql-injection', False),
         (C(r'\b(?:fs::\w+|File::(?:open|create))\s*\('), 'path-traversal', True)],
        C(r'\.parse(?:::<[^>]*>)?\s*\('), None),
    'csharp': ('c',
        [(C(r'\bRequest\.(?:Query|Form|Cookies|Headers|QueryString|Params)\b'), 'HTTP request data', False),
         (C(r'\bConsole\.ReadLine\s*\('), 'Console.ReadLine()', False),
         (C(r'\bEnvironment\.GetEnvironmentVariable\s*\('), 'environment', True)],
        [(C(r'\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\('), 'command-injection', False),
         (C(r'\bnew\s+\w*SqlCommand\s*\(|\bCommandText\s*=|\.(?:ExecuteSqlRaw|FromSqlRaw)\s*\('), 'sql-injection', False),
         (C(r'\bFile\.\w+\s*\('), 'path-traversal', True), (C(r'\bResponse\.Redirect\s*\('), 'open-redirect', True)],
        C(r'\b(?:int|long|Int32|Guid)\.(?:Parse|TryParse)\s*\(|\bHtmlEncode\s*\('), None),
    'cpp': ('c',
        [(C(r'\b(?:std::)?cin\b'), 'std::cin', False), (C(r'\bgetenv\s*\('), 'getenv()', True), (C(r'\bargv\b'), 'argv', True)],
        [(C(r'(?<![\w.:>])(?:std::)?(?:system|popen|_popen|execl|execlp|execv|execvp)\s*\('), 'command-injection', False),
         (C(r'(?<![\w.:>])(?:std::)?(?:printf)\s*\('), 'format-string', False),
         (C(r'\b(?:sqlite3_exec|mysql_query|PQexec)\s*\('), 'sql-injection', False),
         (C(r'(?<![\w.:>])(?:fopen|remove|unlink)\s*\('), 'path-traversal', True)],
        C(r'\b(?:atoi|atol|strtol|stoi)\s*\('), None),
    'java': ('c',
        [(C(r'\b\w+\.(?:getParameter(?:Values|Map|Names)?|getQueryString)\s*\('), 'HTTP request data', False),
         (C(r'\b(?:req|request|\w*Request)\.(?:getHeaders?|getCookies|getPathInfo|getRequestUR[IL]|getInputStream|getReader|getParts?)\s*\('),
          'HTTP request data', False),
         (C(r'\bSystem\.in\b'), 'System.in', False),
         (C(r'\bSystem\.(?:getenv|getProperty)\s*\('), 'environment', True)],
        [(C(r'\.(?:executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|prepareCall|createQuery|'
            r'createNativeQuery|queryForObject|queryForList|queryForMap|batchUpdate)\s*\('), 'sql-injection', False),
         (C(r'\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|\bnew\s+ProcessBuilder\s*\('), 'command-injection', False),
         (C(r'\bnew\s+(?:ObjectInputStream|XMLDecoder)\s*\('), 'deserialization', False),
         (C(r'\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|'
            r'\b(?:Paths\.get|Path\.of|Files\.\w+)\s*\('), 'path-traversal', True),
         (C(r'\.getWriter\s*\(\s*\)\s*\.(?:print|println|write)\s*\(|(?<![\w.])out\.(?:print|println|write)\s*\('), 'xss', True),
         (C(r'\.sendRedirect\s*\('), 'open-redirect', True),
         (C(r'\bnew\s+URL\s*\('), 'ssrf', True)],
        C(r'\b(?:Integer|Long|Double|Boolean)\.(?:parse\w+|valueOf)\s*\(|\bUUID\.fromString\s*\(|\b(?:HtmlUtils\.htmlEscape|'
          r'StringEscapeUtils\.escapeHtml4|Encode\.forHtml\w*|URLEncoder\.encode|FilenameUtils\.getName)\s*\('),
        C(r'@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|FormParam|HeaderParam)\b'
          r'(?:\s*\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)')),
}
CONFIG['typescript'] = CONFIG['javascript']
OUT_ARG = {
    'cpp': C(r'\b(?:fgets|gets|scanf|fscanf|getline|recv|read)\s*\((?P<args>[^;]*)'),
    'rust': C(r'\.(?:read_line|read_to_string)\s*\(\s*&\s*mut\s+(?P<args>\w+)'),
    'go': C(r'\bfmt\.(?:Scan|Scanln|Scanf)\s*\((?P<args>[^)]*)'),
}
ASSIGN = C(r'^\s*(?:(?:const|let|var|my|auto|string|String|char\s*\*?|std::string|int|final|val)\s+)?'
           r'(?P<lhs>[\w$@]+(?:\s*,\s*[\w$@]+)*|\{[^}]*\}|\[[^\]]*\]|[\w$@]+(?:\.[\w$]+)+)\s*'
           r'(?::=|\+=|=|<<)(?![=~])\s*(?P<rhs>.+)$')
# TypeScript: `const x: Type = ...` -> `const x = ...` before the assignment regex (same line count)
TS_DECL_TYPE = C(r'^(\s*(?:export\s+)?(?:const|let|var)\s+[\w$]+)\s*:\s*[^=;]+?(?==(?![=>]))', re.M)
# Java: `final List<String> q = ...` -> `q = ...` before the assignment regex (same line count)
JAVA_DECL_TYPE = C(r'^(\s*)(?:final\s+)?[A-Za-z_][\w.]*(?:<[^=;()]*>)?(?:\[\])*\s+([A-Za-z_]\w*)\s*(?==(?!=))', re.M)
LET_MUT = C(r'^\s*let\s+(?:mut\s+)?(?P<lhs>\w+)\s*(?::[^=]+)?=\s*(?P<rhs>.+)$')


def _args_text(line: str, pos: int) -> str:
    """Text inside the parentheses that start at or after pos (rest of line if unbalanced)."""
    k = line.find('(', pos)
    if k == -1:
        return line[pos:]
    depth = 0
    for j in range(k, len(line)):
        if line[j] == '(':
            depth += 1
        elif line[j] == ')':
            depth -= 1
            if depth == 0:
                return line[k + 1:j]
    return line[k + 1:]


QUOTED = C(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def _first_arg(argtext: str) -> str:
    """Text of the first top-level argument in an argument list."""
    depth = 0
    quote = None
    for k, ch in enumerate(argtext):
        if quote:
            if ch == quote and argtext[k - 1:k] != '\\':
                quote = None
        elif ch in '"\'':
            quote = ch
        elif ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif ch == ',' and depth == 0:
            return argtext[:k]
    return argtext


def _sink_args(line: str, sm, kind: str, lang: str) -> str:
    """The text a sink match consumes: its own call's arguments (`x.getWriter().println(` -> println's)."""
    if kind == 'xss' and '=' in sm.group(0):
        return line[sm.end():]                  # `el.innerHTML = ...`
    at = sm.end() - 1 if sm.group(0).endswith('(') else sm.start()
    argtext = _args_text(line, at) if '(' in line[at:] else line[sm.end():]
    if lang == 'java' and kind == 'sql-injection':
        argtext = _first_arg(argtext)           # the query; later arguments are bind values
    return argtext


def _mentions(text: str, env: Dict[str, Taint], plain_strings: bool = False) -> Optional[Taint]:
    """Taint of the first tracked name used in `text`. With plain_strings (languages without string
    interpolation, i.e. Java), words inside quoted string literals do not count."""
    if plain_strings:
        text = QUOTED.sub('""', text)
    for name, t in env.items():
        if re.search(r'(?<![\w$])' + re.escape(name) + r'(?![\w$])', text):
            return t
    return None


def _strip_sanitized(text: str, sanitizer) -> str:
    """Remove sanitizer calls together with their arguments: 'parseInt(req.query.n, 10) + x' -> ' + x'."""
    for _ in range(20):
        m = sanitizer.search(text)
        if not m:
            break
        end = m.end()
        if text[end - 1:end] == '(':
            depth = 1
            while end < len(text) and depth:
                depth += {'(': 1, ')': -1}.get(text[end], 0)
                end += 1
        text = text[:m.start()] + ' ' + text[end:]
    return text


def _tainted_text(text: str, sources, env: Dict[str, Taint], plain_strings: bool = False) -> bool:
    return any(p.search(text) for p, _, _ in sources) or _mentions(text, env, plain_strings) is not None


def fallback_taint(lang: str, code: str, func_lines: Sequence[int], issues: List[Issue]) -> List[Issue]:
    cfg = CONFIG.get(lang)
    if cfg is None:
        return issues
    style, sources, sinks, sanitizer, handler = cfg
    try:
        text = strip_code(code, style, keep_strings=True)
    except Exception:
        return issues
    plain = lang == 'java'          # no string interpolation: names inside "..." are just text
    if plain:
        text = JAVA_DECL_TYPE.sub(r'\1\2 ', text)
    elif lang == 'typescript':
        text = TS_DECL_TYPE.sub(r'\1 ', text)
    starts = set(func_lines or ())
    env: Dict[str, Taint] = {}
    src_lines = code.split('\n')
    seen = set()
    for no, line in enumerate(text.split('\n'), 1):
        if len(line) > 2000:
            continue
        if no in starts:
            # a top-level function starts a new scope; nested functions/closures inherit it
            if not line[:1].isspace():
                env = {}
            if handler is not None:
                for m in handler.finditer(line):
                    env[m.group(1)] = (f"request/handler parameter '{m.group(1)}'", no, False)
        # out-argument sources
        oa = OUT_ARG.get(lang)
        if oa is not None:
            m = oa.search(line)
            if m:
                for name in re.findall(r'[A-Za-z_]\w*', m.group('args')):
                    if name not in ('stdin', 'std', 'cin', 'sizeof', 'mut', 'fd'):
                        env[name] = (m.group(0).split('(')[0].strip() + '()', no, False)
        # assignments
        m = LET_MUT.match(line) if lang == 'rust' else None
        m = m or ASSIGN.match(line)
        if m and not re.match(r'^\s*(?:if|while|for|return|else)\b', line):
            rhs = m.group('rhs')
            lhs_names = re.findall(r'[\w$@]+(?:\.[\w$]+)*', m.group('lhs'))
            t = None
            if not (sanitizer is not None and sanitizer.search(rhs)
                    and not _tainted_text(_strip_sanitized(rhs, sanitizer), sources, env, plain)):
                for pat, label, local in sources:
                    if pat.search(rhs):
                        t = (label, no, local)
                        break
                t = t or _mentions(rhs, env, plain)
            for name in lhs_names:
                if t is not None:
                    env[name] = t
                elif '+=' not in line[:line.find(rhs)]:
                    env.pop(name, None)
        # sinks
        for pat, kind, remote_only, sm in [(p, k, r, m) for p, k, r in sinks for m in p.finditer(line)]:
            argtext = _sink_args(line, sm, kind, lang)
            t = None
            for spat, label, local in sources:
                if spat.search(argtext):
                    t = (label, no, local)
                    break
            t = t or _mentions(argtext, env, plain)
            if t is None or (remote_only and t[2]) or (kind, no) in seen:
                continue
            seen.add((kind, no))
            sink_name = sm.group(0).strip().rstrip('(').strip() or kind
            iss = taint_issue(kind, sink_name + ('()' if '=' not in sink_name else ''), no, t,
                              src_lines[no - 1].strip() if no <= len(src_lines) else '')
            iss.trace.append({'line': no, 'note': 'pattern-based tracking (tree-sitter not installed)'})
            merge_taint(issues, iss)
    return issues
