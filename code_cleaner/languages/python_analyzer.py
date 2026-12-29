"""
Python Language Analyzer
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import ast
import re
from typing import List, Any, Dict, Set
from ..core.base import (
    Language, LanguageAnalyzer, Issue, IssueSeverity,
    IssueCategory, AnalysisResult
)
from ..core.textutils import strip_code, SECRET_NAME, is_placeholder
from .python_parser import PythonParser, node_complexity


# Security patterns with CWE mappings (v1.1: matched on AST call names, not substrings)
SECURITY_CALLS = {
    'eval': {'cwe': 'CWE-95', 'severity': IssueSeverity.CRITICAL, 'msg': 'Dangerous use of eval()'},
    'exec': {'cwe': 'CWE-95', 'severity': IssueSeverity.CRITICAL, 'msg': 'Dangerous use of exec()'},
    '__import__': {'cwe': 'CWE-95', 'severity': IssueSeverity.HIGH, 'msg': 'Dynamic import detected'},
    'pickle.loads': {'cwe': 'CWE-502', 'severity': IssueSeverity.HIGH, 'msg': 'Unsafe deserialization (pickle)'},
    'pickle.load': {'cwe': 'CWE-502', 'severity': IssueSeverity.HIGH, 'msg': 'Unsafe deserialization (pickle)'},
    'cPickle.loads': {'cwe': 'CWE-502', 'severity': IssueSeverity.HIGH, 'msg': 'Unsafe deserialization (pickle)'},
    'marshal.loads': {'cwe': 'CWE-502', 'severity': IssueSeverity.HIGH, 'msg': 'Unsafe deserialization (marshal)'},
    'shelve.open': {'cwe': 'CWE-502', 'severity': IssueSeverity.MEDIUM, 'msg': 'shelve uses pickle - unsafe for untrusted data'},
    'os.system': {'cwe': 'CWE-78', 'severity': IssueSeverity.HIGH, 'msg': 'OS command execution (os.system)'},
    'os.popen': {'cwe': 'CWE-78', 'severity': IssueSeverity.HIGH, 'msg': 'OS command execution (os.popen)'},
}
SUBPROCESS_FUNCS = {'call', 'run', 'Popen', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'}
SQL_EXEC_METHODS = {'execute', 'executemany', 'executescript', 'raw', 'extra'}
SQL_WORDS = re.compile(r'\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|WHERE|FROM)\b', re.I)
SECRET_RE = re.compile(rf'(?:^|_){SECRET_NAME}$', re.I)


def _dotted(node: ast.AST) -> str:
    """'os.system' for Attribute(Name('os'), 'system')."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    return ''


def _is_dynamic_string(node: ast.AST) -> bool:
    """String built at runtime: concatenation, %-format, f-string with values, .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'format':
        return True
    return False


def _const_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _sqlish(node: ast.AST) -> bool:
    """Does a (possibly dynamic) string expression contain SQL keywords?"""
    for sub in ast.walk(node):
        if _const_str(sub) and SQL_WORDS.search(sub.value):
            return True
    return False


def _own_nodes(func: ast.AST):
    """Walk a function body without descending into nested functions/classes."""
    stack = list(ast.iter_child_nodes(func))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(node))


class PythonAnalyzer(LanguageAnalyzer):
    """Complete 5-tier Python code analyzer"""

    LINE_COMMENT_PREFIXES = ('#',)

    def __init__(self, config=None):
        super().__init__(Language.PYTHON, PythonParser(), config)

    @staticmethod
    def _failed(tree: Any) -> bool:
        return isinstance(tree, dict) and 'error' in tree

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Syntax errors and basic structure"""
        issues = []

        # Check for parse errors
        if self._failed(tree):
            issues.append(Issue(
                severity=IssueSeverity.CRITICAL if tree.get('kind') == 'SyntaxError' else IssueSeverity.HIGH,
                category=IssueCategory.SYNTAX,
                message=f"Syntax error: {tree['error']}",
                line=tree.get('line') or 1,
                column=tree.get('offset') or 0
            ))
            return issues

        lines = code.split('\n')
        # Check line length (style rule)
        for i, line in enumerate(lines, 1):
            if len(line) > 120:
                issues += self.style('py-line-length', IssueCategory.SYNTAX,
                                     "Line exceeds 120 characters", i, code=line[:50] + "...")

        # Check for tabs vs spaces in indentation (leading whitespace only)
        indents = [re.match(r'[ \t]*', l).group(0) for l in lines if l.strip()]
        has_tabs = any('\t' in ind for ind in indents)
        has_spaces = any(' ' in ind for ind in indents)
        if has_tabs and has_spaces:
            first = next(i for i, l in enumerate(lines, 1) if l.strip() and '\t' in re.match(r'[ \t]*', l).group(0))
            issues.append(Issue(
                severity=IssueSeverity.MEDIUM,
                category=IssueCategory.SYNTAX,
                message="Mixed tabs and spaces in indentation",
                line=first
            ))
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Logical errors and code smells"""
        issues = []
        if self._failed(tree):
            return issues

        for node in ast.walk(tree):
            # Bare except
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                issues.append(Issue(
                    severity=IssueSeverity.MEDIUM,
                    category=IssueCategory.LOGIC,
                    message="Bare 'except' clause catches all exceptions",
                    line=node.lineno,
                    suggestion="Specify exception types or use 'except Exception:'"
                ))
            # Unreachable code after return/raise/break/continue in ANY statement list
            for fld in ('body', 'orelse', 'finalbody', 'handlers'):
                stmts = getattr(node, fld, None)
                if not isinstance(stmts, list):
                    continue
                for i, stmt in enumerate(stmts[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                        kind = type(stmt).__name__.lower()
                        issues.append(Issue(
                            severity=IssueSeverity.HIGH,
                            category=IssueCategory.LOGIC,
                            message=f"Unreachable code after {kind} statement",
                            line=stmts[i + 1].lineno
                        ))
                        break

        # Unused local variables (reported at the first assignment)
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            assigned: Dict[str, int] = {}
            declared: Set[str] = set()
            for node in _own_nodes(func):
                if isinstance(node, (ast.Global, ast.Nonlocal)):
                    declared.update(node.names)
                targets = []
                if isinstance(node, ast.Assign):
                    targets = node.targets
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    targets = [node.target]
                for t in targets:
                    if isinstance(t, ast.Name) and t.id not in assigned:
                        assigned[t.id] = t.lineno
            if not assigned:
                continue
            used = {n.id for n in ast.walk(func) if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Load, ast.Del))}
            # locals() / vars() use every name
            if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('locals', 'vars')
                   for n in ast.walk(func)):
                continue
            for var, lineno in sorted(assigned.items(), key=lambda kv: kv[1]):
                if var in used or var in declared or var.startswith('_'):
                    continue
                issues.append(Issue(
                    severity=IssueSeverity.LOW,
                    category=IssueCategory.LOGIC,
                    message=f"Variable '{var}' assigned but never used",
                    line=lineno
                ))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Performance issues"""
        issues = []
        if self._failed(tree):
            return issues

        # Names known to hold strings (assigned a str literal / f-string anywhere)
        str_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and (_const_str(node.value) or isinstance(node.value, ast.JoinedStr)):
                str_names.update(t.id for t in node.targets if isinstance(t, ast.Name))

        reported = set()
        for loop in ast.walk(tree):
            if not isinstance(loop, (ast.For, ast.While, ast.AsyncFor)):
                continue
            for child in ast.walk(loop):
                if (isinstance(child, ast.AugAssign) and isinstance(child.op, ast.Add)
                        and isinstance(child.target, ast.Name) and id(child) not in reported):
                    if (_const_str(child.value) or isinstance(child.value, ast.JoinedStr)
                            or child.target.id in str_names):
                        reported.add(id(child))
                        issues.append(Issue(
                            severity=IssueSeverity.MEDIUM,
                            category=IssueCategory.PERFORMANCE,
                            message="String concatenation in loop - use list and join()",
                            line=child.lineno,
                            suggestion="Use list.append() then ''.join(list)"
                        ))
            # list-comprehension opportunity (style rule)
            if (isinstance(loop, ast.For) and len(loop.body) == 1 and isinstance(loop.body[0], ast.Expr)
                    and isinstance(loop.body[0].value, ast.Call)
                    and isinstance(loop.body[0].value.func, ast.Attribute)
                    and loop.body[0].value.func.attr == 'append'):
                issues += self.style('py-list-comprehension', IssueCategory.PERFORMANCE,
                                     "Consider using list comprehension", loop.lineno,
                                     suggestion="[item for item in iterable]")

        # global statements in functions
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in _own_nodes(node):
                    if isinstance(child, ast.Global):
                        issues.append(Issue(
                            severity=IssueSeverity.LOW,
                            category=IssueCategory.PERFORMANCE,
                            message="'global' statement - function mutates module state",
                            line=child.lineno,
                            suggestion="Pass values in/out or use a class"
                        ))
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: Security vulnerabilities"""
        issues = []

        if self._failed(tree):
            # Fallback when the file cannot be parsed: anchored regex on comment/string-stripped
            # text; never CRITICAL because it is text-only.
            stripped = strip_code(code, 'python')
            orig_lines = code.split('\n')
            for i, line in enumerate(stripped.split('\n'), 1):
                for name in ('eval', 'exec', 'os.system', 'pickle.loads'):
                    if re.search(rf'(?<![\w.]){re.escape(name)}\s*\(', line):
                        info = SECURITY_CALLS[name]
                        issues.append(Issue(
                            severity=IssueSeverity.HIGH if info['severity'] == IssueSeverity.CRITICAL else info['severity'],
                            category=IssueCategory.SECURITY, message=info['msg'], line=i,
                            cwe_id=info['cwe'], code=orig_lines[i - 1].strip()))
            return issues

        src_lines = code.split('\n')

        def src(n):
            return src_lines[n.lineno - 1].strip() if 0 < n.lineno <= len(src_lines) else ''

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _dotted(node.func)
                if name in SECURITY_CALLS:
                    info = SECURITY_CALLS[name]
                    sev = info['severity']
                    # eval/exec of a constant literal is still risky but not injectable
                    if name in ('eval', 'exec', 'os.system', 'os.popen') and node.args and _const_str(node.args[0]):
                        sev = IssueSeverity.HIGH if sev == IssueSeverity.CRITICAL else IssueSeverity.MEDIUM
                    elif name in ('os.system', 'os.popen') and node.args:
                        sev = IssueSeverity.CRITICAL
                    issues.append(Issue(severity=sev, category=IssueCategory.SECURITY, message=info['msg'],
                                        line=node.lineno, cwe_id=info['cwe'], code=src(node)))
                # subprocess.*(..., shell=True)
                if name.startswith('subprocess.') and name.split('.')[-1] in SUBPROCESS_FUNCS:
                    shell = any(k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is True
                                for k in node.keywords)
                    if shell or name.split('.')[-1] in ('getoutput', 'getstatusoutput'):
                        dynamic = bool(node.args) and not _const_str(node.args[0])
                        issues.append(Issue(
                            severity=IssueSeverity.CRITICAL if dynamic else IssueSeverity.HIGH,
                            category=IssueCategory.SECURITY,
                            message="Command injection risk - subprocess with shell=True",
                            line=node.lineno, cwe_id='CWE-78', code=src(node),
                            suggestion="Pass an argument list and shell=False"))
                # yaml.load without SafeLoader
                if name in ('yaml.load', 'yaml.load_all'):
                    loader = [k for k in node.keywords if k.arg == 'Loader']
                    unsafe = not loader and len(node.args) < 2
                    if loader:
                        unsafe = 'Safe' not in _dotted(loader[0].value) and 'Base' not in _dotted(loader[0].value)
                    if unsafe:
                        issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                            message="Unsafe YAML loading", line=node.lineno, cwe_id='CWE-502',
                                            code=src(node), suggestion="Use yaml.safe_load()"))
                # SQL injection: cursor.execute(<dynamic string with SQL>)
                if (isinstance(node.func, ast.Attribute) and node.func.attr in SQL_EXEC_METHODS and node.args):
                    arg = node.args[0]
                    if _is_dynamic_string(arg) and (_sqlish(arg) or node.func.attr != 'raw'):
                        issues.append(Issue(
                            severity=IssueSeverity.CRITICAL if _sqlish(arg) else IssueSeverity.HIGH,
                            category=IssueCategory.SECURITY,
                            message="Potential SQL injection - query built from dynamic string",
                            line=node.lineno, cwe_id='CWE-89', code=src(node),
                            suggestion="Use parameterized queries: execute(sql, params)"))
            elif isinstance(node, ast.Assert):
                issues += self.style('py-assert', IssueCategory.SECURITY,
                                     "Assert in production code (removed with -O)", node.lineno, cwe_id='CWE-703')

        # Hardcoded secrets: NAME = "literal" where NAME looks like a credential
        for node in ast.walk(tree):
            pairs = []
            if isinstance(node, ast.Assign):
                pairs = [(t, node.value) for t in node.targets]
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                pairs = [(node.target, node.value)]
            elif isinstance(node, ast.keyword) and node.arg:
                pairs = [(ast.Name(id=node.arg), node.value)]
            elif isinstance(node, ast.Dict):
                pairs = [(ast.Name(id=k.value), v) for k, v in zip(node.keys, node.values) if k is not None and _const_str(k)]
            for target, value in pairs:
                tname = target.id if isinstance(target, ast.Name) else (target.attr if isinstance(target, ast.Attribute) else '')
                if tname and SECRET_RE.search(tname) and _const_str(value) and not is_placeholder(value.value) and len(value.value) >= 4:
                    kind = 'API key' if re.search(r'key', tname, re.I) else ('token' if 'token' in tname.lower() else ('secret' if 'secret' in tname.lower() else 'password'))
                    issues.append(Issue(
                        severity=IssueSeverity.HIGH,
                        category=IssueCategory.SECURITY,
                        message=f"Hardcoded {kind}",
                        line=getattr(value, 'lineno', 1),
                        cwe_id='CWE-798',
                        code=src_lines[value.lineno - 1].strip() if getattr(value, 'lineno', 0) else '',
                        suggestion="Load secrets from environment or a secrets manager"))
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Architecture and design"""
        issues = []
        if self._failed(tree):
            return issues

        functions = self.parser.get_functions(tree)
        classes = self.parser.get_classes(tree)

        for func in functions:
            node = func['node']
            # Per-function cyclomatic complexity
            cx = node_complexity(node, skip_nested=True)
            if cx > 15:
                issues.append(Issue(
                    severity=IssueSeverity.HIGH if cx > 25 else IssueSeverity.MEDIUM,
                    category=IssueCategory.ARCHITECTURE,
                    message=f"High cyclomatic complexity in '{func['name']}': {cx}",
                    line=func['line'],
                    suggestion="Consider breaking into smaller functions"
                ))
            # Function length from the AST (works for the last function and for methods)
            length = func['end_line'] - func['line'] + 1
            if length > 50:
                issues.append(Issue(
                    severity=IssueSeverity.MEDIUM,
                    category=IssueCategory.ARCHITECTURE,
                    message=f"Function '{func['name']}' is too long ({length} lines)",
                    line=func['line'],
                    suggestion="Consider breaking into smaller functions"
                ))
            # Missing docstring (public functions only)
            if not func['name'].startswith('_') and not ast.get_docstring(node):
                issues.append(Issue(
                    severity=IssueSeverity.LOW,
                    category=IssueCategory.ARCHITECTURE,
                    message=f"Function '{func['name']}' missing docstring",
                    line=func['line']
                ))

        for cls in classes:
            if len(cls['methods']) > 20:
                issues.append(Issue(
                    severity=IssueSeverity.HIGH,
                    category=IssueCategory.ARCHITECTURE,
                    message=f"Class '{cls['name']}' has too many methods ({len(cls['methods'])})",
                    line=cls['line'],
                    suggestion="Consider splitting responsibilities"
                ))
        return issues

    def compute_metrics(self, code: str, tree: Any) -> dict:
        metrics = super().compute_metrics(code, tree)
        funcs = self.parser.get_functions(tree) if not self._failed(tree) else []
        metrics['avg_function_length'] = (
            round(sum(f['end_line'] - f['line'] + 1 for f in funcs) / len(funcs), 1) if funcs else 0)
        return metrics
