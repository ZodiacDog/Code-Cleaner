"""
JavaScript Language Analyzer
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import List, Any
from ..core.base import (
    Language, LanguageAnalyzer, Issue, IssueSeverity,
    IssueCategory, AnalysisResult
)
from ..core.textutils import strip_code, LineIndex, has_doc_above, max_brace_depth
from ..core.cfamily import (empty_block_lines, loop_lines, secret_lines, sql_concat_lines)
from .javascript_parser import JavaScriptParser


# Security patterns with CWE mappings (v1.1: anchored regexes on comment/string-stripped code)
SECURITY_PATTERNS = [
    (re.compile(r'(?<![\w$.])eval\s*\('), 'CWE-95', IssueSeverity.CRITICAL, 'Dangerous use of eval()'),
    (re.compile(r'\bnew\s+Function\s*\(|(?<![\w$.])Function\s*\('), 'CWE-95', IssueSeverity.HIGH, 'Dynamic code execution (Function constructor)'),
    (re.compile(r'(?<![\w$])(?:innerHTML|outerHTML)\s*\+?=(?!=)'), 'CWE-79', IssueSeverity.HIGH, 'XSS risk with innerHTML'),
    (re.compile(r'\.insertAdjacentHTML\s*\('), 'CWE-79', IssueSeverity.HIGH, 'XSS risk with insertAdjacentHTML()'),
    (re.compile(r'\bdocument\.write(?:ln)?\s*\('), 'CWE-79', IssueSeverity.HIGH, 'Unsafe document.write()'),
    (re.compile(r'\bdangerouslySetInnerHTML\b'), 'CWE-79', IssueSeverity.HIGH, 'Potential XSS (dangerouslySetInnerHTML)'),
    (re.compile(r'\bchild_process\.exec(?:Sync)?\s*\(|(?<![\w$.])execSync\s*\('), 'CWE-78', IssueSeverity.HIGH, 'Shell command execution'),
]
STRING_TIMER = re.compile(r'\b(setTimeout|setInterval)\s*\(\s*["\'`]')
STORAGE_SENSITIVE = re.compile(r'\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*["\'`][^"\'`]*(?:token|password|secret|jwt|session|key)', re.I)
LOOSE_EQ = re.compile(r'(?<![=!<>])(==|!=)(?!=)')
NULL_CMP = re.compile(r'(?:==|!=)\s*null\b|\bnull\s*(?:==|!=)')
DOM_QUERY = re.compile(r'\bdocument\.(?:getElementById|getElementsBy\w+|querySelector(?:All)?)\s*\(')
SQL_CALL = re.compile(r'\.(?:query|execute|raw)\s*\(')
DO_LOOP = re.compile(r'\bdo\s*(?=\{)')


class JavaScriptAnalyzer(LanguageAnalyzer):
    """Complete 5-tier JavaScript code analyzer"""

    LINE_COMMENT_PREFIXES = ('//', '/*', '*')
    TS_LANG = 'javascript'          # v1.2: optional tree-sitter grammar
    TS_ATTACH = False

    def __init__(self, config=None):
        super().__init__(Language.JAVASCRIPT, JavaScriptParser(), config)

    @staticmethod
    def _braces_balanced(stripped: str) -> bool:
        for o, c in ('{}', '()', '[]'):
            if stripped.count(o) != stripped.count(c):
                return False
        return True

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Syntax errors and basic structure"""
        issues = []
        stripped = tree['stripped']
        balanced = self._braces_balanced(stripped)

        if tree.get('parse_error'):
            # esprima only supports up to ES2017; a failure on otherwise balanced code is
            # reported softly so newer syntax isn't treated as a CRITICAL error.
            issues.append(Issue(
                severity=IssueSeverity.CRITICAL if not balanced else IssueSeverity.LOW,
                category=IssueCategory.SYNTAX,
                message=(f"Syntax error: {tree['parse_error']}" if not balanced else
                         f"esprima could not parse this file (it supports up to ES2017): {tree['parse_error']}"),
                line=tree.get('parse_error_line') or 1))
        elif not balanced:
            issues.append(Issue(
                severity=IssueSeverity.HIGH, category=IssueCategory.SYNTAX,
                message="Unbalanced braces/brackets/parentheses (likely syntax error)",
                line=max(1, len(code.split('\n')))))

        lines = stripped.split('\n')
        orig_lines = code.split('\n')
        for i, line in enumerate(lines, 1):
            s = line.strip()
            # semicolons (style rule)
            if s and not s.endswith((';', '{', '}', ',', '(', '[', ':', '=>', '+', '-', '*', '/', '&&', '||', '?', '=', '.')) \
                    and not re.match(r'(?:if|for|while|else|function|class|switch|try|catch|finally|do|import|export\s+default\s+function|@|\.|\)|\]|\})\b', s) \
                    and not (i < len(lines) and lines[i].strip().startswith(('.', '?', ':', '+', '-', '&&', '||'))):
                issues += self.style('js-semicolon', IssueCategory.SYNTAX, "Missing semicolon", i,
                                     code=orig_lines[i - 1].strip())
            # var usage
            if re.search(r'\bvar\s+[A-Za-z_$]', line):
                issues.append(Issue(
                    severity=IssueSeverity.LOW,
                    category=IssueCategory.SYNTAX,
                    message="Use 'let' or 'const' instead of 'var'",
                    line=i,
                    suggestion="Replace 'var' with 'const' or 'let'"
                ))
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Logical errors and code smells"""
        issues = []
        stripped = tree['stripped']
        commented = strip_code(code, 'js', keep_comments=True)
        idx = LineIndex(stripped)

        for i, line in enumerate(stripped.split('\n'), 1):
            if LOOSE_EQ.search(line) and not NULL_CMP.search(line):
                issues.append(Issue(
                    severity=IssueSeverity.MEDIUM,
                    category=IssueCategory.LOGIC,
                    message="Use strict equality (===/!==) instead of ==/!=",
                    line=i,
                    suggestion="Replace == with === and != with !=="
                ))
            if re.search(r'\bconsole\.log\s*\(', line):
                issues.append(Issue(
                    severity=IssueSeverity.LOW,
                    category=IssueCategory.LOGIC,
                    message="console.log() should be removed for production",
                    line=i
                ))

        for ln in empty_block_lines(stripped, commented, idx=idx):
            issues.append(Issue(
                severity=IssueSeverity.HIGH,
                category=IssueCategory.LOGIC,
                message="Empty catch block swallows errors",
                line=ln,
                suggestion="Handle or log the error"
            ))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Performance issues"""
        issues = []
        stripped = tree['stripped']
        in_loop = loop_lines(stripped, extra_brace_loops=DO_LOOP)
        for i, line in enumerate(stripped.split('\n'), 1):
            if i in in_loop and DOM_QUERY.search(line):
                issues.append(Issue(
                    severity=IssueSeverity.MEDIUM,
                    category=IssueCategory.PERFORMANCE,
                    message="DOM query in loop - cache the element",
                    line=i,
                    suggestion="Store element reference before loop"
                ))
            m = re.search(r'\b(?:fs\.)?(readFileSync|writeFileSync|appendFileSync|execSync)\s*\(', line)
            if m:
                issues.append(Issue(
                    severity=IssueSeverity.MEDIUM,
                    category=IssueCategory.PERFORMANCE,
                    message="Synchronous operation blocks event loop",
                    line=i,
                    suggestion=f"Use the async/promise version of {m.group(1)}"
                ))
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: Security vulnerabilities"""
        issues = []
        stripped = tree['stripped']
        with_strings = strip_code(code, 'js', keep_strings=True)
        src = code.split('\n')
        ws_lines = with_strings.split('\n')

        for i, line in enumerate(stripped.split('\n'), 1):
            for pat, cwe, sev, msg in SECURITY_PATTERNS:
                if pat.search(line):
                    if msg.startswith('Dangerous use of eval') and re.search(r'eval\s*\(\s*(["\'])[^"\'`]*\1\s*\)', ws_lines[i - 1]):
                        sev = IssueSeverity.HIGH   # constant string: not injectable, still unsafe practice
                    issues.append(Issue(severity=sev, category=IssueCategory.SECURITY, message=msg,
                                        line=i, cwe_id=cwe, code=src[i - 1].strip()))
        for i, line in enumerate(ws_lines, 1):
            if STRING_TIMER.search(line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message=f"String passed to {STRING_TIMER.search(line).group(1)}() is evaluated as code",
                                    line=i, cwe_id='CWE-95', suggestion="Pass a function instead of a string"))
            if STORAGE_SENSITIVE.search(line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="Sensitive data in Web Storage (unencrypted, readable by any script)",
                                    line=i, cwe_id='CWE-312'))

        # SQL injection: query call + SQL literal concatenated / interpolated
        for ln in sql_concat_lines(with_strings):
            on_call = bool(SQL_CALL.search(ws_lines[ln - 1]))
            issues.append(Issue(
                severity=IssueSeverity.CRITICAL if on_call else IssueSeverity.HIGH,
                category=IssueCategory.SECURITY,
                message="Potential SQL injection - query built by string concatenation",
                line=ln, cwe_id='CWE-89', suggestion="Use parameterized queries"))

        for ln, kind in secret_lines(with_strings):
            issues.append(Issue(
                severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                message=f"Hardcoded {kind}", line=ln, cwe_id='CWE-798',
                suggestion="Load secrets from environment/config"))
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Architecture and design"""
        issues = []
        functions = self.parser.get_functions(tree)
        lines = code.split('\n')

        for func in functions:
            cx = func.get('complexity', 1)
            if cx > 15:
                issues.append(Issue(
                    severity=IssueSeverity.HIGH if cx > 25 else IssueSeverity.MEDIUM,
                    category=IssueCategory.ARCHITECTURE,
                    message=f"High cyclomatic complexity in '{func['name']}': {cx}",
                    line=func['line'],
                    suggestion="Break into smaller functions"
                ))
            length = func['end_line'] - func['line'] + 1
            if length > 50:
                issues.append(Issue(
                    severity=IssueSeverity.MEDIUM,
                    category=IssueCategory.ARCHITECTURE,
                    message=f"Function '{func['name']}' is too long ({length} lines)",
                    line=func['line'],
                    suggestion="Break into smaller functions"
                ))
            # JSDoc for named, public, multi-line functions
            if (func['name'] != '<anonymous>' and not func['name'].startswith('_')
                    and func['end_line'] > func['line']
                    and not has_doc_above(lines, func['line'], block_doc=True)):
                issues.append(Issue(
                    severity=IssueSeverity.LOW,
                    category=IssueCategory.ARCHITECTURE,
                    message=f"Function '{func['name']}' missing JSDoc",
                    line=func['line']
                ))

        depth, where = max_brace_depth(tree['stripped'])
        if depth > 6:
            issues.append(Issue(
                severity=IssueSeverity.MEDIUM,
                category=IssueCategory.ARCHITECTURE,
                message=f"Deep nesting detected (level {depth})",
                line=LineIndex(tree['stripped']).line(where),
                suggestion="Reduce nesting by extracting functions"
            ))
        return issues
