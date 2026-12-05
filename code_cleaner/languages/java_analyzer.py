"""
Java Language Analyzer
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import List, Any
from ..core.base import (
    Language, LanguageAnalyzer, Issue, IssueSeverity,
    IssueCategory, AnalysisResult
)
from ..core.textutils import strip_code, LineIndex
from ..core.cfamily import (empty_block_lines, loop_lines, sql_concat_lines, secret_issues,
                            braceless_control_issues, function_architecture_issues, literal_only_args)
from .java_parser import JavaParser


# Security patterns with CWE mappings (v1.1: anchored regexes on comment/string-stripped code)
SECURITY_PATTERNS = [
    (re.compile(r'\bnew\s+ObjectInputStream\s*\(|\.readObject\s*\(\s*\)'), 'CWE-502', IssueSeverity.HIGH, 'Unsafe deserialization'),
    (re.compile(r'\bnew\s+Random\s*\('), 'CWE-338', IssueSeverity.LOW, 'java.util.Random is not cryptographically secure - use SecureRandom for security'),
    (re.compile(r'\.printStackTrace\s*\(\s*\)'), 'CWE-209', IssueSeverity.LOW, 'Information exposure via printStackTrace()'),
    (re.compile(r'\bnew\s+File(?:InputStream|OutputStream|Reader|Writer)?\s*\([^;]*\+'), 'CWE-22', IssueSeverity.MEDIUM, 'File path built by concatenation - path traversal risk'),
]
WEAK_HASH = re.compile(r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"', re.I)
EXEC_CALL = re.compile(r'Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*(?=\()')
PB_CALL = re.compile(r'\bnew\s+ProcessBuilder\s*(?=\()')
SQL_SINK = re.compile(r'\.(?:execute|executeQuery|executeUpdate|addBatch|prepareStatement|createQuery|createNativeQuery|nativeQuery)\s*\(')
STRING_DECL = re.compile(r'\bString\s+([A-Za-z_]\w*)\s*[=;]')


class JavaAnalyzer(LanguageAnalyzer):
    """Complete 5-tier Java code analyzer"""

    LINE_COMMENT_PREFIXES = ('//', '/*', '*')
    METRIC_ALIASES = {'methods': 'functions'}
    TS_LANG = 'java'          # optional tree-sitter grammar, used for taint tracking only
    TS_ATTACH = False

    def __init__(self, config=None):
        super().__init__(Language.JAVA, JavaParser(), config)

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Syntax errors and basic structure"""
        issues = []
        stripped = tree['stripped']
        balanced = all(stripped.count(o) == stripped.count(c) for o, c in ('{}', '()', '[]'))
        if tree.get('parse_error'):
            issues.append(Issue(
                severity=IssueSeverity.CRITICAL if not balanced else IssueSeverity.LOW,
                category=IssueCategory.SYNTAX,
                message=(f"Syntax error: {tree['parse_error']}" if not balanced else
                         f"javalang could not parse this file (snippet or syntax newer than Java 8): {tree['parse_error']}"),
                line=tree.get('parse_error_line') or 1))
        elif not balanced:
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SYNTAX,
                                message="Unbalanced braces/brackets/parentheses (likely syntax error)",
                                line=max(1, len(code.split('\n')))))

        issues += braceless_control_issues(stripped)

        # Import organization (style rule)
        imports_seen = non_import_seen = False
        for i, line in enumerate(stripped.split('\n'), 1):
            s = line.strip()
            if s.startswith('import '):
                imports_seen = True
                if non_import_seen:
                    issues += self.style('java-import-order', IssueCategory.SYNTAX,
                                         "Imports should be at the top of file", i)
                    break
            elif imports_seen and s and not s.startswith('package '):
                non_import_seen = True
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Logical errors and code smells"""
        issues = []
        stripped = tree['stripped']
        commented = strip_code(code, 'c', keep_comments=True)
        with_strings = strip_code(code, 'c', keep_strings=True)

        for ln in empty_block_lines(stripped, commented):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                message="Empty catch block swallows exceptions", line=ln,
                                suggestion="Handle or log the exception"))
        for i, line in enumerate(stripped.split('\n'), 1):
            if re.search(r'\bcatch\s*\(\s*(?:final\s+)?(?:Exception|Throwable)\s+\w+', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Catching generic Exception - be more specific", line=i,
                                    suggestion="Catch specific exception types"))
            if re.search(r'\bSystem\.(?:out|err)\.print', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="System.out/err printing - use a logging framework", line=i,
                                    suggestion="Use SLF4J or Log4j"))
            if re.search(r'\b\w+\s*[!=]=\s*null\b', line):
                issues += self.style('java-yoda', IssueCategory.LOGIC,
                                     "Consider 'null == variable' (Yoda condition)", i)
        for i, line in enumerate(with_strings.split('\n'), 1):
            if re.search(r'"\s*[!=]=(?!=)|[!=]=\s*"', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="String compared with ==/!= - use .equals()", line=i))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Performance issues"""
        issues = []
        stripped = tree['stripped']
        in_loop = loop_lines(stripped, extra_brace_loops=re.compile(r'\bdo\s*(?=\{)'))
        string_vars = set(STRING_DECL.findall(stripped))
        ws_lines = strip_code(code, 'c', keep_strings=True).split('\n')
        for i, line in enumerate(stripped.split('\n'), 1):
            if i in in_loop:
                m = re.search(r'\b([A-Za-z_]\w*)\s*\+=', line)
                if m and m.group(1) in string_vars:
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                        message="String concatenation in loop - use StringBuilder", line=i,
                                        suggestion="Use StringBuilder.append()"))
                if 'Pattern.compile' in line or re.search(r'\.(?:matches|replaceAll|split)\s*\(\s*"', ws_lines[i - 1]):
                    if 'Pattern.compile' in line:
                        issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                            message="Pattern compilation in loop", line=i,
                                            suggestion="Compile pattern once outside loop"))
            if re.search(r'\bnew\s+ArrayList\s*<[^>]*>\s*\(\s*\)', line):
                issues += self.style('java-arraylist-capacity', IssueCategory.PERFORMANCE,
                                     "ArrayList without initial capacity", i,
                                     suggestion="Specify initial capacity if size is known")
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: Security vulnerabilities"""
        issues = []
        stripped = tree['stripped']
        with_strings = strip_code(code, 'c', keep_strings=True)
        ws_lines = with_strings.split('\n')
        src = code.split('\n')
        idx = LineIndex(stripped)

        for i, line in enumerate(stripped.split('\n'), 1):
            for pat, cwe, sev, msg in SECURITY_PATTERNS:
                if pat.search(line):
                    issues.append(Issue(severity=sev, category=IssueCategory.SECURITY, message=msg,
                                        line=i, cwe_id=cwe, code=src[i - 1].strip()))
            if WEAK_HASH.search(ws_lines[i - 1]):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="Weak hash algorithm (MD5/SHA-1)", line=i, cwe_id='CWE-327'))
        for pat, name in ((EXEC_CALL, 'Runtime.exec'), (PB_CALL, 'ProcessBuilder')):
            for m in pat.finditer(stripped):
                ln = idx.line(m.start())
                literal = literal_only_args(with_strings[m.end():m.end() + 500])
                issues.append(Issue(
                    severity=(IssueSeverity.HIGH if literal else IssueSeverity.CRITICAL) if name == 'Runtime.exec'
                    else (IssueSeverity.MEDIUM if literal else IssueSeverity.HIGH),
                    category=IssueCategory.SECURITY,
                    message=f"Command injection risk ({name} with non-literal arguments)" if not literal else f"Command execution via {name}",
                    line=ln, cwe_id='CWE-78', code=src[ln - 1].strip(),
                    suggestion="Avoid shell commands; validate and whitelist arguments"))
        for ln in sql_concat_lines(with_strings):
            sink = bool(SQL_SINK.search(ws_lines[ln - 1]))
            issues.append(Issue(
                severity=IssueSeverity.CRITICAL if sink else IssueSeverity.HIGH,
                category=IssueCategory.SECURITY,
                message="SQL injection risk - use PreparedStatement with parameters",
                line=ln, cwe_id='CWE-89'))
        issues += secret_issues(with_strings)
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Architecture and design"""
        methods = self.parser.get_functions(tree)
        issues = function_architecture_issues(
            methods, code.split('\n'), kind='Method', block_doc=True, doc_word='Javadoc',
            doc_required=lambda f: 'public' in f.get('modifiers', []))
        for cls in self.parser.get_classes(tree):
            if len(cls['methods']) > 20:
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.ARCHITECTURE,
                                    message=f"Class '{cls['name']}' has too many methods ({len(cls['methods'])})",
                                    line=cls['line'], suggestion="Consider splitting responsibilities"))
        # keep historical message wording "Public method 'x' missing Javadoc"
        for i in issues:
            if i.message.startswith("Method '") and i.message.endswith("missing Javadoc"):
                i.message = "Public " + i.message[0].lower() + i.message[1:]
        return issues
