"""
C# Language Analyzer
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
from ..core.textutils import strip_code, LineIndex
from ..core.cfamily import (empty_block_lines, loop_lines, sql_concat_lines, secret_issues,
                            braceless_control_issues, function_architecture_issues, literal_only_args)
from .csharp_parser import CSharpParser


# Security patterns with CWE mappings (v1.1: anchored on comment/string-stripped code)
SECURITY_PATTERNS = [
    (re.compile(r'\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\b'),
     'CWE-502', IssueSeverity.HIGH, 'Unsafe deserialization (insecure formatter)'),
    (re.compile(r'\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects)'), 'CWE-502', IssueSeverity.HIGH,
     'Unsafe JSON deserialization (TypeNameHandling)'),
    (re.compile(r'\bnew\s+Random\s*\('), 'CWE-338', IssueSeverity.LOW,
     'System.Random is not cryptographically secure - use RandomNumberGenerator for security'),
    (re.compile(r'\.InnerHtml\s*\+?=(?!=)'), 'CWE-79', IssueSeverity.HIGH, 'XSS risk (InnerHtml assignment)'),
    (re.compile(r'\[\s*ValidateInput\s*\(\s*false\s*\)\s*\]'), 'CWE-20', IssueSeverity.HIGH, 'Input validation disabled'),
    (re.compile(r'\[\s*AllowHtml\s*\]'), 'CWE-79', IssueSeverity.MEDIUM, 'XSS risk with AllowHtml'),
    (re.compile(r'\bHtml\.Raw\s*\('), 'CWE-79', IssueSeverity.MEDIUM, 'Html.Raw bypasses output encoding'),
]
PROCESS_START = re.compile(r'\bProcess\.Start\s*(?=\()')
SQL_SINK = re.compile(r'\bnew\s+SqlCommand\s*\(|\bCommandText\s*=|\.(?:ExecuteSqlRaw|FromSqlRaw|ExecuteQuery|ExecuteSqlCommand|SqlQuery)\s*\(')
CONN_PASSWORD = re.compile(r'"[^"\n]*(?:Server|Data Source|Host)\s*=[^"\n]*(?:Password|Pwd)\s*=\s*[^;"\s]+', re.I)
STRING_DECL = re.compile(r'\bstring\s+([A-Za-z_]\w*)\s*[=;]')


class CSharpAnalyzer(LanguageAnalyzer):
    """Complete 5-tier C# code analyzer"""

    LINE_COMMENT_PREFIXES = ('//', '/*', '*')
    TS_LANG = 'csharp'          # v1.2: optional tree-sitter grammar
    TS_ATTACH = True
    METRIC_ALIASES = {'methods': 'functions'}

    def __init__(self, config=None):
        super().__init__(Language.CSHARP, CSharpParser(), config)

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Syntax errors and basic structure"""
        issues = []
        stripped = tree['stripped']
        if not all(stripped.count(o) == stripped.count(c) for o, c in ('{}', '()', '[]')):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SYNTAX,
                                message="Unbalanced braces/brackets/parentheses (likely syntax error)",
                                line=max(1, len(code.split('\n')))))
        for m in self.parser.get_functions(tree):
            if m['name'][:1].islower():
                issues += self.style('cs-pascal-case', IssueCategory.SYNTAX,
                                     "Method name should be PascalCase", m['line'],
                                     suggestion="Use PascalCase for method names")
        for i, line in enumerate(stripped.split('\n'), 1):
            if re.search(r'^[ \t]*private\s+(?:readonly\s+|static\s+)*[\w<>\[\],]+\s+([A-Z]\w*)\s*[;=]', line):
                issues += self.style('cs-private-underscore', IssueCategory.SYNTAX,
                                     "Private field should start with underscore", i,
                                     suggestion="Use _fieldName convention")
        issues += braceless_control_issues(stripped)
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Logical errors and code smells"""
        issues = []
        stripped = tree['stripped']
        commented = strip_code(code, 'c', keep_comments=True)
        for ln in empty_block_lines(stripped, commented):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                message="Empty catch block swallows exceptions", line=ln,
                                suggestion="Handle or log the exception"))
        for i, line in enumerate(stripped.split('\n'), 1):
            if re.search(r'\bcatch\s*\(\s*(?:System\.)?Exception\b', line) or re.search(r'\bcatch\s*(?=\{|$)', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Catching generic Exception - be more specific", line=i))
            if re.search(r'\bConsole\.Write(?:Line)?\s*\(', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="Console.WriteLine - use logging framework", line=i,
                                    suggestion="Use ILogger or Serilog"))
            m = re.search(r'\basync\s+void\s+\w+\s*\(([^)]*)\)', line)
            if m and not re.search(r'\bobject\s+\w+\s*,\s*\w*EventArgs\b', m.group(1)):   # event handlers are fine
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                    message="Avoid async void - use async Task", line=i,
                                    suggestion="Use async Task or async Task<T>"))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Performance issues"""
        issues = []
        stripped = tree['stripped']
        in_loop = loop_lines(stripped, extra_brace_loops=re.compile(r'\bdo\s*(?=\{)'))
        string_vars = set(STRING_DECL.findall(stripped))
        for i, line in enumerate(stripped.split('\n'), 1):
            if i in in_loop:
                m = re.search(r'\b([A-Za-z_]\w*)\s*\+=', line)
                if m and m.group(1) in string_vars:
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                        message="String concatenation in loop - use StringBuilder", line=i,
                                        suggestion="Use StringBuilder.Append()"))
                if re.search(r'\.(?:Where|Select|FirstOrDefault|Any|Count)\s*\(', line):
                    issues += self.style('cs-linq-in-loop', IssueCategory.PERFORMANCE,
                                         "LINQ in loop - consider hoisting or a for-loop", i)
            if re.search(r'\bobject\s+\w+\s*=\s*-?\d', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="Boxing detected - avoid object for value types", line=i))
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: Security vulnerabilities"""
        issues = []
        stripped = tree['stripped']
        with_strings = tree['with_strings']
        ws_lines = with_strings.split('\n')
        src = code.split('\n')
        idx = LineIndex(stripped)
        for i, line in enumerate(stripped.split('\n'), 1):
            for pat, cwe, sev, msg in SECURITY_PATTERNS:
                if pat.search(line):
                    issues.append(Issue(severity=sev, category=IssueCategory.SECURITY, message=msg,
                                        line=i, cwe_id=cwe, code=src[i - 1].strip()))
            if CONN_PASSWORD.search(ws_lines[i - 1]):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="Hardcoded connection string password", line=i, cwe_id='CWE-798'))
        for m in PROCESS_START.finditer(stripped):
            ln = idx.line(m.start())
            literal = literal_only_args(with_strings[m.end():m.end() + 500])
            issues.append(Issue(severity=IssueSeverity.HIGH if literal else IssueSeverity.CRITICAL,
                                category=IssueCategory.SECURITY,
                                message="Command injection risk (Process.Start with non-literal arguments)" if not literal else "Process execution (Process.Start)",
                                line=ln, cwe_id='CWE-78', code=src[ln - 1].strip()))
        for ln in sql_concat_lines(with_strings):
            sink = bool(SQL_SINK.search(ws_lines[ln - 1]))
            issues.append(Issue(severity=IssueSeverity.CRITICAL if sink else IssueSeverity.HIGH,
                                category=IssueCategory.SECURITY,
                                message="SQL injection risk - use parameters", line=ln, cwe_id='CWE-89',
                                suggestion="Use SqlParameter"))
        issues += secret_issues(with_strings)
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Architecture and design"""
        methods = self.parser.get_functions(tree)
        issues = function_architecture_issues(
            methods, code.split('\n'), kind='Method', doc_prefixes=('///',), block_doc=False,
            doc_word='XML documentation',
            doc_required=lambda f: 'public' in f['modifiers'] or 'protected' in f['modifiers'])
        for cls in self.parser.get_classes(tree):
            if len(cls['methods']) > 20:
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.ARCHITECTURE,
                                    message=f"Class '{cls['name']}' has too many methods ({len(cls['methods'])})",
                                    line=cls['line'], suggestion="Consider splitting responsibilities"))
        return issues
