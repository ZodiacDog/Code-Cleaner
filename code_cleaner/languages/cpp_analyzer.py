"""
C++ Language Analyzer
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import os
import re
from typing import List, Any
from ..core.base import (
    Language, LanguageAnalyzer, Issue, IssueSeverity,
    IssueCategory, AnalysisResult
)
from ..core.textutils import strip_code, LineIndex
from ..core.cfamily import (empty_block_lines, loop_lines, secret_issues, braceless_control_issues,
                            function_architecture_issues, literal_only_args)
from .cpp_parser import CppParser


# Security patterns with CWE mappings (v1.1: anchored function-call regexes; `gets(` no longer matches `fgets(`)
SECURITY_PATTERNS = [
    (re.compile(r'(?<![\w.:>])gets\s*\('), 'CWE-242', IssueSeverity.CRITICAL, 'gets() cannot be used safely - use fgets()'),
    (re.compile(r'(?<![\w.:>])(?:std::)?strcpy\s*\('), 'CWE-120', IssueSeverity.HIGH, 'Buffer overflow risk: strcpy() - use strncpy/strlcpy or std::string'),
    (re.compile(r'(?<![\w.:>])(?:std::)?strcat\s*\('), 'CWE-120', IssueSeverity.HIGH, 'Buffer overflow risk: strcat() - use strncat/strlcat or std::string'),
    (re.compile(r'(?<![\w.:>])(?:std::)?v?sprintf\s*\('), 'CWE-120', IssueSeverity.MEDIUM, 'Unbounded sprintf - use snprintf'),
    (re.compile(r'(?<![\w.:>])scanf\s*\(\s*"[^"]*%s'), 'CWE-120', IssueSeverity.MEDIUM, 'scanf("%s") without width - buffer overflow risk'),
]
CMD_CALL = re.compile(r'(?<![\w.:>])(?:std::)?(system|popen|_popen|execl|execlp|execv|execvp|ShellExecute\w*)\s*(?=\()')
FORMAT_STRING = re.compile(r'(?<![\w.:>])(?:printf|fprintf\s*\(\s*\w+\s*,|syslog\s*\(\s*\w+\s*,)\s*\(?\s*([A-Za-z_]\w*)\s*\)')
HEADER_EXT = ('.h', '.hpp', '.hh', '.hxx', '.h++')


class CppAnalyzer(LanguageAnalyzer):
    """Complete 5-tier C++ code analyzer"""

    LINE_COMMENT_PREFIXES = ('//', '/*', '*')
    TS_LANG = 'cpp'          # v1.2: optional tree-sitter grammar
    TS_ATTACH = True

    def __init__(self, config=None):
        super().__init__(Language.CPP, CppParser(), config)

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Syntax errors and basic structure"""
        issues = []
        stripped = tree['stripped']
        if not all(stripped.count(o) == stripped.count(c) for o, c in ('{}', '()', '[]')):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SYNTAX,
                                message="Unbalanced braces/brackets/parentheses (likely syntax error)",
                                line=max(1, len(code.split('\n')))))
        # Header guards: real rule for header files; opinion (style) rule otherwise
        has_guard = re.search(r'^[ \t]*#\s*(?:ifndef\s+\w+|pragma\s+once)', tree['with_pp'], re.M)
        if not has_guard:
            ext = os.path.splitext(self._file_path)[1].lower()
            if ext in HEADER_EXT:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SYNTAX,
                                    message="Header file missing include guard or #pragma once", line=1,
                                    suggestion="Add #pragma once at top of header file"))
            elif ext == '':
                issues += self.style('cpp-header-guard', IssueCategory.SYNTAX,
                                     "Missing header guard or #pragma once (if this is a header)", 1)
        issues += braceless_control_issues(stripped)
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Logical errors and code smells"""
        issues = []
        stripped = tree['stripped']
        commented = strip_code(code, 'c', keep_comments=True)
        for ln in empty_block_lines(stripped, commented):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                message="Empty catch block swallows exceptions", line=ln))
        for i, line in enumerate(stripped.split('\n'), 1):
            if re.search(r'\bcatch\s*\(\s*\.\.\.\s*\)', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Catching all exceptions - be more specific", line=i))
            # assignment used as a condition: if (x = y)
            m = re.search(r'\b(?:if|while)\s*\(\s*[A-Za-z_][\w.\->\[\]]*\s*=(?!=)\s*[^=)][^)]*\)', line)
            if m and not re.search(r'\b(?:if|while)\s*\(\s*(?:auto|const|int|bool|char|long|unsigned|std::|\w+\s*[*&]\s*\w+\s*=)', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Assignment inside condition - did you mean ==?", line=i))
            if '->' in line and not re.search(r'\)\s*->', line):
                issues += self.style('cpp-null-deref-heuristic', IssueCategory.LOGIC,
                                     "Pointer dereference - ensure the pointer cannot be null", i)
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Performance issues"""
        issues = []
        stripped = tree['stripped']
        for f in self.parser.get_functions(tree):
            for p in f['params_list']:
                if re.match(r'^(?:std::)?(?:string|vector\s*<.*>|map\s*<.*>|unordered_map\s*<.*>|set\s*<.*>|list\s*<.*>)\s+\w+$', p):
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                        message=f"Pass by value of '{p}' - consider const reference",
                                        line=f['line'], suggestion="Use const T& for large objects"))
        for i, line in enumerate(stripped.split('\n'), 1):
            if re.search(r'\bfor\s*\([^;]*;[^;]*;[^)]*\b\w+\+\+\s*\)', line):
                issues += self.style('cpp-prefix-increment', IssueCategory.PERFORMANCE,
                                     "Postfix increment in loop - prefer ++i", i)
            if re.search(r'\bfor\s*\([^;]*;[^;]*\.(?:size|length)\s*\(\s*\)', line):
                issues += self.style('cpp-size-in-loop', IssueCategory.PERFORMANCE,
                                     "Function call in loop condition - consider caching", i)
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
                if pat.search(line if 'scanf' not in pat.pattern else ws_lines[i - 1]):
                    issues.append(Issue(severity=sev, category=IssueCategory.SECURITY, message=msg,
                                        line=i, cwe_id=cwe, code=src[i - 1].strip()))
            m = FORMAT_STRING.search(line)
            if m:
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="Format string vulnerability - non-literal format string",
                                    line=i, cwe_id='CWE-134', suggestion='Use printf("%s", value)'))
            if re.search(r'(?<![\w.:>])(?:malloc|calloc|realloc|free)\s*\(|\bnew\s+\w+\s*\[|\bdelete\s', line):
                issues += self.style('cpp-raw-memory', IssueCategory.SECURITY,
                                     "Manual memory management - consider RAII/smart pointers", i, cwe_id='CWE-401')
            if re.search(r'\b\w+\s*\[\s*[A-Za-z_]\w*\s*\]', line) and not re.search(r'^[ \t]*(?:\w+\s+)+\w+\s*\[', line):
                issues += self.style('cpp-array-bounds', IssueCategory.SECURITY,
                                     "Array access with variable index - ensure bounds are checked", i)
        for m in CMD_CALL.finditer(stripped):
            ln = idx.line(m.start())
            literal = literal_only_args(with_strings[m.end():m.end() + 500])
            issues.append(Issue(severity=IssueSeverity.HIGH if literal else IssueSeverity.CRITICAL,
                                category=IssueCategory.SECURITY,
                                message=f"Command injection risk ({m.group(1)} with non-literal arguments)" if not literal else f"Shell command execution ({m.group(1)})",
                                line=ln, cwe_id='CWE-78', code=src[ln - 1].strip()))
        issues += secret_issues(with_strings)
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Architecture and design"""
        functions = self.parser.get_functions(tree)
        issues = function_architecture_issues(functions, code.split('\n'), kind='Function')
        classes = self.parser.get_classes(tree)
        for cls in classes:
            body = cls['body']
            name = cls['name']
            if re.search(r'\bvirtual\b', body) and not re.search(r'\bvirtual\s+~', body) \
                    and not re.search(rf'~{name}\s*\([^)]*\)\s*(?:override|final)', body):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message=f"Class '{name}' has virtual methods but no virtual destructor",
                                    line=cls['line']))
            has_dtor = re.search(rf'~{name}\s*\(', body)
            has_copy = (re.search(r'\boperator\s*=\s*\(', body) or
                        re.search(rf'\b{name}\s*\(\s*(?:const\s+)?{name}\s*&', body))
            if has_dtor and not has_copy and not re.search(r'=\s*(?:delete|default)', body):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message=f"Class '{name}' has a destructor but no copy constructor/assignment",
                                    line=cls['line'], suggestion="Implement or delete them (rule of three/five)"))
        # const-correctness (style): member functions that never assign or call non-const ops
        for f in functions:
            is_member = '::' in f['name'] or any(c['line'] < f['line'] <= c['end_line'] for c in classes)
            base = f['name'].split('::')[-1]
            if not is_member or base.startswith('~') or 'static' in f['mods'] or 'const' in f['post']:
                continue
            if any(base == c['name'] for c in classes) or '::' in f['name'] and f['name'].split('::')[-2] == base:
                continue
            if not re.search(r'(?<![=!<>])=(?!=)|\+\+|--|\b(?:push_back|insert|erase|clear|emplace\w*|reset)\s*\(', f['body']):
                issues += self.style('cpp-const-method', IssueCategory.ARCHITECTURE,
                                     f"Method '{f['name']}' could be const", f['line'])
        return issues
