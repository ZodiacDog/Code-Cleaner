"""
Go Language Analyzer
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
from ..core.textutils import blocks_after, lines_in_blocks
from ..core.cfamily import sql_concat_lines, secret_issues, function_architecture_issues
from .go_parser import GoParser

ERR_RETURNING = (r'Run|Start|Wait|Close|Write|WriteString|WriteFile|Flush|Remove|RemoveAll|Mkdir|MkdirAll|'
                 r'Chdir|Chmod|Setenv|Unmarshal|Encode|Decode|Exec|Execute|ListenAndServe|ListenAndServeTLS|'
                 r'Shutdown|Sync|Rename|Truncate|Commit|Rollback|Ping|Scan')
BARE_CALL = re.compile(rf'^[ \t]*[\w.\[\]]+(?:\([^()]*\))?(?:\.\w+(?:\([^()]*\))?)*\.(?:{ERR_RETURNING})\s*\(.*\)\s*$')
LOOP_RE = re.compile(r'\bfor\b[^{\n]*(?=\{)')
SQL_SINK = re.compile(r'\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Prepare|Raw)\s*\(')


class GoAnalyzer(LanguageAnalyzer):
    """Complete 5-tier Go code analyzer"""

    LINE_COMMENT_PREFIXES = ('//', '/*', '*')
    TS_LANG = 'go'          # v1.2: optional tree-sitter grammar
    TS_ATTACH = True
    METRIC_ALIASES = {'structs': 'classes'}

    def __init__(self, config=None):
        super().__init__(Language.GO, GoParser(), config)

    def _loop_lines(self, tree):
        return lines_in_blocks(blocks_after(tree['stripped'], LOOP_RE, tree['index']))

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Go syntax and style issues"""
        issues = []
        lines = code.split('\n')
        stripped = tree['stripped']
        if stripped.count('{') != stripped.count('}') or stripped.count('(') != stripped.count(')'):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SYNTAX,
                                message="Unbalanced braces/parentheses (likely syntax error)", line=max(1, len(lines))))

        # Unused imports (a compile error in Go)
        import_lines = {imp['line'] for imp in tree['imports']}
        body = '\n'.join(l for i, l in enumerate(stripped.split('\n'), 1) if i not in import_lines)
        body = re.sub(r'^[ \t]*import\s*\(\s*\)', '', body, flags=re.M)
        for imp in tree['imports']:
            if imp['name'] in ('_', '.'):
                continue
            if not re.search(rf'\b{re.escape(imp["name"])}\s*\.', body):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SYNTAX,
                                    message=f"Unused import: {imp['path']}", line=imp['line'],
                                    suggestion="Remove unused import or use _ for side effects"))

        # Exported names without doc comments
        for i, line in enumerate(lines, 1):
            m = re.match(r'^(func|type)\s+(?:\([^)]*\)\s*)?([A-Z]\w*)', line)
            if m:
                prev = lines[i - 2].strip() if i > 1 else ''
                if not prev.startswith('//'):
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                        message=f"Exported {m.group(1)} '{m.group(2)}' should have comment",
                                        line=i, suggestion="Add comment starting with name"))
        for i, line in enumerate(stripped.split('\n'), 1):
            m = re.search(r'\b([a-z]+_[a-z_]+)\s*:?=', line)
            if m:
                issues += self.style('go-snake-case', IssueCategory.SYNTAX,
                                     f"Use camelCase instead of snake_case: {m.group(1)}", i)
        pkg = re.search(r'^package\s+\w+', code, re.M)
        if pkg:
            before = code[:pkg.start()].rstrip().split('\n')
            if not before or not before[-1].strip().startswith(('//', '*/')):
                issues += self.style('go-package-comment', IssueCategory.SYNTAX,
                                     "Package should have a comment", code[:pkg.start()].count('\n') + 1)
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Go logical errors and code smells"""
        issues = []
        lines = tree['stripped'].split('\n')
        for i, line in enumerate(lines, 1):
            s = line.strip()
            # err assigned but not checked in the following lines
            if re.match(r'^(?:[\w.]+\s*,\s*)*err\s*:?=(?!=)', s) or re.match(r'^(?:var\s+)?err\s*(?:error\s*)?=(?!=)', s):
                window = [l for l in lines[i:i + 6] if l.strip()][:3]
                if not re.search(r'\berr\b', ' '.join(window)):
                    issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                        message="Error not checked", line=i,
                                        suggestion="Always check errors: if err != nil { ... }"))
            # call whose error result is silently dropped
            if BARE_CALL.match(line) and not re.match(r'^[ \t]*(?:defer|go|return)\b', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Error return value not checked", line=i,
                                    suggestion="Handle the returned error"))
            # error explicitly discarded:  v, _ := f()   /  _ = f()
            if re.match(r'^[ \t]*(?:[\w.]+\s*,\s*)+_\s*:?=\s*[\w.]+\s*\(', line) or re.match(r'^[ \t]*_\s*=\s*[\w.]+\s*\(', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Error explicitly ignored with _", line=i,
                                    suggestion="Handle errors explicitly"))
            if re.search(r'\btime\.Sleep\s*\(', line):
                issues += self.style('go-sleep', IssueCategory.LOGIC,
                                     "time.Sleep found - consider proper synchronization", i)
            if re.search(r'(?<![\w.])panic\s*\(', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="panic() should be avoided in library code", line=i,
                                    suggestion="Return errors instead"))
        in_loop = self._loop_lines(tree)
        for i, line in enumerate(lines, 1):
            if i in in_loop and re.match(r'^[ \t]*defer\b', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                    message="defer in loop - defers execute after function exits", line=i,
                                    suggestion="Move the body into a function or close explicitly"))
        stripped = tree['stripped']
        if re.search(r'\bgo\s+func\b', stripped) and not re.search(r'WaitGroup|\bchan\b|<-|errgroup|context\.', stripped):
            for i, line in enumerate(lines, 1):
                if re.search(r'\bgo\s+func\b', line):
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                        message="Goroutine without synchronization", line=i,
                                        suggestion="Use WaitGroup or channels to coordinate"))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Go performance issues"""
        issues = []
        lines = tree['stripped'].split('\n')
        in_loop = self._loop_lines(tree)
        string_vars = set(re.findall(r'\bvar\s+(\w+)\s+string\b', tree['stripped'])) | \
            set(re.findall(r'\b(\w+)\s*:=\s*""', tree['with_strings']))
        for i, line in enumerate(lines, 1):
            if i in in_loop:
                m = re.search(r'\b(\w+)\s*\+=', line)
                if m and m.group(1) in string_vars:
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                        message="String concatenation in loop - use strings.Builder", line=i,
                                        suggestion="Use strings.Builder for efficiency"))
                if re.search(r'\b(\w+)\s*=\s*append\(\s*\1\b', line):
                    issues += self.style('go-prealloc', IssueCategory.PERFORMANCE,
                                         "append in loop - consider preallocating with make()", i)
                if 'json.Marshal' in line:
                    issues += self.style('go-json-in-loop', IssueCategory.PERFORMANCE,
                                         "JSON marshaling in loop can be expensive", i)
            if re.search(r'\bstring\(\s*string\(', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="Redundant type conversion", line=i))
            if re.search(r'\bfor\s+_\s*,\s*\w+\s*:=\s*range\b', line):
                issues += self.style('go-range-index', IssueCategory.PERFORMANCE,
                                     "Range value copy - consider indexing for large elements", i)
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: Go security vulnerabilities"""
        issues = []
        ws = tree['with_strings']
        ws_lines = ws.split('\n')
        lines = tree['stripped'].split('\n')
        for i, line in enumerate(lines, 1):
            m = re.search(r'\bexec\.Command(?:Context)?\s*\(', line)
            if m:
                args = ws_lines[i - 1][m.end():]
                shell = re.match(r'\s*(?:ctx\s*,\s*)?"(?:sh|bash|cmd|cmd\.exe|powershell)"\s*,\s*"(?:-c|/c)"\s*,\s*(?!")', args)
                literal = re.match(r'\s*(?:ctx\s*,\s*)?(?:"[^"]*"\s*,?\s*)+\)', args)
                sev = IssueSeverity.CRITICAL if shell else (IssueSeverity.MEDIUM if literal else IssueSeverity.HIGH)
                issues.append(Issue(severity=sev, category=IssueCategory.SECURITY,
                                    message="Command injection risk" if sev != IssueSeverity.MEDIUM else "Command execution detected",
                                    line=i, cwe_id='CWE-78', suggestion="Validate and sanitize command inputs"))
            if re.search(r'InsecureSkipVerify\s*:\s*true', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="TLS certificate verification disabled", line=i, cwe_id='CWE-295'))
            if re.search(r'\b(?:os\.)?(?:ReadFile|WriteFile|Open|OpenFile|Create)\s*\(', line) and \
                    re.search(r'\+|fmt\.Sprintf', line) and 'filepath.Clean' not in line:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="Potential path traversal - file path built from input", line=i,
                                    cwe_id='CWE-22', suggestion="Use filepath.Clean/Join and validate the base dir"))
        sql_lines = set(sql_concat_lines(ws))
        for i, line in enumerate(ws_lines, 1):
            if re.search(r'fmt\.Sprintf\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b', line, re.I):
                sql_lines.add(i)
        for i in sorted(sql_lines):
            sink = bool(SQL_SINK.search(ws_lines[i - 1]))
            issues.append(Issue(severity=IssueSeverity.CRITICAL if sink else IssueSeverity.HIGH,
                                category=IssueCategory.SECURITY,
                                message="SQL injection risk - query built with concatenation/Sprintf",
                                line=i, cwe_id='CWE-89', suggestion="Use parameterized queries with $1, ?"))
        for imp in tree['imports']:
            if imp['path'] == 'math/rand':
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SECURITY,
                                    message="math/rand is not cryptographically secure", line=imp['line'],
                                    cwe_id='CWE-338', suggestion="Use crypto/rand for security-sensitive values"))
            if imp['path'] == 'unsafe':
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="unsafe package used - breaks type safety", line=imp['line']))
        for i, line in enumerate(ws_lines, 1):
            if re.search(r'"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.)', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SECURITY,
                                    message="HTTP without TLS - unencrypted connection", line=i,
                                    cwe_id='CWE-319', suggestion="Use https:// for production"))
        issues += secret_issues(ws)
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Go architecture and design"""
        functions = self.parser.get_functions(tree)
        issues = function_architecture_issues(functions, code.split('\n'), kind='Function')
        for s in self.parser.get_classes(tree):
            if s['fields'] > 15:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message=f"Struct '{s['name']}' has many fields ({s['fields']})",
                                    line=s['line'], suggestion="Consider splitting into smaller structs"))
        for b in blocks_after(tree['stripped'], re.compile(r'^[ \t]*type\s+\w+\s+interface\s*(?=\{)', re.M), tree['index']):
            methods = [l for l in b['body'].split('\n') if '(' in l]
            if len(methods) > 5:
                issues += self.style('go-small-interface', IssueCategory.ARCHITECTURE,
                                     "Interface has many methods - consider splitting", b['start_line'])
        for f in functions:
            params = f['header'][f['header'].find('(', len('func') + (len(f['receiver']) + 2 if f['receiver'] else 0)):]
            if 'context.Context' in params:
                first = re.sub(r'^\(\s*', '', params)
                if not re.match(r'(?:\w+\s+)?context\.Context\b', first):
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.ARCHITECTURE,
                                        message="context.Context should be first parameter", line=f['line'],
                                        suggestion="Convention: func(ctx context.Context, ...)"))
            elif re.search(r'\bfor\s*\{', f['body']) and 'ctx' not in f['body']:
                issues += self.style('go-context', IssueCategory.ARCHITECTURE,
                                     f"Long-running function '{f['name']}' without context", f['line'])
            if re.search(r'\)\s*\(\s*\w+\s+[\w.*\[\]]+', f['header']) and re.search(r'^[ \t]*return\s*$', f['body'], re.M) \
                    and f['end_line'] - f['line'] > 10:
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.ARCHITECTURE,
                                    message="Naked return with named return values in a long function",
                                    line=f['line'], suggestion="Explicit returns are clearer"))
        return issues
