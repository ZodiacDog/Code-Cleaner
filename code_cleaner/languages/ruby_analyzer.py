"""
Ruby Language Analyzer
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
from ..core.cfamily import secret_issues
from .ruby_parser import RubyParser

SPECIAL_GLOBALS = {'$stdout', '$stderr', '$stdin', '$PROGRAM_NAME', '$LOAD_PATH', '$LOADED_FEATURES',
                   '$DEBUG', '$VERBOSE', '$0', '$1', '$2', '$3', '$4', '$5', '$6', '$7', '$8', '$9',
                   '$~', '$!', '$@', '$&', '$`', "$'", '$+', '$_', '$,', '$/', '$\\', '$;', '$<', '$>',
                   '$.', '$*', '$$', '$?', '$:', '$"', '$-w', '$-v'}
LOOP_START = re.compile(r'^[ \t]*(?:while|until|for)\b|\.(?:each|each_with_index|map|times|upto|downto|loop|each_with_object|select|reject)\b[^\n]*(?:\bdo\b|\{)|^[ \t]*loop\s+do\b')


class RubyAnalyzer(LanguageAnalyzer):
    """Complete 5-tier Ruby code analyzer"""

    LINE_COMMENT_PREFIXES = ('#',)
    TS_LANG = 'ruby'          # v1.2: optional tree-sitter grammar
    TS_ATTACH = True
    METRIC_ALIASES = {'methods': 'functions'}

    def __init__(self, config=None):
        super().__init__(Language.RUBY, RubyParser(), config)

    def _loop_lines(self, tree):
        out = set()
        for kind, name, start, end, _ in tree['blocks']:
            if kind in ('while', 'until', 'for', 'do'):
                line = tree['slines'][start - 1]
                if kind != 'do' or LOOP_START.search(line):
                    out.update(range(start + 1, end))
        return out

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Ruby syntax and style issues"""
        issues = []
        lines = tree['stripped'].split('\n')
        if tree['unclosed']:
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SYNTAX,
                                message=f"{tree['unclosed']} block(s) missing 'end' (likely syntax error)",
                                line=len(lines)))
        for i, line in enumerate(lines, 1):
            if re.match(r'^[ \t]*def\s+[\w.!?=]+\s*\(\s*\)', line):
                issues += self.style('rb-def-parens', IssueCategory.SYNTAX,
                                     "Avoid parentheses in method definition without arguments", i,
                                     suggestion="def method_name")
            if re.search(r';\s*$', line) or re.search(r';\s*\S', line) and not re.match(r'^[ \t]*def\b.*\bend\s*$', line):
                if ';' in line:
                    issues += self.style('rb-semicolon', IssueCategory.SYNTAX, "Avoid semicolons in Ruby", i)
            if re.search(r':\w+\s*=>', line):
                issues += self.style('rb-hash-syntax', IssueCategory.SYNTAX,
                                     "Use new hash syntax: key: value", i, suggestion="{key: value}")
            if re.search(r'"\s*\+\s*\w|\w\s*\+\s*"', tree['ws_lines'][i - 1]):
                issues += self.style('rb-interpolation', IssueCategory.SYNTAX,
                                     "Use string interpolation instead of concatenation", i,
                                     suggestion='"Hello #{name}"')
            if re.search(r'\s(?:and|or)\s', line) and not re.search(r'\b(?:and|or)\s+(?:return|raise|next|break)\b', line):
                issues += self.style('rb-and-or', IssueCategory.SYNTAX,
                                     "Use && and || instead of 'and' and 'or'", i)
        # explicit return on the last line of a method
        slines = lines
        for f in self.parser.get_functions(tree):
            if f['end_line'] - f['line'] >= 2:
                last = slines[f['end_line'] - 2].strip()
                if last.startswith('return ') or last == 'return':
                    issues += self.style('rb-explicit-return', IssueCategory.SYNTAX,
                                         "Unnecessary return at end of method", f['end_line'] - 1,
                                         suggestion="Last expression is returned automatically")
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Ruby logical errors and code smells"""
        issues = []
        lines = tree['stripped'].split('\n')
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if re.fullmatch(r'rescue(?:\s*=>\s*\w+)?', s):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="rescue without exception class is too broad", line=i,
                                    suggestion="rescue SpecificError => e"))
            elif re.match(r'rescue\s+(?:::)?Exception\b', s):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                    message="rescue Exception catches system exits and interrupts", line=i,
                                    suggestion="rescue StandardError (or a specific class)"))
            if re.search(r'\S\s+rescue\s+nil\b', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="'rescue nil' modifier silently swallows errors", line=i))
            if s.startswith('rescue') and i < len(lines):
                nxt = next((l.strip() for l in lines[i:] if l.strip()), 'end')
                if nxt in ('end', 'ensure') or nxt.startswith(('rescue', 'else')):
                    issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.LOGIC,
                                        message="Empty rescue block swallows errors silently", line=i,
                                        suggestion="Log or re-raise the error"))
            if re.match(r'^[ \t]*for\s+\w+(?:\s*,\s*\w+)*\s+in\b', line):
                issues += self.style('rb-for-in', IssueCategory.LOGIC, "Use .each instead of for...in", i,
                                     suggestion="array.each { |item| ... }")
            if '!!' in line:
                issues += self.style('rb-double-negation', IssueCategory.LOGIC,
                                     "Double negation (!!) - use explicit truthiness check", i)
            for gm in re.finditer(r'(?<![\w$])(\$[A-Za-z_]\w*)', line):
                if gm.group(1) not in SPECIAL_GLOBALS:
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                        message="Global variable usage - avoid if possible", line=i,
                                        suggestion="Use instance variables, constants or config objects"))
                    break
        for kind, name, start, end, _ in tree['blocks']:
            if kind == 'unless':
                body = lines[start:end - 1]
                if any(re.match(r'^[ \t]*else\b', l) for l in body):
                    issues += self.style('rb-unless-else', IssueCategory.LOGIC,
                                         "unless with else is confusing - use if", start)
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Ruby performance issues"""
        issues = []
        lines = tree['stripped'].split('\n')
        in_loop = self._loop_lines(tree)
        str_vars = set(re.findall(r'^[ \t]*(@?\w+)\s*=\s*["\']', tree['with_strings'], re.M))
        for i, line in enumerate(lines, 1):
            if re.search(r'\.map\b[^\n]*\.flatten\b(?!\s*\(\s*[2-9])', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="Use flat_map instead of map.flatten", line=i))
            if re.search(r'\.(?:select|filter)\b[^\n]*\.map\b', line):
                issues += self.style('rb-filter-map', IssueCategory.PERFORMANCE,
                                     "Consider using filter_map (Ruby 2.7+)", i)
            if re.search(r'\.gsub\(\s*["\'][^"\']*["\']\s*,', tree['ws_lines'][i - 1]):
                issues += self.style('rb-gsub', IssueCategory.PERFORMANCE,
                                     "Use sub/tr instead of gsub for simple replacement", i)
            if i in in_loop:
                m = re.search(r'(@?\w+)\s*\+=', line)
                if m and m.group(1) in str_vars:
                    issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.PERFORMANCE,
                                        message="String concatenation in loop - use << instead of +=", line=i,
                                        suggestion="str << 'text'"))
                if re.search(r'\b[A-Z]\w*\.(?:find|find_by|where)\b', line):
                    issues += self.style('rb-n-plus-one', IssueCategory.PERFORMANCE,
                                         "Potential N+1 query", i, suggestion="Use includes() for eager loading")
            if re.search(r'\.reverse\.each\b', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="Use reverse_each instead of reverse.each", line=i))
            if re.search(r'\.count\b(?!\s*[({])', line):
                issues += self.style('rb-count-size', IssueCategory.PERFORMANCE,
                                     "Use size or length instead of count", i)
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: Ruby security vulnerabilities"""
        issues = []
        ws_lines = tree['with_strings'].split('\n')
        lines = tree['stripped'].split('\n')
        for i, line in enumerate(lines, 1):
            ws = ws_lines[i - 1]
            m = re.search(r'(?<![\w.:])(?:instance_|class_|module_)?eval\b\s*\(?\s*(.?)', line)
            if m:
                literal = m.group(1) in ('"', "'") and '#{' not in ws[m.start():]
                issues.append(Issue(severity=IssueSeverity.HIGH if literal else IssueSeverity.CRITICAL,
                                    category=IssueCategory.SECURITY, message="eval() is extremely dangerous",
                                    line=i, cwe_id='CWE-95', suggestion="Avoid eval - use safer alternatives"))
            cm = re.search(r'(?<![\w.:])(system|exec|spawn|IO\.popen|Open3\.\w+)\b\s*\(?|`|%x[({\[]', line)
            if cm and not re.search(r'\bdef\s+(?:system|exec|spawn)\b', line):
                call = cm.group(1) or 'backticks'
                interp = '#{' in ws[cm.start():]
                single_args = call != 'backticks' and re.search(r'\(\s*["\'][^"\']*["\']\s*,', ws[cm.start():])
                sev = IssueSeverity.CRITICAL if interp and not single_args else IssueSeverity.MEDIUM
                issues.append(Issue(severity=sev, category=IssueCategory.SECURITY,
                                    message=f"Command execution with {call} - injection risk" if sev == IssueSeverity.CRITICAL
                                    else f"Command execution with {call}",
                                    line=i, cwe_id='CWE-78', suggestion="Pass arguments separately: system('cmd', arg)"))
            if re.search(r'\b(?:where|find_by_sql|order|having|joins|exists\?|select|pluck|execute|exec_query)\s*\(?\s*(?:"[^"]*#\{|\'[^\']*#\{)', ws) \
                    and re.search(r'\b(?:where|find_by_sql|execute|exec_query|order|having|joins)\b', line):
                issues.append(Issue(severity=IssueSeverity.CRITICAL, category=IssueCategory.SECURITY,
                                    message="SQL injection risk in query", line=i, cwe_id='CWE-89',
                                    suggestion="Use parameterized queries: where('name = ?', name)"))
            if re.search(r'\.new\(\s*params\[|\.(?:update|update_attributes|create|assign_attributes)\(\s*params(?:\[[^\]]+\])?\s*\)|\.permit!', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="Mass assignment vulnerability", line=i, cwe_id='CWE-915',
                                    suggestion="Use strong parameters: params.require(:x).permit(...)"))
            if re.search(r'\bYAML\.load\b(?!_file\s*\(.*permitted)|\bPsych\.load\b', line) and 'safe_load' not in line:
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="YAML.load is unsafe - allows code execution", line=i, cwe_id='CWE-502',
                                    suggestion="Use YAML.safe_load"))
            if re.search(r'\bMarshal\.load\b', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="Marshal.load on untrusted data allows code execution", line=i,
                                    cwe_id='CWE-502'))
            if re.search(r'\brender\b[^\n]*\bparams\b', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="Rendering user input - XSS/path traversal risk", line=i,
                                    suggestion="Never render user input directly"))
            if re.search(r'\.(?:send|public_send|constantize)\b\s*\(?\s*params\b|params\[[^\]]+\]\.constantize', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="Dynamic dispatch on user input", line=i, cwe_id='CWE-470'))
            if re.search(r'\.html_safe\b|\braw\s*\(', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="html_safe/raw disables output escaping - XSS risk", line=i,
                                    cwe_id='CWE-79'))
        issues += secret_issues(tree['with_strings'])
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Ruby architecture and design"""
        issues = []
        methods = self.parser.get_functions(tree)
        lines = code.split('\n')
        for m in methods:
            if m['complexity'] > 10:
                issues.append(Issue(severity=IssueSeverity.HIGH if m['complexity'] > 20 else IssueSeverity.MEDIUM,
                                    category=IssueCategory.ARCHITECTURE,
                                    message=f"High cyclomatic complexity in '{m['name']}': {m['complexity']}",
                                    line=m['line'], suggestion="Break into smaller methods"))
            length = m['end_line'] - m['line'] + 1
            if length > 25:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message=f"Method '{m['name']}' is too long ({length} lines)", line=m['line'],
                                    suggestion="Keep methods under 25 lines"))
        for cls in self.parser.get_classes(tree):
            inner = [m for m in methods if cls['line'] < m['line'] < cls['end_line']]
            if len(inner) > 15:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message=f"Class '{cls['name']}' has too many methods ({len(inner)})",
                                    line=cls['line'], suggestion="Split into smaller classes or modules"))
            for m in inner:
                if m['visibility'] != 'public' or m['name'] in ('initialize', 'to_s', 'inspect'):
                    continue
                k = m['line'] - 2
                while k >= 0 and not lines[k].strip():
                    k -= 1
                if k < 0 or not lines[k].strip().startswith('#'):
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.ARCHITECTURE,
                                        message=f"Public method '{m['name']}' missing documentation",
                                        line=m['line'], suggestion="Add a comment describing the method"))
        for i, line in enumerate(tree['stripped'].split('\n'), 1):
            cb = re.match(r'^[ \t]*(before|after|around)_(save|create|update|destroy|validation|commit)\b', line)
            if cb:
                issues += self.style('rb-callbacks', IssueCategory.ARCHITECTURE,
                                     f"Callback {cb.group(0).strip()} - ensure it's simple", i)
        return issues
