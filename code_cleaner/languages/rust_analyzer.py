"""
Rust Language Analyzer
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from collections import defaultdict
from typing import List, Any
from ..core.base import (
    Language, LanguageAnalyzer, Issue, IssueSeverity,
    IssueCategory, AnalysisResult
)
from ..core.textutils import blocks_after, lines_in_blocks, has_doc_above
from ..core.cfamily import secret_issues, function_architecture_issues
from .rust_parser import RustParser

LOOP_RE = re.compile(r'\b(?:for|while|loop)\b[^{;\n]*(?=\{)')
IDENT = re.compile(r'\b[A-Za-z_]\w*\b')
SQL_SINK = re.compile(r'\.(?:query|query_as|query_scalar|execute|prepare|query_row|batch_execute|sql_query)\s*\(|sqlx::query|diesel::sql_query', re.I)


class RustAnalyzer(LanguageAnalyzer):
    """Complete 5-tier Rust code analyzer"""

    LINE_COMMENT_PREFIXES = ('//', '/*', '*')
    TS_LANG = 'rust'          # v1.2: optional tree-sitter grammar
    TS_ATTACH = True
    METRIC_ALIASES = {'structs': 'classes'}

    def __init__(self, config=None):
        super().__init__(Language.RUST, RustParser(), config)

    def _loop_lines(self, tree):
        return lines_in_blocks(blocks_after(tree['stripped'], LOOP_RE, tree['index']))

    def analyze_syntax(self, code: str, tree: Any) -> List[Issue]:
        """Tier 1: Rust syntax and style issues"""
        issues = []
        stripped = tree['stripped']
        lines = stripped.split('\n')
        orig = code.split('\n')
        if stripped.count('{') != stripped.count('}'):
            issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SYNTAX,
                                message="Unbalanced braces (likely syntax error)", line=max(1, len(lines))))
        # identifier occurrence index (linear)
        occ = defaultdict(list)
        for m in IDENT.finditer(stripped):
            occ[m.group(0)].append(m.start())
        idx = tree['index']
        for m in re.finditer(r'\blet\s+(mut\s+)?([a-z_]\w*)\b', stripped):
            name = m.group(2)
            if name.startswith('_'):
                continue
            line = idx.line(m.start())
            uses = [o for o in occ[name] if o != m.start(2)]
            # v2.0: Rust 2021 inline format args (format!("{x}"), println!("{val:?}")) are uses
            if not uses and name in tree.get('inline_format_args', ()):
                continue
            if not uses:
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SYNTAX,
                                    message=f"Unused variable '{name}' - prefix with _ if intentional",
                                    line=line))
            elif m.group(1):
                mutated = False
                for o in uses:
                    after = stripped[o + len(name):o + len(name) + 4]
                    before = stripped[max(0, o - 6):o]
                    if re.match(r'\s*(?:[-+*/%|&^]|<<|>>)?=(?!=)|\s*\.|\s*\[', after) or \
                            re.search(r'&\s*mut\s*$', before) or re.search(r'!\(\s*$', before):
                        mutated = True
                        break
                if not mutated:
                    issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                        message=f"Variable '{name}' doesn't need to be mutable", line=line,
                                        suggestion="Remove mut"))
        for i, line in enumerate(lines, 1):
            sm = re.match(r'^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([a-z_]\w*)', line)
            if sm:
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                    message="Struct name should be PascalCase", line=i))
            cm = re.match(r'^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:', line)
            if cm and not re.fullmatch(r'[A-Z][A-Z0-9_]*', cm.group(1)):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                    message="Constant should be SCREAMING_SNAKE_CASE", line=i))
            if re.match(r'^[ \t]*pub\s+(?:fn|struct|enum|trait|const|static|type|mod|async\s+fn|unsafe\s+fn)\b', line) \
                    and not re.match(r'^[ \t]*pub\s+mod\s+\w+\s*;', line) \
                    and not has_doc_above(orig, i, ('///', '//!', '#[doc'), block_doc=True):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                                    message="Public item missing documentation", line=i,
                                    suggestion="Add /// doc comment"))
        return issues

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: Rust logical errors and code smells"""
        issues = []
        lines = tree['stripped'].split('\n')
        tests = tree['test_lines']
        file_op = re.compile(r'\b(?:File::(?:open|create)|fs::(?:read|read_to_string|write|remove_file|create_dir(?:_all)?|copy|rename))\s*\(')
        for i, line in enumerate(lines, 1):
            if i in tests:
                continue
            if '.unwrap()' in line and not file_op.search(line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Avoid unwrap() - use proper error handling", line=i,
                                    suggestion="Use ? operator, match, or unwrap_or"))
            if '.expect(' in line:
                issues += self.style('rs-expect', IssueCategory.LOGIC,
                                     "expect() panics on error - consider alternatives", i)
            if re.search(r'\bpanic!\s*\(', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                                    message="panic!() in library code - return Result instead", line=i))
            if re.search(r'\b(?:unimplemented|todo)!\s*\(', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="unimplemented!/todo! should be replaced before release", line=i))
        for b in blocks_after(tree['stripped'], re.compile(r'\bloop\s*(?=\{)'), tree['index']):
            if not re.search(r'\b(?:break|return)\b|\?|process::exit|panic!|unreachable!', b['body']):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.LOGIC,
                                    message="Infinite loop without break or return", line=b['start_line']))
        return issues

    def analyze_performance(self, code: str, tree: Any) -> List[Issue]:
        """Tier 3: Rust performance issues"""
        issues = []
        lines = tree['stripped'].split('\n')
        in_loop = self._loop_lines(tree)
        vec_new = {}
        for i, line in enumerate(lines, 1):
            if i in in_loop and re.search(r'\.clone\(\)', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="clone() in loop - expensive operation", line=i,
                                    suggestion="Borrow instead of cloning where possible"))
            if re.search(r'\.to_string\(\)\.to_string\(\)', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="Redundant to_string() calls", line=i))
            vm = re.search(r'\blet\s+mut\s+(\w+)\s*(?::\s*Vec<[^=]*>)?\s*=\s*Vec::new\(\)', line)
            if vm:
                vec_new[vm.group(1)] = i
            for name, ln in vec_new.items():
                if i in in_loop and re.search(rf'\b{re.escape(name)}\.push\(', line):
                    issues += self.style('rs-with-capacity', IssueCategory.PERFORMANCE,
                                         "Vec::new() followed by pushes - consider with_capacity()", ln)
            if i in in_loop and re.search(r'\.push_str\(|\bformat!\(', line):
                issues += self.style('rs-string-ops', IssueCategory.PERFORMANCE,
                                     "String operations in loop - consider capacity", i)
            if re.search(r'\.filter\([^\n]*\)\s*\.map\(', line):
                issues += self.style('rs-filter-collect', IssueCategory.PERFORMANCE,
                                     "filter().map() - consider filter_map", i)
            if re.search(r'Some\([^()]*\)\.unwrap\(\)', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.PERFORMANCE,
                                    message="Wrapping in Some() then immediately unwrapping", line=i))
        return issues

    def analyze_security(self, code: str, tree: Any) -> List[Issue]:
        """Tier 4: Rust security vulnerabilities"""
        issues = []
        lines = tree['stripped'].split('\n')
        ws_lines = tree['with_strings'].split('\n')
        for i, line in enumerate(lines, 1):
            if re.search(r'\bunsafe\s*\{|\bunsafe\s+(?:fn|impl|trait)\b', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="unsafe block detected - bypasses Rust's safety guarantees", line=i,
                                    cwe_id='CWE-119', suggestion="Document safety invariants or avoid unsafe"))
            if re.search(r'\btransmute\b\s*(?:::<[^>]*>)?\s*\(', line):
                issues.append(Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                                    message="transmute is extremely dangerous - type safety bypassed", line=i))
            if re.search(r'\*(?:const|mut)\s+[\w(\[]', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.SECURITY,
                                    message="Raw pointer usage - requires unsafe", line=i))
            if re.search(r'\bCommand::new\s*\(', line):
                ws = ws_lines[i - 1]
                window = ' '.join(ws_lines[i - 1:i + 3])
                shell = re.search(r'Command::new\(\s*"(?:sh|bash|cmd|cmd\.exe|powershell)"', ws) and \
                    re.search(r'\.args?\(\s*(?:&?\[)?\s*"(?:-c|/C|/c)"', window)
                issues.append(Issue(severity=IssueSeverity.HIGH if shell else IssueSeverity.MEDIUM,
                                    category=IssueCategory.SECURITY,
                                    message="Shell command execution - injection risk" if shell
                                    else "Command execution - validate inputs",
                                    line=i, cwe_id='CWE-78'))
            if re.search(r'\bextern\s+"C"', ws_lines[i - 1]):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SECURITY,
                                    message="FFI boundary - ensure safety invariants", line=i))
            if re.search(r'\benv::var(?:_os)?\s*\(', line):
                issues += self.style('rs-env-var', IssueCategory.SECURITY,
                                     "Environment variable access - validate value", i)
            if re.search(r'\b(?:File::(?:open|create)|fs::\w+)\s*\([^\n]*\.unwrap\(\)', line):
                issues.append(Issue(severity=IssueSeverity.LOW, category=IssueCategory.SECURITY,
                                    message="File operation with unwrap() - handle errors properly", line=i))
            ws = ws_lines[i - 1]
            if re.search(r'format!\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{', ws, re.I):
                sink = SQL_SINK.search(' '.join(ws_lines[max(0, i - 2):i + 2]))
                issues.append(Issue(severity=IssueSeverity.CRITICAL if sink else IssueSeverity.HIGH,
                                    category=IssueCategory.SECURITY,
                                    message="SQL injection risk - query built with format!", line=i,
                                    cwe_id='CWE-89', suggestion="Use bind parameters"))
        issues += secret_issues(tree['with_strings'])
        return issues

    def analyze_architecture(self, code: str, tree: Any) -> List[Issue]:
        """Tier 5: Rust architecture and design"""
        functions = self.parser.get_functions(tree)
        issues = function_architecture_issues(functions, code.split('\n'), kind='Function')
        lines = tree['stripped'].split('\n')
        for s in self.parser.get_classes(tree):
            prev = lines[s['line'] - 2] if s['line'] > 1 else ''
            if s['type'] == 'struct' and '#[derive' not in prev:
                issues += self.style('rs-derive-debug', IssueCategory.ARCHITECTURE,
                                     f"Struct '{s['name']}' without derives", s['line'],
                                     suggestion="Consider #[derive(Debug)]")
        for i, line in enumerate(lines, 1):
            if re.search(r'\((?:[^(),]+,){4,}[^(),]+\)', line) and re.search(r'->|:\s*\(', line):
                issues += self.style('rs-tuple', IssueCategory.ARCHITECTURE,
                                     "Large tuple type - consider struct instead", i)
            if re.search(r'Result<[^<>]*,\s*\(\s*\)\s*>', line):
                issues.append(Issue(severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                                    message="Result with () error type - use specific error", line=i))
            if re.search(r'\bfn\s+\w+\s*\([^)]*&[^)]*\)\s*->\s*&', line) and "'" not in line:
                issues += self.style('rs-lifetime', IssueCategory.ARCHITECTURE,
                                     "Function returning a reference - verify lifetime elision", i)
            if re.search(r'\bimpl\s*<(?:[^<>]*,){2,}[^<>]*>', line):
                issues += self.style('rs-impl-generics', IssueCategory.ARCHITECTURE,
                                     "Multiple generic parameters - consider trait bounds", i)
        return issues
