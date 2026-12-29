"""
Code Cleaner C-family Helpers (v1.1)
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Line-anchored function discovery, empty-block detection, loop ranges, secret
and SQL-concatenation finders shared by the JavaScript/Java/C#/C++ analyzers.
All regexes are anchored at line starts or literal tokens to keep matching linear.
"""

import re
from typing import Dict, List, Optional, Set

from .textutils import (LineIndex, match_close, blocks_after, lines_in_blocks,
                        count_decisions, SECRET_NAME, is_placeholder, C_LOOP)

CONTROL_WORDS = {
    'if', 'else', 'for', 'foreach', 'while', 'do', 'switch', 'case', 'catch', 'try',
    'return', 'new', 'throw', 'sizeof', 'using', 'lock', 'delete', 'await', 'yield',
    'goto', 'typeof', 'instanceof', 'in', 'is', 'as', 'with', 'synchronized', 'fixed',
    'checked', 'unchecked', 'default', 'operator', 'when', 'where', 'let', 'var', 'const',
}

MODIFIERS = (r'(?:(?:public|private|protected|internal|static|final|abstract|synchronized|virtual|'
             r'override|async|inline|extern|unsafe|sealed|new|partial|native|default|explicit|'
             r'constexpr|friend|const|unsigned|signed|long|short|volatile|transient|strictfp)\s+)*')

FUNC_RE = re.compile(
    r'^[ \t]*(?P<mods>' + MODIFIERS + r')'
    r'(?:template\s*<[^<>;{}()]*>\s*)?(?:<[^<>;{}()]*>\s*)?'
    r'(?P<ret>[A-Za-z_][\w:.]*(?:<[^;{}()\n]*?>)?(?:\[\])*[*&]*)'
    r'[ \t]+[*&]*(?P<name>~?[A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)*)[ \t]*'
    r'\((?P<params>[^;{}()]*(?:\([^;{}()]*\)[^;{}()]*)*)\)'
    r'(?P<post>[^;{}=]*)\{', re.M)


def find_functions(stripped: str, idx: Optional[LineIndex] = None) -> List[Dict]:
    """Function/method definitions with bodies in comment/string-stripped C-family code."""
    idx = idx or LineIndex(stripped)
    out = []
    for m in FUNC_RE.finditer(stripped):
        ret, name = m.group('ret'), m.group('name')
        base_name = name.split('::')[-1]
        if ret in CONTROL_WORDS or base_name in CONTROL_WORDS or ret == 'else':
            continue
        open_b = m.end() - 1
        close_b = match_close(stripped, open_b)
        out.append(dict(
            name=name, line=idx.line(m.start('name')), end_line=idx.line(close_b),
            ret=ret, params=m.group('params'), post=m.group('post'), mods=m.group('mods'),
            body=stripped[open_b + 1:close_b], body_start=open_b + 1, body_end=close_b,
            header=stripped[m.start():m.end()],
        ))
    return out


def function_complexity(func: Dict, pattern=None) -> int:
    return count_decisions(func['body'], pattern) if pattern else count_decisions(func['body'])


CATCH_RE = re.compile(r'\bcatch\b\s*(?:\([^(){};]*\))?\s*(?=\{)')


def empty_block_lines(stripped: str, commented: str, pattern=CATCH_RE,
                      idx: Optional[LineIndex] = None) -> List[int]:
    """Lines of `pattern` blocks whose body is empty (no code and no comment)."""
    idx = idx or LineIndex(stripped)
    res = []
    for b in blocks_after(stripped, pattern, idx):
        body_with_comments = commented[b['body_start']:b['body_end']]
        if not b['body'].strip() and not body_with_comments.strip():
            res.append(b['start_line'])
    return res


def loop_lines(stripped: str, idx: Optional[LineIndex] = None, loop_re=C_LOOP,
               extra_brace_loops: Optional[re.Pattern] = None) -> Set[int]:
    """Line numbers inside loop bodies (header included)."""
    idx = idx or LineIndex(stripped)
    blocks = blocks_after(stripped, loop_re, idx, paren=True)
    if extra_brace_loops is not None:
        blocks += blocks_after(stripped, extra_brace_loops, idx)
    return lines_in_blocks(blocks)


SECRET_ASSIGN = re.compile(
    rf'(?P<name>\b\w*{SECRET_NAME}\w*)\s*(?::\s*[\w<>\[\]]+\s*)?[:=]\s*(?P<q>["\'])(?P<val>[^"\'\n]*)(?P=q)', re.I)


def secret_lines(text_no_comments: str) -> List[tuple]:
    """(line, kind) for credential-looking names assigned a non-placeholder string literal.
    `text_no_comments` must have comments stripped but string contents kept."""
    out = []
    for i, line in enumerate(text_no_comments.split('\n'), 1):
        for m in SECRET_ASSIGN.finditer(line):
            val = m.group('val')
            name = m.group('name').lower()
            if len(val) < 4 or is_placeholder(val) or ' ' in val.strip():
                continue
            if val.lower() == name or re.fullmatch(rf'(?:[\w-]*[-_.])?{SECRET_NAME}(?:[-_.][\w-]*)?', val, re.I):
                continue   # e.g. passwordField = "password-input", key names like "api_key"
            if any(w in name for w in ('field', 'label', 'hint', 'prompt', 'placeholder', 'header', 'name', 'url', 'path', 'file')):
                continue
            kind = ('API key' if 'key' in name else 'token' if 'token' in name
                    else 'secret' if 'secret' in name else 'password')
            out.append((i, kind))
    return out


# SQL-shaped text, not just a keyword (avoids "Please select one" + x)
SQL_KW = (r'\b(?:SELECT\s+(?:[\w*,.()\s]|DISTINCT)+?\s+FROM|INSERT\s+(?:IGNORE\s+)?INTO|UPDATE\s+[\w.`\[\]"]+\s+SET|'
          r'DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|VIEW)|MERGE\s+INTO|REPLACE\s+INTO|WHERE\s+\w+\s*(?:=|<|>|LIKE|IN)|'
          r'(?:AND|OR)\s+\w+\s*=)')
_DQ = rf'"(?=[^"\n]*{SQL_KW})[^"\n]*"'          # "...SELECT..."
_SQ = rf"'(?=[^'\n]*{SQL_KW})[^'\n]*'"          # '...SELECT...'
SQL_LITERAL_CONCAT = re.compile(
    rf'(?:{_DQ}|{_SQ})\s*\+\s*[\w(]'                     # "SELECT ... " + x
    rf'|[\w)]\s*\+\s*["\'](?=[^"\'\n]*{SQL_KW})', re.I)   # x + " WHERE..." (rare)
SQL_TEMPLATE = re.compile(rf'`[^`]*{SQL_KW}[^`]*\$\{{', re.I)
SQL_FORMAT = re.compile(rf'(?:{_DQ}|{_SQ})\s*%(?=[^%\n]*%[sd]|\s*[\w(])|String\.format\s*\(\s*"[^"\n]*{SQL_KW}', re.I)


def sql_concat_lines(text_no_comments: str) -> List[int]:
    """Lines where a string literal containing SQL keywords is concatenated/interpolated."""
    out = []
    for i, line in enumerate(text_no_comments.split('\n'), 1):
        if SQL_LITERAL_CONCAT.search(line) or SQL_TEMPLATE.search(line) or SQL_FORMAT.search(line):
            out.append(i)
    return out


# ---------------------------------------------------------------------------
# Shared issue builders
# ---------------------------------------------------------------------------
from .base import Issue, IssueSeverity, IssueCategory  # noqa: E402

BRACELESS = re.compile(r'^[ \t]*(?:\}\s*)?(?:else\s+)?(?:if|for|foreach|while)\s*\(.*\)\s*$')


def braceless_control_issues(stripped: str) -> List[Issue]:
    """`if (...)` / `for (...)` / `while (...)` whose body is not a {...} block."""
    issues = []
    lines = stripped.split('\n')
    for i, line in enumerate(lines):
        if BRACELESS.match(line) and line.count('(') == line.count(')'):
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines) and not lines[j].strip().startswith('{'):
                issues.append(Issue(
                    severity=IssueSeverity.LOW, category=IssueCategory.SYNTAX,
                    message="Missing curly braces after control statement", line=i + 1,
                    suggestion="Always use braces even for single statements"))
    return issues


def function_architecture_issues(functions: List[Dict], lines: List[str], kind: str = 'Method',
                                 doc_prefixes=(), block_doc=True, doc_required=None,
                                 cx_limit: int = 15, len_limit: int = 50, doc_word='documentation') -> List[Issue]:
    """Per-function complexity, length and missing-doc issues."""
    issues = []
    for f in functions:
        cx = f.get('complexity', 1)
        if cx > cx_limit:
            issues.append(Issue(
                severity=IssueSeverity.HIGH if cx > cx_limit + 10 else IssueSeverity.MEDIUM,
                category=IssueCategory.ARCHITECTURE,
                message=f"High cyclomatic complexity in '{f['name']}': {cx}", line=f['line'],
                suggestion=f"Break into smaller {kind.lower()}s"))
        length = f['end_line'] - f['line'] + 1
        if length > len_limit:
            issues.append(Issue(
                severity=IssueSeverity.MEDIUM, category=IssueCategory.ARCHITECTURE,
                message=f"{kind} '{f['name']}' is too long ({length} lines)", line=f['line'],
                suggestion=f"Break into smaller {kind.lower()}s"))
        if doc_required is not None and doc_required(f):
            if not has_doc_above_compat(lines, f['line'], doc_prefixes, block_doc):
                issues.append(Issue(
                    severity=IssueSeverity.LOW, category=IssueCategory.ARCHITECTURE,
                    message=f"{kind} '{f['name']}' missing {doc_word}", line=f['line']))
    return issues


def has_doc_above_compat(lines, line_no, prefixes, block_doc):
    from .textutils import has_doc_above
    return has_doc_above(lines, line_no, prefixes, block_doc)


def class_blocks(stripped: str, idx: Optional[LineIndex] = None,
                 pattern=re.compile(r'\b(?P<kind>class|struct|interface|enum|record)\s+(?P<name>[A-Za-z_]\w*)')) -> List[Dict]:
    """Class-like declarations with their body ranges."""
    idx = idx or LineIndex(stripped)
    out = []
    for b in blocks_after(stripped, pattern, idx):
        m = b['match']
        b['name'] = m.group('name')
        b['kind'] = m.group('kind')
        b['line'] = b['start_line']
        out.append(b)
    return out


def secret_issues(text_no_comments: str) -> List[Issue]:
    return [Issue(severity=IssueSeverity.HIGH, category=IssueCategory.SECURITY,
                  message=f"Hardcoded {kind}", line=ln, cwe_id='CWE-798',
                  suggestion="Load secrets from environment/config")
            for ln, kind in secret_lines(text_no_comments)]


def literal_only_args(call_text: str) -> bool:
    """True if a call's argument list (text after the opening paren) is only string literals."""
    depth = 0
    out = []
    for ch in call_text:
        if ch == '(':
            depth += 1
            if depth == 1:
                continue
        elif ch == ')':
            depth -= 1
            if depth == 0:
                break
        if depth >= 1:
            out.append(ch)
    args = ''.join(out).strip()
    if not args:
        return True
    return bool(re.fullmatch(r'(?:\s*(?:"[^"\n]*"|\'[^\'\n]*\'|new\s+String\[\]\s*\{)\s*,?\s*\}?)+', args))
