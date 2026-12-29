"""
Code Cleaner Text Utilities (v1.1)
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Shared, linear-time helpers used by the regex-based analyzers:
comment/string stripping (positions and newlines preserved), brace matching,
block/loop discovery, per-function complexity and doc-comment lookup.
"""

import bisect
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

# Comment/string syntaxes per language family
STYLES = {
    'c':      dict(line=('//',), block=(('/*', '*/'),), strings=('"', "'"), multiline=()),
    'js':     dict(line=('//',), block=(('/*', '*/'),), strings=('"', "'", '`'), multiline=('`',)),
    'go':     dict(line=('//',), block=(('/*', '*/'),), strings=('"', "'", '`'), multiline=('`',)),
    'rust':   dict(line=('//',), block=(('/*', '*/'),), strings=('"',), multiline=('"',)),
    'python': dict(line=('#',), block=(), strings=('"', "'"), multiline=(), triple=True),
    'ruby':   dict(line=('#',), block=(), strings=('"', "'", '`'), multiline=('"', "'", '`')),
    'sql':    dict(line=('--',), block=(('/*', '*/'),), strings=("'",), multiline=("'",), doubling=True),
    'html':   dict(line=(), block=(('<!--', '-->'),), strings=(), multiline=()),
    'scrawl': dict(line=('#',), block=(), strings=(), multiline=()),
}


def strip_code(code: str, style: str = 'c', keep_strings: bool = False,
               keep_comments: bool = False) -> str:
    """
    Return `code` with comments (and, unless keep_strings, string *contents*)
    replaced by spaces. String delimiters are kept so rules can still see that a
    literal is present. Length and newlines are preserved, so offsets and line
    numbers map 1:1 to the original.
    """
    cfg = STYLES[style]
    line_c = cfg['line']
    block_c = cfg['block']
    delims = cfg['strings']
    multiline = cfg['multiline']
    triple = cfg.get('triple', False)
    doubling = cfg.get('doubling', False)
    out = list(code)
    n = len(code)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != '\n':
                out[k] = ' '

    i = 0
    while i < n:
        ch = code[i]
        # line comments
        hit = False
        for lc in line_c:
            if ch == lc[0] and code.startswith(lc, i):
                j = code.find('\n', i)
                j = n if j == -1 else j
                if not keep_comments:
                    blank(i, j)
                i = j
                hit = True
                break
        if hit:
            continue
        for bs, be in block_c:
            if ch == bs[0] and code.startswith(bs, i):
                j = code.find(be, i + len(bs))
                j = n if j == -1 else j + len(be)
                if not keep_comments:
                    blank(i, j)
                i = j
                hit = True
                break
        if hit:
            continue
        if ch in delims:
            if triple and code.startswith(ch * 3, i):
                j = code.find(ch * 3, i + 3)
                j = n if j == -1 else j
                if not keep_strings:
                    blank(i + 3, j)
                i = j + 3
                continue
            j = i + 1
            while j < n:
                c = code[j]
                if c == '\\' and style != 'sql':
                    j += 2
                    continue
                if c == ch:
                    if doubling and j + 1 < n and code[j + 1] == ch:
                        j += 2
                        continue
                    break
                if c == '\n' and ch not in multiline:
                    break
                j += 1
            if not keep_strings:
                blank(i + 1, j)
            i = j + 1
            continue
        i += 1
    return ''.join(out)


class LineIndex:
    """Map string offsets to 1-based line numbers in O(log n)."""

    def __init__(self, text: str):
        self.starts = [0]
        for m in re.finditer('\n', text):
            self.starts.append(m.end())

    def line(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)


def match_close(text: str, open_idx: int, open_ch: str = '{', close_ch: str = '}') -> int:
    """Index of the bracket closing text[open_idx]; len(text)-1 if unbalanced."""
    depth = 0
    for k in range(open_idx, len(text)):
        c = text[k]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return k
    return len(text) - 1


def blocks_after(text: str, pattern: 're.Pattern', idx: Optional[LineIndex] = None,
                 paren: bool = False) -> List[Dict]:
    """
    For each match of `pattern` in (stripped) text, find the block that follows:
    - paren=True: the match must end right after an opening '(' of a condition;
      the condition is balanced, then a '{...}' block or a single statement.
    - paren=False: the next '{' (at bracket depth 0) opens the block.
    Returns dicts: start_line, end_line, body (text), body_start, body_end, match.
    """
    idx = idx or LineIndex(text)
    n = len(text)
    res = []
    for m in pattern.finditer(text):
        pos = m.end()
        if paren:
            open_p = pos - 1 if pos > 0 and text[pos - 1] == '(' else text.find('(', pos)
            if open_p == -1:
                continue
            close_p = match_close(text, open_p, '(', ')')
            k = close_p + 1
            while k < n and text[k] in ' \t\r\n':
                k += 1
            if k < n and text[k] == '{':
                end = match_close(text, k)
                body_start, body_end = k + 1, end
            else:
                semi = text.find(';', k)
                end = n - 1 if semi == -1 else semi
                body_start, body_end = k, end
        else:
            k = pos
            depth = 0
            while k < n:
                c = text[k]
                if c in '([':
                    depth += 1
                elif c in ')]':
                    depth -= 1
                elif c == ';' and depth <= 0:
                    k = -1
                    break
                elif c == '{' and depth <= 0:
                    break
                k += 1
            if k == -1 or k >= n:
                continue
            end = match_close(text, k)
            body_start, body_end = k + 1, end
        res.append(dict(start_line=idx.line(m.start()), end_line=idx.line(end),
                        body=text[body_start:body_end], body_start=body_start,
                        body_end=body_end, match=m))
    return res


def lines_in_blocks(blocks: List[Dict]) -> Set[int]:
    """Set of line numbers covered by the given blocks (header line included)."""
    out: Set[int] = set()
    for b in blocks:
        out.update(range(b['start_line'], b['end_line'] + 1))
    return out


C_LOOP = re.compile(r'\b(?:for|foreach|while)\s*\(')
C_DECISIONS = re.compile(r'\b(?:if|for|foreach|while|case|catch)\b|&&|\|\|')


def count_decisions(text: str, pattern: 're.Pattern' = C_DECISIONS) -> int:
    """Cyclomatic complexity estimate: 1 + decision points (word-bounded)."""
    return 1 + len(pattern.findall(text))


def max_brace_depth(text: str) -> Tuple[int, int]:
    """(max depth, offset where reached) of '{' nesting in stripped text."""
    depth = best = 0
    where = 0
    for k, c in enumerate(text):
        if c == '{':
            depth += 1
            if depth > best:
                best, where = depth, k
        elif c == '}':
            depth = max(0, depth - 1)
    return best, where


ANNOTATION_LINE = re.compile(r'^[ \t]*(?:@\w[\w.]*(?:\(.*\))?|\[[^\]]*\]|#\[.*\])\s*$')


def has_doc_above(lines: Sequence[str], line_no: int, line_prefixes: Sequence[str] = (),
                  block_doc: bool = True) -> bool:
    """
    True if the definition on 1-based `line_no` has a doc comment above it.
    Skips blank lines and annotation/attribute/decorator lines.
    block_doc: accept a /** ... */ block that ends right above.
    line_prefixes: accept a line comment with one of these prefixes (e.g. '///', '#').
    """
    k = line_no - 2
    while k >= 0 and (not lines[k].strip() or ANNOTATION_LINE.match(lines[k])):
        k -= 1
    if k < 0:
        return False
    s = lines[k].strip()
    if line_prefixes and s.startswith(tuple(line_prefixes)):
        return True
    if block_doc and s.endswith('*/'):
        j = k
        while j >= 0:
            t = lines[j].strip()
            if t.startswith('/**'):
                return True
            if t.startswith('/*'):
                return False
            j -= 1
    return False


SECRET_NAME = r'(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|token)'
PLACEHOLDER = re.compile(r'^(?:|x+|\*+|changeme|change_me|your[_-]?\w*|<[^>]*>|\$\{[^}]*\}|%\(\w+\)s|todo|example|placeholder|dummy|test)$', re.I)


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER.match(value.strip()))
