"""
Code Cleaner - inline suppression comments
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, engineering

A trailing comment drops findings on its own line:

    result = eval(expr)  # code-cleaner: ignore[security/dangerous-use-of-eval]
    x = api_key          # code-cleaner: ignore[ai-secret-token, taint-*]
    debug(x)             # code-cleaner: ignore

`ignore[...]` takes rule ids (`effective_rule_id`, as listed in docs/rules.md and printed by
`analyze`), separated by commas; shell-style wildcards (`taint-*`) are allowed. A bare `ignore`
drops every finding on that line. The comment starts with the language's own comment marker:
`#` (Python, Ruby, SCRAWL), `//` or `/* ... */` (JavaScript, TypeScript, Java, C#, C/C++, Go, Rust),
`--` or `/* ... */` (SQL) and `<!-- ... -->` (HTML).
"""

import fnmatch
import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .base import Issue

# Comment markers that may introduce a suppression. A bare '*' (block-comment continuation lines,
# used for metrics) is deliberately not accepted: it would also match multiplication.
MARKERS = ('#', '//', '/*', '--', '<!--')

ALL = None   # "every rule" marker in the per-line table


def _pattern(prefixes: Sequence[str]) -> 're.Pattern':
    marks = sorted({p for p in prefixes if p in MARKERS}, key=len, reverse=True) or ['#']
    alt = '|'.join(re.escape(m) for m in marks)
    return re.compile(r'(?:' + alt + r')\s*code-cleaner:\s*ignore(?![\w-])(?:\s*\[([^\]]*)\])?', re.IGNORECASE)


def directives(code: str, prefixes: Sequence[str]) -> Dict[int, Optional[Set[str]]]:
    """line number (1-based) -> set of rule-id patterns, or None (= every rule) for a bare ignore."""
    pat = _pattern(prefixes)
    out: Dict[int, Optional[Set[str]]] = {}
    for n, text in enumerate(code.split('\n'), 1):
        if 'code-cleaner' not in text.lower():
            continue
        for m in pat.finditer(text):
            if m.group(1) is None:
                out[n] = ALL
                break
            ids = {s.strip() for s in m.group(1).split(',') if s.strip()}
            if not ids:
                out[n] = ALL
                break
            if out.get(n, set()) is not ALL:
                out.setdefault(n, set()).update(ids)
    return out


def _matches(issue: Issue, ids: Iterable[str]) -> bool:
    rid = issue.effective_rule_id
    return any(rid == p or fnmatch.fnmatchcase(rid, p) for p in ids)


def apply(code: str, prefixes: Sequence[str], issues: List[Issue]) -> Tuple[List[Issue], int]:
    """Drop the findings silenced by a suppression comment on their line; return (kept, dropped)."""
    table = directives(code, prefixes)
    if not table:
        return issues, 0
    kept = []
    for i in issues:
        if i.line in table and (table[i.line] is ALL or _matches(i, table[i.line])):
            continue
        kept.append(i)
    return kept, len(issues) - len(kept)
