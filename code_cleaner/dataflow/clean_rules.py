"""
Code Cleaner v2.0 - shared code-cleaning checks
ML Innovations Research Lab - Michael L. McKnight (ML)
ml.innovations.research.lab@gmail.com | Pheba, Mississippi
Co-author: Korg (AI assistant, Grok Bot)

Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
Free, open source and offline-first for every company and individual.

Complexity and length limits on every function, TODO/FIXME/XXX markers in comments and bracket
balance. The Python lexer here (strings with prefixes, triple quotes, comments) is mirrored by
rust/src/triage.rs so both implementations see the same comments and brackets.
"""

from typing import List, Tuple

from .findings import Finding, FunctionInfo

COMPLEXITY_LIMIT = 10
LENGTH_LIMIT = 80
TAGS = ("TODO", "FIXME", "XXX")


def python_scan(code: str) -> Tuple[List[Tuple[int, str]], List[Tuple[int, str]]]:
    """(comments, brackets): comments as (line, text); brackets as (line, char)."""
    comments: List[Tuple[int, str]] = []
    brackets: List[Tuple[int, str]] = []
    i, n, line = 0, len(code), 1
    while i < n:
        c = code[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c == "#":
            j = code.find("\n", i)
            j = n if j == -1 else j
            comments.append((line, code[i:j]))
            i = j
            continue
        if c in "\"'":
            # string prefix letters were consumed as an identifier already; only quotes matter here
            if code.startswith(c * 3, i):
                j = i + 3
                while j < n and not code.startswith(c * 3, j):
                    if code[j] == "\\":
                        if j + 1 < n and code[j + 1] == "\n":
                            line += 1
                        j += 2
                        continue
                    if code[j] == "\n":
                        line += 1
                    j += 1
                i = j + 3
                continue
            j = i + 1
            while j < n and code[j] != c and code[j] != "\n":
                if code[j] == "\\":
                    if j + 1 < n and code[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                j += 1
            i = j + 1 if j < n and code[j] == c else j
            continue
        if c in "()[]{}":
            brackets.append((line, c))
        i += 1
    return comments, brackets


def bracket_check(brackets: List[Tuple[int, str]], file: str) -> List[Finding]:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: List[Tuple[int, str]] = []
    for line, ch in brackets:
        if ch in "([{":
            stack.append((line, ch))
        else:
            if not stack or stack[-1][1] != pairs[ch]:
                return [Finding("SYNTAX-UNBALANCED", file, line, "<file>", "Unexpected '" + ch + "'")]
            stack.pop()
    if stack:
        line, ch = stack[-1]
        return [Finding("SYNTAX-UNBALANCED", file, line, "<file>", "Unclosed '" + ch + "'")]
    return []


def _tag_in(text: str):
    for tag in TAGS:
        start = 0
        while True:
            k = text.find(tag, start)
            if k < 0:
                break
            before = text[k - 1] if k > 0 else " "
            after = text[k + len(tag)] if k + len(tag) < len(text) else " "
            if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
                return tag, k
            start = k + 1
    return None


def todo_findings(comments: List[Tuple[int, str]], file: str) -> List[Finding]:
    out = []
    for line, text in comments:
        best = None
        for tag in TAGS:
            hit = _tag_in(text)
            if hit:
                best = hit
            break
        if best:
            out.append(Finding("CLEAN-TODO", file, line, "<file>", best[0] + " marker left in a comment"))
    return out


def function_findings(infos: List[FunctionInfo]) -> List[Finding]:
    out = []
    for f in infos:
        if f.name.startswith("<"):
            continue
        if f.complexity > COMPLEXITY_LIMIT:
            out.append(Finding("CLEAN-COMPLEXITY", f.file, f.line, f.name,
                               "Function '%s' has cyclomatic complexity %d (limit %d)"
                               % (f.name, f.complexity, COMPLEXITY_LIMIT)))
        length = f.end_line - f.line + 1
        if length > LENGTH_LIMIT:
            out.append(Finding("CLEAN-LONG-FUNCTION", f.file, f.line, f.name,
                               "Function '%s' is %d lines long (limit %d)" % (f.name, length, LENGTH_LIMIT)))
    return out
