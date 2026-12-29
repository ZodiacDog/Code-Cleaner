"""
Code Cleaner v2.0 - SQL string-concatenation check for 'code-cleaner hunt' (.sql files)
ML Innovations Research Lab - Michael L. McKnight (ML)
Co-author: Korg (AI assistant, Grok Bot)

Flags SQL text that joins a string literal to a variable or column with '+', '||' or CONCAT,
the usual way dynamic SQL is assembled and a SQL injection risk when the value is untrusted.
The same check is implemented in rust/src/hunt.rs (sql_concat_findings).
"""

import re
from typing import Dict, List

from .findings import Finding

_LIT = r"(?:N?'(?:''|[^'\n])*'|N?\"(?:\"\"|[^\"\n])*\")"
_VAR = r"(?:@@?\w+|[:$]\w+|[A-Za-z_]\w*)"
# a literal (or a lone quote that opens an unterminated literal, as in fragments such as  = ' + @id)
_QUOTE_OR_LIT = r"(?:" + _LIT + r"|['\"])"
_CONCAT = re.compile(
    _QUOTE_OR_LIT + r"\s*(?:\+|\|\|)\s*(?P<rhs>" + _VAR + r")"
    r"|(?<![\w@.])(?P<lhs>" + _VAR + r")\s*(?:\+|\|\|)\s*" + _QUOTE_OR_LIT
)
_CONCAT_FN = re.compile(r"\bCONCAT(?:_WS)?\s*\((?P<args>[^()]*)\)", re.I)
_WORDS = {"AND", "OR", "NOT", "NULL", "IS", "LIKE", "IN", "BETWEEN", "THEN", "ELSE", "END", "WHEN", "AS",
          "SELECT", "FROM", "WHERE", "SET", "VALUES", "INTERVAL", "ESCAPE", "COLLATE"}


def _sql_code_mask(code: str) -> str:
    """The SQL text with comments blanked out (string contents kept)."""
    out = list(code)
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if c in ("'", '"'):
            q = c
            i += 1
            while i < n and code[i] != "\n":
                if code[i] == q:
                    if i + 1 < n and code[i + 1] == q:
                        i += 2
                        continue
                    break
                i += 1
            i += 1
        elif code.startswith("--", i):
            while i < n and code[i] != "\n":
                out[i] = " "
                i += 1
        elif code.startswith("/*", i):
            end = code.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for k in range(i, end):
                if out[k] != "\n":
                    out[k] = " "
            i = end
        else:
            i += 1
    return "".join(out)


def sql_concat_findings(code: str, file: str) -> List[Finding]:
    text = _sql_code_mask(code)
    hits: Dict[int, str] = {}

    def line_of(pos: int) -> int:
        return text.count("\n", 0, pos) + 1

    for m in _CONCAT.finditer(text):
        operand = m.group("rhs") or m.group("lhs") or ""
        if operand.upper() in _WORDS:
            continue
        hits.setdefault(line_of(m.start()), operand)
    for m in _CONCAT_FN.finditer(text):
        args = m.group("args")
        if "'" not in args and '"' not in args:
            continue
        rest = re.sub(_LIT, " ", args).replace("'", " ").replace('"', " ")
        names = [w for w in re.findall(_VAR, rest) if w.upper() not in _WORDS]
        if names:
            hits.setdefault(line_of(m.start()), names[0])
    out = []
    for line in sorted(hits):
        out.append(Finding("SQL-STRING-CONCAT", file, line, "<file>",
                           "SQL string concatenation: a string literal is joined to '" + hits[line]
                           + "' with +, || or CONCAT (dynamic SQL built this way is open to SQL injection)",
                           evidence="pattern",
                           trace=[{"line": line, "note": "string literal concatenated with '" + hits[line] + "'"}]))
    return out
