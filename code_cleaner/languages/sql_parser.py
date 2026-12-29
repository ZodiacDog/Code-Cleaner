"""
SQL Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code, LineIndex

SQL_DECISIONS = re.compile(r'\b(?:JOIN|WHERE|AND|OR|UNION|CASE|WHEN|HAVING|EXISTS|INTERSECT|EXCEPT)\b')


class SQLParser(LanguageParser):
    """SQL parser: comment/string stripping and statement splitting (v1.1)"""

    def __init__(self):
        super().__init__(Language.SQL)

    def parse(self, code: str) -> Any:
        """Parse SQL code into structure"""
        stripped = strip_code(code, 'sql')               # comments + string contents blanked
        with_strings = strip_code(code, 'sql', keep_strings=True)
        upper = stripped.upper()
        idx = LineIndex(code)
        statements = []
        start = 0
        depth = 0
        for k, ch in enumerate(stripped):
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth = max(0, depth - 1)
            elif ch == ';' and depth == 0:
                statements.append((start, k + 1))
                start = k + 1
        if stripped[start:].strip():
            statements.append((start, len(stripped)))
        stmts = []
        for a, b in statements:
            text = upper[a:b]
            lead = len(text) - len(text.lstrip())
            stmts.append({'start': a + lead, 'end': b, 'line': idx.line(a + lead),
                          'upper': text.strip(), 'with_strings': with_strings[a:b].strip(),
                          'terminated': stripped[a:b].rstrip().endswith(';')})
        return {'code': upper, 'original': code, 'stripped': stripped, 'upper': upper,
                'with_strings': with_strings, 'lines': code.split('\n'),
                'statements': [s for s in stmts if s['upper']], 'index': idx}

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract stored procedures and functions"""
        procedures = []
        pattern = re.compile(r'\bCREATE\s+(?:OR\s+(?:REPLACE|ALTER)\s+)?(PROCEDURE|PROC|FUNCTION|TRIGGER)\s+([\w.\[\]"`]+)')
        for m in pattern.finditer(tree['upper']):
            procedures.append({'name': m.group(2).strip('[]"`'), 'line': tree['index'].line(m.start()),
                               'type': m.group(1).lower(), 'params': []})
        return procedures

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract tables (SQL equivalent of classes)"""
        tables = []
        pattern = re.compile(r'\bCREATE\s+(?:TEMPORARY\s+|TEMP\s+|GLOBAL\s+TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([#\w.\[\]"`]+)')
        for m in pattern.finditer(tree['upper']):
            tables.append({'name': m.group(1).strip('[]"`'), 'line': tree['index'].line(m.start()), 'columns': []})
        return tables

    def count_complexity(self, tree: Any) -> int:
        """Calculate query complexity (word-bounded keywords on comment/string-stripped code)"""
        upper = tree['upper']
        return 1 + len(SQL_DECISIONS.findall(upper)) + len(re.findall(r'\(\s*SELECT\b', upper))
