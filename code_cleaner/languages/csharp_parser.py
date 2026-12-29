"""
C# Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code, count_decisions
from ..core.cfamily import find_functions, class_blocks

CS_DECISIONS = re.compile(r'\b(?:if|for|foreach|while|case|catch)\b|&&|\|\||\?\?|(?<![?\w>\]])\?(?![?.\[])')


class CSharpParser(LanguageParser):
    """C# parser using line-anchored regex patterns on comment/string-stripped code"""

    def __init__(self):
        super().__init__(Language.CSHARP)

    def parse(self, code: str) -> Any:
        """Parse C# code into structure"""
        # verbatim strings @"..." use "" for quotes; normalise them so stripping stays aligned
        normalised = re.sub(r'@"(?:[^"]|"")*"', lambda m: '"' + ' ' * (len(m.group()) - 2) + '"', code)
        return {'code': code, 'lines': code.split('\n'), 'stripped': strip_code(normalised, 'c'),
                'with_strings': strip_code(code, 'c', keep_strings=True)}

    def _regex_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract method definitions (one entry per method; v1.1 no duplicates)"""
        methods = find_functions(tree['stripped'])
        for m in methods:
            m['modifiers'] = m['mods'].split()
            m['return_type'] = m['ret']
            m['is_async'] = 'async' in m['modifiers']
            m['complexity'] = count_decisions(m['body'], CS_DECISIONS)
        return methods

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract class definitions"""
        methods = self.get_functions(tree)
        out = []
        for c in class_blocks(tree['stripped']):
            out.append({'name': c['name'], 'line': c['line'], 'end_line': c['end_line'], 'type': c['kind'],
                        'methods': [m['name'] for m in methods if c['line'] <= m['line'] <= c['end_line']],
                        'modifiers': []})
        return out

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """v1.2: tree-sitter function list when available (see core/ts_rules.merge_functions)"""
        funcs = self._regex_functions(tree)
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import merge_functions
            return merge_functions('csharp', tree, funcs)
        return funcs

    def count_complexity(self, tree: Any) -> int:
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import file_complexity
            cx = file_complexity('csharp', tree)
            if cx is not None:
                return cx
        return self._regex_complexity(tree)

    def _regex_complexity(self, tree: Any) -> int:
        """Calculate cyclomatic complexity (whole file, word-bounded)"""
        return count_decisions(tree['stripped'], CS_DECISIONS)
