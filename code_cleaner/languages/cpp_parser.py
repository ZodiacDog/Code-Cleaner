"""
C++ Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code, count_decisions
from ..core.cfamily import find_functions, class_blocks

CPP_DECISIONS = re.compile(r'\b(?:if|for|while|case|catch)\b|&&|\|\||(?<![?:])\?(?![?:])')


class CppParser(LanguageParser):
    """C++ parser using line-anchored regex patterns on comment/string-stripped code"""

    def __init__(self):
        super().__init__(Language.CPP)

    def parse(self, code: str) -> Any:
        """Parse C++ code into structure"""
        # raw string literals R"(...)" -> blank them so stripping stays aligned
        normalised = re.sub(r'R"([^(\s]*)\((?:.|\n)*?\)\1"', lambda m: '"' + re.sub(r'[^\n]', ' ', m.group())[2:] + '"', code)
        stripped = strip_code(normalised, 'c')
        # preprocessor lines are not code for the function regex
        no_pp = re.sub(r'^[ \t]*#.*$', lambda m: ' ' * len(m.group()), stripped, flags=re.M)
        return {'code': code, 'lines': code.split('\n'), 'stripped': no_pp, 'with_pp': stripped,
                'with_strings': strip_code(code, 'c', keep_strings=True)}

    def _regex_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract function definitions (one entry per function; v1.1 correct names, no duplicates)"""
        functions = find_functions(tree['stripped'])
        for f in functions:
            f['return_type'] = f['ret']
            f['params_list'] = [p.strip() for p in f['params'].split(',') if p.strip()]
            f['complexity'] = count_decisions(f['body'], CPP_DECISIONS)
        return functions

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract class/struct definitions with bodies"""
        out = []
        pat = re.compile(r'\b(?P<kind>class|struct)\s+(?:\w+\s+)?(?P<name>[A-Za-z_]\w*)(?:\s+final)?\s*(?::[^;{]*)?(?=\{)')
        for c in class_blocks(tree['stripped'], pattern=pat):
            out.append({'name': c['name'], 'line': c['line'], 'end_line': c['end_line'], 'type': c['kind'],
                        'body': c['body'], 'methods': []})
        return out

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """v1.2: tree-sitter function list when available (see core/ts_rules.merge_functions)"""
        funcs = self._regex_functions(tree)
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import merge_functions
            return merge_functions('cpp', tree, funcs)
        return funcs

    def count_complexity(self, tree: Any) -> int:
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import file_complexity
            cx = file_complexity('cpp', tree)
            if cx is not None:
                return cx
        return self._regex_complexity(tree)

    def _regex_complexity(self, tree: Any) -> int:
        """Calculate cyclomatic complexity (whole file, word-bounded)"""
        return count_decisions(tree['stripped'], CPP_DECISIONS)
