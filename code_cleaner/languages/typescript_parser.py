"""
TypeScript Language Parser
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
December 2026
Co-author: Korg (AI assistant, Grok Bot) - TypeScript support

TypeScript (.ts, .tsx, .mts, .cts) reuses the JavaScript parser's comment/string stripping and
regex fallback, with function patterns that understand type annotations, generics and access
modifiers. esprima cannot read TypeScript, so it is never used here. When the tree-sitter
TypeScript grammar is installed (`[treesitter]` extra) the analyzer attaches the syntax tree as
tree['ts'] and functions, spans and complexity come from it.
"""

import re
from typing import Any, Dict, List

from ..core.base import Language
from .javascript_parser import JavaScriptParser

_TYPE_PARAMS = r'(?:<[^()]*?>\s*)?'
_RETURN = r'(?::\s*[^=;{}]+?)?'


class TypeScriptParser(JavaScriptParser):
    """TypeScript parser: tree-sitter (optional) with a TypeScript-aware regex fallback"""

    FUNC_PATTERNS = [
        # const f = function ..., const f = async <T>(a: A): R => ..., const f: Fn = x => ...
        re.compile(r'\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=\s*(?:async\s+)?'
                   r'(?:function\b|' + _TYPE_PARAMS + r'\([^()]*\)\s*' + _RETURN + r'\s*=>|[A-Za-z_$][\w$]*\s*=>)'),
        # function f<T>(...)
        re.compile(r'\b(?:async\s+)?function\s*\*?\s*(?P<name>[A-Za-z_$][\w$]*)?\s*' + _TYPE_PARAMS + r'\('),
        # class members: public static async run<T>(a: A): Promise<R> {
        re.compile(r'^[ \t]*(?:(?:public|private|protected|static|readonly|abstract|override|async|get|set)\s+)*'
                   r'(?P<name>[A-Za-z_$][\w$]*)\s*' + _TYPE_PARAMS + r'\([^()]*\)\s*' + _RETURN + r'\s*\{', re.M),
    ]

    def __init__(self):
        super().__init__()
        self.language = Language.TYPESCRIPT
        self._esprima = False          # esprima only understands JavaScript

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Functions from the tree-sitter tree when attached, else from the regex fallback."""
        funcs = super().get_functions(tree)
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core import ts_rules
            return ts_rules.merge_functions(tree['ts'].lang, tree, funcs)
        return funcs

    def count_complexity(self, tree: Any) -> int:
        """Whole-file cyclomatic complexity (tree-sitter when attached)."""
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core import ts_rules
            cx = ts_rules.file_complexity(tree['ts'].lang, tree)
            if cx is not None:
                return cx
        return super().count_complexity(tree)
