"""
Rust Language Parser
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code, LineIndex, blocks_after, count_decisions, lines_in_blocks

RUST_DECISIONS = re.compile(r'\b(?:if|while|for|loop)\b|=>|&&|\|\||\?(?=[\s;.)])')
FN_RE = re.compile(r'^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe|default)\s+|extern\s+"[^"]*"\s+)*fn\s+(?P<name>[A-Za-z_]\w*)', re.M)


class RustParser(LanguageParser):
    """Rust parser: char/raw-string aware stripping, brace-matched items (v1.1)"""

    def __init__(self):
        super().__init__(Language.RUST)

    def parse(self, code: str) -> Any:
        # v2.0: one left-to-right lexer decides where raw strings and char literals are, so a word
        # that merely ends in 'r' ("stutter", "x-forwarded-for") can no longer open a raw string and
        # '"' char literals can no longer unbalance the stripper (was: RAW_STR / CHAR_LIT regexes).
        from ..dataflow.rust_cfg import normalize_for_v1, lex, format_idents
        norm = normalize_for_v1(code)
        inline_used = set()
        for tok in lex(code)[0]:
            if tok.kind == "str" and not tok.raw and "{" in tok.text:
                inline_used.update(format_idents(tok.text))
        stripped = strip_code(norm, 'rust')
        with_strings = strip_code(norm, 'rust', keep_strings=True)
        idx = LineIndex(stripped)
        test_lines = set()
        for b in blocks_after(stripped, re.compile(r'#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+'), idx):
            test_lines.update(range(b['start_line'], b['end_line'] + 1))
        for b in blocks_after(stripped, re.compile(r'#\[(?:tokio::)?test\]\s*(?:async\s+)?fn\s+\w+'), idx):
            test_lines.update(range(b['start_line'], b['end_line'] + 1))
        return {'code': code, 'lines': code.split('\n'), 'stripped': stripped,
                'with_strings': with_strings, 'index': idx, 'test_lines': test_lines,
                'inline_format_args': inline_used}

    def _regex_functions(self, tree: Any) -> List[Dict[str, Any]]:
        functions = []
        for b in blocks_after(tree['stripped'], FN_RE, tree['index']):
            m = b['match']
            header = tree['stripped'][m.start():b['body_start']]
            functions.append({'name': m.group('name'), 'line': b['start_line'], 'end_line': b['end_line'],
                              'params': [], 'header': header, 'body': b['body'],
                              'public': header.lstrip().startswith('pub'),
                              'complexity': count_decisions(b['body'], RUST_DECISIONS)})
        return functions

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        structs = []
        pattern = re.compile(r'^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(struct|enum|trait)\s+(\w+)', re.M)
        idx = tree['index']
        for m in pattern.finditer(tree['stripped']):
            structs.append({'name': m.group(2), 'line': idx.line(m.start(1)), 'type': m.group(1)})
        return structs

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """v1.2: tree-sitter function list when available (see core/ts_rules.merge_functions)"""
        funcs = self._regex_functions(tree)
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import merge_functions
            return merge_functions('rust', tree, funcs)
        return funcs

    def count_complexity(self, tree: Any) -> int:
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import file_complexity
            cx = file_complexity('rust', tree)
            if cx is not None:
                return cx
        return self._regex_complexity(tree)

    def _regex_complexity(self, tree: Any) -> int:
        return count_decisions(tree['stripped'], RUST_DECISIONS)
