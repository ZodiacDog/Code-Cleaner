"""
Go Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code, LineIndex, blocks_after, count_decisions

GO_DECISIONS = re.compile(r'\b(?:if|for|case)\b|&&|\|\|')
FUNC_RE = re.compile(r'^func\s+(?:\((?P<recv>[^)]*)\)\s*)?(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(', re.M)
IMPORT_SINGLE = re.compile(r'^[ \t]*import\s+(?:(?P<alias>[\w.]+)\s+)?"(?P<path>[^"]+)"', re.M)
IMPORT_BLOCK = re.compile(r'^[ \t]*import\s*\((?P<body>[^)]*)\)', re.M)
IMPORT_LINE = re.compile(r'^[ \t]*(?:(?P<alias>[\w.]+)\s+)?"(?P<path>[^"]+)"', re.M)


class GoParser(LanguageParser):
    """Go parser using line-anchored regexes on comment/string-stripped code"""

    def __init__(self):
        super().__init__(Language.GO)

    def parse(self, code: str) -> Any:
        stripped = strip_code(code, 'go')
        no_comments = strip_code(code, 'go', keep_strings=True)
        idx = LineIndex(code)
        imports = []
        for m in IMPORT_SINGLE.finditer(no_comments):
            imports.append({'alias': m.group('alias'), 'path': m.group('path'), 'line': idx.line(m.start('path'))})
        for b in IMPORT_BLOCK.finditer(no_comments):
            base = b.start('body')
            for m in IMPORT_LINE.finditer(b.group('body')):
                imports.append({'alias': m.group('alias'), 'path': m.group('path'), 'line': idx.line(base + m.start('path'))})
        for imp in imports:
            parts = [p for p in imp['path'].split('/') if p]
            last = parts[-1] if parts else imp['path']
            if re.fullmatch(r'v\d+', last) and len(parts) > 1:
                last = parts[-2]
            last = re.sub(r'\.v\d+$', '', last)
            imp['name'] = imp['alias'] or re.sub(r'^go-', '', last).replace('-', '_')
        return {'code': code, 'lines': code.split('\n'), 'stripped': stripped,
                'with_strings': no_comments, 'imports': imports, 'index': LineIndex(stripped)}

    def _regex_functions(self, tree: Any) -> List[Dict[str, Any]]:
        functions = []
        stripped = tree['stripped']
        idx = tree['index']
        for b in blocks_after(stripped, FUNC_RE, idx):
            m = b['match']
            header = stripped[m.start():b['body_start']]
            functions.append({'name': m.group('name'), 'line': b['start_line'], 'end_line': b['end_line'],
                              'params': [], 'header': header, 'body': b['body'],
                              'receiver': m.group('recv'),
                              'complexity': count_decisions(b['body'], GO_DECISIONS)})
        return functions

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        structs = []
        pat = re.compile(r'^[ \t]*type\s+(?P<name>\w+)(?:\[[^\]]*\])?\s+struct\s*(?=\{)', re.M)
        for b in blocks_after(tree['stripped'], pat, tree['index']):
            fields = [l for l in b['body'].split('\n') if l.strip()]
            structs.append({'name': b['match'].group('name'), 'line': b['start_line'],
                            'end_line': b['end_line'], 'fields': len(fields)})
        return structs

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """v1.2: tree-sitter function list when available (see core/ts_rules.merge_functions)"""
        funcs = self._regex_functions(tree)
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import merge_functions
            return merge_functions('go', tree, funcs)
        return funcs

    def count_complexity(self, tree: Any) -> int:
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import file_complexity
            cx = file_complexity('go', tree)
            if cx is not None:
                return cx
        return self._regex_complexity(tree)

    def _regex_complexity(self, tree: Any) -> int:
        return count_decisions(tree['stripped'], GO_DECISIONS)
