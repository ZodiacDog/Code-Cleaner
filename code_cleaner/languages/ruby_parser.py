"""
Ruby Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code

OPENER_FIRST = re.compile(r'^[ \t]*(?:private\s+|protected\s+|public\s+)?(def|class|module|if|unless|while|until|case|begin|for)\b')
ASSIGN_OPENER = re.compile(r'(?:=|\breturn|\()\s*(if|unless|case|begin|while|until)\b')
DO_OPENER = re.compile(r'\bdo\b\s*(?:\|[^|]*\|)?\s*$')
BRACE_BLOCK_END = re.compile(r'(?<![\w.:])end\b(?![?!])')
DEF_RE = re.compile(r'^[ \t]*(?:(?:private|protected|public)\s+)?def\s+(?P<self>self\.)?(?P<name>[A-Za-z_]\w*[!?=]?|\[\]=?|[+\-*/<=>%!~^&|]+)(?P<rest>.*)$')
CLASS_RE = re.compile(r'^[ \t]*(?P<kind>class|module)\s+(?!<<)(?P<name>[A-Z][\w:]*)')
RUBY_DECISIONS = re.compile(r'\b(?:if|unless|elsif|while|until|when|rescue|for)\b|&&|\|\||(?<=\s)\?(?=\s)')


class RubyParser(LanguageParser):
    """Ruby parser: comment/string stripping plus keyword/`end` block matching (v1.1)"""

    def __init__(self):
        super().__init__(Language.RUBY)

    def parse(self, code: str) -> Any:
        # =begin/=end block comments
        code_nb = re.sub(r'^=begin\b.*?^=end\b[^\n]*', lambda m: re.sub(r'[^\n]', ' ', m.group(0)),
                         code, flags=re.S | re.M)
        stripped = strip_code(code_nb, 'ruby')
        with_strings = strip_code(code_nb, 'ruby', keep_strings=True)
        lines = stripped.split('\n')
        blocks = []          # (kind, name, start_line, end_line, is_self)
        stack = []
        visibility = {}      # line -> 'private'|'protected'|'public' for methods
        vis_stack = []       # per class: current visibility
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if not s:
                continue
            opens = []
            m = OPENER_FIRST.match(line)
            first = m.group(1) if m else None
            dm = DEF_RE.match(line) if first == 'def' else None
            if dm and re.match(r'\s*(?:\([^)]*\))?\s*=(?!=)', dm.group('rest')):
                first = None          # endless def: def foo(x) = expr
                blocks.append(('def', dm.group('name'), i, i, bool(dm.group('self'))))
                visibility[i] = vis_stack[-1] if vis_stack else 'public'
            if first:
                opens.append(first)
            for am in ASSIGN_OPENER.finditer(line):
                if m is None or am.start() > m.end():
                    opens.append(am.group(1))
            if DO_OPENER.search(line) and first not in ('while', 'until', 'for'):
                opens.append('do')
            for kind in opens:
                name = None
                is_self = False
                if kind == 'def' and dm:
                    name, is_self = dm.group('name'), bool(dm.group('self'))
                    visibility[i] = vis_stack[-1] if vis_stack else 'public'
                    if re.match(r'^[ \t]*(private|protected)\s+def', line):
                        visibility[i] = re.match(r'^[ \t]*(\w+)', line).group(1)
                elif kind in ('class', 'module'):
                    cm = CLASS_RE.match(line)
                    name = cm.group('name') if cm else None
                    vis_stack.append('public')
                stack.append((kind, name, i, is_self))
            if vis_stack and re.fullmatch(r'(private|protected|public)', s):
                vis_stack[-1] = s
            for _ in BRACE_BLOCK_END.finditer(line):
                if stack:
                    kind, name, start, is_self = stack.pop()
                    blocks.append((kind, name, start, i, is_self))
                    if kind in ('class', 'module') and vis_stack:
                        vis_stack.pop()
        for kind, name, start, is_self in stack:      # unterminated
            blocks.append((kind, name, start, len(lines), is_self))
        return {'code': code, 'lines': code.split('\n'), 'stripped': stripped,
                'with_strings': with_strings, 'blocks': blocks, 'slines': lines,
                'ws_lines': with_strings.split('\n'), 'visibility': visibility,
                'unclosed': len(stack)}

    def _regex_functions(self, tree: Any) -> List[Dict[str, Any]]:
        methods = []
        slines = tree['stripped'].split('\n')
        for kind, name, start, end, is_self in tree['blocks']:
            if kind != 'def' or not name:
                continue
            body = '\n'.join(slines[start - 1:end])
            methods.append({'name': name, 'line': start, 'end_line': end, 'self': is_self,
                            'visibility': tree['visibility'].get(start, 'public'),
                            'complexity': 1 + len(RUBY_DECISIONS.findall(body)), 'body': body})
        methods.sort(key=lambda f: f['line'])
        return methods

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        classes = []
        for kind, name, start, end, _ in tree['blocks']:
            if kind == 'class' and name:
                classes.append({'name': name, 'line': start, 'end_line': end})
        classes.sort(key=lambda c: c['line'])
        return classes

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """v1.2: tree-sitter function list when available (see core/ts_rules.merge_functions)"""
        funcs = self._regex_functions(tree)
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import merge_functions
            return merge_functions('ruby', tree, funcs)
        return funcs

    def count_complexity(self, tree: Any) -> int:
        if isinstance(tree, dict) and tree.get('ts') is not None:
            from ..core.ts_rules import file_complexity
            cx = file_complexity('ruby', tree)
            if cx is not None:
                return cx
        return self._regex_complexity(tree)

    def _regex_complexity(self, tree: Any) -> int:
        return 1 + len(RUBY_DECISIONS.findall(tree['stripped']))
