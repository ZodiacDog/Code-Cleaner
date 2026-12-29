"""
JavaScript Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
import json
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code, LineIndex, match_close, count_decisions

# v1.1: word-bounded decision points; ternary '?' but not '?.' / '??'
JS_DECISIONS = re.compile(r'\b(?:if|for|while|case|catch)\b|&&|\|\||\?\?|(?<!\?)\?(?![.?:])')
FUNC_TYPES = ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression')
DECISION_TYPES = ('IfStatement', 'WhileStatement', 'DoWhileStatement', 'ForStatement',
                  'ForInStatement', 'ForOfStatement', 'SwitchCase', 'CatchClause',
                  'ConditionalExpression', 'LogicalExpression')
JS_KEYWORDS = {'if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'typeof',
               'new', 'else', 'do', 'try', 'with', 'await', 'yield', 'constructor_'}


def _children(node):
    """Child nodes of an esprima node (esprima Node objects keep fields in __dict__)."""
    for value in vars(node).values():
        if isinstance(value, list):
            for item in value:
                if hasattr(item, 'type'):
                    yield item
        elif hasattr(value, 'type') and not isinstance(value, str):
            yield value


class JavaScriptParser(LanguageParser):
    """JavaScript parser using esprima (optional) with a regex fallback"""

    def __init__(self):
        super().__init__(Language.JAVASCRIPT)
        self._esprima = None

    def _get_esprima(self):
        """Lazy load esprima"""
        if self._esprima is None:
            try:
                import esprima
                self._esprima = esprima
            except ImportError:
                # Fallback to regex-based parsing
                self._esprima = False
        return self._esprima

    def parse(self, code: str) -> Any:
        """
        Parse JavaScript code.
        Returns a dict: code, lines, stripped, ast (esprima Program or None),
        fallback (True when no AST), parse_error / parse_error_line (esprima message, if any).
        """
        tree = {'code': code, 'lines': code.split('\n'), 'stripped': strip_code(code, 'js'),
                'ast': None, 'fallback': True, 'parse_error': None, 'parse_error_line': 1}
        esprima = self._get_esprima()
        if esprima:
            last = None
            for fn in (esprima.parseScript, esprima.parseModule):
                try:
                    tree['ast'] = fn(code, {'loc': True, 'range': True, 'jsx': True})
                    tree['fallback'] = False
                    break
                except RecursionError:
                    last = RecursionError("code is nested too deeply for esprima")
                    break
                except Exception as e:
                    last = e
            if tree['ast'] is None and last is not None:
                tree['parse_error'] = getattr(last, 'description', None) or str(last)
                tree['parse_error_line'] = getattr(last, 'lineNumber', None) or 1
        return tree

    # ---------------- functions ----------------
    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract function definitions: name, line, end_line, params, complexity."""
        if isinstance(tree, dict) and tree.get('ast') is not None:
            return self._functions_ast(tree['ast'])
        return self._extract_functions_regex(tree['stripped'] if isinstance(tree, dict) else strip_code(tree, 'js'))

    def _functions_ast(self, root) -> List[Dict[str, Any]]:
        functions = []
        stack = [(root, None)]
        while stack:
            node, parent = stack.pop()
            if node.type in FUNC_TYPES:
                name = '<anonymous>'
                if getattr(node, 'id', None) is not None and getattr(node.id, 'name', None):
                    name = node.id.name
                elif parent is not None and parent.type == 'VariableDeclarator' and getattr(parent.id, 'name', None):
                    name = parent.id.name
                elif parent is not None and parent.type in ('MethodDefinition', 'Property') and getattr(parent.key, 'name', None):
                    name = parent.key.name
                elif parent is not None and parent.type == 'AssignmentExpression' and getattr(parent.left, 'property', None) is not None:
                    name = getattr(parent.left.property, 'name', None) or name
                loc = getattr(node, 'loc', None)
                functions.append({
                    'name': name,
                    'line': loc.start.line if loc else 1,
                    'end_line': loc.end.line if loc else 1,
                    'params': [p.name for p in (node.params or []) if getattr(p, 'name', None)],
                    'is_async': bool(getattr(node, 'isAsync', False) or getattr(node, 'async', False)),
                    'is_generator': bool(getattr(node, 'generator', False)),
                    'complexity': self._ast_complexity(node, skip_nested=True),
                })
            for child in _children(node):
                stack.append((child, node))
        functions.sort(key=lambda f: f['line'])
        return functions

    FUNC_PATTERNS = [
        re.compile(r'\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>)'),
        re.compile(r'\b(?:async\s+)?function\s*\*?\s*(?P<name>[A-Za-z_$][\w$]*)?\s*\('),
        re.compile(r'^[ \t]*(?:static\s+|async\s+|get\s+|set\s+)*(?P<name>[A-Za-z_$][\w$]*)\s*\([^()]*\)\s*\{', re.M),
    ]

    def _extract_functions_regex(self, stripped: str) -> List[Dict[str, Any]]:
        """Fallback regex-based function extraction (on comment/string-stripped code)"""
        idx = LineIndex(stripped)
        functions, seen = [], set()
        for pat in self.FUNC_PATTERNS:
            for m in pat.finditer(stripped):
                name = m.group('name') or '<anonymous>'
                if name in JS_KEYWORDS:
                    continue
                line = idx.line(m.start())
                if line in seen:
                    continue
                seen.add(line)
                # body: next '{' unless it is a concise arrow body
                rest = stripped[m.end():m.end() + 400]
                brace = stripped.find('{', m.end() - 1)
                concise = '=>' in m.group(0) and not rest.lstrip().startswith('{')
                if brace == -1 or concise:
                    end, body = line, stripped[m.end():stripped.find('\n', m.end()) if '\n' in stripped[m.end():] else len(stripped)]
                else:
                    close = match_close(stripped, brace)
                    end, body = idx.line(close), stripped[brace + 1:close]
                functions.append({'name': name, 'line': line, 'end_line': end, 'params': [],
                                  'is_async': 'async' in m.group(0),
                                  'complexity': count_decisions(body, JS_DECISIONS)})
        functions.sort(key=lambda f: f['line'])
        return functions

    # ---------------- classes ----------------
    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract class definitions"""
        if isinstance(tree, dict) and tree.get('ast') is not None:
            classes = []
            stack = [tree['ast']]
            while stack:
                node = stack.pop()
                if node.type in ('ClassDeclaration', 'ClassExpression'):
                    methods = [item.key.name for item in getattr(node.body, 'body', []) or []
                               if getattr(item, 'key', None) is not None and getattr(item.key, 'name', None)]
                    classes.append({
                        'name': node.id.name if getattr(node, 'id', None) is not None else '<anonymous>',
                        'line': node.loc.start.line if getattr(node, 'loc', None) else 1,
                        'methods': methods,
                        'extends': getattr(node.superClass, 'name', None) if getattr(node, 'superClass', None) else None,
                    })
                stack.extend(_children(node))
            return sorted(classes, key=lambda c: c['line'])
        stripped = tree['stripped'] if isinstance(tree, dict) else strip_code(tree, 'js')
        return self._extract_classes_regex(stripped)

    def _extract_classes_regex(self, code: str) -> List[Dict[str, Any]]:
        """Fallback regex-based class extraction"""
        classes = []
        for i, line in enumerate(code.split('\n'), 1):
            match = re.search(r'\bclass\s+([A-Za-z_$][\w$]*)', line)
            if match:
                classes.append({'name': match.group(1), 'line': i, 'methods': [], 'extends': None})
        return classes

    # ---------------- complexity ----------------
    def count_complexity(self, tree: Any) -> int:
        """Calculate cyclomatic complexity (whole file)"""
        if isinstance(tree, dict) and tree.get('ast') is not None:
            return self._ast_complexity(tree['ast'])
        stripped = tree['stripped'] if isinstance(tree, dict) else strip_code(tree, 'js')
        return count_decisions(stripped, JS_DECISIONS)

    def _ast_complexity(self, root, skip_nested: bool = False) -> int:
        """1 + decision nodes (iterative walk; v1.1 fixes the discarded return value)"""
        complexity = 1
        stack = list(_children(root))
        while stack:
            node = stack.pop()
            if skip_nested and node.type in FUNC_TYPES:
                continue
            if node.type in DECISION_TYPES:
                if node.type != 'SwitchCase' or getattr(node, 'test', None) is not None:
                    complexity += 1
            stack.extend(_children(node))
        return complexity
