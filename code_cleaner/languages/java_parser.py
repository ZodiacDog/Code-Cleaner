"""
Java Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import re
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser
from ..core.textutils import strip_code, LineIndex, count_decisions
from ..core.cfamily import find_functions, class_blocks

JAVA_DECISIONS = re.compile(r'\b(?:if|for|while|case|catch)\b|&&|\|\||(?<![?<\w])\?(?![?.>])')


class JavaParser(LanguageParser):
    """Java parser using javalang (optional) with a regex fallback"""

    def __init__(self):
        super().__init__(Language.JAVA)
        self._javalang = None

    def _get_javalang(self):
        """Lazy load javalang"""
        if self._javalang is None:
            try:
                import javalang
                self._javalang = javalang
            except ImportError:
                self._javalang = False
        return self._javalang

    def parse(self, code: str) -> Any:
        """
        Parse Java code. Returns a dict: code, lines, stripped, ast (javalang
        CompilationUnit or None), fallback, parse_error / parse_error_line.
        """
        stripped = strip_code(code, 'c')
        tree = {'code': code, 'lines': code.split('\n'), 'stripped': stripped,
                'ast': None, 'fallback': True, 'parse_error': None, 'parse_error_line': 1}
        javalang = self._get_javalang()
        if javalang:
            try:
                tree['ast'] = javalang.parse.parse(code)
                tree['fallback'] = False
            except RecursionError:
                tree['parse_error'] = 'code is nested too deeply for javalang'
            except Exception as e:
                pos = getattr(e, 'at', None)
                pos = getattr(pos, 'position', None) or getattr(e, 'position', None)
                desc = getattr(e, 'description', '') or str(e) or type(e).__name__
                if hasattr(pos, 'line'):
                    tree['parse_error_line'] = pos.line or 1
                elif isinstance(pos, tuple) and pos:
                    tree['parse_error_line'] = pos[0] or 1
                tree['parse_error'] = f"{type(e).__name__}: {desc}"
        return tree

    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract method definitions (bodies from the stripped source; modifiers from javalang if present)"""
        functions = find_functions(tree['stripped'])
        for f in functions:
            f['modifiers'] = f['mods'].split()
            f['complexity'] = count_decisions(f['body'], JAVA_DECISIONS)
            f['return_type'] = f['ret']
        if tree.get('ast') is not None:
            jl = self._get_javalang()
            by_name = {}
            for _, node in tree['ast'].filter(jl.tree.MethodDeclaration):
                line = node.position.line if node.position else 0
                by_name.setdefault(node.name, []).append((line, list(node.modifiers or [])))
            for f in functions:
                cands = by_name.get(f['name'].split('::')[-1], [])
                if cands:
                    best = min(cands, key=lambda c: abs(c[0] - f['line']))
                    f['modifiers'] = sorted(set(f['modifiers']) | set(best[1]))
        return functions

    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract class definitions"""
        functions = self.get_functions(tree)
        classes = []
        for c in class_blocks(tree['stripped']):
            methods = [f['name'] for f in functions if c['start_line'] <= f['line'] <= c['end_line']]
            classes.append({'name': c['name'], 'line': c['line'], 'end_line': c['end_line'],
                            'kind': c['kind'], 'methods': methods, 'extends': None,
                            'implements': [], 'modifiers': []})
        # Nested classes: only count methods not inside a nested class
        for c in classes:
            inner = [d for d in classes if d is not c and c['line'] < d['line'] <= c['end_line']]
            c['methods'] = [m for m, f in ((f['name'], f) for f in functions
                                           if c['line'] <= f['line'] <= c['end_line'])
                            if not any(d['line'] <= f['line'] <= d['end_line'] for d in inner)]
        return classes

    def count_complexity(self, tree: Any) -> int:
        """Calculate cyclomatic complexity (whole file)"""
        if tree.get('ast') is not None:
            jl = self._get_javalang().tree
            complexity = 1
            types = (jl.IfStatement, jl.WhileStatement, jl.DoStatement, jl.ForStatement,
                     jl.CatchClause, jl.TernaryExpression)
            for _, node in tree['ast']:
                if isinstance(node, types):
                    complexity += 1
                elif isinstance(node, jl.SwitchStatementCase):
                    complexity += len(node.case or []) or 1
                elif isinstance(node, jl.BinaryOperation) and node.operator in ('&&', '||'):
                    complexity += 1
            return complexity
        return count_decisions(tree['stripped'], JAVA_DECISIONS)
