"""
Python Language Parser
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import ast
from typing import Any, List, Dict
from ..core.base import Language, LanguageParser


class PythonParser(LanguageParser):
    """Python AST parser"""
    
    def __init__(self):
        super().__init__(Language.PYTHON)
    
    def parse(self, code: str) -> Any:
        """Parse Python code into AST"""
        try:
            return ast.parse(code)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            # Return error info for syntax analysis (v1.1: also RecursionError etc., line never None)
            if isinstance(e, RecursionError):
                msg = "code is nested too deeply for the Python parser"
            else:
                msg = str(e) or type(e).__name__
            return {'error': msg, 'line': getattr(e, 'lineno', None) or 1,
                    'offset': getattr(e, 'offset', None) or 0,
                    'kind': type(e).__name__}
    
    def get_functions(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract function definitions"""
        if isinstance(tree, dict) and 'error' in tree:
            return []
        
        functions = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                functions.append({
                    'name': node.name,
                    'line': node.lineno,
                    'end_line': getattr(node, 'end_lineno', node.lineno),
                    'node': node,
                    'args': [arg.arg for arg in node.args.args],
                    'returns': ast.unparse(node.returns) if node.returns else None,
                    'decorators': [ast.unparse(d) for d in node.decorator_list],
                    'is_async': False
                })
            elif isinstance(node, ast.AsyncFunctionDef):
                functions.append({
                    'name': node.name,
                    'line': node.lineno,
                    'end_line': getattr(node, 'end_lineno', node.lineno),
                    'node': node,
                    'args': [arg.arg for arg in node.args.args],
                    'returns': ast.unparse(node.returns) if node.returns else None,
                    'decorators': [ast.unparse(d) for d in node.decorator_list],
                    'is_async': True
                })
        return functions
    
    def get_classes(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract class definitions"""
        if isinstance(tree, dict) and 'error' in tree:
            return []
        
        classes = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                methods = [n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                classes.append({
                    'name': node.name,
                    'line': node.lineno,
                    'node': node,
                    'bases': [ast.unparse(b) for b in node.bases],
                    'methods': methods,
                    'decorators': [ast.unparse(d) for d in node.decorator_list]
                })
        return classes
    
    def get_imports(self, tree: Any) -> List[Dict[str, Any]]:
        """Extract import statements"""
        if isinstance(tree, dict) and 'error' in tree:
            return []
        
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append({
                        'type': 'import',
                        'module': alias.name,
                        'alias': alias.asname,
                        'line': node.lineno
                    })
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    imports.append({
                        'type': 'from',
                        'module': node.module,
                        'name': alias.name,
                        'alias': alias.asname,
                        'line': node.lineno
                    })
        return imports
    
    def count_complexity(self, tree: Any) -> int:
        """Calculate cyclomatic complexity"""
        if isinstance(tree, dict) and 'error' in tree:
            return 0
        
        return node_complexity(tree)


DECISION_NODES = (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler,
                  ast.IfExp, ast.comprehension, ast.Assert)
FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def node_complexity(root: Any, skip_nested: bool = False) -> int:
    """Cyclomatic complexity: 1 + decision points (v1.1: BoolOp counts each extra operand,
    match-case counted, With no longer counted; skip_nested excludes inner functions)."""
    complexity = 1
    stack = list(ast.iter_child_nodes(root))
    while stack:
        node = stack.pop()
        if skip_nested and isinstance(node, FUNC_NODES):
            continue
        if isinstance(node, DECISION_NODES):
            complexity += 1
            if isinstance(node, ast.comprehension):
                complexity += len(node.ifs)
        elif isinstance(node, ast.BoolOp):
            complexity += len(node.values) - 1
        elif hasattr(ast, 'match_case') and isinstance(node, ast.match_case):
            complexity += 1
        stack.extend(ast.iter_child_nodes(node))
    return complexity
