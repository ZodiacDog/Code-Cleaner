"""
TypeScript Language Analyzer
ML Innovations - M. L. McKnight
ml.innovations.research.lab@gmail.com | 662-295-2269
Pheba, Mississippi
December 2026
Co-author: Korg (AI assistant, Grok Bot) - TypeScript support

TypeScript is a superset of JavaScript, so every JavaScript rule applies unchanged (they run on
comment/string-stripped text, which type annotations do not disturb). On top of them:
  * typescript-ts-ignore    `@ts-ignore` / `@ts-nocheck` hide type errors (LOW)
  * typescript-explicit-any `any` annotations and `as any` casts (style rule, INFO)
With the tree-sitter TypeScript grammar installed, syntax errors, functions and taint tracking
come from the real syntax tree ('typescript' grammar, 'tsx' for .tsx files).
"""

import re
from typing import Any, List, Optional

from ..core.base import Language, LanguageAnalyzer, Issue, IssueSeverity, IssueCategory
from .javascript_analyzer import JavaScriptAnalyzer
from .typescript_parser import TypeScriptParser

TS_SUPPRESS = re.compile(r'(?://|/\*)\s*@ts-(ignore|nocheck)\b')
EXPLICIT_ANY = re.compile(r':\s*any\b(?!\s*[\w$])|\bas\s+any\b|<any>')
JSX_HINT = re.compile(r'</[A-Za-z][\w.]*\s*>|/>')


class TypeScriptAnalyzer(JavaScriptAnalyzer):
    """Complete 5-tier TypeScript code analyzer (the JavaScript rules plus TypeScript checks)"""

    TS_LANG = 'typescript'          # optional tree-sitter grammar ('tsx' for .tsx files)
    TS_ATTACH = True

    def __init__(self, config=None):
        LanguageAnalyzer.__init__(self, Language.TYPESCRIPT, TypeScriptParser(), config)

    def tree_sitter_grammar(self, code: str, file_path: str) -> Optional[str]:
        """'tsx' for .tsx files (and for path-less code that contains JSX), else 'typescript'."""
        path = (file_path or '').lower()
        if path.endswith('.tsx') or (not path and JSX_HINT.search(code)):
            return 'tsx'
        return 'typescript'

    def analyze_logic(self, code: str, tree: Any) -> List[Issue]:
        """Tier 2: the JavaScript logic rules plus TypeScript-specific checks"""
        issues = super().analyze_logic(code, tree)
        for i, line in enumerate(code.split('\n'), 1):
            m = TS_SUPPRESS.search(line)
            if m:
                issues.append(Issue(
                    severity=IssueSeverity.LOW, category=IssueCategory.LOGIC,
                    message=f"TypeScript errors suppressed with @ts-{m.group(1)}",
                    line=i, rule_id='typescript-ts-ignore',
                    suggestion="Fix the type error, or use @ts-expect-error with a reason"))
        for i, line in enumerate(tree['stripped'].split('\n'), 1):
            if EXPLICIT_ANY.search(line):
                issues += self.style('typescript-explicit-any', IssueCategory.LOGIC,
                                     "Explicit 'any' turns off type checking", i,
                                     suggestion="Use a precise type or 'unknown'")
        return issues
