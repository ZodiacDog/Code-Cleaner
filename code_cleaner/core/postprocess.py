"""
Code Cleaner - v1.2 post-processing pipeline
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Runs after the five pattern/AST tiers of each analyzer:
  1. tree-sitter rule ports (when installed): syntax, call-based security rules, SQL statements
  2. taint tracking: Python (ast), tree-sitter engine, or the pattern-based fallback
  3. AI-mistake checks
  4. de-duplication that keeps the most severe copy of a finding
"""

import ast
import threading
from typing import Any, List, Optional

from .base import Issue, IssueSeverity, IssueCategory, Language, SEVERITY_ORDER

TS_LANGS = {Language.CSHARP: 'csharp', Language.CPP: 'cpp', Language.GO: 'go', Language.RUBY: 'ruby',
            Language.RUST: 'rust', Language.SQL: 'sql', Language.JAVASCRIPT: 'javascript',
            Language.TYPESCRIPT: 'typescript', Language.JAVA: 'java'}


_local = threading.local()


def _functions(analyzer, tree) -> list:
    """parser.get_functions(tree), computed at most once per analysis (per thread)."""
    hit = getattr(_local, 'funcs', None)
    if hit is not None and hit[0] is analyzer and hit[1] is tree:
        return hit[2]
    try:
        funcs = analyzer.parser.get_functions(tree) or []
    except Exception:
        funcs = []
    _local.funcs = (analyzer, tree, funcs)
    return funcs


def _release() -> None:
    _local.funcs = None


def _tree_sitter_rules(lang: Language, ts_name: str, ts_tree, code: str, taint: bool,
                       issues: List[Issue]) -> List[Issue]:
    """Steps 1 and 2 on the tree-sitter path: rule ports, real syntax errors and taint."""
    from . import ts_rules
    if lang == Language.SQL:
        return ts_rules.refine_sql(ts_tree, issues)
    if lang in (Language.JAVASCRIPT, Language.TYPESCRIPT, Language.JAVA):   # JS, Java: rules stay on esprima/javalang
        if lang == Language.TYPESCRIPT:     # no esprima for TypeScript: real syntax errors come from here
            issues = ts_rules.refine_syntax(ts_name, ts_tree, issues)
        if taint:
            issues = ts_rules.refine_security(ts_name, ts_tree, code, issues, True, replace=False)
        return issues
    issues = ts_rules.refine_syntax(ts_name, ts_tree, issues)
    return ts_rules.refine_security(ts_name, ts_tree, code, issues, taint, replace=True)


def post_process(analyzer, code: str, tree: Any, ts_tree, issues: List[Issue]) -> List[Issue]:
    cfg = analyzer.config
    lang = analyzer.language
    file_path = getattr(analyzer, '_file_path', '') or ''
    ts_name = TS_LANGS.get(lang)
    if ts_tree is not None and lang == Language.TYPESCRIPT:
        ts_name = ts_tree.lang          # 'typescript' or 'tsx'

    # 1. tree-sitter rule ports + 2. taint
    if ts_tree is not None and ts_name:
        issues = _tree_sitter_rules(lang, ts_name, ts_tree, code, cfg.taint, issues)
    elif cfg.taint and lang == Language.PYTHON and isinstance(tree, ast.AST):
        from .py_taint import python_taint
        issues = python_taint(tree, code, issues)
    elif cfg.taint and ts_name and lang != Language.SQL:
        from .taint_fallback import fallback_taint
        funcs = _functions(analyzer, tree)
        issues = fallback_taint(ts_name, code, [f.get('line', 0) for f in funcs], issues)

    # 3. AI-mistake checks
    if cfg.ai_checks:
        from . import ai_checks
        new: List[Issue] = []
        if lang == Language.PYTHON:
            if isinstance(tree, ast.AST):
                new += ai_checks.python_checks(tree, code, file_path, cfg)
            new += ai_checks.comment_checks(code, 'python')
            new += ai_checks.string_placeholder_checks(code, 'python')
            new += ai_checks.secret_checks(code, 'python', issues)
        else:
            new += ai_checks.text_checks(lang, code, issues)
            if lang in (Language.GO, Language.RUST, Language.CPP, Language.JAVASCRIPT, Language.TYPESCRIPT):
                new += ai_checks.unused_function_checks(lang, code, _functions(analyzer, tree))
            if lang in (Language.JAVASCRIPT, Language.TYPESCRIPT):
                new += ai_checks.js_import_checks(code, file_path, cfg)
            if ts_tree is not None and ts_name in ai_checks.TS_BLOCKS:
                new += ai_checks.ts_unreachable(ts_tree, ts_name)
        # do not repeat what a v1.0/v1.1 rule already reported on the same line
        have = {(i.line, i.category) for i in issues if i.rule_id is None or not i.rule_id.startswith('ai-')}
        for i in new:
            if i.rule_id in ('ai-unreachable-code',) and any(
                    j.line == i.line and 'nreachable' in j.message for j in issues):
                continue
            if i.rule_id in ('ai-not-implemented', 'ai-debug-print') and (i.line, i.category) in have:
                continue
            if i.rule_id in ('ai-secret-token', 'ai-high-entropy-secret', 'ai-private-key') and any(
                    j.line == i.line and j.cwe_id == 'CWE-798' for j in issues):
                continue
            issues.append(i)

    _release()

    # 4. keep the most severe copy of identical (line, message, category) findings
    best = {}
    order = []
    for i in issues:
        k = (i.line, i.message, i.category)
        if k not in best:
            best[k] = i
            order.append(k)
        elif SEVERITY_ORDER.get(i.severity, 9) < SEVERITY_ORDER.get(best[k].severity, 9):
            best[k] = i
    return [best[k] for k in order]
