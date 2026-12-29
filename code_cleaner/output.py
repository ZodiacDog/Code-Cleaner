"""
Code Cleaner - machine-readable output (v1.2)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

to_dict / to_json: Code Cleaner's own JSON format (stable keys, used by the fix loop).
to_sarif:          SARIF 2.1.0 (OASIS Static Analysis Results Interchange Format), readable
                   by GitHub code scanning, VS Code SARIF viewer and other tools.
"""

import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional

from .core.base import AnalysisResult, Issue, IssueSeverity, SEVERITY_ORDER

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "code-cleaner"
SARIF_TOOL_NAME = "Code Cleaner"   # SARIF driver name, same as hunt reports
TOOL_URI = "https://pypi.org/project/code-cleaner/"

SARIF_LEVEL = {IssueSeverity.CRITICAL: 'error', IssueSeverity.HIGH: 'error', IssueSeverity.MEDIUM: 'warning',
               IssueSeverity.LOW: 'note', IssueSeverity.INFO: 'note'}
# GitHub code scanning reads properties.security-severity (0.0-10.0) for security rules
SECURITY_SEVERITY = {IssueSeverity.CRITICAL: '9.5', IssueSeverity.HIGH: '7.5', IssueSeverity.MEDIUM: '5.0',
                     IssueSeverity.LOW: '2.0', IssueSeverity.INFO: '0.0'}


def _version() -> str:
    from . import __version__
    return __version__


def issue_to_dict(i: Issue) -> Dict[str, Any]:
    d = {
        'rule_id': i.effective_rule_id,
        'severity': i.severity.value,
        'category': i.category.value,
        'line': i.line,
        'column': i.column,
        'message': i.message,
        'cwe': i.cwe_id,
        'suggestion': i.suggestion,
        'code': i.code or '',
    }
    if i.trace:
        d['trace'] = list(i.trace)
    return d


def to_dict(r: AnalysisResult) -> Dict[str, Any]:
    counts = {s.value: 0 for s in IssueSeverity}
    for i in r.issues:
        counts[i.severity.value] += 1
    return {
        'file': r.file_path,
        'language': r.language.value,
        'quality_score': r.quality_score,
        'security_grade': r.security_grade,
        'security_score': r.security_score,
        'issue_counts': counts,
        'metrics': {k: v for k, v in r.metrics.items() if isinstance(v, (int, float, str, bool))},
        'issues': [issue_to_dict(i) for i in r.issues],
    }


def to_json(results: Iterable[AnalysisResult], indent: Optional[int] = 2, errors: Optional[List[Dict]] = None) -> str:
    results = list(results)
    payload = {
        'tool': TOOL_NAME,
        'version': _version(),
        'files': [to_dict(r) for r in results],
        'summary': {
            'files': len(results),
            'issues': sum(len(r.issues) for r in results),
            'min_quality_score': min((r.quality_score for r in results), default=None),
            'worst_security_grade': max((r.security_grade for r in results), default=None),
        },
    }
    if errors:
        payload['errors'] = errors
    return json.dumps(payload, indent=indent)

# 2.0.2: every SARIF rule carries help.text. A rule whose findings have no suggestion uses this
# guidance; any other rule without a suggestion falls back to its short description.
SARIF_RULE_HELP = {
    'taint-code-injection': 'Do not pass untrusted input to eval() or exec(); parse it with ast.literal_eval() or json.loads(), or map it to a fixed set of allowed operations.',
    'taint-command-injection': 'Pass an argument list without a shell (shell=False) and validate the untrusted input.',
    'taint-deserialization': 'Do not deserialize untrusted data with pickle or yaml.load(); use JSON or yaml.safe_load() and validate the result.',
    'architecture/function-missing-docstring': 'Add a docstring that describes what the function does, its parameters and what it returns.',
    'architecture/function-missing-jsdoc': 'Add a JSDoc comment that describes what the function does, its parameters and what it returns.',
    'security/os-command-execution': 'Avoid os.system(); use subprocess with an argument list and shell=False, and validate any input that reaches the command.',
    'security/dangerous-use-of-eval': 'Replace eval() with a safe parser such as ast.literal_eval() or json.loads(), and never evaluate untrusted input.',
    'security/command-execution-validate-inputs': 'Validate and escape every input that reaches the command, or pass arguments as a list instead of a shell string.',
    'security/raw-pointer-usage-requires-unsafe': 'Dereference raw pointers only inside an unsafe block with a // SAFETY: comment, or use references or smart pointers instead.',
    'security/file-operation-with-unwrap-handle-errors-properly': 'Handle file errors instead of calling unwrap(): use match, if let, or propagate the error with ?.',
    'security/ffi-boundary-ensure-safety-invariants': 'Document and check the safety invariants at the FFI boundary, and validate pointers and lengths coming from foreign code.',
    'logic/variable-assigned-but-never-used': 'Remove the unused assignment, or use the variable if it was meant to be used.',
    'logic/panic-in-library-code-return-result-instead': 'Return a Result or Option from library code instead of calling panic!(), so callers can handle the error.',
    'logic/console-log-should-be-removed-for-production': 'Remove the console.log() call, or replace it with a logger that is disabled in production.',
    'syntax/unbalanced-braces-brackets-parentheses': 'Fix the unmatched brace, bracket or parenthesis so the file parses.',
    'syntax/syntax-error': 'Fix the syntax error reported at this location so the file parses.',
    'syntax/mixed-tabs-and-spaces-in-indentation': 'Indent with either spaces or tabs consistently; in Python, use spaces.',
}


def _uri(path: str, base: Optional[str]) -> str:
    if not path:
        return 'stdin'
    p = path
    if base:
        try:
            p = os.path.relpath(path, base)
        except ValueError:
            p = path
    return p.replace(os.sep, '/')


def to_sarif(results: Iterable[AnalysisResult], base_dir: Optional[str] = None) -> Dict[str, Any]:
    """Build a SARIF 2.1.0 log (dict). Paths are made relative to base_dir when given and
    reported with uriBaseId SRCROOT."""
    results = list(results)
    rules: Dict[str, Dict[str, Any]] = {}
    rule_index: Dict[str, int] = {}
    sarif_results = []
    for r in results:
        uri = _uri(r.file_path, base_dir)
        for i in r.issues:
            rid = i.effective_rule_id
            if rid not in rule_index:
                if rid.startswith('taint-'):
                    desc = f"Untrusted input reaches a dangerous sink ({rid[6:].replace('-', ' ')})"
                else:
                    desc = re.sub(r'\s*\[tainted input:[^\]]*\]', '', i.message)[:200]
                rule = {
                    'id': rid,
                    'name': ''.join(w.capitalize() for w in rid.replace('/', '-').split('-') if w)[:80] or 'Finding',
                    'shortDescription': {'text': desc},
                    'defaultConfiguration': {'level': SARIF_LEVEL[i.severity]},
                    'properties': {'tags': [i.category.value], 'precision': 'medium'},
                }
                if i.category.value == 'security':
                    rule['properties']['security-severity'] = SECURITY_SEVERITY[i.severity]
                if i.cwe_id:
                    num = i.cwe_id.split('-')[-1]
                    rule['helpUri'] = f"https://cwe.mitre.org/data/definitions/{num}.html"
                    rule['properties']['tags'].append(f"external/cwe/cwe-{num}")
                rule['help'] = {'text': i.suggestion or SARIF_RULE_HELP.get(rid) or desc}
                rule_index[rid] = len(rules)
                rules[rid] = rule
            elif i.suggestion and not rules[rid].get('_suggested'):
                # The first occurrence had no suggestion: use the first suggestion a later one gives.
                rules[rid]['help'] = {'text': i.suggestion}
            if i.suggestion:
                rules[rid]['_suggested'] = True
            res = {
                'ruleId': rid,
                'ruleIndex': rule_index[rid],
                'level': SARIF_LEVEL[i.severity],
                'message': {'text': i.message + (f" Suggested fix: {i.suggestion}" if i.suggestion else '')},
                'locations': [{
                    'physicalLocation': {
                        'artifactLocation': {'uri': uri, **({'uriBaseId': 'SRCROOT'} if base_dir else {})},
                        'region': {'startLine': max(1, int(i.line)), **({'startColumn': i.column + 1} if i.column else {})},
                    }
                }],
                'properties': {'severity': i.severity.value, 'category': i.category.value,
                               **({'cwe': i.cwe_id} if i.cwe_id else {})},
            }
            if i.code:
                res['locations'][0]['physicalLocation']['region']['snippet'] = {'text': i.code[:500]}
            if i.trace:
                res['codeFlows'] = [{'threadFlows': [{'locations': [
                    {'location': {
                        'physicalLocation': {
                            'artifactLocation': {'uri': uri, **({'uriBaseId': 'SRCROOT'} if base_dir else {})},
                            'region': {'startLine': max(1, int(step.get('line', 1)))}},
                        'message': {'text': str(step.get('note', ''))}}}
                    for step in i.trace]}]}]
            sarif_results.append(res)
    run: Dict[str, Any] = {
        'tool': {'driver': {'name': SARIF_TOOL_NAME, 'version': _version(), 'semanticVersion': _version(),
                            'informationUri': TOOL_URI, 'rules': list(rules.values())}},
        'results': sarif_results,
        'columnKind': 'unicodeCodePoints',
    }
    if base_dir:
        run['originalUriBaseIds'] = {'SRCROOT': {'uri': 'file://' + os.path.abspath(base_dir).replace(os.sep, '/') + '/'}}
    for rule in rules.values():
        rule.pop('_suggested', None)
    return {'$schema': SARIF_SCHEMA, 'version': SARIF_VERSION, 'runs': [run]}


def to_text(results: Iterable[AnalysisResult]) -> str:
    out = []
    for r in results:
        out.append(f"{r.file_path or '<input>'} [{r.language.value}] quality {r.quality_score}/100, "
                   f"security {r.security_grade} ({r.security_score:.0f}), {len(r.issues)} issue(s)")
        for i in sorted(r.issues, key=lambda i: (i.line, SEVERITY_ORDER.get(i.severity, 9))):
            out.append(f"  {i.line:>5}  {i.severity.value.upper():<8} {i.effective_rule_id:<34} {i.message}")
    return '\n'.join(out)


def validate_sarif_structure(log: Dict[str, Any]) -> List[str]:
    """Structural check of the SARIF 2.1.0 properties this tool emits (required members and
    types from the OASIS spec). Returns a list of problems (empty = valid)."""
    errs = []

    def need(obj, key, typ, where):
        if not isinstance(obj, dict) or key not in obj:
            errs.append(f"{where}: missing '{key}'")
            return None
        if not isinstance(obj[key], typ):
            errs.append(f"{where}.{key}: expected {typ}")
            return None
        return obj[key]

    if log.get('version') != '2.1.0':
        errs.append("version must be '2.1.0'")
    runs = need(log, 'runs', list, 'log') or []
    for ri, run in enumerate(runs):
        w = f"runs[{ri}]"
        tool = need(run, 'tool', dict, w) or {}
        driver = need(tool, 'driver', dict, w + '.tool') or {}
        need(driver, 'name', str, w + '.tool.driver')
        rules = driver.get('rules', [])
        ids = []
        for k, rule in enumerate(rules):
            rid = need(rule, 'id', str, f"{w}.rules[{k}]")
            ids.append(rid)
            tags = rule.get('properties', {}).get('tags', [])
            if len(tags) != len(set(tags)):
                errs.append(f"{w}.rules[{k}]: tags must be unique")
            dc = rule.get('defaultConfiguration', {})
            if dc and dc.get('level') not in ('none', 'note', 'warning', 'error'):
                errs.append(f"{w}.rules[{k}]: bad level")
        if len(ids) != len(set(ids)):
            errs.append(f"{w}: duplicate rule ids")
        for k, res in enumerate(need(run, 'results', list, w) or []):
            rw = f"{w}.results[{k}]"
            msg = need(res, 'message', dict, rw) or {}
            need(msg, 'text', str, rw + '.message')
            if res.get('level') not in ('none', 'note', 'warning', 'error'):
                errs.append(f"{rw}: bad level")
            if 'ruleIndex' in res and not (0 <= res['ruleIndex'] < len(rules) and rules[res['ruleIndex']]['id'] == res.get('ruleId')):
                errs.append(f"{rw}: ruleIndex does not match ruleId")
            for li, loc in enumerate(res.get('locations', [])):
                pl = need(loc, 'physicalLocation', dict, f"{rw}.locations[{li}]") or {}
                need(need(pl, 'artifactLocation', dict, rw) or {}, 'uri', str, rw + '.artifactLocation')
                region = pl.get('region', {})
                if not isinstance(region.get('startLine', 1), int) or region.get('startLine', 1) < 1:
                    errs.append(f"{rw}: startLine must be an integer >= 1")
            for cf in res.get('codeFlows', []):
                for tf in need(cf, 'threadFlows', list, rw + '.codeFlows') or []:
                    if not need(tf, 'locations', list, rw + '.threadFlows'):
                        errs.append(f"{rw}: threadFlow without locations")
    return errs
