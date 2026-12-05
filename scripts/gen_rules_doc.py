"""
Generate docs/rules.md from the source code (static analysis of the code_cleaner package).
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

    python scripts/gen_rules_doc.py            # writes docs/rules.md
    python scripts/gen_rules_doc.py --check    # exit 1 if docs/rules.md is out of date

Every finding has a rule id (Issue.effective_rule_id):
  * explicit ids (v1.2 rules and the opt-in style rules) are read from the rule_id arguments;
  * older (v1.0/v1.1) rules have derived ids '<category>/<slug of the message>', computed here
    with the same derive_rule_id() the analyzer uses. Message parts that vary at runtime are
    shown as {...}; quoted names and numbers do not change the id.
"""

import argparse
import ast
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from code_cleaner.core.base import Issue, IssueCategory, IssueSeverity, derive_rule_id  # noqa: E402

PKG = ROOT / 'code_cleaner'
SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
CATS = {c.name: c for c in IssueCategory}
LANG_OF_FILE = {
    'python': 'Python', 'javascript': 'JavaScript, TypeScript', 'typescript': 'TypeScript', 'java': 'Java', 'csharp': 'C#', 'cpp': 'C++',
    'sql': 'SQL', 'go': 'Go', 'ruby': 'Ruby', 'rust': 'Rust', 'html': 'HTML',
    'scrawl': 'SCRAWL',
}


def lang_of(path: Path) -> str:
    stem = path.stem.split('_')[0]
    if path.parent.name == 'languages':
        return LANG_OF_FILE.get(stem, stem)
    return {'ai_checks': 'all', 'py_taint': 'Python', 'cfamily': 'C-family', 'ts_rules': 'tree-sitter langs',
            'ts_specs': 'tree-sitter langs', 'ts_engine': 'tree-sitter langs', 'taint_fallback': 'all',
            'base': 'all', 'textutils': 'all'}.get(path.stem, 'all')


def sev_names(node) -> set:
    return {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute) and n.attr in SEVS} if node else set()


def cat_name(node):
    if isinstance(node, ast.Attribute) and node.attr in CATS:
        return node.attr
    if isinstance(node, ast.Name):
        return {'CAT_L': 'LOGIC', 'CAT_S': 'SECURITY', 'CAT_A': 'ARCHITECTURE', 'CAT_P': 'PERFORMANCE',
                'CAT_X': 'SYNTAX'}.get(node.id)
    return None


def render(node):
    """Message expression -> list of templates (runtime parts as {...})."""
    if node is None:
        return []
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        out = ''
        for v in node.values:
            out += v.value if isinstance(v, ast.Constant) else '{' + ast.unparse(v.value) + '}'
        return [out]
    if isinstance(node, ast.IfExp):
        return render(node.body) + render(node.orelse)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [a + b for a in render(node.left) for b in render(node.right)]
    return []


def rid_for(msg: str, cat: str) -> str:
    # runtime parts inside quotes are removed by derive_rule_id; unquoted ones become 'x'
    probe = re.sub(r"\{[^{}]*\}", "zzvarzz", msg)
    rid = derive_rule_id(Issue(severity=IssueSeverity.INFO, category=CATS[cat], message=probe, line=1))
    return re.sub(r'zzvarzz', '*', rid)


class Collector(ast.NodeVisitor):
    def __init__(self, path, rules):
        self.path, self.rules = path, rules
        self.func_stack = []

    def visit_FunctionDef(self, node):
        self.func_stack.append(node)
        self.generic_visit(node)
        self.func_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _sev_of_name(self, name):
        out = set()
        scope = self.func_stack[-1] if self.func_stack else None
        for n in ast.walk(scope) if scope else []:
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
                out |= sev_names(n.value)
            if isinstance(n, (ast.For, ast.comprehension)):
                tgt = n.target
                if any(isinstance(t, ast.Name) and t.id == name for t in ast.walk(tgt)):
                    out |= {'(table)'}
        return out

    def _loop_strings(self, name):
        """Messages from `for ..., name in (literal tuples)` in the enclosing function."""
        scope = self.func_stack[-1] if self.func_stack else None
        out = []
        for n in ast.walk(scope) if scope else []:
            if isinstance(n, ast.For) and isinstance(n.iter, (ast.Tuple, ast.List)) and any(
                    isinstance(t, ast.Name) and t.id == name for t in ast.walk(n.target)):
                for e in n.iter.elts:
                    out += [c.value for c in ast.walk(e) if isinstance(c, ast.Constant)
                            and isinstance(c.value, str) and ' ' in c.value]
        return out

    def add(self, rule_id, sevs, cat, msgs, node, kind):
        for m in msgs or ['(message built at runtime)']:
            rid = rule_id or (rid_for(m, cat) if cat and msgs else None)
            if rid is None:
                continue
            self.rules[rid].append({'sev': set(sevs), 'cat': cat, 'msg': m, 'lang': lang_of(self.path),
                                    'src': f"{self.path.relative_to(ROOT)}:{node.lineno}", 'kind': kind})

    def visit_Call(self, node):
        fn = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else '')
        kw = {k.arg: k.value for k in node.keywords}
        if fn == 'Issue':
            sev = kw.get('severity')
            sevs = sev_names(sev) or (self._sev_of_name(sev.id) if isinstance(sev, ast.Name) else set())
            cat = cat_name(kw.get('category'))
            rid = kw.get('rule_id')
            if rid is not None and not isinstance(rid, ast.Constant):
                self.generic_visit(node)       # computed id (e.g. f"taint-{kind}"): listed from its table
                return
            rid = rid.value if isinstance(rid, ast.Constant) and isinstance(rid.value, str) else None
            msgs = render(kw.get('message'))
            if not msgs and isinstance(kw.get('message'), ast.Name):
                msgs = self._loop_strings(kw['message'].id)
            if msgs or rid:
                self.add(rid, sevs, cat, msgs, node, 'issue')
        elif fn == '_issue' and len(node.args) >= 5:
            sevs = sev_names(node.args[0]) or (self._sev_of_name(node.args[0].id) if isinstance(node.args[0], ast.Name) else set())
            cat = cat_name(node.args[1])
            rid = node.args[4].value if isinstance(node.args[4], ast.Constant) else None
            msgs = render(node.args[2])
            if rid:
                self.add(rid, sevs or {'(varies)'}, cat, msgs, node, 'issue')
        elif fn == 'style' and node.args and isinstance(node.args[0], ast.Constant) and len(node.args) >= 3:
            self.add(node.args[0].value, {'INFO'}, cat_name(node.args[1]), render(node.args[2]), node, 'style')
        self.generic_visit(node)


def table_entries(path: Path, tree: ast.AST, rules):
    """Pattern tables: tuples holding a message string and a severity, consumed by an Issue(...)
    whose message is a variable. The category is taken from that consuming call."""
    consumers = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and getattr(n.func, 'id', '') == 'Issue':
            kw = {k.arg: k.value for k in n.keywords}
            if not render(kw.get('message')) and kw.get('message') is not None:
                consumers.append((n.lineno, cat_name(kw.get('category'))))
    if not consumers:
        return
    for n in ast.walk(tree):
        if isinstance(n, (ast.Tuple, ast.Dict)):
            elts = n.values if isinstance(n, ast.Dict) else n.elts
            sevs = set()
            for e in elts:
                if isinstance(e, ast.Attribute) and e.attr in SEVS:
                    sevs.add(e.attr)
                if isinstance(e, ast.IfExp):
                    sevs |= sev_names(e)
            strs = [e.value for e in elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            msgs = [s for s in strs if ' ' in s and not re.search(r'[\\\[\]^$|]', s) and not s.startswith('CWE')]
            if not sevs or not msgs:
                continue
            cat = next((cat_name(e) for e in elts if cat_name(e)), None)
            if cat is None:
                after = [c for ln, c in consumers if ln >= n.lineno and c]
                cat = after[0] if after else next((c for _, c in consumers if c), None)
            if cat:
                msg = msgs[0]
                rules[rid_for(msg, cat)].append({'sev': sevs, 'cat': cat, 'msg': msg, 'lang': lang_of(path),
                                                 'src': f"{path.relative_to(ROOT)}:{n.lineno}", 'kind': 'table'})


def explicit_tables(rules):
    from code_cleaner.core import ai_checks, ts_engine
    from code_cleaner.languages import scrawl_analyzer
    for rule, what in scrawl_analyzer.SYNTAX_RULES.items():
        rules[rule].append({'sev': {'HIGH'}, 'cat': 'SECURITY' if rule == 'scrawl-register-bounds' else 'SYNTAX', 'msg': f"Does not compile: {what}", 'lang': 'SCRAWL',
                            'src': 'code_cleaner/languages/scrawl_analyzer.py (SYNTAX_RULES)', 'kind': 'table'})
    for pat, kind, sev, rule in ai_checks.TOKEN_PATTERNS:
        rules[rule].append({'sev': {sev.name}, 'cat': 'SECURITY', 'msg': f"Hardcoded secret: {kind}", 'lang': 'all',
                            'src': 'code_cleaner/core/ai_checks.py (TOKEN_PATTERNS)', 'kind': 'table'})
    for kind, (cwe, sev, advice) in ts_engine.TAINT_KINDS.items():
        rules[f"taint-{kind}"].append({
            'sev': {sev.name}, 'cat': 'SECURITY',
            'msg': f"Untrusted input reaches a dangerous sink: {ts_engine.KIND_TITLES[kind]} ({cwe}). Fix: {advice}",
            'lang': 'Python, JS, TS, Java, C#, C++, Go, Ruby, Rust', 'src': 'code_cleaner/core/ts_engine.py (TAINT_KINDS)',
            'kind': 'taint'})


def collect():
    rules = defaultdict(list)
    for path in sorted(PKG.rglob('*.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        Collector(path, rules).visit(tree)
        table_entries(path, tree, rules)
    explicit_tables(rules)
    return rules


def sev_text(entries):
    s = set().union(*(e['sev'] for e in entries))
    named = [x for x in SEVS if x in s]
    return ' / '.join(named) if named else 'varies'


def build() -> str:
    rules = collect()
    groups = {'v1.2 rules (explicit ids)': [], 'Opt-in style rules (always INFO)': [], 'Rules with derived ids': []}
    for rid in sorted(rules):
        e = rules[rid]
        if any(x['kind'] == 'style' for x in e):
            groups['Opt-in style rules (always INFO)'].append(rid)
        elif '/' in rid:
            groups['Rules with derived ids'].append(rid)
        else:
            groups['v1.2 rules (explicit ids)'].append(rid)
    out = ["# Rules reference", "",
           "Generated from the source code by `python scripts/gen_rules_doc.py`. Do not edit by hand.", "",
           "Every finding carries a rule id (`Issue.effective_rule_id`; JSON `rule_id`; SARIF `ruleId`). Use it with",
           "`disabled_rules` / `--disable-rule` (every file), or in a `code-cleaner: ignore[rule-id]` comment on the",
           "finding's own line (see the README). Rules whose id contains `/` are the v1.0/v1.1 rules: their id is",
           "derived from the category and message (`derive_rule_id`), and runtime parts of the message are shown",
           "as `{...}`; where such a part ends up in the id it is shown as `*` (for example\n"
           "`security/hardcoded-*` covers `security/hardcoded-password`, `security/hardcoded-token`, ...).\n"
           "Severity is the severity at the report site. Taint tracking can *raise* the severity",
           "of a security finding on the same line; context such as literal-only arguments can lower it.", ""]
    total = 0
    for title, ids in groups.items():
        out += [f"## {title} ({len(ids)})", "", "| Rule id | Severity | Category | Language(s) | Message / description | Source |",
                "|---|---|---|---|---|---|"]
        for rid in ids:
            e = rules[rid]
            msgs = []
            for x in e:
                if x['msg'] not in msgs:
                    msgs.append(x['msg'])
            langs = sorted({x['lang'] for x in e})
            cats = sorted({(x['cat'] or '').lower() for x in e if x['cat']})
            msg = ' · '.join(m.replace('|', '\\|') for m in msgs[:3]) + (f" (+{len(msgs) - 3} variants)" if len(msgs) > 3 else '')
            srcs = sorted({x['src'] for x in e})
            src = srcs[0] + (f" (+{len(srcs) - 1})" if len(srcs) > 1 else '')
            out.append(f"| `{rid}` | {sev_text(e)} | {', '.join(cats)} | {', '.join(langs)} | {msg} | `{src}` |")
        out.append('')
        total += len(ids)
    out.insert(10, f"**{total} rule ids** in total.\n")
    return '\n'.join(out) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--output', default=str(ROOT / 'docs' / 'rules.md'))
    a = ap.parse_args()
    text = build()
    target = Path(a.output)
    if a.check:
        if not target.exists() or target.read_text(encoding='utf-8') != text:
            print(f"{target} is out of date; run python scripts/gen_rules_doc.py", file=sys.stderr)
            return 1
        print(f"{target} is up to date")
        return 0
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding='utf-8')
    print(f"wrote {target}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
