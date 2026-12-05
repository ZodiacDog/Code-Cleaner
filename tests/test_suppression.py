"""
Code Cleaner - tests for inline suppression comments (# code-cleaner: ignore[rule-id])
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, engineering

    python -m unittest tests.test_suppression -v
"""

import io
import json
import os
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from code_cleaner import CodeCleaner, Language, cli          # noqa: E402
from code_cleaner.core import suppress                       # noqa: E402

L = Language
EVAL = 'security/dangerous-use-of-eval'


def src(s):
    return textwrap.dedent(s).lstrip('\n')


def lines_with(result, rule):
    return sorted(i.line for i in result.issues if i.effective_rule_id == rule)


class TestDirectiveParsing(unittest.TestCase):

    def test_forms(self):
        code = src('''
            a = 1  # code-cleaner: ignore[rule-a]
            b = 2  # code-cleaner: ignore[rule-a, rule-b ,taint-*]
            c = 3  # code-cleaner: ignore
            d = 4  # code-cleaner: ignore[]
            e = 5  # CODE-CLEANER: IGNORE[rule-a]
            f = 6  # code-cleaner: ignored[rule-a]
            g = 7  # code-cleaner: ignore-file
            h = 8  # nothing here
        ''')
        t = suppress.directives(code, ('#',))
        self.assertEqual(t[1], {'rule-a'})
        self.assertEqual(t[2], {'rule-a', 'rule-b', 'taint-*'})
        self.assertIsNone(t[3])
        self.assertIsNone(t[4])          # empty list = every rule
        self.assertEqual(t[5], {'rule-a'})
        self.assertNotIn(6, t)           # not the directive
        self.assertNotIn(7, t)
        self.assertNotIn(8, t)

    def test_marker_must_belong_to_the_language(self):
        self.assertEqual(suppress.directives('x = 1  // code-cleaner: ignore', ('#',)), {})
        self.assertEqual(suppress.directives('x = 1;  # code-cleaner: ignore', ('//', '/*', '*')), {})
        self.assertIn(1, suppress.directives('x = 1;  /* code-cleaner: ignore[r] */', ('//', '/*', '*')))
        # a bare '*' (block-comment continuation, multiplication) never introduces a suppression
        self.assertEqual(suppress.directives('y = x * code-cleaner: ignore', ('//', '/*', '*')), {})


class TestPythonSuppression(unittest.TestCase):

    CODE = src('''
        def run(expr):
            """Evaluate."""
            a = eval(expr)
            b = eval(expr)  # code-cleaner: ignore[security/dangerous-use-of-eval]
            c = eval(expr)  # code-cleaner: ignore[security/some-other-rule]
            d = eval(expr)  # code-cleaner: ignore
            e = eval(expr)  # code-cleaner: ignore[taint-*, security/dangerous-use-*]
            return a, b, c, d, e
    ''')

    def test_suppressed_neighbour_and_wrong_id(self):
        r = CodeCleaner().analyze(self.CODE, L.PYTHON)
        # line 3: no comment (reported); 4: matching id (dropped); 5: wrong id (still reported);
        # 6: bare ignore (dropped); 7: wildcard (dropped)
        self.assertEqual(lines_with(r, EVAL), [3, 5])
        self.assertEqual(r.metrics['suppressed'], 3)

    def test_bare_ignore_drops_every_finding_on_the_line(self):
        code = 'import os\napi_key = "sk_live_abcdefghijklmnop1234"  # code-cleaner: ignore\n'
        noisy = CodeCleaner().analyze(code.replace('  # code-cleaner: ignore', ''), L.PYTHON)
        self.assertTrue([i for i in noisy.issues if i.line == 2])
        quiet = CodeCleaner().analyze(code, L.PYTHON)
        self.assertEqual([i for i in quiet.issues if i.line == 2], [])

    def test_score_reflects_suppression(self):
        plain = CodeCleaner().analyze(self.CODE.replace('# code-cleaner', '# note'), L.PYTHON)
        r = CodeCleaner().analyze(self.CODE, L.PYTHON)
        self.assertGreater(r.quality_score, plain.quality_score)
        self.assertNotIn('suppressed', plain.metrics)

    def test_config_switch_off(self):
        r = CodeCleaner(config={'inline_suppressions': False}).analyze(self.CODE, L.PYTHON)
        self.assertEqual(lines_with(r, EVAL), [3, 4, 5, 6, 7])


class TestOtherLanguages(unittest.TestCase):

    def check(self, lang, code, rule, expect, config=None):
        r = CodeCleaner(config=config).analyze(src(code), lang)
        self.assertEqual(lines_with(r, rule), expect, [(i.line, i.effective_rule_id) for i in r.issues])

    JS = '''
        function run(expr) {
          const a = eval(expr);
          const b = eval(expr); // code-cleaner: ignore[security/dangerous-use-of-eval]
          const c = eval(expr); // code-cleaner: ignore[security/wrong-rule]
          const d = eval(expr); /* code-cleaner: ignore */
          return [a, b, c, d];
        }
        module.exports = { run };
    '''

    def test_javascript_line_and_block_comment(self):
        self.check(L.JAVASCRIPT, self.JS, EVAL, [2, 4])

    def test_javascript_without_tree_sitter(self):
        self.check(L.JAVASCRIPT, self.JS, EVAL, [2, 4], config={'tree_sitter': False})

    def test_hash_comment_in_javascript_does_not_suppress(self):
        self.check(L.JAVASCRIPT, self.JS.replace('// code-cleaner', '# code-cleaner'), EVAL, [2, 3, 4])

    def test_go(self):
        self.check(L.GO, '''
            package main

            import "os/exec"

            // Run runs x.
            func Run(x string) {
            \texec.Command("sh", "-c", x).Run() // code-cleaner: ignore[security/command-injection-risk]
            \texec.Command("sh", "-c", x).Run()
            }
        ''', 'security/command-injection-risk', [8], config={'tree_sitter': False})

    def test_ruby_hash(self):
        self.check(L.RUBY, '''
            def run(x)
              eval(x) # code-cleaner: ignore[security/eval-is-extremely-dangerous]
              eval(x)
            end
        ''', 'security/eval-is-extremely-dangerous', [3], config={'tree_sitter': False})

    def test_sql_double_dash(self):
        rule = 'syntax/avoid-select-specify-columns-explicitly'
        self.check(L.SQL, '''
            SELECT * FROM users; -- code-cleaner: ignore[syntax/avoid-select-specify-columns-explicitly]
            SELECT * FROM users;
        ''', rule, [2])

    def test_html_comment(self):
        rule = 'logic/image-missing-alt-attribute'
        self.check(L.HTML, '''
            <!DOCTYPE html>
            <html lang="en"><head><meta charset="utf-8"><title>t</title></head><body>
            <img src="a.png"> <!-- code-cleaner: ignore[logic/image-missing-alt-attribute] -->
            <img src="b.png">
            </body></html>
        ''', rule, [4])

    def test_scrawl_hash(self):
        code = (ROOT / 'examples' / 'scrawl' / 'identity_chain.rosetta').read_text(encoding='utf-8')
        lines = code.split('\n')
        n = next(k for k, t in enumerate(lines, 1) if 'identity.verify' in t and not t.lstrip().startswith('#'))
        before = CodeCleaner(config={'scrawl_compiler': 'off'}).analyze(code, L.SCRAWL)
        self.assertIn(n, lines_with(before, 'scrawl-verify-unchecked'))
        lines[n - 1] += '  # code-cleaner: ignore[scrawl-verify-unchecked]'
        after = CodeCleaner(config={'scrawl_compiler': 'off'}).analyze('\n'.join(lines), L.SCRAWL)
        self.assertNotIn(n, lines_with(after, 'scrawl-verify-unchecked'))


class TestCLI(unittest.TestCase):

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_no_inline_suppressions_flag(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'a.py')
            with open(p, 'w', encoding='utf-8') as fh:
                fh.write(TestPythonSuppression.CODE)
            code, out, _ = self.run_cli('analyze', p, '--format', 'json', '--fail-on', 'critical')
            data = json.loads(out)
            evals = [i['line'] for f in data['files'] for i in f['issues'] if i['rule_id'] == EVAL]
            self.assertEqual(evals, [3, 5])
            self.assertEqual(code, 1)
            _, out, _ = self.run_cli('analyze', p, '--format', 'json', '--no-inline-suppressions')
            data = json.loads(out)
            evals = [i['line'] for f in data['files'] for i in f['issues'] if i['rule_id'] == EVAL]
            self.assertEqual(evals, [3, 4, 5, 6, 7])


if __name__ == '__main__':
    unittest.main()
