"""
Code Cleaner - tests for project defaults from [tool.code-cleaner] in pyproject.toml
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, engineering

    python -m unittest tests.test_config -v

Tests that parse TOML are skipped when neither tomllib (Python 3.11+) nor tomli is available;
the "no TOML reader" path is tested on every version with a patched loader.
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
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from code_cleaner import cli, config        # noqa: E402

HAVE_TOML = config.toml_loader() is not None

APP = textwrap.dedent('''
    def run(expr):
        """Evaluate."""
        # TODO: validate
        return eval(expr)
''').lstrip('\n')


class Project:
    """A temporary project folder with app.py, tests/test_app.py and an optional pyproject.toml."""

    def __init__(self, pyproject=None):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.makedirs(os.path.join(self.root, 'tests'))
        self.write('app.py', APP)
        self.write('tests/test_app.py', APP)
        if pyproject is not None:
            self.write('pyproject.toml', textwrap.dedent(pyproject))

    def write(self, rel, text):
        with open(os.path.join(self.root, rel), 'w', encoding='utf-8') as fh:
            fh.write(text)

    def close(self):
        self._tmp.cleanup()


def run_cli(*argv, cwd=None):
    out, err = io.StringIO(), io.StringIO()
    old = os.getcwd()
    try:
        if cwd:
            os.chdir(cwd)
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(argv))
    finally:
        os.chdir(old)
    return code, out.getvalue(), err.getvalue()


def rules(out):
    data = json.loads(out)
    return {os.path.basename(f['file']): sorted({i['rule_id'] for i in f['issues']}) for f in data['files']}


PYPROJECT = '''
    [project]
    name = "demo"

    [tool.code-cleaner]
    exclude = ["tests/*"]
    disable-rule = ["ai-todo-comment"]
    fail-on = "high"
    min-score = 10
'''


@unittest.skipUnless(HAVE_TOML, 'needs tomllib (Python 3.11+) or tomli')
class TestFileOptions(unittest.TestCase):

    def setUp(self):
        self.p = Project(PYPROJECT)
        self.addCleanup(self.p.close)

    def test_file_only(self):
        code, out, err = run_cli('analyze', '.', '--format', 'json', cwd=self.p.root)
        found = rules(out)
        self.assertEqual(list(found), ['app.py'])                     # tests/* excluded by the file
        self.assertNotIn('ai-todo-comment', found['app.py'])          # disabled by the file
        self.assertIn('security/dangerous-use-of-eval', found['app.py'])
        self.assertEqual(code, 1)                                     # fail-on = "high" from the file
        self.assertIn('at or above high', err)

    def test_found_from_a_subfolder(self):
        code, out, _ = run_cli('analyze', os.path.join('..', 'app.py'), '--format', 'json',
                               cwd=os.path.join(self.p.root, 'tests'))
        self.assertNotIn('ai-todo-comment', rules(out)['app.py'])
        self.assertEqual(code, 1)

    def test_cli_overrides_file(self):
        code, out, err = run_cli('analyze', '.', '--format', 'json', '--fail-on', 'none', cwd=self.p.root)
        self.assertEqual(code, 0)                                     # CLI fail-on wins
        code, _, err = run_cli('analyze', '.', '--fail-on', 'none', '--min-score', '99', cwd=self.p.root)
        self.assertEqual(code, 1)                                     # CLI min-score wins over 10
        self.assertIn('< 99', err)

    def test_cli_lists_are_added_to_file_lists(self):
        _, out, _ = run_cli('analyze', '.', '--format', 'json', '--fail-on', 'none',
                            '--disable-rule', 'security/dangerous-use-of-eval', cwd=self.p.root)
        found = rules(out)['app.py']
        self.assertNotIn('ai-todo-comment', found)
        self.assertNotIn('security/dangerous-use-of-eval', found)

    def test_no_config_flag(self):
        code, out, _ = run_cli('analyze', '.', '--format', 'json', '--no-config', cwd=self.p.root)
        found = rules(out)
        self.assertIn('test_app.py', found)
        self.assertIn('ai-todo-comment', found['app.py'])
        self.assertEqual(code, 0)

    def test_project_root_selects_the_file(self):
        other = Project()
        self.addCleanup(other.close)
        code, out, _ = run_cli('analyze', os.path.join(other.root, 'app.py'), '--format', 'json',
                               '--project-root', self.p.root, cwd=other.root)
        self.assertNotIn('ai-todo-comment', rules(out)['app.py'])
        self.assertEqual(code, 1)

    def test_fix_command_reads_the_file(self):
        self.p.write('pyproject.toml', '[tool.code-cleaner]\nmin-score = 10\nfail-on = "none"\n')
        code, _, err = run_cli('fix', 'app.py', '--provider', 'mock', '--max-iterations', '1',
                               '-o', os.path.join(self.p.root, 'fixed.py'), cwd=self.p.root)
        self.assertEqual(code, 0, err)

    def test_booleans_and_underscore_keys(self):
        self.p.write('pyproject.toml', '[tool.code-cleaner]\nai_checks = false\ntaint = false\n')
        _, out, _ = run_cli('analyze', 'app.py', '--format', 'json', cwd=self.p.root)
        self.assertFalse([r for r in rules(out)['app.py'] if r.startswith('ai-')])

    def test_known_modules(self):
        self.p.write('app.py', 'import surely_not_a_real_pkg_xyz\n')
        _, out, _ = run_cli('analyze', 'app.py', '--format', 'json', '--no-config', cwd=self.p.root)
        self.assertIn('ai-hallucinated-import', rules(out)['app.py'])
        self.p.write('pyproject.toml', '[tool.code-cleaner]\nknown-modules = ["surely_not_a_real_pkg_xyz"]\n')
        _, out, _ = run_cli('analyze', 'app.py', '--format', 'json', cwd=self.p.root)
        self.assertNotIn('ai-hallucinated-import', rules(out)['app.py'])
        _, out, _ = run_cli('analyze', 'app.py', '--format', 'json', '--no-config',
                            '--known-module', 'surely_not_a_real_pkg_xyz', cwd=self.p.root)
        self.assertNotIn('ai-hallucinated-import', rules(out)['app.py'])

    def test_unknown_key_warns(self):
        self.p.write('pyproject.toml', '[tool.code-cleaner]\nfail-on = "none"\nbogus = 1\n')
        code, _, err = run_cli('analyze', 'app.py', cwd=self.p.root)
        self.assertEqual(code, 0)
        self.assertIn("unknown option 'bogus'", err)

    def test_invalid_values_exit_2(self):
        for body in ('fail-on = "sometimes"', 'min-score = 150', 'exclude = 3', 'taint = "no"',
                     '[[tool.code-cleaner.x]', 'min-score = true'):
            self.p.write('pyproject.toml', '[tool.code-cleaner]\n' + body + '\n')
            code, _, err = run_cli('analyze', 'app.py', cwd=self.p.root)
            self.assertEqual(code, 2, body)
            self.assertIn('pyproject.toml', err)


class TestNoFile(unittest.TestCase):

    def test_no_pyproject(self):
        p = Project()
        self.addCleanup(p.close)
        with mock.patch.object(config, 'find_pyproject', return_value=None):
            code, out, err = run_cli('analyze', '.', '--format', 'json', cwd=p.root)
        self.assertEqual(code, 0)
        self.assertEqual(sorted(rules(out)), ['app.py', 'test_app.py'])
        self.assertEqual(err, '')

    def test_pyproject_without_table(self):
        p = Project('[project]\nname = "demo"\n')
        self.addCleanup(p.close)
        code, out, err = run_cli('analyze', '.', '--format', 'json', cwd=p.root)
        self.assertEqual(code, 0)
        self.assertIn('ai-todo-comment', rules(out)['app.py'])
        self.assertEqual(err, '')

    def test_no_toml_reader_skips_with_a_note(self):
        p = Project(PYPROJECT)
        self.addCleanup(p.close)
        with mock.patch.object(config, 'toml_loader', return_value=None):
            code, out, err = run_cli('analyze', '.', '--format', 'json', cwd=p.root)
        self.assertEqual(code, 0)                                     # file options not applied
        self.assertIn('test_app.py', rules(out))
        self.assertIn('[tool.code-cleaner] skipped', err)
        self.assertIn('tomli', err)

    def test_find_pyproject_walks_up(self):
        p = Project('[tool.code-cleaner]\n')
        self.addCleanup(p.close)
        self.assertEqual(os.path.realpath(config.find_pyproject(os.path.join(p.root, 'tests'))),
                         os.path.realpath(os.path.join(p.root, 'pyproject.toml')))
        self.assertIsNone(config.find_pyproject(project_root=os.path.join(p.root, 'tests')))


class TestApplyToArgs(unittest.TestCase):
    """Precedence rules without TOML parsing (runs on every Python version)."""

    def test_precedence(self):
        args = cli.build_parser().parse_args(['analyze', 'x', '--fail-on', 'low', '--exclude', 'a/*',
                                              '--enable-rule', 'r1'])
        values, warnings = config.parse_table('pyproject.toml', {
            'fail-on': 'high', 'min-score': 80, 'exclude': ['vendor/*'], 'enable-rule': ['r2'],
            'style_rules': True, 'tree-sitter': False, 'inline-suppressions': False})
        self.assertEqual(warnings, [])
        config.apply_to_args(args, values)
        self.assertEqual(args.fail_on, 'low')
        self.assertEqual(args.min_score, 80.0)
        self.assertEqual(args.exclude, ['vendor/*', 'a/*'])
        self.assertEqual(args.enable_rule, ['r1'])
        self.assertTrue(args.style_rules)
        self.assertTrue(args.no_tree_sitter)
        self.assertTrue(args.no_inline_suppressions)


if __name__ == '__main__':
    unittest.main()
