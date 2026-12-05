"""
Repository consistency tests (generated docs, metadata, examples).
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering
"""

import fnmatch
import re
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from code_cleaner import CodeCleaner, Language, __version__   # noqa: E402

try:
    import tomllib
except ImportError:          # Python < 3.11
    tomllib = None


MAIL = 'maesons' + 'farms'          # split so this file does not contain them itself
PHONE = '662-' + '295'


SKIP_DIRS = {'.git', 'build', 'dist', '__pycache__', '.eggs', '.tox', 'node_modules'}


def repo_files():
    """Files of the repository itself (no build output, virtualenvs or caches)."""
    for p in ROOT.rglob('*'):
        rel = p.relative_to(ROOT)
        if not p.is_file() or any(part in SKIP_DIRS or part.endswith('.egg-info') or 'venv' in part
                                  for part in rel.parts):
            continue
        yield p


SENTENCE = ("Code Cleaner was developed and created by ML Innovations Research Lab with the intention "
            "of eliminating the woes associated with garbage code.")


class TestRepository(unittest.TestCase):

    def test_attribution_sentence_everywhere(self):
        for name in ('NOTICE', 'README.md', 'AUTHORS.md', 'CITATION.cff', 'pyproject.toml'):
            self.assertIn(SENTENCE, (ROOT / name).read_text(encoding='utf-8'), name)
        notice = (ROOT / 'NOTICE').read_text(encoding='utf-8')
        self.assertIn('Korg (AI assistant, Grok Bot)', notice)
        r = subprocess.run([sys.executable, '-m', 'code_cleaner', 'version'], capture_output=True, text=True,
                           cwd=str(ROOT))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(SENTENCE, r.stdout)

    def test_license_is_apache_and_no_all_rights_reserved(self):
        lic = (ROOT / 'LICENSE').read_text(encoding='utf-8')
        self.assertIn('Apache License', lic)
        self.assertIn('Version 2.0, January 2004', lic)
        for p in repo_files():
            if p.suffix in ('.md', '.py', '.toml', '.cff', '.yml', '.yaml', ''):
                try:
                    text = p.read_text(encoding='utf-8')
                except (UnicodeDecodeError, OSError):
                    continue
                self.assertNotIn('All Rights ' + 'Reserved', text, str(p))

    def test_rules_doc_is_up_to_date(self):
        r = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'gen_rules_doc.py'), '--check'],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_rules_doc_covers_findings(self):
        """Every rule id produced on the test fixtures and examples is listed in docs/rules.md."""
        from tests.test_code_cleaner import BAD, CLEAN
        doc = (ROOT / 'docs' / 'rules.md').read_text(encoding='utf-8')
        ids = set(re.findall(r'^\| `([^`]+)`', doc, re.M))
        pats = [i for i in ids if '*' in i]
        cc = CodeCleaner(config={'style_rules': True})
        samples = [(lang, textwrap.dedent(code)) for lang, code in CLEAN.items()]
        samples += [(lang, textwrap.dedent(v[0])) for lang, v in BAD.items()]
        samples.append((Language.PYTHON, (ROOT / 'examples' / 'fixdemo' / 'app.py').read_text()))
        seen = set()
        for lang, code in samples:
            for i in cc.analyze(code, lang).issues:
                seen.add(i.effective_rule_id)
        missing = {s for s in seen if s not in ids and not any(fnmatch.fnmatchcase(s, p) for p in pats)}
        self.assertEqual(missing, set())
        self.assertGreater(len(seen), 30)

    @unittest.skipIf(tomllib is None, 'tomllib needs Python 3.11+')
    def test_pyproject_metadata(self):
        data = tomllib.loads((ROOT / 'pyproject.toml').read_text())
        proj = data['project']
        self.assertEqual(proj['version'], __version__)
        names = [a['name'] for a in proj['authors']]
        self.assertTrue(names[0].startswith('Michael L. McKnight'))
        self.assertEqual(proj['license'], 'Apache-2.0')
        self.assertTrue(any(n.startswith('Korg') for n in names))
        self.assertTrue(all('email' not in a for a in proj['authors'][1:]))
        self.assertEqual(set(proj['optional-dependencies']), {'js', 'java', 'treesitter', 'llm', 'toml', 'all'})

    def test_citation_and_authors(self):
        cff = (ROOT / 'CITATION.cff').read_text()
        self.assertIn('McKnight', cff)
        self.assertIn('Korg', cff)
        self.assertIn(f'version: "{__version__}"', cff)
        self.assertIn('Korg', (ROOT / 'AUTHORS.md').read_text())

    def test_contact_details_not_spread(self):
        """ML's email/phone stay in the original source headers only."""
        allowed = {p.relative_to(ROOT).as_posix() for p in (ROOT / 'code_cleaner').rglob('*.py')}
        allowed |= {'tests/test_code_cleaner.py', 'tests/test_all_languages.py', 'tests/stress_test_suite.py'}
        allowed |= {'README.md', 'CHANGELOG.md'}       # their v1.0/v1.1 header block, kept as it was
        allowed |= {f'docs/history/{n}' for n in ('PROGRESS.md', 'COMPLETION_LOG.md', 'SESSION_SUMMARY.md')}
        for p in repo_files():
            if p.suffix in ('.pyc', '.zip'):
                continue
            try:
                text = p.read_text(encoding='utf-8')
            except (UnicodeDecodeError, OSError):
                continue
            if MAIL in text or PHONE in text:
                self.assertIn(p.relative_to(ROOT).as_posix(), allowed)


if __name__ == '__main__':
    unittest.main()
