"""
Code Cleaner v1.2 - tests for the v1.2 features
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

    python -m unittest tests.test_v12 -v

Covers: tree-sitter path vs pattern-based fallback, taint tracking (Python, JavaScript and
the tree-sitter languages), AI-mistake checks, rule ids / disabled_rules, JSON + SARIF 2.1.0
output, the fix loop (mock provider, no network) and the CLI (exit codes, formats).
Tree-sitter tests are skipped when the grammars are not installed; the fallback-path tests
always run (they force tree_sitter=False).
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

from code_cleaner import CodeCleaner, Language, IssueSeverity, __version__   # noqa: E402
from code_cleaner.core import treesitter                                      # noqa: E402
from code_cleaner.core.base import Issue, IssueCategory                       # noqa: E402
from code_cleaner import output, fixloop, cli                                 # noqa: E402

L = Language
CRIT, HIGH, MED, LOW, INFO = (IssueSeverity.CRITICAL, IssueSeverity.HIGH, IssueSeverity.MEDIUM,
                              IssueSeverity.LOW, IssueSeverity.INFO)


def ts(name):
    # tree-sitter grammar installed AND not switched off with CODE_CLEANER_NO_TREESITTER
    return treesitter.available(name) and CodeCleaner().config.use_tree_sitter()


def src(s):
    return textwrap.dedent(s).lstrip('\n')


TS_CC = CodeCleaner()
FB_CC = CodeCleaner(config={'tree_sitter': False})


def find(result, rule=None, line=None, sev=None, contains=None):
    out = []
    for i in result.issues:
        if rule is not None and i.effective_rule_id != rule:
            continue
        if line is not None and i.line != line:
            continue
        if sev is not None and i.severity != sev:
            continue
        if contains is not None and contains not in i.message:
            continue
        out.append(i)
    return out


# ---------------------------------------------------------------------------
# Samples
# ---------------------------------------------------------------------------

GO_HANDLER = src('''
    package main

    import (
    	"net/http"
    	"os/exec"
    )

    func handler(w http.ResponseWriter, r *http.Request) {
    	q := r.URL.Query().Get("q")
    	exec.Command(
    		"sh", "-c", q).Run()
    	query := "SELECT * FROM t WHERE id = " + q
    	db.Query(query)
    }
''')

CPP_DECL = src('''
    #include <cstdio>
    #include <cstdlib>
    int system(const char* s);
    int main(int argc, char** argv) {
        char buf[64];
        fgets(buf, sizeof(buf), stdin);
        system(buf);
        printf(
            argv[1]);
        return 0;
    }
''')

RUBY_HASH = src('''
    class C
      def show
        q = params[:q]
        h = {eval: 1}
        system("ls #{q}")
      end
    end
''')

RUST_CMD = src('''
    use std::process::Command;
    fn main() {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).unwrap();
        Command::new("sh").arg("-c").arg(&s).output().unwrap();
    }
''')

CSHARP_CTRL = src('''
    public class HomeController : Controller
    {
        [HttpGet]
        public IActionResult Run(string input)
        {
            var sql = "SELECT * FROM t WHERE id = " + input;
            var cmd = new SqlCommand(sql, conn);
            return Ok();
        }
    }
''')

SQL_SUBQ = src('''
    UPDATE t SET a = (SELECT b FROM u WHERE u.id = 1);
    DELETE FROM dbo.records r;
    SELECT id FROM t WHERE id = 1;
''')

JS_ROUTE = src('''
    const express = require('express');
    const { exec } = require('child_process');
    const app = express();
    app.get('/x', (req, res) => {
      const id = req.query.id;
      let cmd = "ls " + id;
      exec(cmd, () => {});
      document.getElementById("a").innerHTML = id;
      exec("ls -l");
    });
    module.exports = app;
''')


# ---------------------------------------------------------------------------
# 1. tree-sitter vs fallback
# ---------------------------------------------------------------------------

class TestTreeSitterPaths(unittest.TestCase):

    def test_disable_switches(self):
        cfg = CodeCleaner(config={'tree_sitter': False}).config
        self.assertFalse(cfg.use_tree_sitter())
        with mock.patch.dict(os.environ, {'CODE_CLEANER_NO_TREESITTER': '1'}):
            self.assertFalse(CodeCleaner().config.use_tree_sitter())

    def test_env_var_equals_config_switch(self):
        with mock.patch.dict(os.environ, {'CODE_CLEANER_NO_TREESITTER': '1'}):
            env_r = CodeCleaner().analyze(GO_HANDLER, L.GO)
        cfg_r = FB_CC.analyze(GO_HANDLER, L.GO)
        self.assertEqual([(i.line, i.message, i.severity) for i in env_r.issues],
                         [(i.line, i.message, i.severity) for i in cfg_r.issues])

    def test_fallback_go_still_reports(self):
        r = FB_CC.analyze(GO_HANDLER, L.GO)
        self.assertTrue(find(r, line=10, contains='Command injection'))
        self.assertTrue(find(r, rule='taint-sql-injection', line=13))

    @unittest.skipUnless(ts('go'), 'tree-sitter-go not installed')
    def test_ts_go_multiline_exec_is_tainted_critical(self):
        r = TS_CC.analyze(GO_HANDLER, L.GO)
        hit = find(r, rule='taint-command-injection', line=10, sev=CRIT)
        self.assertTrue(hit, r.issues)
        self.assertTrue(hit[0].trace)
        self.assertTrue(find(r, rule='taint-sql-injection', line=13, sev=CRIT))

    def test_fallback_cpp_declaration_false_positive_documented(self):
        r = FB_CC.analyze(CPP_DECL, L.CPP)
        self.assertTrue(find(r, line=3, contains='system'))   # the v1.1 regex fires on a declaration

    @unittest.skipUnless(ts('cpp'), 'tree-sitter-cpp not installed')
    def test_ts_cpp_declaration_not_reported_and_taint(self):
        r = TS_CC.analyze(CPP_DECL, L.CPP)
        self.assertFalse(find(r, line=3), r.issues)
        self.assertTrue(find(r, rule='taint-command-injection', line=7, sev=CRIT))
        fmt = find(r, rule='taint-format-string', line=8)
        self.assertTrue(fmt, r.issues)              # multi-line printf(argv[1])

    @unittest.skipUnless(ts('ruby'), 'tree-sitter-ruby not installed')
    def test_ts_ruby_hash_key_is_not_eval(self):
        r = TS_CC.analyze(RUBY_HASH, L.RUBY)
        self.assertFalse(find(r, line=4), r.issues)
        self.assertTrue(find(r, rule='taint-command-injection', line=5, sev=CRIT))

    def test_fallback_ruby_hash_key_false_positive_documented(self):
        r = FB_CC.analyze(RUBY_HASH, L.RUBY)
        self.assertTrue(find(r, line=4, contains='eval'))
        self.assertTrue(find(r, rule='taint-command-injection', line=5))

    @unittest.skipUnless(ts('rust'), 'tree-sitter-rust not installed')
    def test_ts_rust_command_chain_tainted(self):
        r = TS_CC.analyze(RUST_CMD, L.RUST)
        self.assertTrue(find(r, rule='taint-command-injection', line=5, sev=CRIT), r.issues)

    def test_fallback_rust_command_chain_tainted(self):
        r = FB_CC.analyze(RUST_CMD, L.RUST)
        self.assertTrue(find(r, rule='taint-command-injection', line=5), r.issues)

    @unittest.skipUnless(ts('csharp'), 'tree-sitter-c-sharp not installed')
    def test_ts_csharp_sql_built_then_executed(self):
        r = TS_CC.analyze(CSHARP_CTRL, L.CSHARP)
        self.assertTrue(find(r, rule='taint-sql-injection', line=7, sev=CRIT), r.issues)

    @unittest.skipUnless(ts('sql'), 'tree-sitter-sql not installed')
    def test_ts_sql_where_only_in_subquery(self):
        r = TS_CC.analyze(SQL_SUBQ, L.SQL)
        self.assertTrue(find(r, line=1, contains='without WHERE'), r.issues)
        self.assertTrue(find(r, line=2, contains='without WHERE'), r.issues)
        self.assertFalse(find(r, line=3, contains='without WHERE'))

    def test_fallback_sql_never_crashes(self):
        r = FB_CC.analyze(SQL_SUBQ, L.SQL)
        self.assertFalse(find(r, line=3, contains='without WHERE'))

    @unittest.skipUnless(ts('go'), 'tree-sitter-go not installed')
    def test_ts_syntax_error_rule(self):
        code = 'package main\nfunc main() {\n\tx := 1\n'
        self.assertTrue(find(TS_CC.analyze(code, L.GO), rule='ts-syntax-error', sev=HIGH))
        self.assertFalse(find(FB_CC.analyze(code, L.GO), rule='ts-syntax-error'))
        self.assertTrue([i for i in FB_CC.analyze(code, L.GO).issues if i.category == IssueCategory.SYNTAX])

    def test_function_metrics_same_on_both_paths(self):
        code = 'package main\n\nfunc a() int {\n\tif true {\n\t\treturn 1\n\t}\n\treturn 2\n}\n\nfunc b() {}\n'
        a = TS_CC.analyze(code, L.GO).metrics
        b = FB_CC.analyze(code, L.GO).metrics
        self.assertEqual(a['functions'], 2)
        self.assertEqual(b['functions'], 2)

    def test_clean_code_both_paths_no_security_findings(self):
        samples = {
            L.GO: 'package main\n\nimport "fmt"\n\n// Hello greets.\nfunc Hello(n string) string {\n\treturn fmt.Sprintf("hi %s", n)\n}\n',
            L.RUST: 'pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n',
            L.CSHARP: 'public class A\n{\n    /// <summary>x</summary>\n    public int Add(int a, int b) { return a + b; }\n}\n',
            L.CPP: '#include <string>\nint add(int a, int b) {\n    return a + b;\n}\n',
            L.RUBY: '# Adds numbers\ndef add(a, b)\n  a + b\nend\n',
        }
        for lang, code in samples.items():
            for cc in (TS_CC, FB_CC):
                r = cc.analyze(code, lang)
                self.assertFalse([i for i in r.issues if i.category == IssueCategory.SECURITY], (lang, r.issues))

    def test_edge_inputs_do_not_crash_either_path(self):
        edges = ['{' * 2000, 'x = 1 + ' * 2000, 'a' * 20000, 'int main() {\x00}', '']
        for lang in (L.GO, L.RUST, L.CPP, L.CSHARP, L.RUBY, L.SQL, L.JAVASCRIPT):
            for cc in (TS_CC, FB_CC):
                for e in edges:
                    r = cc.analyze(e, lang)
                    self.assertGreaterEqual(r.quality_score, 0)


# ---------------------------------------------------------------------------
# 2. taint tracking
# ---------------------------------------------------------------------------

class TestTreeSitterIncompatibleGrammar(unittest.TestCase):
    """An installed grammar that the binding cannot load (e.g. ABI 15 grammar with tree-sitter 0.23)
    must be skipped with a reason, and analysis must fall back instead of crashing."""

    def test_incompatible_grammar_falls_back(self):
        if treesitter._ts is None:
            self.skipTest('tree-sitter binding not installed')
        saved = (dict(treesitter._languages), set(treesitter._missing), dict(treesitter._problems))
        def fake(lang):
            raise ValueError('Incompatible Language version 15. Must be between 13 and 14')
        try:
            treesitter._languages.pop('go', None)
            treesitter._missing.discard('go')
            treesitter._local.__dict__.pop('parsers', None)
            with mock.patch.object(treesitter, '_make_parser', fake):
                self.assertFalse(treesitter.available('go'))
                self.assertIn('Incompatible Language version', treesitter.grammar_problems()['go'])
                r = CodeCleaner().analyze('package main\n\nfunc main() {\n\tx := 1\n\t_ = x\n}\n', Language.GO)
                self.assertFalse(any(i.rule_id == 'internal-error' for i in r.issues), r.issues)
                self.assertGreaterEqual(r.quality_score, 0)
        finally:
            treesitter._languages.clear(); treesitter._languages.update(saved[0])
            treesitter._missing.clear(); treesitter._missing.update(saved[1])
            treesitter._problems.clear(); treesitter._problems.update(saved[2])
            treesitter._local.__dict__.pop('parsers', None)


class TestTaintPython(unittest.TestCase):
    cc = CodeCleaner()

    def test_request_to_sql_is_critical_with_trace(self):
        code = src('''
            from flask import request
            def view(cur):
                uid = request.args.get("id")
                q = "SELECT * FROM users WHERE id = " + uid
                cur.execute(q)
        ''')
        hit = find(self.cc.analyze(code, L.PYTHON), rule='taint-sql-injection', line=5, sev=CRIT)
        self.assertTrue(hit)
        self.assertTrue(any(step['line'] == 3 for step in hit[0].trace))

    def test_literal_and_parameterized_not_tainted(self):
        code = src('''
            from flask import request
            def view(cur):
                uid = request.args.get("id")
                cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
                cur.execute("SELECT 1")
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        self.assertFalse([i for i in r.issues if (i.rule_id or '').startswith('taint-')], r.issues)

    def test_sanitizer_stops_taint(self):
        code = src('''
            import subprocess
            from flask import request
            def view():
                n = int(request.args["n"])
                subprocess.run("sleep %d" % n, shell=True)
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        self.assertFalse(find(r, rule='taint-command-injection'))
        self.assertTrue(find(r, line=5, contains='shell=True'))   # the v1.1 finding is kept as is

    def test_remote_source_beats_local_source(self):
        # a program name taken from input (argument list, no shell): no v1.1 rule fires, so the
        # severity is the taint engine's own - CRITICAL for remote input, HIGH for local input
        remote = src('''
            import subprocess
            from flask import request
            def view():
                subprocess.run([request.args["prog"], "-x"])
        ''')
        local = src('''
            import os, subprocess
            def main():
                subprocess.run([os.environ["PROG"], "-x"])
        ''')
        self.assertTrue(find(self.cc.analyze(remote, L.PYTHON), rule='taint-command-injection', sev=CRIT))
        loc = find(self.cc.analyze(local, L.PYTHON), rule='taint-command-injection')
        self.assertTrue(loc)
        self.assertEqual(loc[0].severity, HIGH)

    def test_ssrf_is_remote_only(self):
        code = src('''
            import os, requests
            from flask import request
            def a():
                return requests.get(request.args["u"])
            def b():
                return requests.get(os.environ["URL"])
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        self.assertTrue(find(r, rule='taint-ssrf', line=4))
        self.assertFalse(find(r, rule='taint-ssrf', line=6))

    def test_handler_parameter_and_path_traversal(self):
        code = src('''
            from flask import Flask
            app = Flask(__name__)
            @app.route("/f/<name>")
            def f(name):
                return open(name).read()
        ''')
        self.assertTrue(find(self.cc.analyze(code, L.PYTHON), rule='taint-path-traversal', line=5))

    def test_argument_list_without_shell(self):
        code = src('''
            import subprocess, shlex
            from flask import request
            def a():
                h = request.args["h"]
                subprocess.run(["ping", "-c", "1", h])
                subprocess.run(shlex.split("ping -c 1 " + h))
                subprocess.run([h, "-x"])
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        self.assertFalse(find(r, rule='taint-command-injection', line=5))
        self.assertFalse(find(r, rule='taint-command-injection', line=6))
        self.assertTrue(find(r, rule='taint-command-injection', line=7))

    def test_taint_can_be_turned_off(self):
        code = 'import os\nx = input()\nos.system(x)\n'
        r = CodeCleaner(config={'taint': False}).analyze(code, L.PYTHON)
        self.assertFalse([i for i in r.issues if (i.rule_id or '').startswith('taint-')])
        self.assertTrue(find(r, line=3, sev=CRIT))                  # v1.1 rule unchanged

    def test_interproc_sql_injection_with_trace(self):
        code = src('''
            def get_user(conn, username):
                """Doc."""
                query = "SELECT * FROM users WHERE name = '" + username + "'"
                return conn.execute(query).fetchall()

            def handler(conn):
                """Doc."""
                get_user(conn, input("u"))
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        hit = find(r, rule='taint-sql-injection', line=8, sev=CRIT)
        self.assertTrue(hit, r.issues)
        trace_notes = ' | '.join(step['note'] for step in hit[0].trace)
        self.assertIn('handler()', trace_notes)
        self.assertIn('get_user()', trace_notes)
        self.assertTrue(any(step['line'] == 4 for step in hit[0].trace))

    def test_interproc_keyword_arg_and_self_method(self):
        code = src('''
            import os
            class Runner:
                def run_cmd(self, cmd):
                    os.system("echo " + cmd)
                def handle(self):
                    self.run_cmd(cmd=input("cmd"))
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        hit = find(r, rule='taint-command-injection', line=6, sev=CRIT)
        self.assertTrue(hit, r.issues)
        trace_notes = ' | '.join(step['note'] for step in hit[0].trace)
        self.assertIn('handle()', trace_notes)
        self.assertIn('run_cmd()', trace_notes)

    def test_interproc_sanitized_and_constant_not_tainted(self):
        code = src('''
            import os, shlex, requests
            def get_user(conn, username):
                query = "SELECT * FROM users WHERE name = '" + username + "'"
                return conn.execute(query).fetchall()

            def run_cmd(arg):
                os.system("ls " + arg)

            def safe_helper(conn, uid):
                clean = int(uid)
                return conn.execute("SELECT * FROM users WHERE id = " + str(clean))

            def fetch(url):
                return requests.get(url)

            def handler(conn):
                get_user(conn, "alice")
                get_user(conn, int(input("id")))
                run_cmd(shlex.quote(input("arg")))
                safe_helper(conn, input("uid"))
                fetch(os.environ["URL"])
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        self.assertFalse([i for i in r.issues if (i.rule_id or '').startswith('taint-')], r.issues)

    def test_interproc_recursive_is_bounded(self):
        code = src('''
            import os
            def rec(x):
                if x:
                    rec(x)
                os.system(x)
            def caller():
                rec(input("x"))
        ''')
        r = self.cc.analyze(code, L.PYTHON)
        self.assertTrue(find(r, rule='taint-command-injection', line=7, sev=CRIT), r.issues)


class TestTaintJavaScript(unittest.TestCase):

    def _check(self, cc):
        r = cc.analyze(JS_ROUTE, L.JAVASCRIPT)
        self.assertTrue(find(r, rule='taint-command-injection', line=7, sev=CRIT), r.issues)
        self.assertTrue(find(r, rule='taint-xss', line=8, sev=HIGH), r.issues)
        self.assertFalse(find(r, rule='taint-command-injection', line=9))

    @unittest.skipUnless(ts('javascript'), 'tree-sitter-javascript not installed')
    def test_tree_sitter_path(self):
        self._check(TS_CC)

    def test_fallback_path(self):
        self._check(FB_CC)

    def test_sanitized_number(self):
        code = src('''
            app.get('/x', (req, res) => {
              const n = parseInt(req.query.n, 10);
              db.query("SELECT * FROM t LIMIT " + n);
            });
        ''')
        for cc in (TS_CC, FB_CC):
            self.assertFalse(find(cc.analyze(code, L.JAVASCRIPT), rule='taint-sql-injection'))


class TestTaintOtherFallback(unittest.TestCase):

    def test_go_fallback_request_to_sql(self):
        r = FB_CC.analyze(GO_HANDLER, L.GO)
        self.assertTrue(find(r, rule='taint-sql-injection', sev=CRIT))

    def test_cpp_fallback_fgets_to_system(self):
        r = FB_CC.analyze(CPP_DECL, L.CPP)
        self.assertTrue(find(r, rule='taint-command-injection', line=7, sev=CRIT))

    def test_fallback_trace_says_pattern_based(self):
        r = FB_CC.analyze(CPP_DECL, L.CPP)
        hit = find(r, rule='taint-command-injection', line=7)[0]
        self.assertTrue(any('pattern-based' in s['note'] for s in hit.trace))


# ---------------------------------------------------------------------------
# 4. AI-mistake checks
# ---------------------------------------------------------------------------

class TestAIChecks(unittest.TestCase):
    cc = CodeCleaner()

    def rules(self, code, lang=L.PYTHON, cc=None, path=''):
        return {i.effective_rule_id for i in (cc or self.cc).analyze(code, lang, path).issues}

    def test_feature_guarded_attribute_not_hallucinated(self):
        """hasattr()/getattr() checks and try/except ImportError are version guards, not hallucinations."""
        code = src('''
            import ast
            import os

            try:
                from os import notarealname
            except ImportError:
                notarealname = None


            def f(node):
                """x"""
                if hasattr(ast, 'nosuchnode') and isinstance(node, ast.nosuchnode):
                    return 1
                return getattr(os, 'nosuchfn', None)


            def g():
                """y"""
                return os.path.joinn("a")
            ''')
        r = CodeCleaner().analyze(code, Language.PYTHON)
        hall = [i for i in r.issues if i.rule_id == 'ai-hallucinated-attribute']
        self.assertEqual([i.line for i in hall], [19], hall)

    def test_hallucinated_import_and_attribute(self):
        code = 'import os\nimport numpyy\n\n\ndef f():\n    """x"""\n    return os.path.joinn("a")\n'
        r = self.rules(code)
        self.assertIn('ai-hallucinated-import', r)
        self.assertIn('ai-hallucinated-attribute', r)

    def test_real_imports_not_flagged(self):
        code = 'import os\nimport json\nfrom collections import OrderedDict\nimport flask\n\nprint(os.path.join("a"), json.dumps(1), OrderedDict, flask)\n'
        self.assertNotIn('ai-hallucinated-import', self.rules(code))
        self.assertNotIn('ai-hallucinated-attribute', self.rules(code))

    def test_manifest_and_known_modules(self):
        code = 'import zzz_internal_pkg\nprint(zzz_internal_pkg)\n'
        self.assertIn('ai-hallucinated-import', self.rules(code))
        cc = CodeCleaner(config={'known_modules': ['zzz_internal_pkg']})
        self.assertNotIn('ai-hallucinated-import', self.rules(code, cc=cc))
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'requirements.txt').write_text('zzz-internal-pkg==1.0\n')
            f = Path(d, 'm.py')
            f.write_text(code)
            self.assertNotIn('ai-hallucinated-import', self.rules(code, path=str(f)))

    def test_known_package_missing_from_manifest_is_low(self):
        code = 'import flask\nimport zzz_made_up_pkg\nprint(flask, zzz_made_up_pkg)\n'
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'requirements.txt').write_text('requests\n')
            f = Path(d, 'm.py')
            f.write_text(code)
            r = CodeCleaner().analyze(code, L.PYTHON, str(f))
        flask = [i for i in r.issues if i.line == 1 and i.rule_id and i.rule_id.startswith('ai-')]
        made_up = find(r, rule='ai-hallucinated-import', line=2, sev=HIGH)
        self.assertTrue(made_up)
        if not flask:                       # flask installed in this environment: nothing to report
            return
        self.assertEqual(flask[0].rule_id, 'ai-undeclared-dependency')
        self.assertEqual(flask[0].severity, LOW)

    def test_js_hallucinated_node_api(self):
        code = "const fs = require('fs');\nfs.readFileAsync('x');\nmodule.exports = {};\n"
        self.assertIn('ai-hallucinated-attribute', self.rules(code, L.JAVASCRIPT))

    def test_placeholders_stubs(self):
        code = src('''
            def a():
                pass

            def b():
                raise NotImplementedError

            def c():
                # TODO: handle errors
                return "your code here"

            a(); b(); c()
        ''')
        r = self.rules(code)
        for rid in ('ai-stub-function', 'ai-not-implemented', 'ai-todo-comment', 'ai-placeholder-text'):
            self.assertIn(rid, r)

    def test_abstract_methods_not_stubs(self):
        code = src('''
            from abc import ABC, abstractmethod
            class Base(ABC):
                """Base."""
                @abstractmethod
                def run(self):
                    """Run."""
                    raise NotImplementedError
        ''')
        r = self.rules(code)
        self.assertNotIn('ai-not-implemented', r)
        self.assertNotIn('ai-stub-function', r)

    def test_secrets(self):
        aws = 'AKIA' + 'IOSFODNN7EXAMPLE'
        pk = '-----BEGIN RSA ' + 'PRIVATE KEY-----'
        code = f'cfg = {{"k": "{aws}"}}\nKEY = """{pk}\nMIIE\n"""\nvalue = "q8Zr2LmN0pX7vB4tY6wE1sK9hJ3fD5gA"\n'
        r = self.rules(code)
        self.assertIn('ai-secret-token', r)
        self.assertIn('ai-private-key', r)
        self.assertIn('ai-high-entropy-secret', r)
        self.assertIn('ai-secret-token', self.rules(f'const k = "{aws}";\n', L.JAVASCRIPT))

    def test_low_entropy_strings_not_secrets(self):
        code = 'msg = "hello world this is a long but normal sentence"\npath = "/usr/local/share/applications"\n'
        self.assertFalse({r for r in self.rules(code) if r.startswith('ai-')})

    def test_unused_unreachable_debug(self):
        code = src('''
            def _never():
                """x"""
                return 1

            def used():
                """x"""
                return 2
                print("after")

            print(f"{used()=}")
            breakpoint()
        ''')
        r = self.rules(code)
        for rid in ('ai-unused-function', 'ai-debug-print', 'ai-debugger'):
            self.assertIn(rid, r)
        # Python already had an unreachable-code rule (v1.1); the AI check does not duplicate it
        self.assertIn('logic/unreachable-code-after-return-statement', r)
        self.assertNotIn('ai-unreachable-code', r)
        # in languages without such a rule the AI check reports it (tree-sitter based)
        if ts('go') and ts('javascript'):
            self.assertIn('ai-unreachable-code', self.rules('package main\n\nfunc main() {\n\treturn\n\tprintln(1)\n}\n', L.GO)
                          | self.rules('function f() {\n  return 1;\n  g();\n}\nf();\n', L.JAVASCRIPT))

    def test_other_languages(self):
        go = 'package main\n\nfunc helper() {}\n\nfunc main() {\n\treturn\n\tprintln("x")\n}\n'
        r = self.rules(go, L.GO)
        self.assertIn('ai-unused-function', r)
        rust = 'fn main() {\n    let x = 1;\n    dbg!(x);\n    todo!();\n}\n'
        r = self.rules(rust, L.RUST)
        self.assertIn('ai-debug-print', r)
        js = 'function f() {\n  debugger;\n  // FIXME later\n}\nf();\n'
        r = self.rules(js, L.JAVASCRIPT)
        self.assertIn('ai-debugger', r)
        self.assertIn('ai-todo-comment', r)

    def test_ai_checks_off(self):
        code = 'import numpyy\n# TODO x\nbreakpoint()\n'
        r = self.rules(code, cc=CodeCleaner(config={'ai_checks': False}))
        self.assertFalse({x for x in r if x.startswith('ai-')})


# ---------------------------------------------------------------------------
# Rule ids
# ---------------------------------------------------------------------------

class TestRuleIds(unittest.TestCase):

    def test_effective_rule_id(self):
        i = Issue(severity=HIGH, category=IssueCategory.SECURITY, message="Dangerous use of eval() on 'x' (line 3)", line=1)
        self.assertIsNone(i.rule_id)
        self.assertEqual(i.effective_rule_id, 'security/dangerous-use-of-eval-on')
        j = Issue(severity=HIGH, category=IssueCategory.SECURITY, message="Dangerous use of eval() on 'y' (line 9)", line=5)
        self.assertEqual(i.effective_rule_id, j.effective_rule_id)
        k = Issue(severity=LOW, category=IssueCategory.LOGIC, message='m', line=1, rule_id='x-y')
        self.assertEqual(k.effective_rule_id, 'x-y')

    def test_disabled_rules_new_and_derived(self):
        code = 'import os\n# TODO x\nos.system(input())\n'
        base = CodeCleaner().analyze(code, L.PYTHON)
        ids = {i.effective_rule_id for i in base.issues}
        self.assertIn('ai-todo-comment', ids)
        r = CodeCleaner(config={'disabled_rules': ['ai-todo-comment', 'taint-command-injection']}).analyze(code, L.PYTHON)
        self.assertFalse(ids & {'ai-todo-comment', 'taint-command-injection'} & {i.effective_rule_id for i in r.issues})
        self.assertGreater(r.quality_score, base.quality_score)

    def test_every_issue_has_rule_id(self):
        for lang, code in ((L.GO, GO_HANDLER), (L.CPP, CPP_DECL), (L.JAVASCRIPT, JS_ROUTE)):
            for i in TS_CC.analyze(code, lang).issues:
                self.assertRegex(i.effective_rule_id, r'^[a-z0-9/-]+$')


# ---------------------------------------------------------------------------
# 5. output
# ---------------------------------------------------------------------------

class TestOutput(unittest.TestCase):

    def setUp(self):
        self.results = [CodeCleaner().analyze(GO_HANDLER, L.GO, 'svc/handler.go'),
                        CodeCleaner().analyze('x = 1\n', L.PYTHON, 'ok.py')]

    def test_json(self):
        data = json.loads(output.to_json(self.results))
        self.assertEqual(data['version'], __version__)
        self.assertEqual(data['summary']['files'], 2)
        f = data['files'][0]
        for key in ('file', 'language', 'quality_score', 'security_grade', 'security_score', 'issues', 'issue_counts'):
            self.assertIn(key, f)
        for i in f['issues']:
            self.assertTrue({'rule_id', 'severity', 'line', 'message', 'suggestion', 'cwe'} <= set(i))
        self.assertTrue(any('trace' in i for i in f['issues']))   # taint findings carry their trace

    def test_sarif_structure(self):
        log = output.to_sarif(self.results, base_dir=None)
        self.assertEqual(log['version'], '2.1.0')
        self.assertIn('sarif-2.1.0', log['$schema'])
        self.assertEqual(output.validate_sarif_structure(log), [])
        run = log['runs'][0]
        self.assertEqual(run['tool']['driver']['name'], 'code-cleaner')
        ids = [r['id'] for r in run['tool']['driver']['rules']]
        self.assertEqual(len(ids), len(set(ids)))
        n = sum(len(r.issues) for r in self.results)
        self.assertEqual(len(run['results']), n)
        for res in run['results']:
            self.assertEqual(ids[res['ruleIndex']], res['ruleId'])
            self.assertIn(res['level'], ('error', 'warning', 'note'))
            self.assertGreaterEqual(res['locations'][0]['physicalLocation']['region']['startLine'], 1)

    def test_sarif_code_flows_from_traces(self):
        code = 'import os\nx = input()\nos.system(x)\n'
        log = output.to_sarif([CodeCleaner().analyze(code, L.PYTHON, 'a.py')])
        flows = [r for r in log['runs'][0]['results'] if 'codeFlows' in r]
        self.assertTrue(flows)
        locs = flows[0]['codeFlows'][0]['threadFlows'][0]['locations']
        self.assertEqual(locs[0]['location']['physicalLocation']['region']['startLine'], 2)
        sec = [r for r in log['runs'][0]['tool']['driver']['rules'] if 'security' in r['properties']['tags']]
        self.assertTrue(all('security-severity' in r['properties'] for r in sec))

    @unittest.skipUnless(os.environ.get('CODE_CLEANER_SARIF_SCHEMA'),
                         'set CODE_CLEANER_SARIF_SCHEMA=/path/to/sarif-schema-2.1.0.json (needs jsonschema)')
    def test_sarif_against_official_schema(self):
        import jsonschema
        schema = json.loads(Path(os.environ['CODE_CLEANER_SARIF_SCHEMA']).read_text())
        code = 'import os\nx = input()\nos.system(x)\n# TODO\n'
        log = output.to_sarif(self.results + [CodeCleaner().analyze(code, L.PYTHON, 'a.py')], base_dir='.')
        errors = list(jsonschema.Draft4Validator(schema).iter_errors(log))
        self.assertEqual(errors, [])

    def test_sarif_validator_catches_errors(self):
        bad = {'version': '2.0', 'runs': [{'tool': {'driver': {}}, 'results': [{'level': 'fatal'}]}]}
        self.assertGreaterEqual(len(output.validate_sarif_structure(bad)), 3)

    def test_relative_uris(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'pkg', 'a.py')
            os.makedirs(os.path.dirname(p))
            Path(p).write_text('eval(input())\n')
            log = output.to_sarif([CodeCleaner().analyze_file(p)], base_dir=d)
            loc = log['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']
            self.assertEqual(loc['uri'], 'pkg/a.py')
            self.assertEqual(loc['uriBaseId'], 'SRCROOT')


# ---------------------------------------------------------------------------
# 3. fix loop (no network)
# ---------------------------------------------------------------------------

BAD_PY = src('''
    """Demo module."""
    import os
    import yaml


    def run(cmd):
        """Run a command."""
        os.system(cmd)


    def calc(expr):
        """Evaluate."""
        return eval(expr)


    def load(path):
        """Load."""
        with open(path) as fh:
            return yaml.load(fh)
''')


class TestFixLoop(unittest.TestCase):

    def test_feedback_shape(self):
        r = CodeCleaner().analyze(BAD_PY, L.PYTHON)
        fb = fixloop.feedback(r)
        self.assertTrue(fb)
        for f in fb:
            self.assertTrue({'rule_id', 'line', 'message', 'suggested_fix', 'severity'} <= set(f))
            self.assertTrue(f['suggested_fix'])
        sev = [fixloop.SEVERITY_NAMES[f['severity']] for f in fb]
        order = [list(IssueSeverity).index(s) for s in sev]
        self.assertEqual(order, sorted(order))
        json.dumps(fb)

    def test_prompt_contains_json_and_code(self):
        r = CodeCleaner().analyze(BAD_PY, L.PYTHON)
        p = fixloop.build_prompt(BAD_PY, L.PYTHON, fixloop.feedback(r), 2, r.quality_score, r.security_grade)
        self.assertIn('Iteration 2', p['user'])
        self.assertIn('```json', p['user'])
        self.assertIn('os.system(cmd)', p['user'])
        self.assertIn('fenced code block', p['system'])

    def test_extract_code(self):
        self.assertEqual(fixloop.extract_code('Here:\n```python\nx = 1\n```\nbye'), 'x = 1\n')
        self.assertEqual(fixloop.extract_code('x = 2'), 'x = 2\n')

    def test_mock_loop_reaches_threshold(self):
        res = fixloop.run_fix_loop(BAD_PY, L.PYTHON, fixloop.MockProvider(), max_iterations=3, min_score=90)
        self.assertTrue(res.passed, res.to_dict())
        self.assertEqual(res.stopped_reason, 'passed')
        self.assertGreater(res.score_history[-1], res.score_history[0])
        self.assertNotIn('eval(', res.final_code.replace('literal_eval(', ''))
        self.assertIn('yaml.safe_load', res.final_code)
        compile(res.final_code, 'fixed.py', 'exec')

    def test_mock_loop_several_iterations_history(self):
        res = fixloop.run_fix_loop(BAD_PY, L.PYTHON, fixloop.MockProvider(max_fixes_per_call=1),
                                   max_iterations=5, min_score=90)
        self.assertGreaterEqual(len(res.score_history), 3)
        self.assertEqual(res.score_history, sorted(res.score_history))
        self.assertEqual(len(res.iterations), len(res.score_history))

    def test_max_iterations_and_best_version_kept(self):
        worse = BAD_PY + '\nimport pickle\n\n\ndef x(d):\n    """x"""\n    return pickle.loads(d)\n'
        prov = fixloop.MockProvider(responses=['```python\n' + worse + '```'] * 2)
        res = fixloop.run_fix_loop(BAD_PY, L.PYTHON, prov, max_iterations=2, min_score=99)
        self.assertFalse(res.passed)
        self.assertEqual(res.best_iteration, 0)
        self.assertEqual(res.final_code, BAD_PY)
        self.assertEqual(len(prov.calls), 2)

    def test_no_change_and_provider_error_stop(self):
        res = fixloop.run_fix_loop(BAD_PY, L.PYTHON, fixloop.MockProvider(responses=[BAD_PY]), max_iterations=3)
        self.assertEqual(res.stopped_reason, 'no_change')
        res = fixloop.run_fix_loop(BAD_PY, L.PYTHON, fixloop.MockProvider(responses=[]), max_iterations=3)
        self.assertTrue(res.stopped_reason.startswith('provider_error'))

    def test_already_clean_does_not_call_provider(self):
        prov = fixloop.MockProvider(responses=[])
        res = fixloop.run_fix_loop('x = 1\n', 'python', prov)
        self.assertTrue(res.passed)
        self.assertEqual(prov.calls, [])

    def test_openai_provider_request_without_network(self):
        captured = {}

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def opener(req, timeout):
            captured['url'] = req.full_url
            captured['auth'] = req.get_header('Authorization')
            captured['body'] = json.loads(req.data)
            return Resp(json.dumps({'choices': [{'message': {'content': '```\nx = 1\n```'}}]}).encode())

        with mock.patch.dict(os.environ, {'MY_TEST_KEY': 'test-key-123'}, clear=False):
            p = fixloop.OpenAICompatibleProvider(model='m1', base_url='http://localhost:9/v1/',
                                                 api_key_env='MY_TEST_KEY', opener=opener)
            out = p.complete('sys', 'user')
        self.assertEqual(out, '```\nx = 1\n```')
        self.assertEqual(captured['url'], 'http://localhost:9/v1/chat/completions')
        self.assertEqual(captured['auth'], 'Bearer test-key-123')
        self.assertEqual(captured['body']['model'], 'm1')
        self.assertEqual([m['role'] for m in captured['body']['messages']], ['system', 'user'])

    def test_openai_provider_no_key_no_header_and_errors(self):
        env = {k: v for k, v in os.environ.items() if k not in ('OPENAI_API_KEY', 'CODE_CLEANER_LLM_API_KEY')}
        with mock.patch.dict(os.environ, env, clear=True):
            p = fixloop.OpenAICompatibleProvider(base_url='http://localhost:9/v1')
            self.assertIsNone(p.build_request('s', 'u').get_header('Authorization'))

        def broken(req, timeout):
            raise OSError('connection refused')
        p = fixloop.OpenAICompatibleProvider(base_url='http://localhost:9/v1', opener=broken)
        with self.assertRaises(fixloop.ProviderError):
            p.complete('s', 'u')

    def test_no_hardcoded_keys_in_module(self):
        text = Path(fixloop.__file__).read_text()
        self.assertNotRegex(text, r'sk-[A-Za-z0-9]{20,}')


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class TestCLI(unittest.TestCase):

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        Path(d, 'bad.py').write_text('import os\nos.system(input())\n')
        Path(d, 'good.py').write_text('"""Good."""\n\n\ndef add(a, b):\n    """Add."""\n    return a + b\n')
        os.makedirs(os.path.join(d, 'node_modules'))
        Path(d, 'node_modules', 'skip.js').write_text('eval(x)\n')
        Path(d, 'notes.txt').write_text('not code\n')

    def tearDown(self):
        self.tmp.cleanup()

    def p(self, name):
        return os.path.join(self.tmp.name, name)

    def test_exit_codes(self):
        self.assertEqual(self.run_cli('analyze', self.p('bad.py'))[0], 0)
        self.assertEqual(self.run_cli('analyze', self.p('bad.py'), '--fail-on', 'critical')[0], 1)
        self.assertEqual(self.run_cli('analyze', self.p('good.py'), '--fail-on', 'low')[0], 0)
        self.assertEqual(self.run_cli('analyze', self.p('bad.py'), '--min-score', '90')[0], 1)
        self.assertEqual(self.run_cli('analyze', self.p('good.py'), '--min-score', '90')[0], 0)
        self.assertEqual(self.run_cli('analyze', self.p('missing.py'))[0], 2)
        self.assertEqual(self.run_cli('analyze', self.p('good.py'), '--min-score', '150')[0], 2)
        self.assertEqual(self.run_cli()[0], 2)

    def test_directory_walk_json(self):
        code, out, _ = self.run_cli('analyze', self.tmp.name, '--format', 'json')
        self.assertEqual(code, 0)
        data = json.loads(out)
        files = sorted(os.path.basename(f['file']) for f in data['files'])
        self.assertEqual(files, ['bad.py', 'good.py'])

    def test_sarif_to_file(self):
        target = self.p('out.sarif')
        code, _, _ = self.run_cli('analyze', self.p('bad.py'), '--format', 'sarif', '-o', target)
        self.assertEqual(code, 0)
        log = json.loads(Path(target).read_text())
        self.assertEqual(output.validate_sarif_structure(log), [])
        self.assertTrue(log['runs'][0]['results'])

    def test_disable_rule_and_no_taint_flags(self):
        _, out, _ = self.run_cli('analyze', self.p('bad.py'), '--format', 'json', '--no-taint')
        ids = {i['rule_id'] for i in json.loads(out)['files'][0]['issues']}
        self.assertFalse({x for x in ids if x.startswith('taint-')})
        _, out, _ = self.run_cli('analyze', self.p('bad.py'), '--format', 'json',
                                 '--disable-rule', 'taint-command-injection')
        ids = {i['rule_id'] for i in json.loads(out)['files'][0]['issues']}
        self.assertNotIn('taint-command-injection', ids)

    def test_text_format(self):
        code, out, _ = self.run_cli('analyze', self.p('bad.py'))
        self.assertIn('taint-command-injection', out)
        self.assertIn('quality', out)

    def test_fix_with_mock(self):
        Path(self.p('fixme.py')).write_text(BAD_PY)
        report = self.p('report.json')
        fixed = self.p('fixed.py')
        code, out, err = self.run_cli('fix', self.p('fixme.py'), '--provider', 'mock', '-o', fixed,
                                      '--report', report)
        self.assertEqual(code, 0, err)
        rep = json.loads(Path(report).read_text())
        self.assertTrue(rep['passed'])
        self.assertGreater(rep['score_history'][-1], rep['score_history'][0])
        self.assertIn('yaml.safe_load', Path(fixed).read_text())
        self.assertEqual(Path(self.p('fixme.py')).read_text(), BAD_PY)   # input untouched
        self.assertIn('iteration 0', err)

    def test_fix_in_place_and_failure_exit(self):
        Path(self.p('fixme.py')).write_text(BAD_PY)
        code, _, _ = self.run_cli('fix', self.p('fixme.py'), '--provider', 'mock', '--in-place')
        self.assertEqual(code, 0)
        self.assertIn('yaml.safe_load', Path(self.p('fixme.py')).read_text())
        Path(self.p('hard.py')).write_text('import pickle\n\n\ndef f(d):\n    """x"""\n    return pickle.loads(d)\n')
        code, _, _ = self.run_cli('fix', self.p('hard.py'), '--provider', 'mock', '--min-score', '100',
                                  '--fail-on', 'low', '-o', self.p('h2.py'))
        self.assertIn(code, (0, 1))

    def test_version(self):
        code, out, _ = self.run_cli('version')
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)


if __name__ == '__main__':
    unittest.main()
