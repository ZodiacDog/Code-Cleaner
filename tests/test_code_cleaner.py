"""
Code Cleaner v1.1 - Regression & Behaviour Test Suite
ML Innovations - M. L. McKnight
January 2026
Co-author: Korg (AI assistant, Grok Bot) - code review, bug fixes, v1.1/v1.2 engineering

Real assertions (unittest; also collected by pytest).
Run from the repository root:
    python -m unittest tests.test_code_cleaner -v
or directly:
    python tests/test_code_cleaner.py

Optional parsers (esprima, javalang): tests marked *_with_parser are skipped when the
parser is not installed; the other JS/Java tests run on the no-parser (fallback) path
always, and on the parser path too when it is installed.
Test names carry the FINDINGS.md id they guard (C1..C6, I1..I14, M1..M12).
"""

import os
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]          # folder containing code_cleaner/
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from code_cleaner import (CodeCleaner, Language, AnalyzerConfig, IssueSeverity,   # noqa: E402
                          IssueCategory, detect_language)
from code_cleaner.core.base import quality_score_formula, Issue                  # noqa: E402

try:
    import esprima  # noqa: F401
    HAS_ESPRIMA = True
except ImportError:
    HAS_ESPRIMA = False
try:
    import javalang  # noqa: F401
    HAS_JAVALANG = True
except ImportError:
    HAS_JAVALANG = False

L = Language
S = IssueSeverity
CRIT_HIGH = (S.CRITICAL, S.HIGH)


def dd(code):
    return textwrap.dedent(code).lstrip('\n')


class Base(unittest.TestCase):
    cc = CodeCleaner()

    def run_cc(self, code, lang, cc=None, path=""):
        r = (cc or self.cc).analyze(dd(code), lang, path)
        self.assertNoInternal(r)
        return r

    def assertNoInternal(self, r):
        internal = [i.message for i in r.issues if i.rule_id == 'internal-error']
        self.assertEqual(internal, [], f"analyzer tier crashed: {internal}")

    def find(self, r, text, line=None, severity=None):
        return [i for i in r.issues if text.lower() in i.message.lower()
                and (line is None or i.line == line)
                and (severity is None or i.severity == severity)]

    def assertFlag(self, r, text, line=None, severity=None):
        hits = self.find(r, text, line, severity)
        self.assertTrue(hits, f"expected '{text}' line={line} sev={severity}; got:\n" + self.dump(r))
        return hits

    def assertNoFlag(self, r, text, line=None):
        hits = self.find(r, text, line)
        self.assertFalse(hits, f"unexpected '{text}':\n" + self.dump(r))

    def assertClean(self, r, min_score=90):
        bad = [i for i in r.issues if i.severity in CRIT_HIGH]
        self.assertEqual(bad, [], "clean code got CRITICAL/HIGH:\n" + self.dump(r))
        self.assertGreaterEqual(r.quality_score, min_score, self.dump(r))
        self.assertEqual(r.security_grade, 'A', self.dump(r))

    @staticmethod
    def dump(r):
        return '\n'.join(f"  L{i.line} {i.severity.value} {i.message}" for i in r.issues) or '  (no issues)'


# =========================================================================
# Clean samples: realistic, idiomatic code -> score >= 90, no CRITICAL/HIGH
# =========================================================================
CLEAN = {
    L.PYTHON: '''
        """Module docstring."""
        import sqlite3


        def add(a, b):
            """Add two numbers."""
            return a + b


        def fetch(conn, user_id):
            """Parameterized query."""
            cur = conn.execute("SELECT name FROM users WHERE id = ?", (user_id,))
            return cur.fetchone()


        class Store:
            """A store."""

            def __init__(self, path):
                """Open it."""
                self.conn = sqlite3.connect(path)
                self.evaluation = "eval(x) is only text here"
        ''',
    L.JAVASCRIPT: '''
        /**
         * Sum values.
         * @param {number[]} values
         */
        function sum(values) {
          let total = 0;
          for (const v of values) {
            if (v !== null && v !== undefined) {
              total += v;
            }
          }
          return total;
        }

        /** Greeting. */
        const greet = (name) => `Hello ${name}`;
        module.exports = { sum, greet };
        ''',
    L.TYPESCRIPT: '''
        import { Pool } from "pg";

        export interface User {
          id: number;
          name: string;
        }

        /**
         * Load one user with a parameterized query.
         */
        export async function loadUser(pool: Pool, id: number): Promise<User | undefined> {
          const result = await pool.query<User>("SELECT id, name FROM users WHERE id = $1", [id]);
          return result.rows[0];
        }

        /** Sum values. */
        export const sum = <T extends number>(values: readonly T[]): number =>
          values.reduce((total: number, v: T) => total + v, 0);
        ''',
    L.JAVA: '''
        package app;

        import java.security.SecureRandom;
        import java.util.List;

        /** Service. */
        public class Service {
            private final SecureRandom rng = new SecureRandom();

            /** Total. */
            public int total(List<Integer> xs) {
                int sum = 0;
                for (int x : xs) {
                    sum += x;
                }
                return sum;
            }

            /** Lookup. */
            public String find(java.sql.Connection c, String id) throws java.sql.SQLException {
                java.sql.PreparedStatement ps = c.prepareStatement("SELECT name FROM users WHERE id = ?");
                ps.setString(1, id);
                return ps.toString();
            }
        }
        ''',
    L.CSHARP: '''
        using System;
        using System.Linq;

        namespace App
        {
            /// <summary>Calc.</summary>
            public class Calc
            {
                /// <summary>Sum.</summary>
                public int Sum(int[] xs)
                {
                    return xs.Where(x => x > 0).Sum();
                }

                private void OnClick(object sender, EventArgs e)
                {
                    Console.WriteLine("clicked");
                }
            }
        }
        ''',
    L.CPP: '''
        #include "widget.h"
        #include <string>

        namespace app {

        Widget::Widget(int size) : size_(size) {}

        int Widget::size() const {
            return size_;
        }

        std::string Widget::name(const std::string& prefix) const {
            char buf[64];
            if (fgets(buf, sizeof(buf), stdin) == nullptr) {
                return prefix;
            }
            return prefix + buf;
        }

        }  // namespace app
        ''',
    L.SQL: '''
        CREATE TABLE users (
            id INT PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            last_update TIMESTAMP
        );

        SELECT u.id, u.name AS user_name
        FROM users u
        INNER JOIN orders o ON o.user_id = u.id
        WHERE u.id = 42
        ORDER BY u.id;

        UPDATE users SET last_update = NULL WHERE id = 1;
        ''',
    L.GO: '''
        // Package store keeps things.
        package store

        import (
            "database/sql"
            "fmt"
            "strings"
        )

        // Find looks up a user.
        func Find(db *sql.DB, id int) (string, error) {
            var name string
            err := db.QueryRow("SELECT name FROM users WHERE id = $1", id).Scan(&name)
            if err != nil {
                return "", fmt.Errorf("find: %w", err)
            }
            return strings.TrimSpace(name), nil
        }
        ''',
    L.RUBY: '''
        # Greets people.
        class Greeter
          # Build one.
          def initialize(name)
            @name = name
          end

          # Say hello.
          def hello!
            "Hello #{@name}"
          end

          # Factory.
          def self.build(name) = new(name)

          private

          def helper
            [1, 2].each do |i|
              puts i
            end
          end
        end
        ''',
    L.RUST: '''
        //! Word counting.
        use std::collections::HashMap;

        /// Count words.
        pub fn count(text: &str) -> HashMap<String, usize> {
            let mut map = HashMap::new();
            for w in text.split_whitespace() {
                *map.entry(w.to_string()).or_insert(0) += 1;
            }
            let quote = '"';
            let _ = quote;
            map
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn works() {
                assert_eq!(*count("a a").get("a").unwrap(), 2);
            }
        }
        ''',
    L.HTML: '''
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Home</title>
          <script src="app.js" defer></script>
        </head>
        <body>
          <main>
            <h1>Welcome</h1>
            <p>Read the onload docs online.<p>Second paragraph
            <ul><li>one<li>two</ul>
            <img src="logo.png" alt="Logo">
            <label for="q">Search</label><input id="q" name="q">
            <a href="https://example.com" target="_blank" rel="noopener">x</a>
          </main>
        </body>
        </html>
        ''',
    L.SCRAWL: '''
        # Identity-verified self-attention (from SCRAWL self/programs/fused_attention.rosetta)
        CR0 = identity.derive(seed=0xF00D, depth=8)
        R1 = identity.verify(CR0, R0)
        TR3 = attention.self(TR0)  # TR0 is loaded by the host
        yield R1
        halt
        ''',
}

# Known-bad samples: (code, [(message fragment, line, severity-or-None), ...])
BAD = {
    L.PYTHON: ('''
        import os
        def run(cmd, user):
            os.system("ls " + cmd)
            eval(user)
            password = "hunter22"
            cur.execute("SELECT * FROM t WHERE n = '%s'" % user)
        ''', [("os.system", 3, S.CRITICAL), ("eval", 4, S.CRITICAL), ("Hardcoded password", 5, S.HIGH),
              ("SQL injection", 6, S.CRITICAL)]),
    L.JAVASCRIPT: ('''
        function render(userInput) {
            eval(userInput);
            document.getElementById("x").innerHTML = userInput;
            db.query("SELECT * FROM t WHERE id = " + userInput);
            if (userInput == 1) { console.log(userInput); }
        }
        ''', [("eval", 2, S.CRITICAL), ("innerHTML", 3, S.HIGH), ("SQL injection", 4, S.CRITICAL),
              ("==", 5, S.MEDIUM)]),
    L.TYPESCRIPT: ('''
        function render(userInput: string): void {
            eval(userInput);
            document.getElementById("x")!.innerHTML = userInput;
            db.query("SELECT * FROM t WHERE id = " + userInput);
            if (userInput == "1") { console.log(userInput); }
        }
        ''', [("eval", 2, S.CRITICAL), ("innerHTML", 3, S.HIGH), ("SQL injection", 4, S.CRITICAL),
              ("==", 5, S.MEDIUM)]),
    L.JAVA: ('''
        public class C {
            void m(java.sql.Statement stmt, String id) throws Exception {
                String q = "SELECT * FROM users WHERE id = '" + id + "'";
                stmt.execute("SELECT * FROM t WHERE id = " + id);
                Runtime.getRuntime().exec("rm " + id);
                try { m(stmt, id); } catch (Exception e) { }
            }
        }
        ''', [("SQL injection", 3, S.HIGH), ("SQL injection", 4, S.CRITICAL),
              ("Runtime.exec", 5, S.CRITICAL), ("catch", 6, None)]),
    L.CSHARP: ('''
        public class C
        {
            public void M(string input)
            {
                var cmd = new SqlCommand("SELECT * FROM t WHERE id = " + input, conn);
                Process.Start("cmd.exe", "/c " + input);
                var f = new BinaryFormatter();
            }
        }
        ''', [("SQL injection", 5, S.CRITICAL), ("Process.Start", 6, S.CRITICAL), ("deserialization", 7, S.HIGH)]),
    L.CPP: ('''
        #include <cstdio>
        void f(char* in) {
            char buf[10];
            gets(buf);
            strcpy(buf, in);
            printf(in);
            system(in);
        }
        ''', [("gets", 4, S.CRITICAL), ("strcpy", 5, S.HIGH), ("format", 6, S.HIGH), ("system", 7, S.CRITICAL)]),
    L.SQL: ("""
        SELECT * FROM users;
        DELETE FROM records;
        SELECT a, b FROM t1, t2;
        SELECT id FROM t WHERE x = NULL ORDER BY id;
        DECLARE @sql NVARCHAR(200);
        SET @sql = 'SELECT * FROM users WHERE name = ''' + @name + '''';
        EXEC(@sql);
        EXEC xp_cmdshell 'dir';
        GRANT ALL ON users TO PUBLIC;
        """, [("SELECT *", 1, S.MEDIUM), ("without WHERE", 2, S.HIGH), ("cartesian", 3, S.HIGH),
              ("IS NULL", 4, S.HIGH), ("Dynamic SQL", 7, S.CRITICAL), ("xp_cmdshell", 8, S.CRITICAL),
              ("GRANT ALL", 9, S.HIGH)]),
    L.GO: ('''
        package main

        import (
            "fmt"
            "os/exec"
        )

        func main() {
            err := doSomething()
            exec.Command("sh", "-c", userInput).Run()
            for _, f := range files {
                defer f.Close()
            }
            db.Query("SELECT * FROM t WHERE id = " + id)
            fmt.Println("x")
        }
        ''', [("Error not checked", 9, S.HIGH), ("injection", 10, S.CRITICAL), ("defer in loop", 12, S.HIGH),
              ("SQL injection", 14, S.CRITICAL)]),
    L.RUBY: ('''
        def danger(params)
          eval(params[:code])
          system("rm -rf #{params[:dir]}")
          User.where("name = '#{params[:name]}'")
          User.new(params[:user])
          YAML.load(params[:doc])
        rescue Exception
          nil
        end
        ''', [("eval", 2, S.CRITICAL), ("injection", 3, S.CRITICAL), ("SQL injection", 4, S.CRITICAL),
              ("Mass assignment", 5, S.HIGH), ("YAML.load", 6, S.HIGH), ("rescue Exception", 7, S.HIGH)]),
    L.RUST: ('''
        fn f(name: &str) {
            let v = Some(5).unwrap();
            unsafe { do_it(); }
            let q = format!("SELECT * FROM t WHERE n = '{}'", name);
            conn.execute(&q);
            let password = "hunter22";
            loop { tick(); }
            println!("{} {} {}", v, q, password);
        }
        ''', [("unwrap", 2, S.MEDIUM), ("unsafe", 3, S.HIGH), ("SQL injection", 4, S.CRITICAL),
              ("Hardcoded password", 6, S.HIGH), ("Infinite loop", 7, S.MEDIUM)]),
    L.HTML: ('''
        <html>
        <body>
        <img src="x.jpg">
        <form method="post" action="/pay"><input type="text" name="amt"></form>
        <a href="javascript:alert(1)" target="_blank" onclick="go()">x</a>
        <div><span>unclosed
        </div>
        </body>
        </html>
        ''', [("alt", 3, S.MEDIUM), ("CSRF", 4, S.MEDIUM), ("javascript:", 5, S.MEDIUM),
              ("noopener", 5, S.LOW), ("onclick", 5, S.LOW), ("Unclosed <span>", 6, S.MEDIUM),
              ("lang", 1, S.MEDIUM)]),
    L.SCRAWL: ('''
        TR70 = tensor.fill(value=1.0)
        CR20 = identity.derive(seed=0xCAFE, depth=16)
        consensus.propose(proposal_1, data=R0, agents=[agent_0, agent_1])
        consensus.vote(proposal_1, vote=APPROVE, evidence=R2)
        R3 = consensus.commit(proposal_1)
        I_VERIFY CR0 R0 R1
        if R1: goto done
        ''', [("outside the TR register bank", 1, S.HIGH), ("outside the CR register bank", 2, S.HIGH),
              ("(proposal, agent, vote)", 4, S.HIGH), ("commit without an identity.verify", 5, S.MEDIUM),
              ("no ROSETTA form matches", 6, S.HIGH), ("undefined label 'done'", 7, S.HIGH)]),
}


class TestCleanCode(Base):
    """Clean, idiomatic code scores high and has no CRITICAL/HIGH findings (I3, M2)."""

    def _check(self, lang):
        self.assertClean(self.run_cc(CLEAN[lang], lang))


for _lang in CLEAN:
    setattr(TestCleanCode, f"test_clean_{_lang.value}",
            (lambda lang: lambda self: self._check(lang))(_lang))


class TestKnownBad(Base):
    """Known-bad code is flagged at the right line and severity."""

    def _check(self, lang):
        code, expected = BAD[lang]
        r = self.run_cc(code, lang)
        for text, line, sev in expected:
            self.assertFlag(r, text, line, sev)
        self.assertLess(r.quality_score, 90)
        if lang != L.HTML:
            self.assertIn(r.security_grade, ('D', 'F'))


for _lang in BAD:
    setattr(TestKnownBad, f"test_bad_{_lang.value}",
            (lambda lang: lambda self: self._check(lang))(_lang))


# =========================================================================
# Robustness: fuzz / edge inputs never crash and never hit internal errors
# =========================================================================
EDGE_INPUTS = [
    "", " ", "\n", "\n" * 500, "\t\t\n  \n", "<", ">", "</div>", "{", "}", "(((", ")))", "'", '"', "`",
    '"""', "/*", "*/", "<!--", "#", "--", "\x00", "\x00abc\x00", "é ü 中文 😀 \u200b", "\ufeffx = 1",
    "a" * 20000, " " * 8000 + "x", "x = 1 + " * 2000 + "1", "(" * 2000, "{" * 2000, "[" * 2000,
    "if (" * 500, "def f(:\n", "function (", "class {", "SELECT", "begin\nend\nend\nend",
    "\r\n".join(["line"] * 100), "\\", "'''", "r#\"", "'\\''", "<script>", "<html><<<>>>",
    "/* unterminated comment", '"unterminated string', "end", "fn", "func", "def",
]


class TestRobustness(Base):
    """No crashes on fuzz/edge inputs for any language (C1, C2, C3, C4, I14)."""

    def test_edge_inputs_all_languages(self):
        for lang in L:
            for src in EDGE_INPUTS:
                with self.subTest(lang=lang.value, src=src[:30]):
                    r = self.cc.analyze(src, lang)
                    self.assertNoInternal(r)
                    self.assertGreaterEqual(r.quality_score, 0)
                    self.assertLessEqual(r.quality_score, 100)
                    total = max(1, src.count('\n') + 1)
                    for i in r.issues:
                        self.assertIsInstance(i.line, int)
                        self.assertGreaterEqual(i.line, 1)
                        self.assertLessEqual(i.line, total + 1)
                        self.assertIsInstance(i.message, str)
                        self.assertTrue(i.message)

    def test_other_languages_samples_cross_fed(self):
        """Feeding every sample to every analyzer must not crash."""
        samples = [dd(c) for c in CLEAN.values()] + [dd(c) for c, _ in BAD.values()]
        for lang in L:
            for src in samples:
                with self.subTest(lang=lang.value):
                    self.assertNoInternal(self.cc.analyze(src, lang))

    def test_non_string_input_rejected(self):
        with self.assertRaises(TypeError):
            self.cc.analyze(None, L.PYTHON)
        with self.assertRaises(ValueError):
            self.cc.analyze("x", "cobol")

    def test_deterministic(self):
        for lang in L:
            a = self.cc.analyze(dd(BAD[lang][0]), lang)
            b = self.cc.analyze(dd(BAD[lang][0]), lang)
            self.assertEqual([(i.line, i.message) for i in a.issues], [(i.line, i.message) for i in b.issues])

    def test_sorted_and_deduplicated_M6(self):
        for lang in L:
            r = self.cc.analyze(dd(BAD[lang][0]), lang)
            lines = [i.line for i in r.issues]
            self.assertEqual(lines, sorted(lines))
            keys = [(i.line, i.message, i.category) for i in r.issues]
            self.assertEqual(len(keys), len(set(keys)))


class TestPerformance(Base):
    """Large and adversarial inputs finish fast (I14)."""
    LIMIT = 15.0

    def test_large_files(self):
        unit = {
            L.PYTHON: 'def f{i}(a):\n    """D."""\n    if a and a > 1:\n        return a + {i}\n    return 0\n',
            L.JAVASCRIPT: '/** d */\nfunction f{i}(a) {{\n  if (a && a > 1) {{ return a + {i}; }}\n  return 0;\n}}\n',
            L.JAVA: 'class C{i} {{\n  /** d */\n  public int f(int a) {{\n    if (a > 1) {{ return a; }}\n    return 0;\n  }}\n}}\n',
            L.CSHARP: 'class C{i} {{\n  /// d\n  public int F(int a) {{\n    if (a > 1) {{ return a; }}\n    return 0;\n  }}\n}}\n',
            L.CPP: 'int f{i}(int a) {{\n  if (a > 1) {{ return a; }}\n  return 0;\n}}\n',
            L.SQL: 'SELECT id, name FROM t{i} WHERE id = {i} ORDER BY id;\n',
            L.GO: '// F{i} does.\nfunc F{i}(a int) int {{\n\tif a > 1 {{\n\t\treturn a\n\t}}\n\treturn 0\n}}\n',
            L.RUBY: '# m\ndef m{i}(a)\n  if a > 1\n    a\n  else\n    0\n  end\nend\n',
            L.RUST: '/// f\npub fn f{i}(a: i32) -> i32 {{\n    if a > 1 {{ return a; }}\n    0\n}}\n',
            L.HTML: '<div class="c{i}"><p>t {i}</p><img src="a.png" alt="x"></div>\n',
            L.SCRAWL: '# step {i}\nCR0 = identity.derive(seed={i}, depth=8)\nR1 = identity.verify(CR0, R0)\nyield R1\n',
        }
        for lang, u in unit.items():
            code = ''.join(u.format(i=i) for i in range(1500))
            t = time.time()
            r = self.cc.analyze(code, lang)
            dt = time.time() - t
            with self.subTest(lang=lang.value):
                self.assertNoInternal(r)
                self.assertLess(dt, self.LIMIT, f"{lang.value} took {dt:.1f}s")
                self.assertGreaterEqual(r.quality_score, 80, self.dump(r)[:2000])

    def test_redos_long_whitespace_line_I14(self):
        for lang in L:
            t = time.time()
            self.cc.analyze('class A {\n' + ' ' * 20000 + 'x\n}\n', lang)
            self.assertLess(time.time() - t, 5, lang.value)


# =========================================================================
# Scoring and security grade (I3)
# =========================================================================
class TestScoring(Base):

    def test_empty_and_clean_score_100(self):
        for lang in L:
            r = self.cc.analyze("", lang)
            self.assertEqual(r.quality_score, 100.0)
            self.assertEqual(r.security_grade, 'A')

    def test_bounded_0_100(self):
        many = [Issue(severity=S.CRITICAL, category=IssueCategory.SECURITY, message="x", line=1)] * 5000
        self.assertGreaterEqual(quality_score_formula(many, 10), 0.0)
        self.assertLessEqual(quality_score_formula([], 10), 100.0)

    def test_size_adjusted(self):
        """The same issues hurt a 4-line file more than a 2000-line file."""
        bad = 'import os\nos.system(cmd)\neval(x)\npassword = "hunter22"\n'
        filler = ''.join(f'def f{i}():\n    """D."""\n    return {i}\n\n\n' for i in range(400))
        small = self.cc.analyze(bad, L.PYTHON)
        big = self.cc.analyze(bad + filler, L.PYTHON)
        self.assertEqual(len(small.issues), len(big.issues), self.dump(big))
        self.assertLess(small.quality_score, big.quality_score)
        self.assertLess(big.quality_score, 100)

    def test_tiny_file_one_low_issue_still_reasonable(self):
        r = self.cc.analyze("def f():\n    return 1\n", L.PYTHON)   # missing docstring (LOW)
        self.assertGreaterEqual(r.quality_score, 90)

    def test_more_issues_lower_score(self):
        one = self.cc.analyze('eval(x)\n', L.PYTHON)
        two = self.cc.analyze('eval(x)\neval(y)\n', L.PYTHON)
        self.assertLess(two.quality_score, one.quality_score)

    def test_quality_score_matches_formula(self):
        r = self.cc.analyze(dd(BAD[L.PYTHON][0]), L.PYTHON)
        self.assertAlmostEqual(r.quality_score,
                               quality_score_formula(r.issues, r.metrics['code_lines']), places=1)

    def test_security_grade(self):
        crit = self.cc.analyze('eval(user)\n', L.PYTHON)
        self.assertIn(crit.security_grade, ('D', 'F'))
        high = self.cc.analyze('password = "hunter22"\n', L.PYTHON)
        self.assertIn(high.security_grade, ('B', 'C', 'D'))
        both = self.cc.analyze('eval(user)\npassword = "hunter22"\n', L.PYTHON)
        self.assertEqual(both.security_grade, 'F')
        # non-security issues do not change the grade
        logic = self.cc.analyze('def f():\n    return 1\n    print("dead")\n', L.PYTHON)
        self.assertTrue(logic.issues)
        self.assertEqual(logic.security_grade, 'A')
        self.assertEqual(logic.security_score, 100.0)

    def test_quality_score_attribute_still_float(self):
        r = self.cc.analyze("x = 1\n", L.PYTHON)
        self.assertIsInstance(r.quality_score, float)


# =========================================================================
# Configuration: style/opinion rules (M8)
# =========================================================================
STYLE_SAMPLES = {
    L.JAVA: ('public class C {\n    void m(Object x) {\n        if (x == null) { return; }\n    }\n}\n', 'java-yoda'),
    L.CPP: ('void f() {\n    for (int i = 0; i < n; i++) { g(); }\n}\n', 'cpp-prefix-increment'),
    L.SQL: ('SELECT a FROM t UNION SELECT a FROM u;\n', 'sql-union-all'),
    L.JAVASCRIPT: ('let x = 1\n', 'js-semicolon'),
    L.TYPESCRIPT: ('const x: any = 1;\n', 'typescript-explicit-any'),
    L.RUBY: ('def go()\n  1\nend\n', 'rb-def-parens'),
    L.PYTHON: ('assert x\n', 'py-assert'),
    L.GO: ('package main\n\nfunc main() {\n\ttime.Sleep(1)\n}\n', 'go-sleep'),
    L.RUST: ('fn main() {\n    let v = std::env::var("X");\n    println!("{:?}", v);\n}\n', 'rs-env-var'),
    L.HTML: ('<p style="color:red">x</p>\n', 'html-inline-style'),
    L.SCRAWL: ('# heartbeat\nCR0 = identity.derive(seed=0xCAFE, depth=16)\nR1 = identity.verify(CR0, R0)\nyield R1\n',
               'scrawl-missing-halt'),
}


class TestConfig(Base):

    def test_style_rules_off_by_default(self):
        for lang, (code, rule) in STYLE_SAMPLES.items():
            r = self.cc.analyze(code, lang)
            with self.subTest(lang=lang.value):
                self.assertFalse([i for i in r.issues if i.rule_id == rule], self.dump(r))
                self.assertFalse([i for i in r.issues if i.severity == S.INFO], self.dump(r))

    def test_style_rules_on_are_info(self):
        cc = CodeCleaner(config={'style_rules': True})
        for lang, (code, rule) in STYLE_SAMPLES.items():
            r = cc.analyze(code, lang)
            with self.subTest(lang=lang.value):
                hits = [i for i in r.issues if i.rule_id == rule]
                self.assertTrue(hits, f"{rule} not reported:\n" + self.dump(r))
                for i in r.issues:
                    if i.rule_id and i.rule_id != 'internal-error':
                        self.assertEqual(i.severity, S.INFO)

    def test_enabled_and_disabled_rules(self):
        code, rule = STYLE_SAMPLES[L.SQL]
        only = CodeCleaner(config={'enabled_rules': [rule]}).analyze(code, L.SQL)
        self.assertEqual({i.rule_id for i in only.issues if i.rule_id}, {rule})
        off = CodeCleaner(config={'style_rules': True, 'disabled_rules': [rule]}).analyze(code, L.SQL)
        self.assertFalse([i for i in off.issues if i.rule_id == rule])
        cfg = AnalyzerConfig(style_rules=True)
        self.assertTrue([i for i in CodeCleaner(config=cfg).analyze(code, L.SQL).issues if i.rule_id == rule])
        with self.assertRaises(TypeError):
            CodeCleaner(config=42)

    def test_style_rules_barely_affect_score(self):
        on = CodeCleaner(config={'style_rules': True}).analyze(dd(CLEAN[L.SQL]), L.SQL)
        self.assertGreaterEqual(on.quality_score, 90)


# =========================================================================
# Public API backward compatibility + packaging (I1, M4, M5)
# =========================================================================
class TestAPI(Base):

    def test_v1_api(self):
        from code_cleaner.code_cleaner import CodeCleaner as CC2
        from code_cleaner.core.base import Language as L2
        r = CC2().analyze("x = eval(input())\n", L2.PYTHON)
        self.assertTrue(hasattr(r, 'quality_score'))
        self.assertTrue(r.issues)
        i = r.issues[0]
        for attr in ('line', 'severity', 'message', 'category', 'suggestion', 'cwe_id'):
            self.assertTrue(hasattr(i, attr))
        self.assertIsInstance(i.severity, IssueSeverity)
        self.assertEqual(len(CC2().get_supported_languages()), 12)      # 10 + SCRAWL + TypeScript

    def test_language_string_accepted(self):
        self.assertTrue(self.cc.analyze("eval(x)\n", "python").issues)

    def test_detect_language_and_analyze_file_M4(self):
        self.assertEqual(detect_language("a/b/c.py"), L.PYTHON)
        self.assertEqual(detect_language("x.HPP"), L.CPP)
        self.assertEqual(detect_language("x.mjs"), L.JAVASCRIPT)
        self.assertEqual(detect_language("x.ts"), L.TYPESCRIPT)
        self.assertEqual(detect_language("x.TSX"), L.TYPESCRIPT)
        self.assertIsNone(detect_language("README"))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.rb")
            with open(p, "w") as f:
                f.write("eval(params[:x])\n")
            r = self.cc.analyze_file(p)
            self.assertEqual(r.language, L.RUBY)
            self.assertEqual(r.file_path, p)
            self.assertTrue(self.find(r, "eval"))
            self.assertTrue(self.cc.analyze_file(p, L.RUBY).issues)
            with self.assertRaises(ValueError):
                self.cc.analyze_file(os.path.join(d, "unknown.xyz"))

    def test_metrics_consistent_M5(self):
        for lang in L:
            r = self.cc.analyze(dd(CLEAN[lang]), lang)
            for k in ('total_lines', 'code_lines', 'comment_lines', 'blank_lines', 'functions',
                      'classes', 'complexity'):
                self.assertIn(k, r.metrics, lang.value)
            self.assertEqual(r.metrics['total_lines'],
                             r.metrics['code_lines'] + r.metrics['comment_lines'] + r.metrics['blank_lines'])

    def test_contact_headers_have_no_contact_details(self):
        pkg = ROOT / 'code_cleaner'
        for f in list(pkg.glob('languages/*_analyzer.py')) + list(pkg.glob('languages/*_parser.py')):
            head = f.read_text()[:400]
            self.assertIn('M. L. McKnight', head, f.name)
            self.assertNotIn('@' + 'gmail.com', head, f.name)
            self.assertNotIn('662-' + '295', head, f.name)

    def test_no_hardcoded_home_paths_I1(self):
        for f in (ROOT / 'code_cleaner').rglob('*.py'):
            if f.name == 'test_code_cleaner.py':
                continue
            self.assertFalse('/home/' + 'claude' in f.read_text(), f.name)


# =========================================================================
# Per-language regressions from FINDINGS.md
# =========================================================================
class TestPython(Base):

    def test_substring_security_C5(self):
        r = self.run_cc('''
            def evaluate(x):
                """Doc."""
                retrieval = "exec and eval are words"
                print(retrieval)
                return x.execute_plan()
            ''', L.PYTHON)
        self.assertFalse([i for i in r.issues if i.category == IssueCategory.SECURITY], self.dump(r))

    def test_recursion_and_syntax_error_line_C4(self):
        deep = "x = " + "(" * 5000 + "1" + ")" * 5000 + "\n"
        r = self.run_cc(deep, L.PYTHON)
        self.assertTrue(r.issues)
        bad = self.run_cc("def f(:\n    pass\n", L.PYTHON)
        self.assertFlag(bad, "Syntax error", line=1)
        for i in bad.issues:
            self.assertIsNotNone(i.line)

    def test_unused_variable_line_I10(self):
        r = self.run_cc('''
            def f():
                """Doc."""
                a = 1
                b = 2
                return a
            ''', L.PYTHON)
        self.assertFlag(r, "'b'", line=4)
        self.assertNoFlag(r, "'a'")

    def test_unreachable_nested_I10(self):
        r = self.run_cc('''
            def f(x):
                """Doc."""
                if x:
                    return 1
                    print("dead")
                raise ValueError()
                print("also dead")
            ''', L.PYTHON)
        self.assertFlag(r, "Unreachable", line=5)
        self.assertFlag(r, "Unreachable", line=7)

    def test_int_counter_not_string_concat_I10(self):
        r = self.run_cc('''
            def count(items):
                """Doc."""
                total = 0
                for row in items:
                    total += 1
                return total
            ''', L.PYTHON)
        self.assertNoFlag(r, "concatenation")

    def test_string_concat_in_loop_real(self):
        r = self.run_cc('''
            def join(items):
                """Doc."""
                out = ""
                for it in items:
                    out += str(it)
                return out
            ''', L.PYTHON)
        self.assertFlag(r, "concatenation", line=5)

    def test_function_length_last_function_and_prefix_names_I10(self):
        body = "\n".join(f"    x{i} = {i}" for i in range(80))
        code = f'def short():\n    """Doc."""\n    return 1\n\n\ndef short_long():\n    """Doc."""\n{body}\n    return 0\n'
        r = self.cc.analyze(code, L.PYTHON)
        self.assertFlag(r, "'short_long' is too long", line=6)
        self.assertNoFlag(r, "'short' is too long")

    def test_docstring_checked_per_function_I10(self):
        r = self.run_cc('''
            class A:
                """Doc."""
                def run(self):
                    """Doc."""
            class B:
                """Doc."""
                def run(self):
                    pass
            ''', L.PYTHON)
        self.assertFlag(r, "'run' missing docstring", line=7)
        self.assertNoFlag(r, "missing docstring", line=3)

    def test_complexity_per_function_not_file_I10_M1(self):
        funcs = ''.join(f'def f{i}(a):\n    """D."""\n    if a:\n        return 1\n    return 0\n\n\n'
                        for i in range(30))
        self.assertNoFlag(self.cc.analyze(funcs, L.PYTHON), "complexity")
        branches = "\n".join(f"    if a == {i}:\n        return {i}" for i in range(20))
        r2 = self.cc.analyze(f'def big(a):\n    """D."""\n{branches}\n    return 0\n', L.PYTHON)
        self.assertFlag(r2, "complexity", line=1)

    def test_secret_in_comment_ignored_M2(self):
        self.assertNoFlag(self.run_cc('# password = "hunter22"\nx = 1\n', L.PYTHON), "password")

    def test_subprocess_shell(self):
        r = self.run_cc('import subprocess\nsubprocess.run(cmd, shell=True)\nsubprocess.run(["ls"])\n', L.PYTHON)
        self.assertFlag(r, "shell=True", line=2, severity=S.CRITICAL)
        self.assertNoFlag(r, "shell=True", line=3)


class TestJavaScript(Base):

    def _cc(self, fallback):
        cc = CodeCleaner()
        if fallback:
            cc.analyzers[L.JAVASCRIPT].parser._esprima = False
        return cc

    def _modes(self):
        return [True, False] if HAS_ESPRIMA else [True]

    def test_strict_neq_not_loose_I12(self):
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc('if (a !== b && c === d) { go(); }\n', L.JAVASCRIPT, self._cc(fb))
                self.assertNoFlag(r, "==")
                r2 = self.run_cc('if (a == b) { go(); }\nif (a == null) { go(); }\n', L.JAVASCRIPT, self._cc(fb))
                self.assertFlag(r2, "==", line=1)
                self.assertNoFlag(r2, "==", line=2)

    def test_function_substring_I12(self):
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc('const myFunction = () => 1;\nconst f = new Function("return 1");\n',
                                L.JAVASCRIPT, self._cc(fb))
                self.assertNoFlag(r, "Function constructor", line=1)
                self.assertFlag(r, "Function", line=2)

    def test_settimeout_function_ok_string_flagged_I12(self):
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc('setTimeout(() => go(), 10);\nsetTimeout("go()", 10);\n', L.JAVASCRIPT, self._cc(fb))
                self.assertNoFlag(r, "setTimeout", line=1)
                self.assertFlag(r, "setTimeout", line=2)

    def test_empty_catch_one_line_I12(self):
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc('try { go(); } catch (e) { }\ntry { go(); } catch (e) { log(e); }\n',
                                L.JAVASCRIPT, self._cc(fb))
                self.assertFlag(r, "catch", line=1)
                self.assertNoFlag(r, "catch", line=2)

    def test_jsdoc_recognized_C6(self):
        code = '/**\n * Doc.\n */\nfunction documented(a) {\n  return a;\n}\n\nfunction bare(a) {\n  return a;\n}\n'
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc(code, L.JAVASCRIPT, self._cc(fb))
                self.assertNoFlag(r, "'documented'")
                self.assertFlag(r, "'bare' missing JSDoc", line=8)

    def test_complexity_per_function_C1(self):
        branches = "\n".join(f"  if (a === {i}) {{ return {i}; }}" for i in range(20))
        code = f"/** d */\nfunction big(a) {{\n{branches}\n  return 0;\n}}\n"
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc(code, L.JAVASCRIPT, self._cc(fb))
                self.assertFlag(r, "complexity", line=2)
                self.assertGreater(r.metrics['complexity'], 15)

    @unittest.skipUnless(HAS_ESPRIMA, "esprima not installed")
    def test_esprima_modules_and_names_with_parser_C1(self):
        cc = self._cc(False)
        code = ('import x from "y";\n/** d */\nexport const add = (a, b) => a + b;\n'
                '/** d */\nexport function sub(a, b) {\n  return a - b;\n}\n')
        r = self.run_cc(code, L.JAVASCRIPT, cc)
        self.assertFalse(self.find(r, "parse"), self.dump(r))
        p = cc.analyzers[L.JAVASCRIPT].parser
        tree = p.parse(code)
        self.assertFalse(tree['fallback'])
        names = {f['name'] for f in p.get_functions(tree)}
        self.assertTrue({'add', 'sub'} <= names, names)

    @unittest.skipUnless(HAS_ESPRIMA, "esprima not installed")
    def test_esprima_unsupported_syntax_not_critical_with_parser_C1(self):
        r = self.run_cc('const a = async () => { for await (const x of y) {} };\nlet b = a?.c ?? 1;\n',
                        L.JAVASCRIPT, self._cc(False))
        self.assertFalse([i for i in r.issues if i.severity == S.CRITICAL], self.dump(r))
        r2 = self.run_cc('function f( {\n', L.JAVASCRIPT, self._cc(False))
        self.assertTrue(r2.issues)

    def test_fallback_names(self):
        p = self._cc(True).analyzers[L.JAVASCRIPT].parser
        tree = p.parse('const f = function () {\n  return 1;\n};\nconst g = (a) => {\n  return a;\n};\nfunction h() {}\n')
        self.assertTrue(tree['fallback'])
        self.assertEqual(sorted(f['name'] for f in p.get_functions(tree)), ['f', 'g', 'h'])


class TestJava(Base):

    def _cc(self, fallback):
        cc = CodeCleaner()
        if fallback:
            cc.analyzers[L.JAVA].parser._javalang = False
        return cc

    def _modes(self):
        return [True, False] if HAS_JAVALANG else [True]

    def test_securerandom_not_flagged_I8(self):
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc('public class C {\n    java.security.SecureRandom r = new SecureRandom();\n}\n',
                                L.JAVA, self._cc(fb))
                self.assertNoFlag(r, "Random")

    def test_string_concat_requires_string_I8(self):
        code = '''
            public class C {
                int a = 1 + 2;
                void m() {
                    int total = 0;
                    String s = "";
                    for (int i = 0; i < 10; i++) {
                        total += i;
                        s += "x";
                    }
                }
            }
            '''
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc(code, L.JAVA, self._cc(fb))
                self.assertNoFlag(r, "concatenation", line=7)
                self.assertFlag(r, "concatenation", line=8)

    def test_pattern_word_in_comment_I8_M2(self):
        code = '''
            // for format helpers
            public class C {
                static final java.util.regex.Pattern P = java.util.regex.Pattern.compile("a+");
                void m(String[] xs) {
                    for (String x : xs) {
                        P.matcher(x).matches();
                    }
                }
            }
            '''
        for fb in self._modes():
            with self.subTest(fallback=fb):
                self.assertNoFlag(self.run_cc(code, L.JAVA, self._cc(fb)), "Pattern")

    def test_sql_identifiers_not_flagged_I8(self):
        code = 'public class C {\n    void m() {\n        int selectCount = updateTotal + deleteFlag;\n    }\n}\n'
        for fb in self._modes():
            with self.subTest(fallback=fb):
                self.assertNoFlag(self.run_cc(code, L.JAVA, self._cc(fb)), "SQL")

    def test_javadoc_recognized_C6(self):
        code = '''
            public class C {
                /**
                 * Documented.
                 */
                @Override
                public String toString() {
                    return "c";
                }

                public void bare() {
                }
            }
            '''
        for fb in self._modes():
            with self.subTest(fallback=fb):
                r = self.run_cc(code, L.JAVA, self._cc(fb))
                self.assertNoFlag(r, "'toString'")
                self.assertFlag(r, "'bare' missing Javadoc", line=10)

    @unittest.skipUnless(HAS_JAVALANG, "javalang not installed")
    def test_snippet_parse_failure_is_low_with_parser_M9(self):
        r = self.run_cc('int x = 1;\nSystem.out.println(x);\n', L.JAVA, self._cc(False))
        self.assertTrue(r.issues)
        for i in r.issues:
            self.assertTrue(i.message.strip())
            self.assertNotIn(i.severity, CRIT_HIGH)


class TestCSharp(Base):

    def test_linq_first_line_no_crash_C2(self):
        self.run_cc('var q = items.Where(x => x > 1).Select(x => x * 2).ToList();\n', L.CSHARP)
        self.run_cc('foreach (var a in xs) { var y = a.Items.Where(z => z).ToList(); }\n', L.CSHARP)

    def test_one_entry_per_method_I6(self):
        code = dd('''
            public class C
            {
                public void Run() { }
                public static async Task<int> Go(int a) { return a; }
            }
            ''')
        p = self.cc.analyzers[L.CSHARP].parser
        self.assertEqual(sorted(f['name'] for f in p.get_functions(p.parse(code))), ['Go', 'Run'])

    def test_async_void_event_handler_ok(self):
        r = self.run_cc('class C {\n    private async void OnClick(object sender, EventArgs e) { await Go(); }\n'
                        '    public async void Bad() { await Go(); }\n}\n', L.CSHARP)
        self.assertNoFlag(r, "async void", line=2)
        self.assertFlag(r, "async void", line=3)


class TestCpp(Base):

    def test_fgets_not_gets_I7(self):
        self.assertNoFlag(self.run_cc('void f() {\n    char b[8];\n    fgets(b, sizeof(b), stdin);\n}\n', L.CPP), "gets")

    def test_function_names_I6(self):
        p = self.cc.analyzers[L.CPP].parser
        names = [f['name'] for f in p.get_functions(p.parse(dd(CLEAN[L.CPP])))]
        self.assertEqual(len(names), len(set(names)), names)
        self.assertTrue(any('size' in n for n in names), names)
        self.assertNotIn('if', names)

    def test_header_guard_only_for_headers_I7(self):
        self.assertNoFlag(self.run_cc('int f() {\n    return 1;\n}\n', L.CPP, path='a.cpp'), "guard")
        self.assertFlag(self.run_cc('int f();\n', L.CPP, path='a.h'), "guard")
        self.assertNoFlag(self.run_cc('#pragma once\nint f();\n', L.CPP, path='a.h'), "guard")

    def test_assignment_in_condition_precedence_I7(self):
        r = self.run_cc('void f(int a) {\n    if (a = 1) { g(); }\n    if (a == 1 && b <= 2) { g(); }\n}\n', L.CPP)
        self.assertFlag(r, "Assignment", line=2)
        self.assertNoFlag(r, "Assignment", line=3)

    def test_arrays_and_arrows_not_flagged_by_default_I7(self):
        r = self.run_cc('void f(Node* n) {\n    int a[3] = {1, 2, 3};\n    n->next = nullptr;\n    a[0] = 1;\n}\n', L.CPP)
        self.assertFalse([i for i in r.issues if i.severity in CRIT_HIGH], self.dump(r))
        self.assertNoFlag(r, "bounds")
        self.assertNoFlag(r, "null")


class TestSQL(Base):

    def test_mixed_case_and_quotes_I9(self):
        r = self.run_cc("select id from t where code = 'SELECT' order by id;\n", L.SQL)
        self.assertNoFlag(r, "capitalization")
        self.assertNoFlag(r, "SELECT *")

    def test_reserved_words_only_as_identifiers_I9(self):
        r = self.run_cc('SELECT id FROM t ORDER BY id;\nSELECT a FROM t GROUP BY a ORDER BY a;\n', L.SQL)
        self.assertNoFlag(r, "Reserved")
        r2 = self.run_cc('CREATE TABLE t (id INT PRIMARY KEY, user VARCHAR(10));\nSELECT id FROM user ORDER BY id;\n', L.SQL)
        self.assertFlag(r2, "Reserved word 'USER'", line=1)
        self.assertFlag(r2, "Reserved word 'USER'", line=2)

    def test_cartesian_only_comma_joins_I9(self):
        r = self.run_cc('SELECT a.id FROM a INNER JOIN b ON a.id = b.id ORDER BY a.id;\n'
                        'SELECT f(x, y) AS z FROM t ORDER BY z;\n', L.SQL)
        self.assertNoFlag(r, "cartesian")
        self.assertNoFlag(self.run_cc('SELECT a.id FROM a, b WHERE a.id = b.id ORDER BY a.id;\n', L.SQL), "cartesian")

    def test_concat_alone_not_injection_I9(self):
        r = self.run_cc("SELECT first_name || ' ' || last_name AS full_name FROM people ORDER BY 1;\n", L.SQL)
        self.assertFalse([i for i in r.issues if i.category == IssueCategory.SECURITY], self.dump(r))

    def test_update_with_where_ok_I9(self):
        self.assertNoFlag(self.run_cc('UPDATE users\nSET active = 0\nWHERE id = 5;\n', L.SQL), "without WHERE")
        self.assertFlag(self.run_cc('UPDATE users SET active = 0;\n', L.SQL), "without WHERE", line=1)

    def test_set_null_is_assignment_I9(self):
        self.assertNoFlag(self.run_cc('UPDATE t SET a = NULL WHERE b IS NULL;\n', L.SQL), "IS NULL")

    def test_comments_ignored_M2(self):
        r = self.run_cc('-- SELECT * FROM t; DELETE FROM x;\n/* GRANT ALL */\nSELECT id FROM t ORDER BY id;\n', L.SQL)
        self.assertEqual(r.issues, [], self.dump(r))


class TestGo(Base):

    def test_unused_imports_I4(self):
        r = self.run_cc('''
            // Package main.
            package main

            import (
                "fmt"
                "strings"
                _ "net/http/pprof"
                yaml "gopkg.in/yaml.v3"
            )

            func main() {
                fmt.Println(yaml.Marshal)
            }
            ''', L.GO)
        self.assertFlag(r, "Unused import: strings", line=6)
        self.assertNoFlag(r, "fmt")
        self.assertNoFlag(r, "pprof")
        self.assertNoFlag(r, "yaml")

    def test_short_assign_not_flagged_I4(self):
        r = self.run_cc('// Package p.\npackage p\n\nfunc f() int {\n\tx := 1\n\treturn x\n}\n', L.GO)
        self.assertEqual([i for i in r.issues if i.severity != S.LOW], [], self.dump(r))

    def test_ignored_error_logic_I5(self):
        r = self.run_cc('''
            // Package main.
            package main

            func main() {
                v, _ := strconv.Atoi("1")
                _, err := strconv.Atoi("2")
                if err != nil {
                    return
                }
                println(v)
            }
            ''', L.GO)
        self.assertFlag(r, "ignored", line=5)
        self.assertNoFlag(r, "ignored", line=6)
        self.assertNoFlag(r, "Error not checked")

    def test_unsafe_grouped_import_M11(self):
        r = self.run_cc('// Package p.\npackage p\n\nimport (\n\t"fmt"\n\t"unsafe"\n)\n\n'
                        'var _ = unsafe.Sizeof(1)\nvar _ = fmt.Sprint\n', L.GO)
        self.assertFlag(r, "unsafe", line=6)

    def test_no_struct_by_value_noise_I5(self):
        r = self.run_cc('// Package p.\npackage p\n\ntype T struct{ a int }\n\nfunc use(t T) int {\n\treturn t.a\n}\n', L.GO)
        self.assertEqual([i for i in r.issues if i.severity not in (S.LOW, S.INFO)], [], self.dump(r))


class TestRuby(Base):

    def test_rescue_specific_ok_bare_flagged_I11(self):
        r = self.run_cc('''
            # Doc.
            def a
              work
            rescue ArgumentError => e
              log(e)
            end
            ''', L.RUBY)
        self.assertNoFlag(r, "rescue")
        self.assertFlag(self.run_cc('def b\n  work\nrescue\n  log\nend\n', L.RUBY), "too broad", line=3)

    def test_system_without_parens_I11(self):
        r = self.run_cc('system "rm -rf #{dir}"\nsystem("ls", dir)\n', L.RUBY)
        self.assertFlag(r, "injection", line=1, severity=S.CRITICAL)
        self.assertNoFlag(r, "injection", line=2)

    def test_method_names_and_visibility_M10(self):
        p = self.cc.analyzers[L.RUBY].parser
        names = [m['name'] for m in p.get_functions(p.parse(dd(CLEAN[L.RUBY])))]
        self.assertEqual(names, ['initialize', 'hello!', 'build', 'helper'])
        self.assertNoFlag(self.run_cc(CLEAN[L.RUBY], L.RUBY), "helper")

    def test_parens_style_only_when_enabled_I11(self):
        code = 'def go()\n  1\nend\n\ndef run(a)\n  a\nend\n'
        self.assertNoFlag(self.run_cc(code, L.RUBY), "parentheses")
        on = self.run_cc(code, L.RUBY, CodeCleaner(config={'style_rules': True}))
        self.assertFlag(on, "parentheses", line=1, severity=S.INFO)
        self.assertNoFlag(on, "parentheses", line=5)


class TestRust(Base):

    def test_let_mut_names_I13(self):
        r = self.run_cc('fn main() {\n    let mut counter = 0;\n    counter += 1;\n    let x1 = 5;\n    let x10 = 6;\n'
                        '    println!("{} {}", x10, counter);\n}\n', L.RUST)
        self.assertFlag(r, "'x1'", line=4)
        self.assertNoFlag(r, "'x10'")
        self.assertNoFlag(r, "'counter'")

    def test_unwrap_in_tests_ok(self):
        self.assertNoFlag(self.run_cc(CLEAN[L.RUST], L.RUST), "unwrap")

    def test_char_and_raw_strings_dont_break_parsing(self):
        r = self.run_cc('/// d\npub fn f() -> char {\n    let s = r#"{ unbalanced "#;\n    let _ = s;\n    \'{\'\n}\n', L.RUST)
        self.assertNoFlag(r, "Unbalanced")

    def test_substring_not_matched_I13(self):
        r = self.run_cc('/// d\npub fn unsafe_count() -> u32 {\n    let transmuted = 1;\n    transmuted\n}\n', L.RUST)
        self.assertNoFlag(r, "unsafe")
        self.assertNoFlag(r, "transmute")


class TestHTML(Base):

    def test_deep_nesting_correct_C3(self):
        r = self.run_cc("<div>" * 20 + "x" + "</div>" * 20, L.HTML)
        self.assertFlag(r, "Deep nesting detected (20 levels)")
        self.assertNoFlag(self.run_cc("<p>a</p>" * 200, L.HTML), "nesting")

    def test_lone_lt_no_crash_C3(self):
        self.run_cc("<", L.HTML)
        self.run_cc("a < b and c > d", L.HTML)

    def test_event_words_in_text_M3(self):
        self.assertNoFlag(self.run_cc("<p>Read the onload docs online, onclick= is a word here</p>\n", L.HTML),
                          "event handler")

    def test_fragment_skips_document_checks(self):
        r = self.run_cc('<div class="card"><img src="a.png" alt="A"></div>\n', L.HTML)
        self.assertEqual(r.issues, [], self.dump(r))


class TestStressSuitePath(Base):

    def test_stress_suite_uses_relative_paths_I1(self):
        text = (ROOT / 'tests' / 'stress_test_suite.py').read_text()
        self.assertFalse('/home/' + 'claude' in text)


if __name__ == '__main__':
    unittest.main(verbosity=2)
