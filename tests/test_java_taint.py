"""
Code Cleaner - tests for Java taint tracking (#6)
ML Innovations - M. L. McKnight
Co-author: Korg (AI assistant, Grok Bot)

    python -m unittest tests.test_java_taint -v

Each flow is checked on the tree-sitter engine (skipped when tree-sitter-java is not installed)
and on the line-based fallback (always runs).
"""

import sys
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from code_cleaner import CodeCleaner, Language, IssueSeverity   # noqa: E402
from code_cleaner.core import treesitter                         # noqa: E402

CRIT, MED = IssueSeverity.CRITICAL, IssueSeverity.MEDIUM


def src(s):
    return textwrap.dedent(s).lstrip('\n')


TS_OK = treesitter.available('java') and CodeCleaner().config.use_tree_sitter()
TS_CC = CodeCleaner()
FB_CC = CodeCleaner(config={'tree_sitter': False})

SERVLET = src('''
    import java.sql.*;
    import javax.servlet.http.*;

    public class UserServlet extends HttpServlet {
        private Connection conn;

        protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
            String id = request.getParameter("id");
            String sql = "SELECT name FROM users WHERE id = '" + id + "'";
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(sql);
            PreparedStatement ps = conn.prepareStatement("SELECT name FROM users WHERE id = ?");
            ps.setString(1, id);
            ResultSet safe = ps.executeQuery();
            response.getWriter().println("Hello " + id);
            int n = Integer.parseInt(request.getParameter("n"));
            stmt.executeQuery("SELECT * FROM t WHERE n = " + n);
            response.sendRedirect(request.getParameter("next"));
        }
    }
''')

SPRING = src('''
    import org.springframework.web.bind.annotation.*;

    @RestController
    public class UserController {
        private final JdbcTemplate jdbcTemplate;

        @GetMapping("/users/{id}")
        public Object user(@PathVariable("id") String id, @RequestParam String sort) throws Exception {
            Runtime.getRuntime().exec("report " + sort);
            int n = Integer.parseInt(id);
            jdbcTemplate.queryForList("SELECT * FROM users WHERE id = " + n);
            return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY " + sort);
        }

        @GetMapping("/safe")
        public Object safe(@RequestParam String name) {
            return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
        }
    }
''')

CLI = src('''
    public class Tool {
        public static void main(String[] args) throws Exception {
            String home = System.getenv("HOME");
            Runtime.getRuntime().exec("ls " + home);
            String note = "id";
            Runtime.getRuntime().exec("echo " + note);
        }
    }
''')


def taint(result, line=None, rule=None):
    return [i for i in result.issues
            if i.effective_rule_id.startswith('taint-')
            and (line is None or i.line == line) and (rule is None or i.effective_rule_id == rule)]


class JavaTaintChecks:
    """Shared expectations; CC is the CodeCleaner instance under test."""
    CC = None

    def run_java(self, code):
        return self.CC.analyze(code, Language.JAVA)

    def test_servlet_parameter_to_concatenated_sql(self):
        found = taint(self.run_java(SERVLET), line=11, rule='taint-sql-injection')
        self.assertTrue(found, 'getParameter -> string SQL -> executeQuery not reported')
        self.assertEqual(found[0].severity, CRIT)
        trace_lines = [t['line'] for t in found[0].trace]
        self.assertIn(8, trace_lines)      # the source
        self.assertIn(11, trace_lines)     # the sink

    def test_prepared_statement_not_reported(self):
        r = self.run_java(SERVLET)
        self.assertFalse(taint(r, line=12))
        self.assertFalse(taint(r, line=14))

    def test_servlet_writer_xss(self):
        self.assertTrue(taint(self.run_java(SERVLET), line=15, rule='taint-xss'))

    def test_parse_int_sanitizes(self):
        self.assertFalse(taint(self.run_java(SERVLET), line=17))

    def test_open_redirect(self):
        self.assertTrue(taint(self.run_java(SERVLET), line=18, rule='taint-open-redirect'))

    def test_spring_request_param_to_exec(self):
        found = taint(self.run_java(SPRING), line=9, rule='taint-command-injection')
        self.assertTrue(found)
        self.assertEqual(found[0].severity, CRIT)

    def test_spring_request_param_to_jdbc_template(self):
        r = self.run_java(SPRING)
        self.assertTrue(taint(r, line=12, rule='taint-sql-injection'))
        self.assertFalse(taint(r, line=11), 'Integer.parseInt result should be clean')

    def test_spring_bind_parameter_not_reported(self):
        self.assertFalse(taint(self.run_java(SPRING), line=17))

    def test_environment_is_local_and_literals_are_clean(self):
        r = self.run_java(CLI)
        found = taint(r, line=4, rule='taint-command-injection')
        self.assertTrue(found)
        self.assertIn('environment', found[0].message)   # local source; main(String[] args) is not one
        self.assertFalse(taint(r, line=6))


@unittest.skipUnless(TS_OK, 'tree-sitter-java not installed')
class TestJavaTaintTreeSitter(JavaTaintChecks, unittest.TestCase):
    CC = TS_CC

    def test_tree_sitter_xss_is_medium(self):
        found = taint(self.run_java(SERVLET), line=15, rule='taint-xss')
        self.assertEqual(found[0].severity, MED)

    def test_spring_implicit_query_parameter(self):
        code = src('''
            @RestController
            public class C {
                @GetMapping("/f")
                public String f(String path) throws Exception {
                    return new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path)));
                }
            }
        ''')
        self.assertTrue(taint(self.run_java(code), line=5, rule='taint-path-traversal'))

    def test_plain_method_parameters_are_not_sources(self):
        code = src('''
            public class C {
                public void f(String cmd) throws Exception {
                    Runtime.getRuntime().exec(cmd);
                }
            }
        ''')
        self.assertFalse(taint(self.run_java(code)))


class TestJavaTaintFallback(JavaTaintChecks, unittest.TestCase):
    CC = FB_CC

    def test_fallback_trace_is_marked(self):
        found = taint(self.run_java(SERVLET), line=11, rule='taint-sql-injection')
        self.assertTrue(any('pattern-based' in t.get('note', '') for t in found[0].trace))

    def test_names_inside_string_literals_do_not_count(self):
        code = src('''
            public class C extends HttpServlet {
                protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
                    String id = request.getParameter("id");
                    stmt.executeQuery("SELECT id FROM users");
                }
            }
        ''')
        self.assertFalse(taint(self.run_java(code)))


if __name__ == '__main__':
    unittest.main()
