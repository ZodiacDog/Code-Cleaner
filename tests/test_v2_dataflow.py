"""
Code Cleaner v2.0 tests - ML Innovations Research Lab (Michael L. McKnight); co-author Korg (Grok Bot).
Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
"""
import os
import sys
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from code_cleaner.dataflow import python_cfg, rust_cfg, scrawl_graph, clean_rules   # noqa: E402
from code_cleaner.dataflow.findings import RULES, Finding, sort_findings            # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def py(code):
    f, infos, _ = python_cfg.analyze_python(textwrap.dedent(code), "t.py")
    return f, infos


def rules(findings):
    return sorted((f.line, f.rule_id) for f in findings)


class TestPythonTaint(unittest.TestCase):
    def test_sqli_through_variable_is_proven_path(self):
        f, _ = py('''
            import sqlite3
            def h(request):
                name = request.args.get("n")
                q = "SELECT * FROM u WHERE n = '%s'" % name
                sqlite3.connect("x").execute(q)
        ''')
        hits = [x for x in f if x.rule_id == "PY-TAINT-SQLI"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].line, 6)
        self.assertEqual(hits[0].evidence, "taint-path")
        self.assertEqual([t["line"] for t in hits[0].trace], [4, 4, 5, 6])

    def test_validator_guard_clears_taint(self):
        f, _ = py('''
            import os
            def h():
                v = input()
                if not v.isdigit():
                    return
                os.system("kill " + v)
        ''')
        self.assertNotIn("PY-TAINT-CMDI", [x.rule_id for x in f])

    def test_unguarded_cmdi(self):
        f, _ = py('''
            import os
            def h():
                v = input()
                os.system("kill " + v)
        ''')
        self.assertIn((5, "PY-TAINT-CMDI"), rules(f))

    def test_parameterized_query_is_safe(self):
        f, _ = py('''
            import sqlite3
            def h(request):
                name = request.args.get("n")
                sqlite3.connect("x").execute("SELECT * FROM u WHERE n = ?", (name,))
        ''')
        self.assertNotIn("PY-TAINT-SQLI", [x.rule_id for x in f])

    def test_taint_through_branch_merge(self):
        f, _ = py('''
            import subprocess
            def h(flag):
                cmd = "ls"
                if flag:
                    cmd = input()
                subprocess.run(cmd, shell=True)
        ''')
        self.assertIn((7, "PY-TAINT-CMDI"), rules(f))

    def test_none_deref_and_guard(self):
        f, _ = py('''
            import re
            def a(s):
                m = re.match("x", s)
                return m.group(0)
            def b(s):
                m = re.match("x", s)
                if m is None:
                    return ""
                return m.group(0)
            def c(s):
                if (m := re.match("x", s)) is not None:
                    return m.group(0)
                return ""
        ''')
        self.assertEqual([x.line for x in f if x.rule_id == "PY-NONE-DEREF"], [5])

    def test_resource_leak_mutable_default_swallowed(self):
        f, _ = py('''
            def a(p):
                fh = open(p)
                return fh.read()
            def b(p):
                with open(p) as fh:
                    return fh.read()
            def c(x, acc=[]):
                acc.append(x)
                return acc
            def d():
                try:
                    import json
                except Exception:
                    pass
        ''')
        r = rules(f)
        self.assertIn((3, "PY-RESOURCE-LEAK"), r)
        self.assertNotIn(6, [x.line for x in f if x.rule_id == "PY-RESOURCE-LEAK"])
        self.assertIn("PY-MUTABLE-DEFAULT", [x.rule_id for x in f])
        self.assertIn("PY-SWALLOWED-EXC", [x.rule_id for x in f])

    def test_function_info(self):
        _, infos = py('''
            class A:
                def m(self, request):
                    return eval(request.args["x"])
        ''')
        names = {i.name for i in infos}
        self.assertIn("A.m", names)


class TestRust(unittest.TestCase):
    def rs(self, code):
        f, infos, _ = rust_cfg.analyze_rust(textwrap.dedent(code), "t.rs")
        return f, infos

    def test_lexer_handles_tricky_literals(self):
        toks, comments, _ = rust_cfg.lex('let a = r#"{"x": 1}"#; let c = \'"\'; /* a /* nested */ b */ let d = b\'x\';')
        self.assertEqual([t.text for t in toks if t.kind == "ident"], ["let", "a", "let", "c", "let", "d"])
        self.assertEqual(len(comments), 1)

    def test_v1_parser_bugs_fixed_on_tricky_file(self):
        code = open(os.path.join(ROOT, "benchmarks/corpus/rust/rs_tricky_clean.rs")).read()
        f, infos = self.rs(code)
        self.assertEqual([x for x in f if x.rule_id == "SYNTAX-UNBALANCED"], [])
        self.assertEqual({i.name for i in infos} >= {"escape", "field_end"}, True)

    def test_unwrap_on_env_and_index_on_args(self):
        f, _ = self.rs('''
            fn main() {
                let args: Vec<String> = std::env::args().collect();
                let p: u16 = args[1].parse().unwrap();
                let h = std::env::var("HOME").unwrap();
            }
        ''')
        r = rules(f)
        self.assertIn((4, "RS-TAINT-INDEX"), r)
        self.assertIn((4, "RS-TAINT-PANIC"), r)
        self.assertIn((5, "RS-TAINT-PANIC"), r)

    def test_unsafe_requires_safety_comment(self):
        f, _ = self.rs('''
            fn a(d: &[u8]) -> u8 { unsafe { *d.as_ptr() } }
            fn b(d: &[u8]) -> u8 {
                // SAFETY: caller guarantees non-empty
                unsafe { *d.as_ptr() }
            }
        ''')
        self.assertEqual([x.line for x in f if x.rule_id == "RS-UNSAFE-NO-SAFETY"], [2])

    def test_command_injection(self):
        f, _ = self.rs('''
            use std::process::Command;
            fn run() {
                let t = std::env::var("T").unwrap_or_default();
                Command::new(&t).status().ok();
            }
        ''')
        self.assertIn((5, "RS-TAINT-CMDI"), rules(f))

    def test_normalize_for_v1_keeps_lines(self):
        code = 'let s = r#"a"b{"#;\nlet c = \'"\';\nfn x() {}\n'
        out = rust_cfg.normalize_for_v1(code)
        self.assertEqual(len(out), len(code))
        self.assertEqual(out.count("\n"), code.count("\n"))
        first, second = out.split("\n")[:2]
        self.assertEqual(first.count('"'), 2)      # one plain literal, inner quote blanked
        self.assertEqual(second.count('"'), 0)     # char literal body blanked


class TestScrawlModel(unittest.TestCase):
    def sc(self, name):
        code = open(os.path.join(ROOT, "benchmarks/corpus/scrawl", name)).read()
        return scrawl_graph.analyze_scrawl(code, name)[0]

    def test_each_corpus_bug(self):
        expect = {"sc_priv_esc.scrawl": {"SC-PRIV-ESC"}, "sc_fail_open.scrawl": {"SC-FAIL-OPEN-DEFAULT", "SC-PRIV-ESC"},
                  "sc_conflict.scrawl": {"SC-CONFLICT-VERDICT"}, "sc_nonterm.scrawl": {"SC-NONTERMINATION"},
                  "sc_no_verdict.scrawl": {"SC-NO-VERDICT"}, "sc_trap.scrawl": {"SC-TRAP-PATH"},
                  "sc_shadowed.scrawl": {"SC-SHADOWED-BRANCH", "SC-UNREACHABLE"},
                  "sc_clean_gate.scrawl": set(), "sc_clean_quorum.scrawl": set()}
        for name, want in expect.items():
            got = {f.rule_id for f in self.sc(name) if f.rule_id.startswith("SC-")}
            self.assertEqual(got, want, name)

    def test_witness_is_reported(self):
        f = [x for x in self.sc("sc_priv_esc.scrawl") if x.rule_id == "SC-PRIV-ESC"][0]
        self.assertIn("R1=0", f.trace[0]["note"])
        self.assertIn("R3=1", f.trace[0]["note"])

    def test_all_runs_enumerates_inputs(self):
        prog = scrawl_graph.Program(open(os.path.join(ROOT, "benchmarks/corpus/scrawl/sc_clean_gate.scrawl")).read())
        self.assertEqual(len(scrawl_graph.all_runs(prog)), 16)

    def test_shipped_policies_are_clean(self):
        for name in sorted(os.listdir(os.path.join(ROOT, "scrawl"))):
            if name.endswith(".scrawl"):
                code = open(os.path.join(ROOT, "scrawl", name)).read()
                f = [x for x in scrawl_graph.analyze_scrawl(code, name)[0] if x.rule_id.startswith("SC-")]
                self.assertEqual(f, [], name)


class TestCleanRules(unittest.TestCase):
    def test_todo_word_boundary(self):
        f = clean_rules.todo_findings([(1, "# TODO: x"), (2, "# mastodon"), (3, "# FIXME later")], "a.py")
        self.assertEqual([x.line for x in f], [1, 3])

    def test_rules_table_unique(self):
        ids = [r[0] for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_sort_dedupes(self):
        a = Finding("CLEAN-TODO", "a.py", 1, "<module>", "m")
        b = Finding("CLEAN-TODO", "a.py", 1, "<module>", "m")
        self.assertEqual(len(sort_findings([a, b])), 1)


if __name__ == "__main__":
    unittest.main()
