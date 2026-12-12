"""
Code Cleaner v2.0 tests - ML Innovations Research Lab (Michael L. McKnight); co-author Korg (Grok Bot).
Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from code_cleaner.verify import gate, python_runner, rust_runner, scrawl_runner   # noqa: E402
from code_cleaner.dataflow import scrawl_graph                                   # noqa: E402
from code_cleaner.hunt import engine_decision                                    # noqa: E402
from code_cleaner.review import ai_policy                                        # noqa: E402
from code_cleaner.triage import bucket                                           # noqa: E402
from code_cleaner.report_v2 import sarif_level                                   # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
ROSETTA, ROSETTA_VERSION = scrawl_runner.find_rosetta()
needs_rosetta = unittest.skipUnless(ROSETTA, "rosetta 1.4.0+ not on PATH")


class TestGateTable(unittest.TestCase):
    def test_classify_table(self):
        self.assertEqual(gate.classify(True, True, False), gate.PROVEN)
        self.assertEqual(gate.classify(False, True, True), gate.DROPPED)
        self.assertEqual(gate.classify(False, False, True), gate.PROVEN)
        self.assertEqual(gate.classify(False, False, False), gate.WARNING)

    def test_render_inputs(self):
        tpl = "a\n# @inputs-begin\nold\n# @inputs-end\nb\n"
        out = gate.render_inputs(tpl, {2: 1, 1: 0})
        self.assertIn("R9 = state.compare_and_swap(R1, expected=0, new=0)\nR9 = state.compare_and_swap(R2, expected=0, new=1)", out)
        self.assertNotIn("old", out)


@needs_rosetta
class TestScrawlProgramsOnRosetta(unittest.TestCase):
    """The scrawl/*.scrawl decision programs, executed on the real VM, equal the Python tables."""

    def runner(self, name):
        return gate.ScrawlProgramRunner(name, ROSETTA)

    def test_verify_gate_all_combinations(self):
        g = gate.ScrawlGate(ROSETTA)
        for s in (0, 1):
            for r in (0, 1):
                for a in (0, 1):
                    self.assertEqual(g.classify(bool(r), bool(a), bool(s)), gate.classify(bool(r), bool(a), bool(s)))

    def test_bug_hunt_engine_all_combinations(self):
        p = self.runner("bug_hunt_engine.scrawl")
        for bits in range(16):
            v = [(bits >> k) & 1 for k in range(4)]
            self.assertEqual(p.run({1: v[0], 2: v[1], 3: v[2], 4: v[3]}), [engine_decision(*map(bool, v))])

    def test_ai_review_policy_all_combinations(self):
        p = self.runner("ai_review_policy.scrawl")
        for bits in range(16):
            v = [(bits >> k) & 1 for k in range(4)]
            self.assertEqual(p.run({1: v[0], 2: v[1], 3: v[2], 4: v[3]}), [ai_policy(*map(bool, v))])

    def test_triage_buckets(self):
        p = self.runner("triage_slicer.scrawl")
        for score in (0, 1, 9, 10, 11, 19, 20, 21, 35, 60):
            want = {"high": 1, "medium": 2, "low": 3}[bucket(score)]
            self.assertEqual(p.run({1: score}), [want], score)

    def test_sarif_levels(self):
        p = self.runner("sarif_audit.scrawl")
        # one-hot inputs: R1 critical, R2 high, R3 medium (low/info set none)
        for sev in ["critical", "high", "medium", "low", "info"]:
            want = {"error": 1, "warning": 2, "note": 3}[sarif_level(sev)]
            vals = {1: int(sev == "critical"), 2: int(sev == "high"), 3: int(sev == "medium")}
            self.assertEqual(p.run(vals), [want], sev)

    def test_corpus_findings_replay_on_vm(self):
        for name in ("sc_priv_esc.scrawl", "sc_conflict.scrawl", "sc_nonterm.scrawl", "sc_trap.scrawl"):
            code = open(os.path.join(ROOT, "benchmarks/corpus/scrawl", name)).read()
            findings = [f for f in scrawl_graph.analyze_scrawl(code, name)[0] if f.rule_id.startswith("SC-")]
            res = scrawl_runner.verify_program(ROSETTA, code, findings)
            self.assertEqual(res["mismatched"], 0, name)
            self.assertTrue(all(f.evidence == "reproduced" for f in findings), name)

    def test_roundtrip_shipped_programs(self):
        for name in sorted(os.listdir(os.path.join(ROOT, "scrawl"))):
            if name.endswith(".scrawl"):
                self.assertTrue(scrawl_runner.roundtrip(ROSETTA, os.path.join(ROOT, "scrawl", name))["ok"], name)


class TestPythonReproducer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cc-proj-")
        with open(os.path.join(self.tmp, "mylib.py"), "w") as fh:
            fh.write("def first(xs):\n    return xs[0]\n\ndef safe_first(xs):\n    return xs[0] if xs else None\n")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    @unittest.skipUnless(importlib.util.find_spec("pytest"), "pytest not installed")
    def test_confirmed_pytest(self):
        code = "import pytest\nfrom mylib import first\n\ndef test_bug():\n    with pytest.raises(IndexError):\n        first([])\n"
        self.assertEqual(python_runner.run_reproducer(code, self.tmp, must_reference="first")["status"], "confirmed")

    @unittest.skipUnless(importlib.util.find_spec("pytest"), "pytest not installed")
    def test_not_confirmed(self):
        code = "import pytest\nfrom mylib import safe_first\n\ndef test_bug():\n    with pytest.raises(IndexError):\n        safe_first([])\n"
        self.assertEqual(python_runner.run_reproducer(code, self.tmp)["status"], "not-confirmed")

    def test_script_sentinel(self):
        code = "from mylib import first\ntry:\n    first([])\nexcept IndexError:\n    print('CODE_CLEANER_BUG_CONFIRMED')\n"
        self.assertEqual(python_runner.run_reproducer(code, self.tmp)["status"], "confirmed")

    def test_must_reference(self):
        self.assertEqual(python_runner.run_reproducer("print(1)", self.tmp, must_reference="first")["status"], "rejected")

    def test_environment_is_scrubbed(self):
        os.environ["CODE_CLEANER_AI_API_KEY"] = "secret-should-not-leak"
        try:
            code = "import os\nif 'CODE_CLEANER_AI_API_KEY' not in os.environ:\n    print('CODE_CLEANER_BUG_CONFIRMED')\n"
            self.assertEqual(python_runner.run_reproducer(code, self.tmp)["status"], "confirmed")
        finally:
            del os.environ["CODE_CLEANER_AI_API_KEY"]


@unittest.skipUnless(shutil.which("cargo"), "cargo not installed")
class TestRustReproducer(unittest.TestCase):
    def test_should_panic_reproducer(self):
        tmp = tempfile.mkdtemp(prefix="cc-crate-")
        try:
            subprocess.run(["cargo", "init", "--lib", "--name", "demo", "--vcs", "none", tmp], check=True,
                           capture_output=True)
            with open(os.path.join(tmp, "src", "lib.rs"), "w") as fh:
                fh.write("pub fn port(s: &str) -> u16 { s.parse().unwrap() }\n"
                         "pub fn port_ok(s: &str) -> Option<u16> { s.parse().ok() }\n")
            good = "#[test]\n#[should_panic]\nfn repro() { demo::port(\"x\"); }\n"
            bad = "#[test]\n#[should_panic]\nfn repro() { demo::port_ok(\"x\"); }\n"
            self.assertEqual(rust_runner.run_reproducer(tmp, good, must_reference="port")["status"], "confirmed")
            self.assertEqual(rust_runner.run_reproducer(tmp, bad)["status"], "not-confirmed")
            self.assertEqual(rust_runner.find_crate(os.path.join(tmp, "src", "lib.rs")), os.path.realpath(tmp))
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
