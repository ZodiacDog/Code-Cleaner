"""
Code Cleaner v2.0 tests - ML Innovations Research Lab (Michael L. McKnight); co-author Korg (Grok Bot).
Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.

SCRAWL v1.4.0 suite for the five decision programs in scrawl/: the rosetta 1.4.0 toolchain checks,
compiles and losslessly round-trips each one; every shipped copy yields its documented value; every
input combination executed on the real VM matches the Python implementation (the Rust side is
checked by rust/tests/scrawl_tables.rs); the SCRAWL rule-graph analyzer finds no defect in them; and
its VM model agrees with the real VM on every run. Skipped when rosetta 1.4.0+ is not on PATH.
"""
import glob
import itertools
import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from code_cleaner.dataflow.findings import MISSION                       # noqa: E402
from code_cleaner.dataflow.scrawl_graph import Program, analyze_scrawl, run_model  # noqa: E402
from code_cleaner.hunt import engine_decision                            # noqa: E402
from code_cleaner.report_v2 import sarif_level                           # noqa: E402
from code_cleaner.review import ai_policy                                # noqa: E402
from code_cleaner.triage import bucket                                   # noqa: E402
from code_cleaner.verify import scrawl_runner                            # noqa: E402
from code_cleaner.verify.gate import ScrawlProgramRunner, classify, render_inputs  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRAWL_DIR = os.path.join(ROOT, "scrawl")
PROGRAMS = ["verify_gate.scrawl", "bug_hunt_engine.scrawl", "ai_review_policy.scrawl",
            "triage_slicer.scrawl", "sarif_audit.scrawl"]
ROSETTA, ROSETTA_VERSION = scrawl_runner.find_rosetta()
needs_rosetta = unittest.skipUnless(ROSETTA, "rosetta 1.4.0+ not on PATH")


def source(name):
    with open(os.path.join(SCRAWL_DIR, name), encoding="utf-8") as fh:
        return fh.read()


def rosetta(*args):
    return subprocess.run([ROSETTA, *args], capture_output=True, text=True, timeout=60, check=False)


class TestShippedPrograms(unittest.TestCase):
    def test_exactly_the_five_programs_ship(self):
        self.assertEqual(sorted(os.path.basename(p) for p in glob.glob(os.path.join(SCRAWL_DIR, "*.scrawl"))),
                         sorted(PROGRAMS))

    def test_headers_carry_mission_credits_and_contract(self):
        for name in PROGRAMS:
            text = source(name)
            with self.subTest(program=name):
                self.assertIn("actively HUNT BUGS", text)
                self.assertIn("Michael L. McKnight (ML)", text)
                self.assertNotIn("@" + "gmail.com", text)
                self.assertNotIn("662-" + "295", text)
                self.assertIn("Korg (AI assistant, Grok Bot)", text)
                self.assertRegex(text, r"(?m)^# @policy inputs=")
                self.assertIn("# @inputs-begin", text)
                self.assertIn("# @inputs-end", text)
        self.assertTrue(MISSION.startswith("Code Cleaner v2.0 is built to actively hunt bugs"))

    def test_rule_graph_analyzer_finds_no_defects(self):
        for name in PROGRAMS:
            with self.subTest(program=name):
                findings, infos, meta = analyze_scrawl(source(name), name)
                self.assertEqual([(f.rule_id, f.line) for f in findings], [])
                self.assertEqual(len(infos), 1)

    def test_render_inputs_replaces_only_the_input_block(self):
        text = source("verify_gate.scrawl")
        out = render_inputs(text, {1: 0, 2: 1, 3: 0})
        def block(t):
            lines = t.split("\n")
            a, b = lines.index("# @inputs-begin"), lines.index("# @inputs-end")
            return lines[:a], lines[a + 1:b], lines[b + 1:]
        before, inputs, after = block(out)
        self.assertEqual(inputs, ["R9 = state.compare_and_swap(R%d, expected=0, new=%d)" % rv
                                  for rv in ((1, 0), (2, 1), (3, 0))])
        self.assertEqual(before, block(text)[0])
        self.assertEqual(after, block(text)[2])


@needs_rosetta
class TestRosettaToolchain(unittest.TestCase):
    def test_version_is_1_4(self):
        self.assertTrue(ROSETTA_VERSION.startswith("1.4."), ROSETTA_VERSION)

    def test_check_compile_and_lossless_roundtrip(self):
        for name in PROGRAMS:
            path = os.path.join(SCRAWL_DIR, name)
            with self.subTest(program=name):
                self.assertEqual(rosetta("check", path).returncode, 0)
                c1, c2 = rosetta("compile", path), rosetta("compile", path)
                self.assertEqual(c1.returncode, 0)
                self.assertEqual(c1.stdout, c2.stdout)            # deterministic bytecode
                self.assertRegex(c1.stdout.strip(), r"^[0-9a-fA-F]{2}( [0-9a-fA-F]{2})*$")
                rt = scrawl_runner.roundtrip(ROSETTA, path)
                self.assertTrue(rt["ok"], rt)
                self.assertGreater(rt["bytes"], 0)
                self.assertIn("yield", rt["decompiled"])

    def test_shipped_copies_yield_their_documented_value(self):
        for name in PROGRAMS:
            m = re.search(r"yields (\d+)\.", source(name))
            self.assertIsNotNone(m, name)
            with self.subTest(program=name):
                p = rosetta("run", os.path.join(SCRAWL_DIR, name))
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("yielded: [%s]" % m.group(1), p.stdout)


@needs_rosetta
class TestPoliciesOnTheVM(unittest.TestCase):
    """Every input combination executed on the real rosetta VM vs the Python implementation."""

    def test_verify_gate(self):
        r = ScrawlProgramRunner("verify_gate.scrawl", ROSETTA)
        for s, rep, ai in itertools.product((0, 1), repeat=3):
            self.assertEqual(r.run({1: s, 2: rep, 3: ai}), [classify(bool(rep), bool(ai), bool(s))])
        self.assertEqual(r.runs, 8)

    def test_bug_hunt_engine(self):
        r = ScrawlProgramRunner("bug_hunt_engine.scrawl", ROSETTA)
        for b in itertools.product((0, 1), repeat=4):
            self.assertEqual(r.run({1: b[0], 2: b[1], 3: b[2], 4: b[3]}), [engine_decision(*map(bool, b))], b)

    def test_ai_review_policy(self):
        r = ScrawlProgramRunner("ai_review_policy.scrawl", ROSETTA)
        for b in itertools.product((0, 1), repeat=4):
            self.assertEqual(r.run({1: b[0], 2: b[1], 3: b[2], 4: b[3]}), [ai_policy(*map(bool, b))], b)

    def test_triage_slicer_scores_0_to_60(self):
        r = ScrawlProgramRunner("triage_slicer.scrawl", ROSETTA)
        code = {"high": 1, "medium": 2, "low": 3}
        for score in range(61):
            self.assertEqual(r.run({1: score}), [code[bucket(score)]], score)

    def test_sarif_audit_levels(self):
        r = ScrawlProgramRunner("sarif_audit.scrawl", ROSETTA)
        code = {"error": 1, "warning": 2, "note": 3}
        for sev in ("critical", "high", "medium", "low", "info"):
            vals = {1: int(sev == "critical"), 2: int(sev == "high"), 3: int(sev == "medium")}
            self.assertEqual(r.run(vals), [code[sarif_level(sev)]], sev)


@needs_rosetta
class TestModelMatchesVM(unittest.TestCase):
    """The analyzer's VM model (what SC-* findings are proven against) agrees with rosetta on every run."""

    def test_every_assignment(self):
        total = 0
        for name in PROGRAMS:
            prog = Program(source(name))
            extra = len([1 for inp in prog.inputs() if inp[1] is None])
            for bits in prog.assignments():
                text, instrs = prog.render(bits)
                model = run_model(instrs, offset=extra)
                real = scrawl_runner.run_text(ROSETTA, text)
                with self.subTest(program=name, bits=bits):
                    self.assertFalse(real["compile_error"], real["output"])
                    self.assertFalse(real["trapped"])
                    self.assertEqual(model.outcome, "halt")
                    self.assertEqual(real["yields"], model.yielded_values())
                    self.assertEqual(len(real["yields"]), 1)
                total += 1
        self.assertGreaterEqual(total, 8 + 16 + 16 + 9 + 8)


if __name__ == "__main__":
    unittest.main()
