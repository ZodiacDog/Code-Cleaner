"""
Code Cleaner v2.0 tests - ML Innovations Research Lab (Michael L. McKnight); co-author Korg (Grok Bot).
Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.

Cross-language parity: the Python implementation (code_cleaner), the standalone Rust binary
(rust/target/release/code-cleaner-rs) and the SCRAWL programs (scrawl/, executed on rosetta) must agree
on findings, taint paths (traces), SCRAWL rule-graph contradictions, triage scores and rankings,
SARIF 2.1.0 output, scrawl-audit frames and the rule table. Skipped when the Rust binary is not built
(cd rust && cargo build --release) or, for VM checks, when rosetta 1.4.0+ is not on PATH.
"""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from code_cleaner.report_v2 import split_frames      # noqa: E402
from code_cleaner.verify import scrawl_runner        # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RUST_BIN = os.environ.get("CODE_CLEANER_RS_BIN") or os.path.join(ROOT, "rust", "target", "release", "code-cleaner-rs")
HAVE_RUST = os.path.isfile(RUST_BIN) and os.access(RUST_BIN, os.X_OK)
ROSETTA, _ = scrawl_runner.find_rosetta()
CORPUS = "benchmarks/corpus"
TARGETS = [CORPUS + "/python", CORPUS + "/rust", CORPUS + "/scrawl", "scrawl", "examples", "rust/src"]
# Fields that legitimately differ between implementations.
VOLATILE = ("implementation", "timing_ms")


def py(*args):
    return subprocess.run([sys.executable, "-m", "code_cleaner.cli", *args], capture_output=True, text=True,
                          cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT), timeout=600, check=False)


def rs(*args):
    return subprocess.run([RUST_BIN, *args], capture_output=True, text=True, cwd=ROOT, timeout=600, check=False)


def both(*args):
    a, b = py(*args), rs(*args)
    return a, b


def strip(doc):
    return {k: v for k, v in doc.items() if k not in VOLATILE}


@unittest.skipUnless(HAVE_RUST, "Rust binary not built (cd rust && cargo build --release)")
class TestParity(unittest.TestCase):
    _cache = {}

    def report(self, target, *extra):
        key = (target,) + extra
        if key not in self._cache:
            a, b = both("hunt", target, "--format", "json", "--fail-on", "none", *extra)
            self.assertEqual(a.returncode, 0, a.stderr[-500:])
            self.assertEqual(b.returncode, 0, b.stderr[-500:])
            self._cache[key] = (json.loads(a.stdout), json.loads(b.stdout))
        return self._cache[key]

    def test_implementation_labels(self):
        p, r = self.report(CORPUS + "/python")
        self.assertEqual((p["implementation"], r["implementation"]), ("python", "rust"))
        self.assertEqual(p["version"], r["version"])
        self.assertEqual(p["mission"], r["mission"])

    def test_findings_and_taint_paths_identical(self):
        for t in TARGETS:
            p, r = self.report(t)
            with self.subTest(target=t):
                self.assertEqual(p["summary"], r["summary"])
                self.assertEqual(p["proven_bugs"], r["proven_bugs"])          # includes every trace step
                self.assertEqual(p["static_warnings"], r["static_warnings"])

    def test_corpus_has_taint_paths_and_contradictions(self):
        p, _ = self.report(CORPUS + "/python")
        paths = [f for f in p["proven_bugs"] if f["evidence"] == "taint-path"]
        self.assertGreaterEqual(len(paths), 5)
        self.assertTrue(all(len(f["trace"]) >= 2 for f in paths))
        s, _ = self.report(CORPUS + "/scrawl")
        rules = {f["rule_id"] for f in s["proven_bugs"] + s["static_warnings"]}
        for rule in ("SC-CONFLICT-VERDICT", "SC-SHADOWED-BRANCH", "SC-UNREACHABLE", "SC-FAIL-OPEN-DEFAULT"):
            self.assertIn(rule, rules)

    def test_triage_scores_and_ranking_identical(self):
        for t in TARGETS:
            p, r = self.report(t)
            with self.subTest(target=t):
                self.assertEqual([(x["file"], x["function"], x["score"], x["bucket"]) for x in p["triage"]],
                                 [(x["file"], x["function"], x["score"], x["bucket"]) for x in r["triage"]])
                self.assertEqual(p["triage"], r["triage"])                    # factors and slices too
                scores = [x["score"] for x in r["triage"]]
                self.assertEqual(scores, sorted(scores, reverse=True))

    def test_full_reports_identical_except_volatile_fields(self):
        for t in TARGETS:
            p, r = self.report(t)
            with self.subTest(target=t):
                self.assertEqual(strip(p), strip(r))

    def test_sarif_identical_and_valid_shape(self):
        for t in (CORPUS, "scrawl"):
            a, b = both("hunt", t, "--format", "sarif", "--fail-on", "none")
            pa, pb = json.loads(a.stdout), json.loads(b.stdout)
            with self.subTest(target=t):
                self.assertEqual(pa, pb)
                self.assertEqual(pa["version"], "2.1.0")
                self.assertIn("sarif-2.1.0", pa["$schema"])
                run = pa["runs"][0]
                ids = [x["id"] for x in run["tool"]["driver"]["rules"]]
                self.assertEqual(len(ids), len(set(ids)))
                for res in run["results"]:
                    self.assertEqual(ids[res["ruleIndex"]], res["ruleId"])
                    self.assertIn(res["level"], ("error", "warning", "note"))
                    self.assertTrue(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

    def test_scrawl_audit_and_text_identical(self):
        a, b = both("hunt", CORPUS, "--format", "scrawl-audit", "--fail-on", "none")
        self.assertEqual(a.stdout, b.stdout)
        a, b = both("rules", "--format", "json")
        self.assertEqual(json.loads(a.stdout), json.loads(b.stdout))
        a, b = both("rules")
        self.assertEqual(a.stdout, b.stdout)

    def test_exit_codes_identical(self):
        for level in ("proven", "warning", "none"):
            a, b = both("hunt", CORPUS + "/scrawl", "--fail-on", level, "--format", "json")
            with self.subTest(level=level):
                self.assertEqual(a.returncode, b.returncode)

    @unittest.skipUnless(ROSETTA, "rosetta 1.4.0+ not on PATH")
    def test_scrawl_gate_identical(self):
        for t in (CORPUS + "/python", CORPUS + "/scrawl"):
            p, r = self.report(t, "--scrawl-gate")
            with self.subTest(target=t):
                self.assertEqual(p["proven_bugs"], r["proven_bugs"])
                self.assertEqual(p["static_warnings"], r["static_warnings"])
                self.assertEqual(p["verification"], r["verification"])

    @unittest.skipUnless(ROSETTA, "rosetta 1.4.0+ not on PATH")
    def test_scrawl_verify_replay_identical(self):
        p, r = self.report(CORPUS + "/scrawl", "--verify")
        self.assertEqual(p["proven_bugs"], r["proven_bugs"])
        self.assertEqual(p["static_warnings"], r["static_warnings"])
        replayed = [f for f in r["proven_bugs"] if f["rule_id"].startswith("SC-")]
        self.assertTrue(replayed)
        for f in replayed:
            self.assertEqual(f["evidence"], "reproduced")
            self.assertIn("replayed on rosetta VM: matches", [s["note"] for s in f["trace"]])

    @unittest.skipUnless(ROSETTA, "rosetta 1.4.0+ not on PATH")
    def test_rust_audit_frames_execute_on_vm(self):
        r = rs("hunt", CORPUS, "--format", "scrawl-audit", "--fail-on", "none")
        doc = json.loads(rs("hunt", CORPUS, "--format", "json", "--fail-on", "none").stdout)
        codes = {x["id"]: x["code"] for x in json.loads(rs("rules", "--format", "json").stdout)}
        findings = doc["proven_bugs"] + doc["static_warnings"]
        frames = split_frames(r.stdout)
        self.assertEqual(len(frames), len(findings))
        status = {"proven": 1, "warning": 2}
        for fr, f in list(zip(frames, findings))[:25]:
            res = scrawl_runner.run_text(ROSETTA, fr)
            self.assertFalse(res["compile_error"], res["output"])
            self.assertEqual(res["yields"][:3], [codes[f["rule_id"]], f["line"], status[f["status"]]])


if __name__ == "__main__":
    unittest.main()
