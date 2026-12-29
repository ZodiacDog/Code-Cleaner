"""
Code Cleaner v2.0.1 tests - ML Innovations Research Lab (Michael L. McKnight); co-author Korg (Grok Bot).

Regression tests for the 2.0.1 fixes: unsupported files and missing paths in 'hunt', the packaged
SCRAWL gate programs, one-level interprocedural taint, SQL string concatenation, the SARIF driver
name and the clean LLM authentication error.
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from code_cleaner import output                                   # noqa: E402
from code_cleaner.fixloop import OpenAICompatibleProvider, ProviderError   # noqa: E402
from code_cleaner.verify import gate, scrawl_runner               # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROSETTA, _ = scrawl_runner.find_rosetta()

MESSY = os.path.join(ROOT, "examples", "before_after", "messy.py")

CROSS = '''import sqlite3


def run_query(conn, user):
    return conn.execute("SELECT * FROM t WHERE u = '" + user + "'").fetchall()


def safe_query(conn, user):
    return conn.execute("SELECT * FROM t WHERE u = ?", (user,)).fetchall()


def view(conn):
    name = input("name: ")
    run_query(conn, user=name)
    safe_query(conn, name)
    run_query(conn, "constant")
'''


def cli(*args, cwd=ROOT):
    return subprocess.run([sys.executable, "-m", "code_cleaner.cli", *args], capture_output=True, text=True,
                          cwd=cwd, env=dict(os.environ, PYTHONPATH=ROOT), timeout=300, check=False)


class TestHuntPaths(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.js = os.path.join(self.tmp, "app.js")
        with open(self.js, "w") as fh:
            fh.write("const x = eval(location.hash);\n")
        self.ok = os.path.join(self.tmp, "ok.py")
        with open(self.ok, "w") as fh:
            fh.write("x = 1\n")

    def test_unsupported_files_are_skipped_with_a_note(self):
        for ext in (".js", ".ts", ".go", ".html"):
            p = os.path.join(self.tmp, "f" + ext)
            with open(p, "w") as fh:
                fh.write("x\n")
            r = cli("hunt", p)
            with self.subTest(ext=ext):
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertIn("skipping unsupported file", r.stderr)
                self.assertIn("Scanned 0 file(s)", r.stdout)

    def test_unsupported_file_next_to_supported_one(self):
        r = cli("hunt", self.js, self.ok)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Scanned 1 file(s)", r.stdout)

    def test_missing_path_exits_2(self):
        r = cli("hunt", os.path.join(self.tmp, "nope.py"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("no such file or directory", r.stderr)
        a = cli("analyze", os.path.join(self.tmp, "nope.py"))
        self.assertEqual(a.returncode, 2)

    def test_missing_path_with_scanned_file_continues(self):
        r = cli("hunt", os.path.join(self.tmp, "nope.py"), self.ok)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("Scanned 1 file(s)", r.stdout)
        self.assertIn("no such file or directory", r.stderr)

    def test_any_missing_path_exits_2_and_reports_valid_files(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "clean.py").write_text("x = 1" + "\n", encoding="utf-8")
            shutil.copyfile(MESSY, os.path.join(d, "messy.py"))
            for command in ("hunt", "analyze"):
                fail = "critical" if command == "analyze" else "proven"
                clean = cli(command, "clean.py", "--fail-on", fail, cwd=d)
                with self.subTest(command=command, case="clean"):
                    self.assertEqual(clean.returncode, 0, clean.stderr)
                for valid in ("clean.py", "messy.py"):
                    for paths in ([valid, "nope.py"], ["nope.py", valid], [valid, "nope.py", "absent-dir"]):
                        for fail_on in ("none", fail):
                            with self.subTest(command=command, paths=paths, fail_on=fail_on):
                                report_path = Path(d, "report.sarif")
                                if report_path.exists():
                                    report_path.unlink()
                                r = cli(command, *paths, "--format", "sarif", "-o", "report.sarif",
                                        "--fail-on", fail_on, cwd=d)
                                self.assertEqual(r.returncode, 2, r.stderr)
                                for p in paths:
                                    if p in ("nope.py", "absent-dir"):
                                        self.assertIn("no such file or directory: " + p, r.stderr)
                                saved = report_path.read_text(encoding="utf-8")
                                doc = json.loads(saved)
                                if valid == "messy.py":
                                    self.assertTrue(doc["runs"][0]["results"])
                                    self.assertIn("messy.py", saved)
                                stdout = cli(command, *paths, "--format", "json", "--fail-on", fail_on, cwd=d)
                                self.assertEqual(stdout.returncode, 2, stdout.stderr)
                                report = json.loads(stdout.stdout)
                                if command == "hunt":
                                    self.assertEqual(report["summary"]["files"], 1)
                                else:
                                    self.assertIn(valid, stdout.stdout)
                bad = cli(command, "messy.py", "--fail-on", fail, cwd=d)
                with self.subTest(command=command, case="findings without missing paths"):
                    self.assertEqual(bad.returncode, 1, bad.stderr)

    def test_missing_path_with_only_unsupported_file_exits_2(self):
        r = cli("hunt", os.path.join(self.tmp, "nope.py"), self.js)
        self.assertEqual(r.returncode, 2)


class TestSqlConcatenation(unittest.TestCase):
    def test_sql_concatenation_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.sql")
            with open(p, "w") as fh:
                fh.write("SELECT * FROM users WHERE id = ' + @id;\nSELECT 'a' || 'b';\n-- ' + @c\n")
            r = cli("hunt", p, "--format", "json")
            self.assertEqual(r.returncode, 0, r.stderr)
            rep = json.loads(r.stdout)
            hits = [(f["line"], f["rule_id"]) for f in rep["static_warnings"]]
            self.assertEqual(hits, [(1, "SQL-STRING-CONCAT")])
            self.assertEqual(rep["summary"]["files"], 1)


class TestInterprocedural(unittest.TestCase):
    def test_messy_cross_function_sqli_and_cmdi(self):
        r = cli("hunt", MESSY, "--format", "json")
        rep = json.loads(r.stdout)
        proven = {(f["line"], f["rule_id"]) for f in rep["proven_bugs"]}
        self.assertIn((30, "PY-TAINT-SQLI"), proven)
        self.assertIn((31, "PY-TAINT-CMDI"), proven)

    def test_keyword_argument_and_safe_callee(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "cross.py")
            with open(p, "w") as fh:
                fh.write(CROSS)
            rep = json.loads(cli("hunt", p, "--format", "json").stdout)
            proven = [(f["line"], f["rule_id"]) for f in rep["proven_bugs"]]
            self.assertEqual(proven, [(14, "PY-TAINT-SQLI")])
            self.assertIn("parameter 'user'", rep["proven_bugs"][0]["trace"][2]["note"])


class TestPackagedScrawl(unittest.TestCase):
    def test_programs_ship_inside_the_package(self):
        import code_cleaner
        d = os.path.join(os.path.dirname(os.path.abspath(code_cleaner.__file__)), "scrawl")
        names = sorted(n for n in os.listdir(d) if n.endswith(".scrawl"))
        self.assertEqual(names, ["ai_review_policy.scrawl", "bug_hunt_engine.scrawl", "sarif_audit.scrawl",
                                 "triage_slicer.scrawl", "verify_gate.scrawl"])
        for n in names:
            with open(os.path.join(d, n), encoding="utf-8") as a, \
                    open(os.path.join(ROOT, "scrawl", n), encoding="utf-8") as b:
                self.assertEqual(a.read(), b.read(), n)

    @unittest.skipUnless(ROSETTA, "rosetta 1.4.0+ not on PATH")
    def test_scrawl_gate_runs(self):
        env_saved = os.environ.pop("CODE_CLEANER_SCRAWL_DIR", None)
        try:
            self.assertTrue(gate.scrawl_dir())
            r = cli("hunt", MESSY, "--scrawl-gate", "--format", "json")
        finally:
            if env_saved is not None:
                os.environ["CODE_CLEANER_SCRAWL_DIR"] = env_saved
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.assertIn("scrawl_gate", json.loads(r.stdout)["verification"])


class TestSarifDriverAndFixErrors(unittest.TestCase):
    def test_sarif_driver_name(self):
        a = json.loads(cli("analyze", MESSY, "--format", "sarif").stdout)
        h = json.loads(cli("hunt", MESSY, "--format", "sarif").stdout)
        self.assertEqual(a["runs"][0]["tool"]["driver"]["name"], "Code Cleaner")
        self.assertEqual(h["runs"][0]["tool"]["driver"]["name"], "Code Cleaner")
        self.assertEqual(output.SARIF_TOOL_NAME, "Code Cleaner")

    def test_401_without_key_is_a_clean_message(self):
        body = b'{\n "error": {\n "message": "You didn\'t provide an API key."\n }\n}'

        def opener(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, io.BytesIO(body))

        saved = {k: os.environ.pop(k) for k in ("OPENAI_API_KEY", "CODE_CLEANER_LLM_API_KEY") if k in os.environ}
        try:
            p = OpenAICompatibleProvider(opener=opener)
            with self.assertRaises(ProviderError) as cm:
                p.complete("s", "u")
        finally:
            os.environ.update(saved)
        msg = str(cm.exception)
        self.assertIn("LLM authentication failed (HTTP 401)", msg)
        self.assertIn("OPENAI_API_KEY", msg)
        self.assertNotIn("{", msg)
        self.assertNotIn("Bearer", msg)


if __name__ == "__main__":
    unittest.main()
