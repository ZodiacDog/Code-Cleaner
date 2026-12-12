"""
Code Cleaner v2.0 tests - ML Innovations Research Lab (Michael L. McKnight); co-author Korg (Grok Bot).
Code Cleaner v2.0 is built to actively HUNT BUGS in addition to reviewing and cleaning code.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from code_cleaner import CodeCleaner                       # noqa: E402
from code_cleaner.dataflow.findings import MISSION         # noqa: E402
from code_cleaner.report_v2 import split_frames            # noqa: E402
from code_cleaner.verify import scrawl_runner              # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROSETTA, _ = scrawl_runner.find_rosetta()

APP = '''import os
import sqlite3


def lookup(request):
    name = request.args.get("name")
    conn = sqlite3.connect("app.db")
    try:
        return conn.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()
    finally:
        conn.close()


def env_home():
    return os.environ.get("HOME", "/")
'''


def cc(*args, cwd=None):
    return subprocess.run([sys.executable, "-m", "code_cleaner.cli"] + list(args), capture_output=True, text=True,
                          cwd=cwd or ROOT, env=dict(os.environ, PYTHONPATH=ROOT))


class TestHuntCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cc-cli-")
        self.app = os.path.join(self.tmp, "app.py")
        with open(self.app, "w") as fh:
            fh.write(APP)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_help_states_mission(self):
        p = cc("hunt", "--help")
        self.assertIn("actively", p.stdout)
        self.assertIn("HUNT", p.stdout.replace("\n", " ").upper())

    def test_json_and_exit_codes(self):
        p = cc("hunt", self.app, "--format", "json")
        self.assertEqual(p.returncode, 1)           # a proven bug fails the run by default
        rep = json.loads(p.stdout)
        self.assertEqual(rep["mission"], MISSION)
        self.assertEqual(rep["version"], "2.0.0")
        self.assertEqual([(f["rule_id"], f["line"]) for f in rep["proven_bugs"]], [("PY-TAINT-SQLI", 9)])
        self.assertEqual(cc("hunt", self.app, "--fail-on", "none").returncode, 0)

    def test_sarif_shape(self):
        p = cc("hunt", self.app, "--format", "sarif", "--fail-on", "none")
        s = json.loads(p.stdout)
        self.assertEqual(s["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", s["$schema"])
        run = s["runs"][0]
        res = run["results"][0]
        self.assertEqual(res["ruleId"], "PY-TAINT-SQLI")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 9)
        self.assertTrue(res["codeFlows"][0]["threadFlows"][0]["locations"])
        ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"], "PY-TAINT-SQLI")
        self.assertEqual(len(ids), len(set(ids)))

    @unittest.skipUnless(ROSETTA, "rosetta 1.4.0+ not on PATH")
    def test_scrawl_audit_frames_run_on_vm(self):
        p = cc("hunt", self.app, "--format", "scrawl-audit", "--fail-on", "none")
        frames = split_frames(p.stdout)
        self.assertGreaterEqual(len(frames), 1)
        for fr in frames:
            res = scrawl_runner.run_text(ROSETTA, fr)
            self.assertFalse(res["compile_error"])
            self.assertEqual(len(res["yields"]), 4)
        rules = {r["id"]: r["code"] for r in json.loads(cc("rules", "--format", "json").stdout)}
        first = scrawl_runner.run_text(ROSETTA, frames[0])["yields"]
        self.assertEqual(first[:3], [rules["PY-TAINT-SQLI"], 9, 1])

    def test_suppression_comment(self):
        with open(self.app, "w") as fh:
            fh.write(APP.replace("% name).fetchall()", "% name).fetchall()  # code-cleaner: ignore[PY-TAINT-SQLI]"))
        rep = json.loads(cc("hunt", self.app, "--format", "json").stdout)
        self.assertEqual(rep["proven_bugs"], [])
        self.assertEqual(rep["summary"]["suppressed"], 1)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_changed_only(self):
        g = ["git", "-c", "user.email=t@example.com", "-c", "user.name=t"]
        subprocess.run(["git", "init", "-q"], cwd=self.tmp, check=True)
        subprocess.run(g + ["add", "."], cwd=self.tmp, check=True)
        subprocess.run(g + ["commit", "-qm", "base"], cwd=self.tmp, check=True)
        rep = json.loads(cc("hunt", ".", "--format", "json", "--changed-only", cwd=self.tmp).stdout)
        self.assertEqual(rep["summary"]["proven"] + rep["summary"]["warnings"], 0)
        self.assertEqual(rep["summary"]["files"], 0)          # unchanged files are not even analyzed
        with open(self.app, "a") as fh:
            fh.write("\n\ndef run(cmd):\n    import subprocess\n    subprocess.call(input(), shell=True)\n")
        rep = json.loads(cc("hunt", ".", "--format", "json", "--changed-only", cwd=self.tmp).stdout)
        self.assertEqual([f["rule_id"] for f in rep["proven_bugs"]], ["PY-TAINT-CMDI"])
        self.assertGreater(rep["summary"]["filtered_by_diff"], 0)   # the old SQLi line is outside the diff
        p = cc("hunt", ".", "--changed-only", cwd=tempfile.gettempdir())
        self.assertIn(p.returncode, (0, 2))

    def test_reproducer_upgrades_warning(self):
        with open(self.app, "a") as fh:
            fh.write("\n\ndef first_line(path):\n    fh = open(path)\n    return fh.readline()\n")
        rep = json.loads(cc("hunt", self.app, "--format", "json", "--fail-on", "none").stdout)
        leak = [f for f in rep["static_warnings"] if f["rule_id"] == "PY-RESOURCE-LEAK" and f["function"] == "first_line"]
        self.assertEqual(len(leak), 1)
        line = leak[0]["line"]
        repro = os.path.join(self.tmp, "repro_leak.py")
        with open(repro, "w") as fh:
            fh.write("# code-cleaner-reproduces: %s:%d\nimport gc, warnings, tempfile\nfrom app import first_line\n"
                     "warnings.simplefilter('always')\nwith tempfile.NamedTemporaryFile('w', delete=False) as t:\n"
                     "    t.write('x')\nwith warnings.catch_warnings(record=True) as w:\n    first_line(t.name)\n"
                     "    gc.collect()\nif any(issubclass(x.category, ResourceWarning) for x in w):\n"
                     "    print('CODE_CLEANER_BUG_CONFIRMED')\n" % (self.app, line))
        rep = json.loads(cc("hunt", self.app, "--format", "json", "--fail-on", "none", "--reproducer", repro).stdout)
        up = [f for f in rep["proven_bugs"] if f["rule_id"] == "PY-RESOURCE-LEAK" and f["line"] == line]
        self.assertEqual(len(up), 1, rep["verification"])
        self.assertEqual(up[0]["evidence"], "reproduced")

    def test_rules_json(self):
        rows = json.loads(cc("rules", "--format", "json").stdout)
        self.assertEqual([r["code"] for r in rows], list(range(1, len(rows) + 1)))


CADENCE_SNIPPET = r'''
pub const DEFAULT_PROFILE: &str = "stutter";
const HOP_BY_HOP: [&str; 2] = ["connection", "proxy-authorization"];

pub fn json_error(msg: &str) -> String {
    let esc = msg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("{{\"error\":\"{}\"}}", esc)
}

pub fn field(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = body.find(&pat)? + pat.len();
    let end = body[start..].find('"')? + start;
    Some(body[start..end].to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn errors_escape() {
        assert!(super::json_error("a\"b").contains("\\\""));
    }
}
'''


class TestV1RustParserRegression(unittest.TestCase):
    """The three v1.4 Rust parser bugs found scanning CadenceGate (github.com/ZodiacDog/CadenceGate):
    char literal '"' / raw strings broke string stripping ("Unbalanced braces"), inline format args were
    reported as unused variables, and #[test] functions were reported as unused."""

    def scan(self, code):
        tmp = tempfile.mkdtemp(prefix="cc-cg-")
        try:
            p = os.path.join(tmp, "lib.rs")
            with open(p, "w") as fh:
                fh.write(code)
            return CodeCleaner().analyze_file(p)
        finally:
            shutil.rmtree(tmp)

    def test_snippet(self):
        res = self.scan(CADENCE_SNIPPET)
        msgs = [i.message for i in res.issues]
        self.assertFalse([m for m in msgs if "nbalanced" in m], msgs)
        self.assertFalse([m for m in msgs if "'key'" in m and "unused" in m.lower()], msgs)
        self.assertFalse([m for m in msgs if "errors_escape" in m], msgs)

    @unittest.skipUnless(os.path.isdir(os.environ.get("CADENCEGATE_DIR", os.path.join(ROOT, "..", "CadenceGate"))),
                         "CadenceGate checkout not found (set CADENCEGATE_DIR)")
    def test_full_cadencegate(self):
        d = os.environ.get("CADENCEGATE_DIR", os.path.join(ROOT, "..", "CadenceGate"))
        bad = []
        for dp, dn, fn in os.walk(d):
            dn[:] = [x for x in dn if x not in ("target", ".git")]
            for f in fn:
                if f.endswith(".rs"):
                    res = CodeCleaner().analyze_file(os.path.join(dp, f))
                    bad += [(f, i.line, i.message) for i in res.issues if "nbalanced" in i.message]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
