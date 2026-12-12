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

from code_cleaner.hunt import hunt                       # noqa: E402
from code_cleaner.review import AIConfig, parse_proposals, ai_policy   # noqa: E402
from tests.mock_ai_server import MockAI                  # noqa: E402

LIB = '''import os
import subprocess


def first(xs):
    return xs[0]


def run(request):
    cmd = request.args.get("c")
    subprocess.call(cmd, shell=True)


def ratio(a, b):
    return a / b
'''


def proposals(path):
    good = {"file": path, "line": 6, "title": "first() raises IndexError on an empty list",
            "explanation": "no length check",
            "reproducer": {"language": "python",
                           "code": "from lib import first\ntry:\n    first([])\nexcept IndexError:\n"
                                   "    print('CODE_CLEANER_BUG_CONFIRMED')\n"}}
    wrong = {"file": path, "line": 15, "title": "ratio() overflows",
             "reproducer": {"language": "python",
                            "code": "from lib import ratio\nif ratio(1, 2) != 0.5:\n    print('CODE_CLEANER_BUG_CONFIRMED')\n"}}
    no_repro = {"file": path, "line": 10, "title": "I think run() is bad"}
    outside = {"file": "/etc/passwd", "line": 1, "title": "not a reviewed slice",
               "reproducer": {"language": "python", "code": "print('CODE_CLEANER_BUG_CONFIRMED')"}}
    return [good, wrong, no_repro, outside]


class TestReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cc-ai-")
        self.lib = os.path.join(self.tmp, "lib.py")
        with open(self.lib, "w") as fh:
            fh.write(LIB)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_parse_proposals_tolerates_prose(self):
        fence = chr(96) * 3
        self.assertEqual(len(parse_proposals("Sure!\n" + fence + "json\n[{\"a\": 1}]\n" + fence)), 1)
        self.assertEqual(parse_proposals("no json"), [])

    def test_policy_table(self):
        self.assertEqual(ai_policy(False, True, True, True), 4)
        self.assertEqual(ai_policy(True, False, True, True), 4)
        self.assertEqual(ai_policy(True, True, False, False), 3)
        self.assertEqual(ai_policy(True, True, True, False), 3)
        self.assertEqual(ai_policy(True, True, True, True), 1)

    def test_prove_or_drop_end_to_end(self):
        with MockAI(json.dumps(proposals(self.lib))) as srv:
            os.environ["CODE_CLEANER_AI_API_KEY"] = "k-test"
            try:
                rep = hunt([self.tmp], ai_review=True, ai_config=AIConfig(base_url=srv.url, model="mock", top_k=2))
            finally:
                del os.environ["CODE_CLEANER_AI_API_KEY"]
        self.assertEqual(len(srv.requests), 1)
        req = srv.requests[0]
        self.assertEqual(req["path"], "/v1/chat/completions")
        self.assertEqual(req["auth"], "Bearer k-test")
        self.assertEqual(req["body"]["model"], "mock")
        user = req["body"]["messages"][1]["content"]
        self.assertIn("Review these 2 slices", user)        # top-K only, not the whole file set
        ai = rep["ai_review"]
        self.assertEqual(ai["proposals"], 4)
        self.assertEqual(ai["proven_count"], 1)
        self.assertEqual(sorted(d["verification"] for d in ai["dropped"]),
                         ["not-confirmed", "rejected", "rejected"])
        proven = [f for f in rep["proven_bugs"] if f["rule_id"] == "AI-PROVEN-BUG"]
        self.assertEqual(len(proven), 1)
        self.assertEqual(proven[0]["line"], 6)
        self.assertEqual(proven[0]["evidence"], "reproduced")

    def test_endpoint_error_is_reported_not_raised(self):
        with MockAI("[]", status=500) as srv:
            rep = hunt([self.tmp], ai_review=True, ai_config=AIConfig(base_url=srv.url, model="mock"))
        self.assertIn("error", rep["ai_review"])
        self.assertEqual(rep["ai_review"]["proven_count"], 0)

    def test_no_network_without_opt_in(self):
        with MockAI("[]") as srv:
            os.environ["CODE_CLEANER_AI_BASE_URL"] = srv.url
            try:
                rep = hunt([self.tmp])
            finally:
                del os.environ["CODE_CLEANER_AI_BASE_URL"]
        self.assertEqual(srv.requests, [])
        self.assertEqual(rep["ai_review"], {"enabled": False})

    def test_cli_ai_review(self):
        with MockAI(json.dumps(proposals(self.lib)[:1])) as srv:
            p = subprocess.run([sys.executable, "-m", "code_cleaner.cli", "hunt", self.tmp, "--format", "json",
                                "--ai-review", "--ai-base-url", srv.url, "--ai-model", "mock", "--fail-on", "none"],
                               capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
        self.assertEqual(p.returncode, 0, p.stderr)
        rep = json.loads(p.stdout)
        self.assertEqual(rep["ai_review"]["proven_count"], 1)


if __name__ == "__main__":
    unittest.main()
