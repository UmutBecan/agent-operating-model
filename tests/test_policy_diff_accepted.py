"""tools/policy_diff.py: a deliberate loosening passes only when policy/accepted-loosening.json lists it exactly. Companion file."""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import policy_diff as pd  # noqa: E402

POLICY_PATH = os.path.join(ROOT, "policy", "command-tiers.json")


def write(path, obj):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f)


class Accepted(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = pd.main(list(args))
        return code, out.getvalue()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with open(POLICY_PATH, encoding="utf-8") as f:
            self.base = json.load(f)
        self.head = copy.deepcopy(self.base)
        self.head["version"] = "9.9.9"
        for rule in self.head["rules"] + self.head["path_rules"]:  # a regex change only: no static violation, a lower tier in the corpus
            if rule["id"] in ("T3-secret-file-any-argument", "B-pem"):
                rule["pattern"] = "never-matches-anything^"
        self.head_path = os.path.join(self.tmp.name, "head.json")
        write(self.head_path, self.head)
        self.corpus = os.path.join(self.tmp.name, "corpus.jsonl")
        with open(self.corpus, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"id": "t-1", "category": "x", "command": "cat x.pem", "expected": 3}) + "\n")
            f.write(json.dumps({"id": "t-2", "category": "x", "command": "ls", "expected": 0}) + "\n")

    def cli(self):
        return self.run_cli("--base-policy", POLICY_PATH, "--head-policy", self.head_path, "--corpus", self.corpus)

    def accept(self, version, cases):
        write(os.path.join(self.tmp.name, "accepted-loosening.json"), {version: {"reason": "test", "cases": cases}})

    def test_without_the_file_a_lower_tier_fails(self):
        code, out = self.cli()
        self.assertEqual(code, 1)
        self.assertIn("[t-1] tier 3 -> 0", out)

    def test_an_exact_entry_for_the_head_version_passes_and_is_printed(self):
        self.accept("9.9.9", {"t-1": [3, 0]})
        code, out = self.cli()
        self.assertEqual(code, 0, out)
        self.assertIn("accepted loosening (1): test", out)

    def test_a_wrong_version_a_wrong_pair_or_another_case_do_not_pass(self):
        for version, cases in (("1.0.0", {"t-1": [3, 0]}), ("9.9.9", {"t-1": [3, 1]}), ("9.9.9", {"t-2": [3, 0]}), ("9.9.9", {"t-1": "x"})):
            self.accept(version, cases)
            self.assertEqual(self.cli()[0], 1, (version, cases))

    def test_an_entry_that_did_not_change_is_reported_stale_but_harmless(self):
        self.accept("9.9.9", {"t-1": [3, 0], "t-2": [2, 0]})
        code, out = self.cli()
        self.assertEqual(code, 0)
        self.assertIn("[t-2] listed as accepted loosening but its tier did not go down", out)

    def test_a_broken_file_accepts_nothing(self):
        with open(os.path.join(self.tmp.name, "accepted-loosening.json"), "w", encoding="utf-8") as f:
            f.write("{not json")
        self.assertEqual(self.cli()[0], 1)

    def test_the_shipped_file_lists_only_cases_that_exist(self):
        path = os.path.join(ROOT, "policy", "accepted-loosening.json")
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        with open(os.path.join(ROOT, "tests", "corpus", "bypass_cases.jsonl"), encoding="utf-8") as f:
            ids = {json.loads(line)["id"] for line in f if line.strip()}
        for version, entry in data.items():
            self.assertTrue(entry["reason"])
            self.assertLessEqual(set(entry["cases"]), ids, version)


if __name__ == "__main__":
    unittest.main()
