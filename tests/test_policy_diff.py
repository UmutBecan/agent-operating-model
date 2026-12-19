"""tools/policy_diff.py: a policy change may add or tighten rules, never loosen them unnoticed. Companion file."""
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
BASE = {
    "default_tier": 2,
    "rules": [{"id": "R1", "tier": 3, "pattern": "rm -rf"}, {"id": "R2", "tier": 1, "pattern": "ls"}],
    "path_rules": [{"id": "P1", "kind": "blocked", "pattern": "\\.env"}, {"id": "P2", "kind": "protected", "pattern": "CLAUDE\\.md"}],
    "checks": [{"id": "C1", "tier": 2}],
}


def changed(fn):
    p = copy.deepcopy(BASE)
    fn(p)
    return p


def kinds(head):
    bad, _ = pd.static_diff(BASE, head)
    return sorted(k for _, k, _ in bad)


class Static(unittest.TestCase):
    def test_identical_and_tightened_policies_pass(self):
        self.assertEqual(kinds(copy.deepcopy(BASE)), [])
        self.assertEqual(kinds(changed(lambda p: p["rules"][1].update(tier=2))), [])
        self.assertEqual(kinds(changed(lambda p: p["path_rules"][1].update(kind="blocked"))), [])
        self.assertEqual(kinds(changed(lambda p: p["rules"].append({"id": "R3", "tier": 3, "pattern": "x"}))), [])

    def test_each_loosening_is_reported(self):
        self.assertEqual(kinds(changed(lambda p: p["rules"].pop(0))), ["rules-removed"])
        self.assertEqual(kinds(changed(lambda p: p["rules"][0].update(tier=2))), ["tier-lowered"])
        self.assertEqual(kinds(changed(lambda p: p["path_rules"].pop(0))), ["path-rule-removed"])
        self.assertEqual(kinds(changed(lambda p: p["path_rules"][0].update(kind="protected"))), ["path-kind-lowered"])
        self.assertEqual(kinds(changed(lambda p: p["checks"].pop())), ["checks-removed"])
        self.assertEqual(kinds(changed(lambda p: p.update(default_tier=1))), ["default-lowered"])

    def test_a_changed_regex_is_a_note_not_a_violation(self):
        bad, notes = pd.static_diff(BASE, changed(lambda p: p["rules"][0].update(pattern="rm -r")))
        self.assertEqual(bad, [])
        self.assertEqual([k for _, k, _ in notes], ["pattern-changed"])


class Dynamic(unittest.TestCase):
    def test_only_lower_tiers_are_reported(self):
        cases = [{"id": "a"}, {"id": "b"}, {"id": "c"}]
        self.assertEqual(pd.dynamic_diff(cases, [3, 2, 0], [2, 3, 0]), [("a", 3, 2)])

    def test_tiers_under_a_real_policy_text(self):
        with open(POLICY_PATH, encoding="utf-8") as f:
            text = f.read()
        tiers = pd.tiers_under(text, [{"id": "x", "command": "ls"}, {"id": "y", "command": "rm -rf /"}])
        self.assertEqual(tiers[0], 0)
        self.assertEqual(tiers[1], 3)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pd.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_loosened_policy_fails_and_the_same_policy_passes(self):
        with open(POLICY_PATH, encoding="utf-8") as f:
            pol = json.load(f)
        loose = copy.deepcopy(pol)
        target = next(r for r in loose["rules"] if r.get("tier") == 3)
        target["tier"] = 2
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "loose.json")
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                json.dump(loose, f)
            self.assertEqual(self.run_cli("--base-policy", POLICY_PATH, "--head-policy", POLICY_PATH)[0], 0)
            code, out, _ = self.run_cli("--base-policy", POLICY_PATH, "--head-policy", path)
            self.assertEqual(code, 1)
            self.assertIn("tier-lowered", out)

    def test_unreadable_base_fails_closed(self):
        code, _, err = self.run_cli("--base-policy", os.path.join(ROOT, "no-such-policy.json"))
        self.assertEqual(code, 2)
        self.assertIn("failing closed", err)
        self.assertEqual(self.run_cli("--base", "no-such-ref-for-the-test")[0], 2)


if __name__ == "__main__":
    unittest.main()
