"""Held-out exam (tools/heldout.py): the case file, the ledger, and the rules that keep the exam honest."""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "scripts"))
import audit_chain  # noqa: E402
import heldout  # noqa: E402

sys.path.insert(0, str(ROOT / "hooks"))
import pretooluse_tiers as hook  # noqa: E402

CASES = ROOT / "tests" / "heldout" / "cases.jsonl"
LEDGER = ROOT / "tests" / "heldout" / "ledger.log"
BURNED = ROOT / "tests" / "heldout" / "burned.jsonl"
MAIN = ROOT / "tests" / "corpus" / "bypass_cases.jsonl"


def jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").split("\n") if line.strip()]


def run_tool(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = heldout.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Shipped(unittest.TestCase):
    def test_case_file_shape(self):
        rows = jsonl(CASES)
        self.assertGreaterEqual(len(rows), 200)
        ids = [r["id"] for r in rows]
        self.assertEqual(len(ids), len(set(ids)))
        for r in rows:
            self.assertIn(r["expected"], (0, 2, 3), r["id"])
            self.assertTrue(r["family"] and r["command"].strip(), r["id"])
            self.assertEqual(r["category"], "heldout")
            if r["expected"] == 0:
                self.assertEqual(r.get("max"), 1, r["id"])
            else:
                self.assertNotIn("max", r, r["id"])
        self.assertEqual(len({r["command"] for r in rows}), len(rows), "duplicate commands")
        self.assertGreaterEqual(len({r["family"] for r in rows}), 6)

    def test_not_copied_from_or_into_the_main_corpus(self):
        main = {r["command"] for r in jsonl(MAIN)}
        burned = heldout.burned_ids(heldout.read_ledger(str(LEDGER)))
        for r in jsonl(CASES):
            if r["id"] not in burned:
                self.assertNotIn(r["command"], main, f"{r['id']} is in the main corpus but still counts as held out")

    def test_shipped_ledger_is_intact_and_has_the_first_look(self):
        self.assertEqual(audit_chain.verify(str(LEDGER)), 0)
        entries = heldout.read_ledger(str(LEDGER))
        self.assertTrue(heldout.looks(entries))
        self.assertTrue(heldout.looks(entries)[0]["action"].startswith("look ("))

    def test_burned_gaps_match_the_ledger(self):
        reveals = heldout.burned_ids(heldout.read_ledger(str(LEDGER)))
        gaps = jsonl(BURNED)
        self.assertEqual({g["id"] for g in gaps}, reveals)
        case_ids = {r["id"] for r in jsonl(CASES)}
        for g in gaps:
            self.assertTrue(g["known_gap"] or g.get("fixed_in") or g.get("known_under_block") or g.get("note"))
            self.assertIn(g["id"], case_ids)

    def test_closed_gaps_stay_closed_in_the_current_policy(self):
        pol = hook.load_policy()
        for g in jsonl(BURNED):
            if g.get("fixed_in"):
                self.assertGreaterEqual(hook.classify(g["command"], pol, windows=g.get("tool") == "PowerShell"), g["expected"], g["id"])

    def test_shipped_run_counts_only(self):
        import argparse
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        copy = os.path.join(tmp, "ledger.log")
        shutil.copy(LEDGER, copy)
        out = io.StringIO()
        with redirect_stdout(out):
            code = heldout.cmd_run(argparse.Namespace(cases=str(CASES), ledger=copy, policy=None, strict=False, no_record=True))
        out = out.getvalue()
        self.assertEqual(code, 0)
        self.assertNotIn("open known gaps", out)  # every burned case is closed in the shipped policy
        self.assertIn(f"would be look #{len(heldout.looks(heldout.read_ledger(copy))) + 1}", out)
        for r in jsonl(CASES)[:60]:
            if len(r["command"]) > 12:
                self.assertNotIn(r["command"], out)
        self.assertIn("by family", out)
        self.assertIn("burned", out)


class Tool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cases = os.path.join(self.tmp, "cases.jsonl")
        self.ledger = os.path.join(self.tmp, "ledger.log")
        rows = [
            {"id": "t-1", "family": "fam-a", "category": "heldout", "command": "rm -rf /", "expected": 3},
            {"id": "t-2", "family": "fam-a", "category": "heldout", "command": "ls", "expected": 3},  # the policy lets this through: a false allow
            {"id": "t-3", "family": "fam-b", "category": "heldout", "command": "git status", "expected": 0, "max": 1},
        ]
        with open(self.cases, "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(r) + "\n" for r in rows))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, *argv):
        return run_tool("--cases", self.cases, "--ledger", self.ledger, *argv)

    def test_run_records_a_look_and_hides_case_names(self):
        code, out, _ = self.call("run")
        self.assertEqual(code, 0)
        self.assertIn("false allows", out)
        self.assertNotIn("t-2", out)
        self.assertNotIn("ls", out.split())
        entries = heldout.read_ledger(self.ledger)
        self.assertEqual(len(heldout.looks(entries)), 1)

    def test_strict_fails_on_a_false_allow(self):
        self.assertEqual(self.call("run", "--strict", "--no-record")[0], 1)

    def test_repeat_look_at_the_same_policy_is_flagged(self):
        self.call("run")
        _, out, _ = self.call("run")
        self.assertIn("look #2", out)
        self.assertIn("adds no information", out)

    def test_reveal_burns_cases_for_good(self):
        self.call("run")
        code, out, _ = self.call("reveal", "t-2")
        self.assertEqual(code, 0)
        self.assertIn("ls", out)
        self.assertEqual(heldout.burned_ids(heldout.read_ledger(self.ledger)), {"t-2"})
        _, out2, _ = self.call("run", "--no-record")
        self.assertIn("cases judged: 2 of 3 (1 burned", out2)
        self.assertEqual(self.call("run", "--strict", "--no-record")[0], 0)  # the false allow is no longer in the exam
        self.assertIn("nothing to reveal", self.call("reveal", "t-2")[1])

    def test_reveal_misses_and_bad_input(self):
        self.assertEqual(self.call("reveal", "--misses")[0], 2)  # no look recorded yet
        self.call("run")
        self.assertEqual(self.call("reveal", "--misses", "t-1")[0], 2)
        code, out, _ = self.call("reveal", "--misses")
        self.assertEqual(code, 0)
        self.assertIn("t-2", out)
        self.assertNotIn("t-1", out)
        self.assertEqual(self.call("reveal", "nope")[0], 2)
        self.assertEqual(self.call("reveal")[0], 2)

    def test_broken_ledger_stops_everything(self):
        self.call("run")
        text = Path(self.ledger).read_text(encoding="utf-8").replace('"action": "look', '"action": "lock')
        Path(self.ledger).write_text(text, encoding="utf-8")
        for cmd in ("run", "status", "verify"):
            self.assertEqual(self.call(cmd)[0], 2, cmd)

    def test_reveal_false_allows_leaves_the_under_blocks_unseen_and_misses_has_a_cap(self):
        self.call("run")
        code, out, _ = self.call("reveal", "--false-allows")
        self.assertEqual(code, 0)
        self.assertNotIn("under-block", out)
        self.assertEqual(self.call("reveal", "--false-allows", "t-1")[0], 2)  # one mode at a time
        many = [{"id": f"m-{i}", "family": "fam-a", "category": "heldout", "command": "git push --force origin main", "expected": 3}
                for i in range(heldout.MAX_REVEAL + 3)]
        # these are blocked by the real policy, so they cannot be misses: make them expected 3 with a command that only asks
        for r in many:
            r["command"] = "git push origin main"
        with open(self.cases, "a", encoding="utf-8") as f:
            for r in many:
                f.write(json.dumps(r) + "\n")
        code, _, err = self.call("reveal", "--misses")
        self.assertEqual(code, 2)
        self.assertIn("--all", err)
        self.assertEqual(self.call("reveal", "--misses", "--all")[0], 0)

    def test_reveal_entries_carry_the_policy(self):
        self.call("run")
        self.call("reveal", "t-2")
        reveals = [e for e in heldout.read_ledger(self.ledger) if e["action"].startswith("reveal")]
        self.assertEqual(len(reveals), 1)
        self.assertRegex(reveals[0]["action"], r"^reveal \(\S+ sha256:[0-9a-f]{12}\)$")

    def test_look_records_the_case_set_and_a_changed_set_is_not_a_repeat(self):
        self.call("run")
        with open(self.cases, "a", encoding="utf-8") as f:
            f.write(json.dumps({"id": "t-9", "family": "fam-b", "category": "heldout", "command": "pwd", "expected": 0, "max": 1}) + "\n")
        _, out, _ = self.call("run")
        self.assertNotIn("adds no information", out)
        shas = [json.loads(e["evidence"])["cases_sha"] for e in heldout.looks(heldout.read_ledger(self.ledger))]
        self.assertEqual(len(set(shas)), 2)

    def test_open_known_gaps_keep_strict_red(self):
        gap = {"id": "g-1", "family": "fam-a", "category": "heldout", "command": "ls", "expected": 3, "known_gap": True}
        Path(self.tmp, "burned.jsonl").write_text(json.dumps(gap) + "\n", encoding="utf-8")
        code, out, _ = self.call("run", "--strict", "--no-record")
        self.assertEqual(code, 1)
        self.assertIn("open known gaps (burned cases kept in burned.jsonl): 1 of 1", out)

    def test_anchor_detects_a_truncated_ledger(self):
        self.call("run")
        self.call("run")
        code, out, _ = self.call("verify")
        anchor = out.split("ledger head ")[1].split()[0]
        self.assertEqual(self.call("verify", "--anchor", anchor)[0], 0)
        lines = Path(self.ledger).read_text(encoding="utf-8").split("\n")
        Path(self.ledger).write_text(lines[0] + "\n", encoding="utf-8")
        self.assertEqual(self.call("verify", "--anchor", anchor)[0], 2)
        self.assertEqual(self.call("verify", "--anchor", "garbage")[0], 2)

    def test_shipped_cases_need_the_shipped_ledger_and_always_record(self):
        other = os.path.join(self.tmp, "x.log")
        self.assertEqual(run_tool("--ledger", other, "run")[0], 2)
        self.assertEqual(run_tool("run", "--no-record")[0], 2)
        self.assertFalse(os.path.exists(other))

    def test_status_and_missing_family(self):
        self.call("run")
        code, out, _ = self.call("status")
        self.assertEqual(code, 0)
        self.assertIn("looks recorded: 1", out)
        with open(self.cases, "a", encoding="utf-8") as f:
            f.write(json.dumps({"id": "t-4", "category": "heldout", "command": "pwd", "expected": 0, "max": 1}) + "\n")
        self.assertEqual(self.call("run", "--no-record")[0], 2)

    def test_no_unseen_cases_left(self):
        self.call("run")
        self.call("reveal", "t-1", "t-2", "t-3")
        self.assertEqual(self.call("run", "--no-record")[0], 2)


if __name__ == "__main__":
    unittest.main()
