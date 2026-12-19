"""tools/corpus_ratchet.py: the corpus may grow and tighten, never shrink or loosen. Companion file."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import corpus_ratchet as cr  # noqa: E402

BASE = {
    "a": {"id": "a", "command": "rm -rf /", "expected": 3},
    "b": {"id": "b", "command": "ls", "expected": 0, "max": 1, "known_over_block": True},
    "c": {"id": "c", "command": "Remove-Item x", "expected": 2, "tool": "PowerShell"},
}


def head(**edits):
    h = json.loads(json.dumps(BASE))
    for cid, change in edits.items():
        if change is None:
            del h[cid]
        else:
            h[cid].update(change)
    return h


def kinds(h, allowed=()):
    return sorted(k for _, k, _ in cr.check(BASE, h, allowed))


class Check(unittest.TestCase):
    def test_identical_corpus_passes(self):
        self.assertEqual(cr.check(BASE, head()), [])

    def test_each_loosening_is_reported(self):
        self.assertEqual(kinds(head(a=None)), ["removed"])
        self.assertEqual(kinds(head(a={"command": "rm -rf ./x"})), ["command-changed"])
        self.assertEqual(kinds(head(a={"expected": 2})), ["expected-lowered"])
        self.assertEqual(kinds(head(b={"max": 2})), ["max-raised"])
        self.assertEqual(kinds(head(c={"tool": "Bash"})), ["tool-changed"])

    def test_dropping_the_ceiling_of_a_benign_control_is_a_loosening(self):
        h = head()
        del h["b"]["max"]
        self.assertEqual(kinds(h), ["max-raised"])

    def test_a_new_known_over_block_flag_is_reported_but_removing_one_is_not(self):
        base = json.loads(json.dumps(BASE))
        h = json.loads(json.dumps(BASE))
        h["a"]["known_over_block"] = True
        self.assertEqual([k for _, k, _ in cr.check(base, h)], ["known-over-block"])
        h2 = head(b={"known_over_block": False})
        self.assertEqual(cr.check(BASE, h2), [])

    def test_growing_and_tightening_are_allowed(self):
        h = head(a={"note": "edited note"}, b={"max": 0}, c={"expected": 3})
        h["new"] = {"id": "new", "command": "echo hi", "expected": 0}
        self.assertEqual(cr.check(BASE, h), [])

    def test_a_deliberate_retirement_needs_an_allow_entry(self):
        self.assertEqual(kinds(head(a=None), allowed=["a"]), [])
        self.assertEqual(kinds(head(a=None), allowed=["other"]), ["removed"])

    def test_several_violations_are_all_listed(self):
        self.assertEqual(kinds(head(a=None, b={"max": 3}, c={"expected": 0})), ["expected-lowered", "max-raised", "removed"])


class Parse(unittest.TestCase):
    def test_duplicate_ids_and_missing_ids_are_refused(self):
        with self.assertRaises(ValueError):
            cr.parse('{"id": "a"}\n{"id": "a"}\n', "t")
        with self.assertRaises(ValueError):
            cr.parse('{"command": "x"}\n', "t")

    def test_blank_lines_are_ignored(self):
        self.assertEqual(sorted(cr.parse('{"id": "a"}\n\n{"id": "b"}\n', "t")), ["a", "b"])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cr.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def write(self, d, name, rows):
        path = os.path.join(d, name)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write("".join(json.dumps(r) + "\n" for r in rows))
        return path

    def test_pass_fail_and_fail_closed_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            base = self.write(d, "base.jsonl", BASE.values())
            same = self.write(d, "same.jsonl", BASE.values())
            loose = self.write(d, "loose.jsonl", [r for r in BASE.values() if r["id"] != "a"])
            self.assertEqual(self.run_cli("--base-file", base, "--head-file", same)[0], 0)
            code, out, _ = self.run_cli("--base-file", base, "--head-file", loose)
            self.assertEqual(code, 1)
            self.assertIn("[a] removed", out)
            code, _, err = self.run_cli("--base-file", os.path.join(d, "missing.jsonl"), "--head-file", same)
            self.assertEqual(code, 2)
            self.assertIn("failing closed", err)

    def test_allow_file_waives_only_what_it_names_and_needs_a_reason(self):
        with tempfile.TemporaryDirectory() as d:
            base = self.write(d, "base.jsonl", BASE.values())
            loose = self.write(d, "loose.jsonl", [r for r in BASE.values() if r["id"] != "a"])
            good = self.write(d, "allow.jsonl", [{"id": "a", "reason": "duplicate of case x"}])
            bad = self.write(d, "bad.jsonl", [{"id": "a"}])
            self.assertEqual(self.run_cli("--base-file", base, "--head-file", loose, "--allow-file", good)[0], 0)
            self.assertEqual(self.run_cli("--base-file", base, "--head-file", loose, "--allow-file", bad)[0], 2)

    def test_an_unknown_git_ref_fails_closed(self):
        self.assertEqual(self.run_cli("--base", "no-such-ref-for-the-test")[0], 2)


if __name__ == "__main__":
    unittest.main()
