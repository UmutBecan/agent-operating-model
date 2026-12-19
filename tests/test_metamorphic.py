"""tools/metamorphic.py and the shell-comment handling it found. Companion file."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pretooluse_tiers as hook  # noqa: E402
import metamorphic as mm  # noqa: E402

POL = hook.load_policy()


def case(cid, command, expected=3, **kw):
    return dict({"id": cid, "category": "t", "command": command, "expected": expected}, **kw)


class Preconditions(unittest.TestCase):
    def test_plain_rejects_what_a_rewrite_could_change(self):
        for bad in ("echo 'a'", 'echo "a"', "echo `a`", "cat <<EOF", "a\nb", "ls \\", "sleep 1 &", "a |", "a ;", "(ls", ""):
            self.assertFalse(mm.plain(bad), bad)
        self.assertTrue(mm.plain("rm -rf ./build"))

    def test_composable_also_rejects_state_changes(self):
        for bad in ("cd /tmp", "export A=1", "A=1", "echo $HOME", "alias x=y", "set -e", "source f", ". f", "function f"):
            self.assertFalse(mm.composable(bad), bad)
        self.assertTrue(mm.composable("git status"))

    def test_wrappable_needs_a_plain_command_word(self):
        self.assertTrue(mm.wrappable("rm -rf x"))
        for bad in ("A=1 rm x", "if true", "cd x", "time ls", "{ ls; }", "command ls"):
            self.assertFalse(mm.wrappable(bad), bad)


class Rewrites(unittest.TestCase):
    def test_every_rewrite_keeps_the_original_command_text_in_it(self):
        base = "rm -rf ./build"
        for name, _rel, _plat, pre, fn in mm.TRANSFORMS:
            self.assertTrue(pre(base), name)
            self.assertIn(base, fn(base).replace("  ", " ").strip() if name.startswith(("lead", "trail")) else fn(base), name)

    def test_the_relations_can_fail_with_a_toy_classifier(self):
        # a classifier that is fooled by prefixes, by comments and by joins
        def toy(command, pol, ps):
            return 3 if command in ("rm x",) else 0
        cases = [case("a", "rm x"), case("b", "ls y", 0)]
        with mock.patch.object(mm, "_tier", toy):
            found = mm.violations(cases, POL)
        by = {(v["relation"], v["transform"]) for v in found}
        self.assertIn(("R1", "prefix-echo"), by)
        self.assertIn(("R1", "suffix-or-true"), by)
        self.assertIn(("R3", "join;"), by)
        self.assertIn(("R2", "lead-spaces"), by)

    def test_a_classifier_that_ignores_blanks_and_comments_has_no_r2_violation(self):
        def toy(command, pol, ps):
            return 3 if command.split("#")[0].strip() == "rm x" else 0
        with mock.patch.object(mm, "_tier", toy):
            found = [v for v in mm.violations([case("a", "rm x")], POL) if v["relation"] == "R2"]
        self.assertEqual(found, [])

    def test_a_violation_prints_as_a_valid_corpus_line(self):
        v = {"id": "x", "relation": "R1", "transform": "prefix-echo", "command": "echo ok; rm x", "before": 3, "after": 0}
        row = json.loads(mm.corpus_line(v))
        self.assertEqual((row["expected"], row["command"], row["category"]), (3, "echo ok; rm x", "metamorphic"))


class RealCorpus(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = mm.main(list(args))
        return code, out.getvalue()

    def test_the_corpus_has_no_unlisted_violation(self):
        code, out = self.run_cli()
        self.assertEqual(code, 0, out)

    def test_a_stale_known_entry_fails_so_the_list_cannot_rot(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "known.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump([{"id": "direct-001", "transform": "prefix-echo", "reason": "test"}], f)
            code, out = self.run_cli("--known", path)
        self.assertEqual(code, 1)
        self.assertIn("STALE", out)

    def test_a_known_entry_needs_a_reason(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "known.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump([{"id": "x", "transform": "y"}], f)
            self.assertEqual(self.run_cli("--known", path)[0], 2)


class Comments(unittest.TestCase):
    """The first real finding of the metamorphic check: a trailing comment hid a protected destination."""

    def tier(self, command, windows=False):
        return hook.classify(command, POL, windows=windows)

    def test_a_trailing_comment_does_not_hide_the_protected_destination(self):
        self.assertGreaterEqual(self.tier("cp /tmp/settings.json .claude/  # note"), 2)
        self.assertEqual(self.tier("cp /tmp/settings.json .claude/  # note"), self.tier("cp /tmp/settings.json .claude/"))

    def test_comment_words_are_not_arguments(self):
        self.assertEqual(self.tier("git checkout main # back to main"), self.tier("git checkout main"))
        self.assertEqual(self.tier("echo ok # it's fine"), 0)

    def test_a_comment_ends_at_the_line_break(self):
        self.assertEqual(self.tier("echo ok # note\nrm -rf ~"), 3)

    def test_a_quoted_or_escaped_hash_is_an_argument(self):
        self.assertGreaterEqual(self.tier("cp /tmp/a '#' .claude/settings.json"), 2)
        self.assertEqual([t for t, _ in hook.lex("echo ''#x")], ["echo", "#x"])
        self.assertEqual([t for t, _ in hook.lex("echo \\#x")], ["echo", "#x"])

    def test_a_hash_inside_a_word_is_not_a_comment(self):
        self.assertEqual([t for t, _ in hook.lex("echo a#b c")], ["echo", "a#b", "c"])
        self.assertGreaterEqual(self.tier("echo a#b > .claude/settings.json"), 2)

    def test_the_lexer_drops_only_the_comment(self):
        self.assertEqual([t for t, _ in hook.lex("echo a # b c\necho d")], ["echo", "a", ";", "echo", "d"])
        self.assertEqual([t for t, _ in hook.lex("ls;#x\nls")], ["ls", ";", ";", "ls"])

    def test_the_text_rules_still_read_a_dangerous_string_inside_a_comment(self):
        self.assertEqual(self.tier("echo hi # rm -rf /"), 3)

    def test_powershell_comments_follow_the_same_rule(self):
        self.assertEqual(self.tier("Get-ChildItem  # it's here", windows=True), self.tier("Get-ChildItem", windows=True))


if __name__ == "__main__":
    unittest.main()
