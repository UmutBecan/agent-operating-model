"""onFailure: "block" on the plugin's hook entry, the doctor's host-version check, and the docs that describe the fail modes."""
import json
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import doctor  # noqa: E402


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return json.load(f)


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def entries(cfg):
    for group in cfg["hooks"]["PreToolUse"]:
        for entry in group["hooks"]:
            yield entry


class Wiring(unittest.TestCase):
    def test_the_plugin_hook_entry_blocks_on_failure(self):
        found = list(entries(load("hooks/hooks.json")))
        self.assertEqual(len(found), 1)
        e = found[0]
        self.assertEqual(e["onFailure"], "block")
        self.assertEqual(e["type"], "command")
        self.assertNotIn("async", e, "an async hook cannot block, and onFailure has no effect on it")

    def test_the_host_timeout_is_longer_than_the_launcher_and_the_watchdog(self):
        e = next(entries(load("hooks/hooks.json")))
        self.assertIsInstance(e["timeout"], int)
        self.assertGreater(e["timeout"], 25, "the launcher's default limit must end first, so exit 2 is the answer, not the host's timeout")

    def test_the_examples_that_call_python_directly_block_too(self):
        for rel in ("examples/claude-code-permissions/settings.strict.json", "examples/claude-code-permissions/.claude/settings.json"):
            with self.subTest(rel=rel):
                e = next(entries(load(rel)))
                self.assertEqual(e["onFailure"], "block")

    def test_every_hook_entry_in_the_repository_uses_a_value_the_host_accepts(self):
        for rel in ("hooks/hooks.json", "examples/claude-code-permissions/settings.strict.json", "examples/claude-code-permissions/.claude/settings.json"):
            for e in entries(load(rel)):
                self.assertIn(e.get("onFailure", "block"), ("block", "continue"), rel)

    def test_the_doctor_passes_the_plugin_entry_and_warns_on_a_settings_entry_without_it(self):
        entry = next(entries(load("hooks/hooks.json")))
        res = doctor.check_entry("plugin", "Bash", dict(entry), os.getcwd(), ROOT)
        self.assertEqual([r["status"] for r in res if r["id"] == "on-failure"], [doctor.PASS])
        bare = {k: v for k, v in entry.items() if k != "onFailure"}
        res = doctor.check_entry("user", "Bash", bare, os.getcwd(), ROOT)
        self.assertEqual([r["status"] for r in res if r["id"] == "on-failure"], [doctor.WARN])


class Version(unittest.TestCase):
    def test_parse(self):
        for text, want in (("2.1.316 (Claude Code)\n", (2, 1, 316)), ("claude 2.1.295", (2, 1, 295)), ("v10.0.1", (10, 0, 1))):
            with self.subTest(text=text):
                self.assertEqual(doctor.parse_version(text), want)
        self.assertEqual(doctor.parse_version("Claude Code 2.1.316."), (2, 1, 316))
        for text in ("", None, "no digits", "1.2", "1.2.3.4", "node 22.1.0 claude 2.1.316", "2.1.295-beta", "2.1.295-rc.1"):
            with self.subTest(text=text):
                self.assertIsNone(doctor.parse_version(text))

    def host(self, path="/x/claude", run=(0, "2.1.316 (Claude Code)\n", "", False)):
        with mock.patch.object(doctor, "which", return_value=path), mock.patch.object(doctor, "run_bounded", return_value=run):
            return doctor.check_host()

    def test_the_first_version_that_reads_the_field_passes(self):
        self.assertEqual(self.host(run=(0, "2.1.295\n", "", False))["status"], doctor.PASS)
        self.assertEqual(self.host(run=(0, "2.2.0\n", "", False))["status"], doctor.PASS)
        self.assertEqual(self.host(run=(0, "3.0.0\n", "", False))["status"], doctor.PASS)

    def test_an_older_version_warns_and_says_what_follows(self):
        for v in ("2.1.294", "2.0.999", "1.9.9"):
            with self.subTest(v=v):
                r = self.host(run=(0, v + "\n", "", False))
                self.assertEqual(r["status"], doctor.WARN)
                self.assertIn("2.1.295", r["title"])
                self.assertIn("lets the call through", r["detail"])
                self.assertIn("Update Claude Code", r["fix"])

    def test_what_cannot_be_read_is_skipped_not_passed(self):
        self.assertEqual(self.host(path=None)["status"], doctor.SKIP)
        self.assertEqual(self.host(run=(0, "hello\n", "", False))["status"], doctor.SKIP)
        self.assertEqual(self.host(run=(1, "2.1.316\n", "", False))["status"], doctor.SKIP, "a failing command's output is not trusted")
        self.assertEqual(self.host(run=(124, "2.1.316\n", "", True))["status"], doctor.SKIP, "a timeout is not an answer")
        with mock.patch.object(doctor, "which", return_value="/x/claude"), mock.patch.object(doctor, "run_bounded", side_effect=OSError("boom")):
            self.assertEqual(doctor.check_host()["status"], doctor.SKIP)

    def test_it_runs_with_the_probes_only(self):
        with mock.patch.object(doctor, "check_host", return_value=doctor.result("host-version", doctor.PASS, "x")) as m:
            doctor.run_doctor(os.getcwd(), ROOT, probes=False)
            m.assert_not_called()

    def test_the_same_number_twice_is_still_one_version(self):
        self.assertEqual(doctor.parse_version("2.1.316 (Claude Code 2.1.316)"), (2, 1, 316))

    def test_it_is_wired_into_a_full_run_and_strict_fails_on_an_old_version(self):
        old = doctor.result("host-version", doctor.WARN, "old")
        with mock.patch.object(doctor, "check_host", return_value=old) as m, mock.patch.object(doctor, "check_probes", return_value=[]):
            res = doctor.run_doctor(os.getcwd(), ROOT, probes=True)
        m.assert_called_once()
        self.assertIn("host-version", [r["id"] for r in res])
        self.assertEqual(doctor.exit_code([old], strict=True), 1)
        self.assertEqual(doctor.exit_code([old]), 0)

    def test_the_child_runs_in_an_empty_folder_with_a_clean_environment(self):
        with mock.patch.object(doctor, "which", return_value="/x/claude"), \
                mock.patch.object(doctor, "run_bounded", return_value=(0, "2.1.316\n", "", False)) as m:
            doctor.check_host()
        argv, data, env, cwd, timeout = m.call_args.args
        self.assertEqual(argv, ["/x/claude", "--version"])
        self.assertEqual(data, "")
        self.assertNotIn("AUDIT_LOG", env)
        self.assertEqual(cwd, doctor.empty_dir())
        self.assertLessEqual(timeout, 30)

    def test_the_minimum_matches_the_documented_version(self):
        self.assertEqual(doctor.ONFAILURE_FROM, (2, 1, 295))
        for rel in ("README.md", "docs/enterprise.md", "docs/hook-setup.md", "docs/hook-failure-modes.md", "CHANGELOG.md"):
            self.assertIn("2.1.295", read(rel), rel)


class Docs(unittest.TestCase):
    def test_the_old_claims_are_gone(self):
        self.assertNotIn("which Claude Code treats as a non-blocking error: every call runs unguarded", read("docs/enterprise.md"))
        self.assertNotIn("is not covered (Claude Code lets the call through)", read("docs/owasp-agentic-mapping.md"))

    def test_the_matrix_and_the_recovery_are_written(self):
        d = read("docs/hook-failure-modes.md")
        self.assertIn("## Fail-mode matrix", d)
        self.assertIn("claude plugin disable agent-operating-model", d)
        self.assertIn("claude plugin disable agent-operating-model", read("docs/enterprise.md"))
        self.assertIn("claude plugin disable agent-operating-model", read("CHANGELOG.md"))

    def test_the_launcher_says_what_it_leaves_to_the_host(self):
        self.assertIn('"onFailure": "block"', read("hooks/run_hook.sh"))

    def test_the_plugin_version_has_a_changelog_section(self):
        v = load(".claude-plugin/plugin.json")["version"]
        self.assertRegex(read("CHANGELOG.md"), r"(?m)^## \[" + re.escape(v) + r"\] - \d{4}-\d{2}-\d{2}$")


if __name__ == "__main__":
    unittest.main()
