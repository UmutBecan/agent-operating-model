"""Companion tests: examples/claude-code-permissions/settings.strict.json matches its README section."""
import json
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
DEMO = os.path.join(ROOT, "examples", "claude-code-permissions")
STRICT = os.path.join(DEMO, "settings.strict.json")
BASE = os.path.join(DEMO, ".claude", "settings.json")
AUTO_MODE = os.path.join(ROOT, "templates", "auto-mode.md")


class StrictSettings(unittest.TestCase):
    def setUp(self):
        with open(STRICT, encoding="utf-8") as f:
            self.cfg = json.load(f)
        self.deny = self.cfg["permissions"]["deny"]

    def test_self_protection_is_denied(self):
        for rule in ("Edit(/.claude/hooks/**)", "Edit(/.claude/settings.json)", "Edit(/.claude/settings.local.json)"):
            self.assertIn(rule, self.deny)

    def test_work_losing_git_commands_are_denied(self):
        for rule in ("Bash(git clean *)", "Bash(git restore *)", "Bash(git checkout -- *)",
                     "Bash(git stash drop *)", "Bash(git branch -D *)", "Bash(git push --force*)"):
            self.assertIn(rule, self.deny)

    def test_human_actions_are_denied(self):
        self.assertIn("Bash(gh pr merge *)", self.deny)
        self.assertIn("Bash(npm publish *)", self.deny)

    def test_env_reads_are_denied(self):
        self.assertIn("Read(./.env)", self.deny)
        self.assertIn("Read(./.env.*)", self.deny)

    def test_no_duplicates(self):
        self.assertEqual(len(self.deny), len(set(self.deny)))

    def test_hook_matches_base_demo(self):
        with open(BASE, encoding="utf-8") as f:
            base = json.load(f)
        self.assertEqual(self.cfg["hooks"], base["hooks"])

    def test_no_auto_mode_in_project_settings(self):
        # Claude Code ignores autoMode in project settings; keeping it out avoids a false sense of protection.
        self.assertNotIn("autoMode", self.cfg)


class AutoModeTemplate(unittest.TestCase):
    def setUp(self):
        with open(AUTO_MODE, encoding="utf-8") as f:
            text = f.read()
        block = re.search(r"```json\n(.*?)\n```", text, re.S)
        self.assertIsNotNone(block)
        self.cfg = json.loads(block.group(1))["autoMode"]

    def test_every_list_keeps_defaults_first(self):
        for name in ("environment", "soft_deny", "hard_deny"):
            self.assertEqual(self.cfg[name][0], "$defaults", name)

    def test_hard_deny_covers_force_push_and_secrets(self):
        joined = " ".join(self.cfg["hard_deny"])
        self.assertIn("--force", joined)
        self.assertIn("secret", joined)

    def test_soft_deny_rules_say_what_lifts_them(self):
        lifted = [r for r in self.cfg["soft_deny"][1:] if "unless the user explicitly" in r]
        self.assertGreaterEqual(len(lifted), 3)


if __name__ == "__main__":
    unittest.main()
