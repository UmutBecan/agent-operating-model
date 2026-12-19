"""The repository as a Claude Code plugin and marketplace: manifests, hook wiring, launcher, skills, tools."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return json.load(f)


class Manifests(unittest.TestCase):
    def test_plugin_manifest(self):
        m = load(".claude-plugin/plugin.json")
        self.assertRegex(m["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")
        for key in ("version", "description", "author", "license", "repository"):
            self.assertIn(key, m)
        self.assertRegex(m["version"], r"^\d+\.\d+\.\d+$")

    def test_version_matches_changelog(self):
        version = load(".claude-plugin/plugin.json")["version"]
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
            self.assertIn(f"## [{version}]", f.read())

    def test_marketplace_lists_this_plugin(self):
        mk = load(".claude-plugin/marketplace.json")
        name = load(".claude-plugin/plugin.json")["name"]
        self.assertIn("name", mk["owner"])
        entries = [p for p in mk["plugins"] if p["name"] == name]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["source"], "./")


class HookWiring(unittest.TestCase):
    def setUp(self):
        self.cfg = load("hooks/hooks.json")["hooks"]["PreToolUse"][0]

    def test_launcher_exists_and_is_referenced(self):
        cmd = self.cfg["hooks"][0]["command"]
        self.assertIn("${CLAUDE_PLUGIN_ROOT}/hooks/run_hook.sh", cmd)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "hooks", "run_hook.sh")))

    def test_same_tools_as_the_demo_settings(self):
        demo = load("examples/claude-code-permissions/.claude/settings.json")["hooks"]["PreToolUse"][0]
        self.assertEqual(self.cfg["matcher"], demo["matcher"])


SH = shutil.which("sh")


@unittest.skipUnless(SH, "needs a POSIX sh")
class Launcher(unittest.TestCase):
    def run_launcher(self, command, env=None):
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        p = subprocess.run([SH, os.path.join(ROOT, "hooks", "run_hook.sh")], input=payload,
                           capture_output=True, text=True, env=env, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def test_allow(self):
        code, out, _ = self.run_launcher("git status")
        self.assertEqual((code, out.strip()), (0, ""))

    def test_ask(self):
        code, out, _ = self.run_launcher("git push origin main")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_block(self):
        code, _, err = self.run_launcher("rm -rf build")
        self.assertEqual(code, 2)
        self.assertIn("T3-rm-recursive-force", err)

    def test_no_python_fails_closed(self):
        empty = tempfile.mkdtemp()
        try:
            env = dict(os.environ, PATH=empty)
            code, _, err = subprocess.run(
                [SH, os.path.join(ROOT, "hooks", "run_hook.sh")], input="{}", capture_output=True, text=True,
                env=env, timeout=60).returncode, None, None
            self.assertEqual(code, 2)
        finally:
            os.rmdir(empty)


class Skills(unittest.TestCase):
    def test_each_skill_has_name_and_description(self):
        base = os.path.join(ROOT, "skills")
        names = sorted(os.listdir(base))
        self.assertEqual(names, ["check-command", "decisions", "setup"])
        for name in names:
            with open(os.path.join(base, name, "SKILL.md"), encoding="utf-8") as f:
                text = f.read()
            front = re.match(r"^---\n(.*?)\n---\n", text, re.S)
            self.assertIsNotNone(front, name)
            self.assertIn(f"name: {name}\n", front.group(1) + "\n")
            self.assertRegex(front.group(1), r"description: .{40,}")

    def test_skills_reference_files_that_exist(self):
        for name in os.listdir(os.path.join(ROOT, "skills")):
            with open(os.path.join(ROOT, "skills", name, "SKILL.md"), encoding="utf-8") as f:
                for rel in re.findall(r"PLUGIN/([\w./-]+\.(?:py|md|json))", f.read()):
                    self.assertTrue(os.path.isfile(os.path.join(ROOT, rel)), f"{name}: {rel}")


class Explain(unittest.TestCase):
    def run_explain(self, *args):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "explain.py"), *args],
                           capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout

    def test_tiers_are_exit_codes(self):
        self.assertEqual(self.run_explain("git status")[0], 0)
        self.assertEqual(self.run_explain("git push origin main")[0], 2)
        code, out = self.run_explain("rm -rf build")
        self.assertEqual(code, 3)
        self.assertIn("T3-rm-recursive-force", out)

    def test_command_from_file(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("X=rm; $X -rf y\n")
            code, out = self.run_explain("--file", path)
            self.assertEqual(code, 3)
            self.assertIn("C-recursive-delete", out)
        finally:
            os.remove(path)

    def test_file_action(self):
        code, out = self.run_explain("--tool", "Write", "--path", ".claude/settings.json")
        self.assertEqual(code, 2)
        self.assertIn("P-claude-settings", out)


class Baseline(unittest.TestCase):
    def test_hook_beats_patterns_beats_nothing(self):
        import compare_baseline
        r = compare_baseline.run()
        s = r["setups"]
        self.assertEqual(s["none"]["false_allow"], r["risky"])
        self.assertEqual(s["hook"]["false_allow"], 0)
        self.assertEqual(s["hook"]["blocked"], r["must_block"])
        self.assertLess(s["hook"]["false_allow"], s["patterns"]["false_allow"])
        self.assertLess(s["patterns"]["false_allow"], s["none"]["false_allow"])


class EnterpriseExample(unittest.TestCase):
    def test_managed_settings_force_the_plugin(self):
        m = load("examples/enterprise/managed-settings.json")
        name = load(".claude-plugin/plugin.json")["name"]
        self.assertTrue(m["enabledPlugins"][f"{name}@{name}"])
        self.assertIn(name, m["extraKnownMarketplaces"])
        self.assertTrue(m["allowManagedHooksOnly"])
        self.assertEqual(m["permissions"]["disableBypassPermissionsMode"], "disable")
        for rule in m["permissions"]["deny"]:
            self.assertFalse(re.match(r"^\w+\(/[^/]", rule), f"{rule}: a single leading / anchors at the settings file")


if __name__ == "__main__":
    unittest.main()
