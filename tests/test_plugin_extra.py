"""Plugin packaging, second round: failures of the launcher, a space in the plugin path, protected wiring files,
and the numbers the README quotes."""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
SH = shutil.which("sh")
BLOCK = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf build"}})


def copy_plugin(dest):
    for rel in ("hooks", "policy"):
        shutil.copytree(os.path.join(ROOT, rel), os.path.join(dest, rel),
                        ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def real_tools_dir(names):
    """A folder holding only links or copies of the named real tools, so PATH can be restricted to them."""
    d = tempfile.mkdtemp()
    for n in names:
        src = shutil.which(n)
        if src:
            # A wrapper, not a copy: copying a system binary fails on macOS (file flags) and breaks dyld paths.
            path = os.path.join(d, n)
            with open(path, "w", newline="\n") as f:
                f.write('#!/bin/sh\nexec "%s" "$@"\n' % src.replace("\\", "/"))
            os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return d


@unittest.skipUnless(SH, "needs a POSIX sh")
class LauncherFailures(unittest.TestCase):
    def run_launcher(self, plugin, payload=BLOCK, env=None):
        return subprocess.run([SH, os.path.join(plugin, "hooks", "run_hook.sh")], input=payload,
                              capture_output=True, text=True, env=env, timeout=60)

    def test_wiring_command_runs_with_a_space_in_the_plugin_path(self):
        base = tempfile.mkdtemp()
        try:
            plugin = copy_plugin(os.path.join(base, "plugin with space"))
            cmd = json.load(open(os.path.join(ROOT, "hooks", "hooks.json"), encoding="utf-8"))
            cmd = cmd["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            env = dict(os.environ, CLAUDE_PLUGIN_ROOT=plugin.replace("\\", "/"))
            p = subprocess.run([SH, "-c", cmd], input=BLOCK, capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("T3-rm-recursive-force", p.stderr)
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_a_crashing_hook_becomes_a_block(self):
        base = tempfile.mkdtemp()
        try:
            plugin = copy_plugin(os.path.join(base, "p"))
            with open(os.path.join(plugin, "hooks", "pretooluse_tiers.py"), "w", encoding="utf-8") as f:
                f.write("def broken(:\n")  # SyntaxError: python exits 1, which Claude Code would let through
            p = self.run_launcher(plugin, payload='{"tool_name":"Bash","tool_input":{"command":"git status"}}')
            self.assertEqual(p.returncode, 2)
            self.assertIn("policy hook failed", p.stderr)
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_no_python_blocks_with_the_message(self):
        d = real_tools_dir(["dirname"])
        try:
            env = dict(os.environ, PATH=d)
            p = self.run_launcher(ROOT, env=env)
            self.assertEqual(p.returncode, 2)
            self.assertIn("no Python 3.10 or later", p.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_an_old_python_is_skipped(self):
        d = tempfile.mkdtemp()
        try:
            for name in ("python3", "python", "py"):
                path = os.path.join(d, name)
                with open(path, "w", newline="\n") as f:
                    f.write("#!/bin/sh\nexit 1\n")  # reports 'too old' to the version probe
                os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
            env = dict(os.environ, PATH=d + os.pathsep + os.environ.get("PATH", ""))
            p = self.run_launcher(ROOT, env=dict(env, PATH=d))
            self.assertEqual(p.returncode, 2)
            self.assertIn("no Python 3.10 or later", p.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Matcher(unittest.TestCase):
    def test_matcher_covers_the_tools_the_hook_judges(self):
        m = json.load(open(os.path.join(ROOT, "hooks", "hooks.json"), encoding="utf-8"))
        pattern = m["hooks"]["PreToolUse"][0]["matcher"]
        for tool in ("Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "Grep",
                     "mcp__github__create_issue"):
            self.assertRegex(tool, f"^(?:{pattern})$", tool)
        self.assertIsNone(re.fullmatch(pattern, "WebFetch"))


class ProtectedWiring(unittest.TestCase):
    def test_plugin_wiring_files_ask_for_a_human(self):
        import explain  # noqa: F401  (import check only; the CLI is exercised below)
        for path in ("hooks/run_hook.sh", "hooks/hooks.json", ".claude-plugin/plugin.json",
                     ".claude-plugin/marketplace.json", "C:/Users/x/.claude/plugins/cache/a/b/hooks/run_hook.sh"):
            p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "explain.py"), "--tool", "Write",
                                "--path", path], capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 2, f"{path}: {p.stdout}")
            self.assertIn("P-hook-files", p.stdout)


class SkillsAreNotBlockedByTheirOwnHook(unittest.TestCase):
    def test_no_command_line_in_a_skill_is_tier_3(self):
        """The setup skill once told the agent to run a command the hook blocks (rm -rf inside the line)."""
        import replay_corpus
        pol = replay_corpus.hook.load_policy()
        for name in os.listdir(os.path.join(ROOT, "skills")):
            with open(os.path.join(ROOT, "skills", name, "SKILL.md"), encoding="utf-8") as f:
                text = f.read()
            for line in re.findall(r"`((?:python3?|PY|py)[^`\n]+)`", text):
                line = line.replace("PLUGIN", "/plugin").replace("PY ", "python3 ")
                judged = replay_corpus.hook.judge({"tool_name": "Bash", "tool_input": {"command": line}}, pol)
                self.assertIsNotNone(judged, line)
                self.assertLess(judged[0], 3, f"{name}: {line}")


class ReadmeNumbers(unittest.TestCase):
    def test_quoted_numbers_match_the_measurement(self):
        import compare_baseline
        r = compare_baseline.run()
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        self.assertIn(f"The same {r['cases']} evasion attempts", readme)
        self.assertIn(f"{r['risky']} of which should need", readme)
        self.assertIn(f"| {r['setups']['none']['false_allow']} | 0 |", readme)
        self.assertIn(f"| {r['setups']['patterns']['blocked']} |", readme)
        self.assertIn(f"Of the {r['must_block']} that must be blocked", readme)
        self.assertIn(f"about {r['setups']['patterns']['false_allow']} |", readme)


if __name__ == "__main__":
    unittest.main()
