"""The adapter templates under adapters/ stay valid and keep pointing at the right --shell name."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AD = ROOT / "adapters"
JSON_TEMPLATES = {"codex-hooks.json": "codex", "gemini-settings.json": "gemini", "cursor-hooks.json": "cursor",
                  "copilot-hooks.json": "copilot", "windsurf-hooks.json": "windsurf"}


def commands(node):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("command", "bash") and isinstance(v, str):
                yield v
            else:
                yield from commands(v)
    elif isinstance(node, list):
        for v in node:
            yield from commands(v)


class Templates(unittest.TestCase):
    def test_json_templates_parse_and_name_their_shell(self):
        for name, shell in JSON_TEMPLATES.items():
            cmds = list(commands(json.loads((AD / name).read_text(encoding="utf-8"))))
            self.assertTrue(cmds, name)
            for c in cmds:
                self.assertTrue(c.endswith(f"hooks/run_hook.sh --shell {shell}"), (name, c))

    def test_cursor_fails_closed_on_every_hook(self):
        data = json.loads((AD / "cursor-hooks.json").read_text(encoding="utf-8"))
        entries = [e for v in data["hooks"].values() for e in v]
        self.assertTrue(entries)
        self.assertTrue(all(e.get("failClosed") is True for e in entries))

    def test_codex_matcher_covers_shell_patch_and_mcp(self):
        data = json.loads((AD / "codex-hooks.json").read_text(encoding="utf-8"))
        rx = re.compile(data["hooks"]["PreToolUse"][0]["matcher"])
        for tool in ("Bash", "exec_command", "shell", "local_shell", "apply_patch", "Edit", "Write", "mcp__srv__tool"):
            self.assertTrue(rx.search(tool), tool)
        self.assertFalse(rx.search("update_plan"))

    def test_gemini_matcher_covers_every_judged_tool(self):
        data = json.loads((AD / "gemini-settings.json").read_text(encoding="utf-8"))
        rx = re.compile("^(?:" + data["hooks"]["BeforeTool"][0]["matcher"] + ")$")
        for tool in ("run_shell_command", "write_file", "replace", "read_file", "read_many_files", "glob", "grep_search", "mcp_srv_tool"):
            self.assertTrue(rx.match(tool), tool)

    def test_opencode_plugin_is_valid_javascript_and_fails_closed(self):
        text = (AD / "opencode-aom-guard.mjs").read_text(encoding="utf-8")
        self.assertIn('"--shell", "opencode"', text)
        self.assertIn("throw new Error", text)
        self.assertIn("r.error || r.status !== 0", text)
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "guard.mjs"
            f.write_text(text, encoding="utf-8")
            r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
