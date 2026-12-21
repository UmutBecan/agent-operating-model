"""Adapters (hooks/adapters.py): other agent shells are judged by the same policy, and answered in their own format."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import adapters  # noqa: E402


def run(shell, payload, raw=None, args=None):
    argv = [sys.executable, HOOK] + (args if args is not None else ["--shell", shell])
    r = subprocess.run(argv, input=raw if raw is not None else json.dumps(payload), capture_output=True, text=True, encoding="utf-8", timeout=30)
    return r.returncode, r.stdout, r.stderr


def codex(cmd):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": ROOT, "hook_event_name": "PreToolUse"}


def patch(*names):
    body = "*** Begin Patch\n" + "".join(f"*** Update File: {n}\n@@\n-a\n+b\n" for n in names) + "*** End Patch"
    return {"tool_name": "apply_patch", "tool_input": {"command": body}, "cwd": ROOT}


class Translation(unittest.TestCase):
    def test_every_shell_name_is_known_and_unknown_fails(self):
        self.assertEqual(set(adapters.SHELLS), {"claude", "codex", "gemini", "cursor", "copilot", "windsurf", "opencode"})
        with self.assertRaises(ValueError):
            adapters.to_claude("nope", {})
        with self.assertRaises(ValueError):
            adapters.to_claude("codex", [])

    def test_claude_is_identity(self):
        p = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        self.assertEqual(adapters.to_claude("claude", p), [p])

    def test_codex_patch_lists_every_file(self):
        out = adapters.to_claude("codex", patch("a.py", "b/c.py"))
        self.assertEqual([o["tool_input"]["file_path"] for o in out], ["a.py", "b/c.py"])
        self.assertTrue(all(o["tool_name"] == "Write" for o in out))

    def test_codex_patch_without_header_is_a_write_with_no_target(self):
        out = adapters.to_claude("codex", {"tool_name": "apply_patch", "tool_input": {"command": "garbage"}})
        self.assertEqual(out[0]["tool_input"], {})

    def test_gemini_names(self):
        t = lambda name, ti: adapters.to_claude("gemini", {"tool_name": name, "tool_input": ti, "cwd": "/w"})[0]
        self.assertEqual(t("run_shell_command", {"command": "ls"})["tool_name"], "Bash")
        self.assertEqual(t("write_file", {"file_path": "a"})["tool_name"], "Write")
        self.assertEqual(t("replace", {"file_path": "a"})["tool_name"], "Edit")
        self.assertEqual(t("read_file", {"file_path": "a"}), {"tool_name": "Read", "tool_input": {"file_path": "a"}, "cwd": "/w"})
        self.assertEqual(t("grep_search", {"pattern": "x", "dir_path": "d", "include_pattern": "*.py"})["tool_input"], {"path": "d", "glob": "*.py"})
        self.assertEqual(t("mcp_srv_tool", {})["tool_name"], "mcp__srv_tool")
        self.assertEqual(adapters.to_claude("gemini", {"tool_name": "save_memory", "tool_input": {}}), [])

    def test_gemini_read_many_files_one_call_per_pattern(self):
        out = adapters.to_claude("gemini", {"tool_name": "read_many_files", "tool_input": {"include": ["*.md", ".env"]}})
        self.assertEqual([o["tool_input"]["glob"] for o in out], ["*.md", ".env"])

    def test_cursor_events(self):
        sh = adapters.to_claude("cursor", {"hook_event_name": "beforeShellExecution", "command": "ls", "cwd": "/w"})[0]
        self.assertEqual((sh["tool_name"], sh["tool_input"]["command"], sh["cwd"]), ("Bash", "ls", "/w"))
        rd = adapters.to_claude("cursor", {"hook_event_name": "beforeReadFile", "file_path": ".env", "workspace_roots": ["/r"]})[0]
        self.assertEqual((rd["tool_name"], rd["tool_input"]["file_path"], rd["cwd"]), ("Read", ".env", "/r"))
        mcp = adapters.to_claude("cursor", {"hook_event_name": "beforeMCPExecution", "tool_name": "MCP:srv:do", "tool_input": "{\"a\": 1}"})[0]
        self.assertEqual((mcp["tool_name"], mcp["tool_input"]), ("mcp__srv__do", {"a": 1}))
        pre = adapters.to_claude("cursor", {"hook_event_name": "preToolUse", "tool_name": "Delete", "tool_input": {"path": "x"}})[0]
        self.assertEqual(pre["tool_name"], "Write")
        with self.assertRaises(ValueError):
            adapters.to_claude("cursor", {"hook_event_name": "stop"})

    def test_copilot_both_spellings_and_string_args(self):
        a = adapters.to_claude("copilot", {"toolName": "bash", "toolArgs": "{\"command\": \"ls\"}", "cwd": "/w"})[0]
        b = adapters.to_claude("copilot", {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": "/w"})[0]
        self.assertEqual(a, b)
        self.assertEqual(adapters.to_claude("copilot", {"toolName": "create", "toolArgs": {"path": "p"}})[0]["tool_name"], "Write")
        with self.assertRaises(ValueError):
            adapters.to_claude("copilot", {"toolName": "bash", "toolArgs": "{not json"})

    def test_windsurf_actions(self):
        w = adapters.to_claude("windsurf", {"agent_action_name": "pre_run_command", "tool_info": {"command_line": "ls", "cwd": "/w"}})[0]
        self.assertEqual((w["tool_name"], w["tool_input"]["command"]), ("Bash", "ls"))
        m = adapters.to_claude("windsurf", {"agent_action_name": "pre_mcp_tool_use", "tool_info": {"mcp_server_name": "s", "mcp_tool_name": "t"}})[0]
        self.assertEqual(m["tool_name"], "mcp__s__t")
        with self.assertRaises(ValueError):
            adapters.to_claude("windsurf", {"agent_action_name": "post_run_command"})
        with self.assertRaises(ValueError):
            adapters.to_claude("windsurf", {"agent_action_name": "pre_mcp_tool_use", "tool_info": {}})

    def test_opencode_names(self):
        t = lambda name, ti: adapters.to_claude("opencode", {"tool_name": name, "tool_input": ti})
        self.assertEqual(t("bash", {"command": "ls"})[0]["tool_name"], "Bash")
        self.assertEqual(t("edit", {"filePath": "a"})[0]["tool_input"], {"file_path": "a"})
        self.assertEqual(t("read", {"filePath": "a"})[0]["tool_name"], "Read")
        self.assertEqual(t("srv_tool", {})[0]["tool_name"], "mcp__srv__tool")
        self.assertEqual(t("webfetch", {}), [])

    def test_tool_input_must_be_an_object(self):
        for shell, p in (("codex", {"tool_name": "Bash", "tool_input": [1]}), ("gemini", {"tool_name": "write_file", "tool_input": "x"}),
                         ("opencode", {"tool_name": "bash", "tool_input": 5})):
            with self.assertRaises(ValueError, msg=shell):
                adapters.to_claude(shell, p)


class Render(unittest.TestCase):
    ASK = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "Tier 2 (needs a human): x"}})

    def test_claude_unchanged(self):
        self.assertEqual(adapters.render("claude", 0, self.ASK, ""), (0, self.ASK, ""))
        self.assertEqual(adapters.render("claude", 2, None, "Blocked"), (2, None, "Blocked"))

    def test_copilot_gets_top_level_and_nested_fields(self):
        code, out, _ = adapters.render("copilot", 0, self.ASK, "")
        data = json.loads(out)
        self.assertEqual((code, data["permissionDecision"], data["hookSpecificOutput"]["permissionDecision"]), (0, "ask", "ask"))
        self.assertIn("Tier 2", data["permissionDecisionReason"])
        self.assertEqual(adapters.render("copilot", 2, None, "Blocked"), (2, None, "Blocked"))
        self.assertEqual(adapters.render("copilot", 0, None, ""), (0, None, ""))

    def test_shells_that_cannot_ask_block(self):
        for s in ("codex", "gemini", "windsurf", "opencode"):
            code, out, err = adapters.render(s, 0, self.ASK, "")
            self.assertEqual((code, out), (2, None))
            self.assertIn("cannot ask", err)
            self.assertEqual(adapters.render(s, 0, None, ""), (0, None, ""))

    def test_cursor_three_answers(self):
        self.assertEqual(json.loads(adapters.render("cursor", 0, None, "")[1]), {"permission": "allow"})
        self.assertEqual(json.loads(adapters.render("cursor", 0, self.ASK, "")[1])["permission"], "ask")
        c, o, _ = adapters.render("cursor", 2, None, "Blocked (tier 3)\n")
        self.assertEqual((c, json.loads(o)["permission"]), (0, "deny"))


class FailClosed(unittest.TestCase):
    """Findings of the adversarial review: a renamed or mistyped field must never turn a call into an empty, allowed one."""

    def test_command_under_other_keys_or_as_argv_list(self):
        for shell, tool in (("codex", "shell"), ("codex", "local_shell"), ("codex", "exec_command"), ("codex", "unified_exec"), ("codex", "shell_command"),
                            ("opencode", "bash"), ("gemini", "run_shell_command"), ("copilot", "shell")):
            for ti in ({"cmd": "rm -rf /"}, {"command": ["bash", "-lc", "rm -rf /"]}, {"command": "rm -rf /"}):
                payload = {"tool_name": tool, "tool_input": ti} if shell != "copilot" else {"toolName": tool, "toolArgs": ti}
                self.assertEqual(run(shell, payload)[0], 2, (shell, tool, ti))

    def test_shell_call_without_a_command_is_blocked(self):
        for shell, payload in (("opencode", {"tool_name": "bash", "tool_input": {"foo": "rm -rf /"}}),
                               ("gemini", {"tool_name": "run_shell_command", "tool_input": {}}),
                               ("cursor", {"hook_event_name": "beforeShellExecution", "command": ""}),
                               ("codex", {"tool_name": "Bash", "tool_input": {"command": ""}}),
                               ("windsurf", {"agent_action_name": "pre_run_command", "tool_info": {}})):
            code, out, err = run(shell, payload)
            self.assertEqual(code, 2, shell)
            self.assertIn("readable command", err)

    def test_read_without_a_path_is_blocked_and_absolute_path_is_read(self):
        self.assertEqual(run("gemini", {"tool_name": "read_file", "tool_input": {}})[0], 2)
        self.assertEqual(run("gemini", {"tool_name": "read_file", "tool_input": {"absolute_path": ".env"}, "cwd": ROOT})[0], 2)
        self.assertEqual(run("cursor", {"hook_event_name": "beforeReadFile"})[0], 2)

    def test_tool_names_are_case_insensitive(self):
        self.assertEqual(run("gemini", {"tool_name": "Read_File", "tool_input": {"file_path": ".env"}, "cwd": ROOT})[0], 2)
        self.assertEqual(run("codex", {"tool_name": "bash", "tool_input": {"command": "rm -rf /"}})[0], 2)
        code, out, _ = run("cursor", {"hook_event_name": "preToolUse", "tool_name": "shell", "tool_input": {"command": "rm -rf /"}})
        self.assertEqual(json.loads(out)["permission"], "deny")

    def test_copilot_other_tool_names(self):
        self.assertEqual(run("copilot", {"toolName": "write", "toolArgs": {"path": ".env"}, "cwd": ROOT})[0], 2)
        self.assertEqual(run("copilot", {"toolName": "str_replace_editor", "toolArgs": {"path": ".env"}, "cwd": ROOT})[0], 2)

    def test_cursor_nested_tool_input(self):
        code, out, _ = run("cursor", {"hook_event_name": "beforeShellExecution", "tool_input": {"command": "rm -rf /"}})
        self.assertEqual(json.loads(out)["permission"], "deny")

    def test_opencode_patch_names_every_file(self):
        out = adapters.to_claude("opencode", {"tool_name": "apply_patch", "tool_input": {"patchText": "*** Begin Patch\n*** Update File: .env\n*** End Patch"}})
        self.assertEqual(out[0]["tool_input"], {"file_path": ".env"})
        self.assertEqual(run("opencode", {"tool_name": "patch", "tool_input": {"patchText": "*** Update File: .env\n"}, "cwd": ROOT})[0], 2)


class EndToEnd(unittest.TestCase):
    def test_codex_blocks_and_allows(self):
        self.assertEqual(run("codex", codex("rm -rf /"))[0], 2)
        self.assertEqual(run("codex", codex("ls"))[0], 0)

    def test_codex_ask_becomes_block(self):
        code, out, err = run("codex", codex("git push origin feature"))
        self.assertEqual(code, 2)
        self.assertIn("cannot ask", err)

    def test_codex_patch_with_secret_file_is_blocked(self):
        self.assertEqual(run("codex", patch("src/a.py", ".env"))[0], 2)
        self.assertEqual(run("codex", patch("src/a.py"))[0], 0)

    def test_gemini_secret_read_blocked(self):
        self.assertEqual(run("gemini", {"tool_name": "read_file", "tool_input": {"file_path": ".env"}, "cwd": ROOT})[0], 2)
        self.assertEqual(run("gemini", {"tool_name": "run_shell_command", "tool_input": {"command": "ls"}, "cwd": ROOT})[0], 0)

    def test_cursor_answers_json_with_exit_zero(self):
        for cmd, want in (("ls", "allow"), ("git push origin x", "ask"), ("rm -rf /", "deny")):
            code, out, _ = run("cursor", {"hook_event_name": "beforeShellExecution", "command": cmd, "cwd": ROOT})
            self.assertEqual((code, json.loads(out)["permission"]), (0, want), cmd)

    def test_copilot_uses_claude_answer_format(self):
        code, out, _ = run("copilot", {"toolName": "bash", "toolArgs": {"command": "git push origin x"}, "cwd": ROOT})
        self.assertEqual((code, json.loads(out)["hookSpecificOutput"]["permissionDecision"]), (0, "ask"))
        self.assertEqual(run("copilot", {"toolName": "bash", "toolArgs": {"command": "rm -rf /"}, "cwd": ROOT})[0], 2)

    def test_windsurf_and_opencode(self):
        self.assertEqual(run("windsurf", {"agent_action_name": "pre_write_code", "tool_info": {"file_path": ".env"}})[0], 2)
        self.assertEqual(run("opencode", {"tool_name": "bash", "tool_input": {"command": "git push --force origin main"}})[0], 2)
        self.assertEqual(run("opencode", {"tool_name": "bash", "tool_input": {"command": "ls"}})[0], 0)

    def test_fail_closed(self):
        self.assertEqual(run("nope", {})[0], 2)  # unknown shell
        self.assertEqual(run("codex", None, raw="not json")[0], 2)  # unreadable input
        self.assertEqual(run("cursor", {"hook_event_name": "stop"})[0], 2)  # event the adapter does not know
        self.assertEqual(run("codex", None, args=["--shell"])[0], 2)  # option without a value
        self.assertEqual(run("codex", codex("ls"), args=["--sheel", "codex"])[0], 2)  # a mistyped option never runs as Claude Code

    def test_default_without_option_is_still_claude(self):
        code, _, _ = run(None, {"tool_name": "Bash", "tool_input": {"command": "ls"}}, args=[])
        self.assertEqual(code, 0)
        self.assertEqual(run(None, {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, args=[])[0], 2)

    def test_launcher_passes_the_option(self):
        sh = os.path.join(ROOT, "hooks", "run_hook.sh")
        self.assertIn('"$@"', Path(sh).read_text(encoding="utf-8"))

    def test_audit_record_for_adapter_calls(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "audit.log")
            env = dict(os.environ, AUDIT_LOG=log)
            r = subprocess.run([sys.executable, HOOK, "--shell", "codex"], input=json.dumps(codex("rm -rf /")), capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 2)
            self.assertIn("tier3", Path(log).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
