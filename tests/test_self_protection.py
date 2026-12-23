"""Redirect parsing, self-protection paths and rule ids in hook output (policy 1.1.0)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import audit_chain  # noqa: E402
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy(os.path.join(ROOT, "policy", "command-tiers.json"))
LEGACY = h.load_policy(os.path.join(ROOT, "hooks", "policy.json"))


def run(payload, extra_env=None):
    env = dict(os.environ, **(extra_env or {}))
    env.pop("POLICY_FILE", None)
    p = subprocess.run([sys.executable, HOOK], input=json.dumps(payload), capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr


def bash(cmd):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}}


class LoneRedirect(unittest.TestCase):
    def test_lexer_keeps_a_lone_greater_than(self):
        self.assertIn((">", True), h.lex("echo x > out"))
        self.assertIn((">", True), h.lex("echo x >out"))

    def test_every_operator_character_run_is_consumed(self):
        for text in (">", ">>", ">|", "&>", "&>>", ">&", "<", "<<", "<<<", "<&", "|", "||", "|&", "&&", ";", ";;", "&", "()"):
            toks = h.lex(f"a {text} b")
            self.assertEqual("".join(t for t, op in toks if op), text, text)

    def test_an_operator_run_the_lexer_cannot_match_fails_closed(self):
        import re
        saved = h.OPS
        h.OPS = re.compile(r">>|\|")  # a deliberately incomplete operator table
        try:
            with self.assertRaises(h.Unparseable):
                h.lex("echo x > out")
        finally:
            h.OPS = saved

    def test_greater_ampersand_word_writes_a_file(self):
        self.assertEqual(h.classify("echo x >&.git/hooks/pre-commit", POL), 3)
        self.assertEqual(h.classify("echo x 1>& .claude/settings.json", POL), 2)
        for cmd in ("ls 2>&1", "ls >&2", "ls 2>&-"):
            self.assertEqual(h.classify(cmd, POL), 0, cmd)

    def test_single_redirect_to_blocked_path_is_blocked(self):
        for cmd in ("echo x > .git/hooks/pre-commit", "echo hi 1> .git/config", "git status && echo x >.git/hooks/post-checkout"):
            self.assertEqual(h.classify(cmd, POL), 3, cmd)
            self.assertEqual(h.classify(cmd, LEGACY), 3, cmd)  # the lexer fix also protects the 0.1.0 policy

    def test_single_redirect_to_protected_path_asks(self):
        for cmd in ("cat new.md > CLAUDE.md", "echo '{}' > policy/command-tiers.json", "echo x > .github/workflows/ci.yml"):
            self.assertEqual(h.classify(cmd, POL), 2, cmd)

    def test_ordinary_redirects_stay_free(self):
        for cmd in ("echo build > build.log", "ls -la > /dev/null 2>&1", "git log --oneline > log.txt"):
            self.assertEqual(h.classify(cmd, POL), 0, cmd)


class SelfProtection(unittest.TestCase):
    def test_policy_version_and_rules(self):
        self.assertIn(POL["version"], ("1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0"))  # 1.1.0 added these rules; later versions keep them
        ids = {rid for rid, _ in POL["protected_paths"]}
        self.assertTrue({"P-claude-settings", "P-hook-files", "P-mcp-config"} <= ids)

    def test_write_tool_on_hook_controls_asks(self):
        for path in (".claude/settings.json", ".claude/settings.local.json", "proj/.Claude/Settings.json",
                     ".claude/hooks/pretooluse_tiers.py", ".claude/hooks/command-tiers.json",
                     "hooks/pretooluse_tiers.py", "C:\\repo\\.mcp.json"):
            self.assertEqual(h.path_tier(path, POL), 2, path)

    def test_file_changing_commands_are_checked_against_path_rules(self):
        self.assertEqual(h.classify("cp evil.sh .git/hooks/pre-commit", POL), 3)
        for cmd in ("cp new.json .claude/settings.json", "mv draft.json policy/command-tiers.json", "touch .mcp.json",
                    "mkdir .claude/hooks", "cp --target-directory=.claude/hooks a", "sed -i s/a/b/ CLAUDE.md",
                    "mkdir -p .claude/skills/x"):
            self.assertEqual(h.classify(cmd, POL), 2, cmd)
        self.assertEqual(h.classify("Copy-Item new.json .claude\\settings.json", POL, windows=True), 2)
        self.assertEqual(h.classify("cp -r src build", POL), 1)

    def test_paths_are_normalised_before_matching(self):
        for path in (".claude//settings.json", ".claude/./settings.json", "x/../.claude/settings.json",
                     ".claude/settings.json.", ".claude/settings.json ", ".claude/settings.json::$DATA",
                     "hooks//pretooluse_tiers.py"):
            self.assertEqual(h.path_tier(path, POL), 2, path)
        self.assertEqual(h.normalize_path("C:\\repo\\.claude\\settings.json"), "C:/repo/.claude/settings.json")

    def test_a_symlink_is_judged_by_its_target(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".claude"))
            open(os.path.join(d, ".claude", "settings.json"), "w").close()
            cwd = os.getcwd()
            os.chdir(d)
            try:
                try:
                    os.symlink(os.path.join(".claude", "settings.json"), "innocent.json")
                except (OSError, NotImplementedError):
                    self.skipTest("this account cannot create symlinks")
                self.assertEqual(h.path_tier("innocent.json", POL), 2)
            finally:
                os.chdir(cwd)

    def test_a_write_without_a_target_asks(self):
        for ti in ({}, None, {"file_path": ""}):
            self.assertEqual(h.judge({"tool_name": "Write", "tool_input": ti}, POL)[0], 2, ti)
        self.assertEqual(h.judge({"tool_name": "NotebookEdit", "tool_input": {"file_path": "", "notebook_path": ".git/x"}}, POL)[0], 3)

    def test_malformed_tool_input_fails_closed_with_a_reason(self):
        code, _, err = run({"tool_name": "Bash", "tool_input": "rm -rf /"})
        self.assertEqual(code, 2)
        self.assertIn("tool_input is not a JSON object", err)

    def test_rule_ids_must_be_plain(self):
        import copy
        with open(os.path.join(ROOT, "policy", "command-tiers.json"), encoding="utf-8") as f:
            pol = json.load(f)
        bad = copy.deepcopy(pol)
        bad["rules"][0]["id"] = "T0-x\nforged line"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(bad, f)
            with self.assertRaises(ValueError):
                h.load_policy(path)

    def test_reading_settings_is_free(self):
        self.assertEqual(h.classify("cat .claude/settings.json", POL), 0)

    def test_unrelated_settings_files_are_not_caught(self):
        for path in ("src/settings.json", "claude/settings.json", "docs/hooks/readme.md"):
            self.assertEqual(h.path_tier(path, POL), 0, path)


class RuleIdsInOutput(unittest.TestCase):
    def test_block_reason_names_the_rule(self):
        code, out, err = run(bash("rm -rf /"))
        self.assertEqual(code, 2)
        self.assertIn("Blocked (tier 3) by policy", err)
        self.assertIn("T3-rm-recursive-force", err)

    def test_ask_reason_names_the_rule(self):
        code, out, err = run({"tool_name": "Write", "tool_input": {"file_path": ".claude/settings.json"}})
        self.assertEqual(code, 0)
        reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("P-claude-settings", reason)

    def test_audit_entry_records_rule_ids_and_policy_hash(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "audit.jsonl")
            code, _, _ = run(bash("git push origin main"), {"AUDIT_LOG": log})
            self.assertEqual(code, 0)
            self.assertEqual(audit_chain.verify(log), 0)
            with open(log, encoding="utf-8") as f:
                entry = json.loads(f.readline())
            self.assertIn(f"policy {POL['version']} sha256:" + POL["sha256"][:12], entry["action"])
            self.assertIn("[", entry["action"])

    def test_untracked_tools_are_not_judged(self):
        # Read is judged since policy 1.2.0 (secret-read rules); WebFetch is still not judged
        self.assertIsNone(h.judge({"tool_name": "WebFetch", "tool_input": {"url": "https://example.com"}}, POL))
        self.assertEqual(h.decide({"tool_name": "WebFetch", "tool_input": {}}, POL), (0, None, ""))


if __name__ == "__main__":
    unittest.main()
