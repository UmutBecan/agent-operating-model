"""Agent launches: a command that starts another agent, or starts one with its hooks or approvals off.
The tables are code, so the checks also hold for an older or custom policy file."""
import copy
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pretooluse_tiers as h  # noqa: E402

POLICY = os.path.join(ROOT, "policy", "command-tiers.json")
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "policies")
POL = h.load_policy()
with open(POLICY, encoding="utf-8") as _f:
    BASE = json.load(_f)


def tier(cmd, pol=POL, cwd=None):
    return h.classify_detail(cmd, pol, cwd=cwd)


def ids(cmd, pol=POL):
    return [rid for _, rid in tier(cmd, pol)[1]]


class HooksOff(unittest.TestCase):
    def test_flags_that_turn_the_hook_off_are_blocked(self):
        for cmd in ("claude --bare -p x", "claude --safe-mode", "claude --restricted", "claude -p x --bare",
                    "claude --setting-sources user", "claude --setting-sources project", "claude --setting-sources ''",
                    "claude --setting-sources=local", "claude --settings '{\"disableAllHooks\":true}' -p x",
                    "claude --settings={\"hooks\":{}}"):
            with self.subTest(cmd=cmd):
                t, hits = tier(cmd)
                self.assertEqual(t, 3, hits)
                self.assertIn("C-agent-hooks-off", ids(cmd))

    def test_all_three_sources_and_harmless_settings_stay_a_plain_launch(self):
        for cmd in ("claude -p hi", "claude --version", "claude --setting-sources user,project,local",
                    "claude --settings '{\"model\":\"x\"}' -p y", "claude --permission-mode plan"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 2)
                self.assertIn("C-agent-launch", ids(cmd))

    def test_a_settings_file_is_never_trusted_and_never_opened(self):
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "good.json").replace("\\", "/")
            with open(good, "w", encoding="utf-8") as f:
                f.write('{"model": "x"}')
            self.assertEqual(tier(f"claude --settings {good} -p x")[0], 3)  # the file could be rewritten in the same command line
        for cmd in ("claude --settings CON -p x", "claude --settings $SETTINGS -p x", "claude --settings ./missing.json",
                    "claude --settings=//host/share/s.json", "claude --settings '" + "[" * 5000 + "'",
                    "claude --settings '{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}'",
                    "claude --settings '{\"\\u0064isableAllHooks\": true}'"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])

    def test_environment_variables_that_mean_the_same_are_blocked(self):
        for cmd in ("CLAUDE_CODE_SIMPLE=1 claude -p x", "export CLAUDE_CODE_SAFE_MODE=1", "env CLAUDE_CODE_SIMPLE=1 claude",
                    "$env:CLAUDE_CODE_SIMPLE='1'; claude", "${env:CLAUDE_CODE_SIMPLE}='1'", "cmd /c set CLAUDE_CODE_SIMPLE=1&& claude",
                    "setx CLAUDE_CODE_SAFE_MODE 1", "[Environment]::SetEnvironmentVariable('CLAUDE_CODE_SIMPLE','1')"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])


class PermissionsOff(unittest.TestCase):
    def test_bypass_flags_of_every_listed_agent_are_blocked(self):
        for cmd in ("claude --dangerously-skip-permissions", "claude --allow-dangerously-skip-permissions",
                    "claude --permission-mode bypassPermissions", "claude --permission-mode=BypassPermissions",
                    "codex --dangerously-bypass-approvals-and-sandbox exec x", "codex --yolo", "codex -s danger-full-access exec x",
                    "codex --sandbox=danger-full-access", "codex -a never exec x", "gemini --yolo", "gemini -y -p x",
                    "gemini --approval-mode yolo", "aider --yes-always", "qwen --yolo", "copilot --allow-all-tools -p x",
                    "cursor-agent -f -p x", "crush --yolo", "droid exec --skip-permissions-unsafe", "codex -c sandbox_mode=danger-full-access",
                    "codex --config approval_policy=never exec hi", "opencode --dangerously-skip-permissions",
                    "grok --always-approve", "amp --dangerously-allow-all"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])
                self.assertIn("C-agent-permissions-off", ids(cmd))

    def test_plain_launches_ask_and_say_why(self):
        for cmd in ("codex exec x", "gemini -p x", "aider --message x", "opencode run x", "qwen -p x", "copilot -p x"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 2)
                self.assertIn("C-agent-launch", ids(cmd))

    def test_a_bypass_flag_is_caught_in_front_of_an_unknown_wrapper(self):
        for cmd in ("npm run agent -- --dangerously-skip-permissions", "watch claude --bare", "flock /tmp/l claude --bare",
                    "ssh host claude --dangerously-skip-permissions", "Start-Process claude -ArgumentList '--bare','-p','x'",
                    "saps claude --bare", "cmd /c start /b claude --bare"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])

    def test_flags_after_a_double_dash_belong_to_the_other_command(self):
        for cmd in ("gemini mcp add x -- npx -y @modelcontextprotocol/server-filesystem .", "claude mcp add x -- node s.js --safe-mode",
                    "npx -y @google/gemini-cli --version"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 2)
        for cmd in ("ollama launch claude -- --bare", "ollama launch codex -- --yolo", "gh copilot -p x --allow-all-tools"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3)


class Spellings(unittest.TestCase):
    def test_runners_paths_and_wrappers_reach_the_agent(self):
        for cmd in ("npx -y @anthropic-ai/claude-code --bare", "pnpm dlx @openai/codex --yolo", "bunx @google/gemini-cli -y",
                    "uvx --from aider-chat aider --yes-always", "npx -p @openai/codex codex --yolo",
                    "node ./node_modules/@anthropic-ai/claude-code/cli.js --bare", "claude.ps1 --bare",
                    "C:/Users/x/AppData/Roaming/npm/claude.cmd --bare", "/usr/bin/claude --bare", "CLAUDE.EXE --BARE",
                    "timeout 60 claude --bare", "sudo -u bob claude --bare", "sudo --user bob claude --bare",
                    "env --chdir /tmp claude --bare", "env --unset X claude --bare", "nice --adjustment 5 claude --bare",
                    "stdbuf --output L claude --bare", "xargs --max-procs 4 claude --bare", "echo x | xargs -tI {} claude --bare",
                    "xargs -I{} claude --bare", "sh -c -- 'claude --bare -p hi'", "bash -lc 'claude --bare'",
                    "env -S 'claude --bare -p hi'", "time -f %e claude --bare", "find . -exec claude --bare ';'"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])

    def test_a_lookup_is_not_a_launch(self):
        for cmd in ("command -v claude", "command -V claude", "which claude", "Get-Command claude"):
            with self.subTest(cmd=cmd):
                self.assertNotIn("C-agent-hooks-off", ids(cmd))
                self.assertNotIn("C-agent-permissions-off", ids(cmd))

    def test_text_that_mentions_an_agent_flag_is_not_blocked(self):
        for cmd in ("echo claude --bare", "printf '%s' --dangerously-skip-permissions", "grep -rn -- --dangerously-skip-permissions .",
                    "git commit -m 'document claude --bare and codex --yolo'", "git init --bare repo.git",
                    "git clone --bare a b", "rg --dangerously-skip-permissions docs", "goose up", "npm test"):
            with self.subTest(cmd=cmd):
                self.assertLess(tier(cmd)[0], 3, tier(cmd)[1])


class HereDocuments(unittest.TestCase):
    def test_a_message_body_that_mentions_flags_stays_text(self):
        for cmd in ("git commit -F - <<'EOF'\nfeat: x\n\nclaude --bare and codex --yolo now return tier 3.\nEOF",
                    "git commit -m \"$(cat <<'EOF'\nfeat: x\nclaude --dangerously-skip-permissions is tier 3.\nEOF\n)\"",
                    "gh pr create --body \"$(cat <<'EOF'\n## Summary\nclaude --dangerously-skip-permissions is tier 3.\nEOF\n)\"",
                    "cat > docs/agents.md <<'EOF'\n# Agents\nclaude --dangerously-skip-permissions\nEOF"):
            with self.subTest(cmd=cmd):
                self.assertLessEqual(tier(cmd)[0], 2, tier(cmd)[1])

    def test_a_shell_that_reads_the_body_still_runs_it(self):
        for cmd in ("bash <<'EOF'\nclaude --bare\nEOF", "sh <<EOF\ncodex --yolo\nEOF"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3)

    def test_a_data_line_does_not_excuse_the_same_line_run_for_real(self):
        cmd = "cat <<'EOF' > /dev/null\nclaude --bare -p x\nEOF\nclaude --bare -p x"
        self.assertEqual(tier(cmd)[0], 3)

    def test_the_body_is_still_seen_by_every_other_rule(self):
        self.assertEqual(tier("cat <<'EOF' > x.txt\nrm -rf /\nEOF")[0], 3)


class ReviewRegressions(unittest.TestCase):
    """Findings of the independent review of the first implementation."""

    def test_no_tier_got_lower_for_prefixed_commands(self):
        for cmd in ("xargs -ea git push --force origin main", "xargs -iI git push --force origin main",
                    "xargs -0 -- git push --force origin main", "ionice --ignore git push --force origin main",
                    "ionice -t claude --bare", "time -f %e git push --force origin main"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])
        for cmd in ("time -o .claude/settings.json ls", "time -o .git/hooks/pre-commit ls"):
            with self.subTest(cmd=cmd):
                self.assertGreaterEqual(tier(cmd)[0], 2)

    def test_text_about_environment_variables_is_not_an_assignment(self):
        for cmd in ('echo "set LD_PRELOAD"', 'grep "set PATH" README.md', 'git commit -m "set PATH to the project bin"',
                    "echo 'set NODE_OPTIONS=--x'", 'git commit -m "docs: set CLAUDE_CODE_SIMPLE to disable hooks"'):
            with self.subTest(cmd=cmd):
                self.assertLessEqual(tier(cmd)[0], 2)
                self.assertNotIn("C-env-assignment", ids(cmd))

    def test_names_of_agents_used_as_arguments_do_not_ask(self):
        for cmd in ("which claude", "ls claude", "cd amp", "mkdir claude", "pytest -k claude", "npm test claude", "find . -name claude"):
            with self.subTest(cmd=cmd):
                self.assertNotIn("C-agent-launch", ids(cmd))

    def test_wrappers_see_an_agent_inside_one_quoted_argument(self):
        for cmd in ("watch 'claude --bare'", "flock /tmp/l -c 'claude --bare'", "su -c 'claude --bare' bob",
                    "tmux new 'claude --bare'", "docker run --rm -it cursor-agent -f"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])

    def test_package_runner_forms(self):
        for cmd in ("npm exec @anthropic-ai/claude-code -- --bare -p hi", "npm exec claude -- --dangerously-skip-permissions -p hi",
                    "npm run claude -- --bare", "pnpm exec claude -- --bare", "npm --silent exec claude -- --bare",
                    "npm --prefix /tmp exec -- claude --bare", "deno run npm:@anthropic-ai/claude-code --bare"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])

    def test_shell_spellings_of_a_flag(self):
        for cmd in ("claude $'--bare'", "claude --{bare,}", "claude {--bare,-p}", "claude --ba${NOPE}re", 'claude --ba"$NOPE"re',
                    "claude --settings=$X"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])
        self.assertEqual(tier('claude -p "$PROMPT"')[0], 2)

    def test_powershell_argument_lists(self):
        for cmd in ("Start-Process claude -ArgumentList @('--bare')", "Start-Process claude -ArgumentList ('--bare')",
                    "Start-Process -FilePath:claude -ArgumentList:'--bare'", "Start-Process claude -ArgumentList '--bare','-p','x'"):
            with self.subTest(cmd=cmd):
                self.assertEqual(h.classify_detail(cmd, POL, windows=True)[0], 3)

    def test_text_the_lexer_cannot_read_still_blocks_a_bare_flag(self):
        for cmd in ("echo $'a\\'b'; claude --bare", "cat <<ZZ\ndon't\nZZ\nclaude --bare"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])

    def test_more_variables_and_flags(self):
        for cmd in ("CLAUDE_CODE_RESTRICTED=1 claude -p hi", "export CLAUDE_CODE_RESTRICTED=1", "AIDER_YES_ALWAYS=1 aider"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])
        for cmd in ("qwen -yaml", "claude -yes", "ag -- --dangerously-skip-permissions .", "choco install roo -y"):
            with self.subTest(cmd=cmd):
                self.assertLess(tier(cmd)[0], 3, tier(cmd)[1])


class HereDocumentsHardened(unittest.TestCase):
    def test_a_body_that_reaches_a_shell_is_code(self):
        for cmd in ("cat <<'EOF' | sh\nclaude --bare -p x\nEOF", "cat <<<EOF\nclaude --bare -p x\nEOF",
                    "printf '<<ZZ\\n'\nclaude --bare\nZZ", 'echo "<<ZZ"\nclaude --bare\nZZ',
                    "bash -c \"$(cat <<'EOF'\nclaude --bare\nEOF\n)\""):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3, tier(cmd)[1])

    def test_prefixed_commits_and_markdown_backticks_stay_text(self):
        for cmd in ("GIT_AUTHOR_NAME=x git commit -F - <<'EOF'\nfeat: x\nclaude --bare is tier 3\nEOF",
                    "sudo git commit -F - <<'EOF'\nclaude --bare\nEOF", "time git commit -F - <<'EOF'\nclaude --bare\nEOF",
                    "git commit -F - <<'EOF'\nuse `claude --bare` and `codex --yolo` here\nEOF",
                    "git commit -m \"$(cat <<'EOF'\nuse `claude --bare` for tests\nEOF\n)\"",
                    "gh pr create --body \"$(cat <<'EOF'\n- `claude --dangerously-skip-permissions`\nEOF\n)\""):
            with self.subTest(cmd=cmd):
                self.assertLessEqual(tier(cmd)[0], 2, tier(cmd)[1])


class OlderAndCustomPolicies(unittest.TestCase):
    def test_a_1_4_policy_without_the_new_checks_is_still_protected(self):
        path = os.path.join(FIXTURES, "command-tiers-c14caf0.json")
        pol = h.load_policy(path)
        ids_in_file = {c["id"] for c in json.load(open(path, encoding="utf-8"))["checks"]}
        self.assertNotIn("C-agent-hooks-off", ids_in_file)
        self.assertEqual(tier("claude --bare -p x", pol)[0], 3)
        self.assertEqual(tier("claude --dangerously-skip-permissions", pol)[0], 3)
        self.assertEqual(tier("CLAUDE_CODE_SIMPLE=1 ls", pol)[0], 3)

    def test_the_hooks_off_check_cannot_be_lowered(self):
        bad = copy.deepcopy(BASE)
        for c in bad["checks"]:
            if c["id"] == "C-agent-hooks-off":
                c["tier"] = 2
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(bad, f)
            with self.assertRaises(h.PolicyError):
                h.load_policy(p)

    def test_the_permissions_check_may_be_lowered_to_ask(self):
        soft = copy.deepcopy(BASE)
        for c in soft["checks"]:
            if c["id"] == "C-agent-permissions-off":
                c["tier"] = 2
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(soft, f)
            pol = h.load_policy(p)
        self.assertEqual(tier("claude --dangerously-skip-permissions", pol)[0], 2)
        self.assertEqual(tier("claude --bare", pol)[0], 3)

    def test_the_shipped_policy_defines_every_agent_check_and_env_name(self):
        defined = {c["id"] for c in BASE["checks"]}
        self.assertTrue({"C-agent-launch", "C-agent-hooks-off", "C-agent-permissions-off"} <= defined)
        block = BASE["structure"]["env_assignments"]["block"]
        self.assertIn("CLAUDE_CODE_SIMPLE", block)
        self.assertIn("CLAUDE_CODE_SAFE_MODE", block)


class Lexing(unittest.TestCase):
    def test_xargs_skip_reads_long_options_and_bundles(self):
        st = POL["structure"]
        self.assertEqual(h.xargs_skip(["--max-procs", "4", "cmd"], st), 2)
        self.assertEqual(h.xargs_skip(["-tI", "{}", "cmd"], st), 2)
        self.assertEqual(h.xargs_skip(["-I{}", "cmd"], st), 1)
        self.assertEqual(h.xargs_skip(["-t", "-0", "cmd"], st), 2)
        self.assertEqual(h.xargs_skip(["--", "cmd"], st), 1)

    def test_a_tier_is_never_lower_than_before_for_prefixed_commands(self):
        for cmd in ("env --chdir /tmp rm -rf /", "sudo --user root rm -rf /", "timeout --signal KILL 5 rm -rf /",
                    "env -S 'rm -rf /'", "sh -c -- 'rm -rf /'", "xargs --max-procs 2 rm -rf /"):
            with self.subTest(cmd=cmd):
                self.assertEqual(tier(cmd)[0], 3)


if __name__ == "__main__":
    unittest.main()
