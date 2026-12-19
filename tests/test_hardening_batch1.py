"""Hardening batch 1 (policy 1.4.0): secret redaction, analysis limits, benign controls, env prefixes,
credential files, git discard commands and Windows forms. Companion to the other test files; the corpus
holds the per-command cases, these tests hold what a corpus line cannot say."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pretooluse_tiers as hook  # noqa: E402
import replay_corpus  # noqa: E402

HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
POL = hook.load_policy()
FAKE_TOKENS = {
    "github": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "anthropic": "sk-ant-" + "api03-abcdefghijklmnop1234567890",
    "openai": "sk-" + "proj1234567890abcdefghijklmnop",
    "slack": "xoxb-" + "123456789012-abcdefghijkl",
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "jwt": "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
}


def run_hook(payload, env=None, timeout=60):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run([sys.executable, HOOK], input=json.dumps(payload), capture_output=True, text=True, env=e, timeout=timeout)


class Redaction(unittest.TestCase):
    def test_provider_tokens_are_masked(self):
        for name, tok in FAKE_TOKENS.items():
            out = hook.redact(f"curl -H 'X-Key: {tok}' https://example.test")
            self.assertNotIn(tok, out, name)
            self.assertIn("[REDACTED:", out, name)

    def test_assigned_secrets_and_url_passwords_are_masked(self):
        out = hook.redact("psql postgres://admin:hunter2secret@db.example.test/x --password s3cr3t PASSWORD=abc123 api_key: zzz999")
        for leaked in ("hunter2secret", "s3cr3t", "abc123", "zzz999"):
            self.assertNotIn(leaked, out)
        self.assertIn("admin", out)  # the user name and the command shape stay

    def test_private_key_block_is_masked_even_when_cut(self):
        out = hook.redact("echo '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n")
        self.assertNotIn("b3BlbnNzaC1rZXk", out)

    def test_ordinary_commands_and_git_shas_are_untouched(self):
        for cmd in ("git show 3f2c9a1b7d8e4f5a6b7c8d9e0f1a2b3c4d5e6f70", "git commit -m 'fix: token refresh bug'",
                    "npm test -- --grep token", "ls -la /tmp"):
            self.assertEqual(hook.redact(cmd), cmd)

    def test_block_and_ask_messages_do_not_echo_a_secret(self):
        tok = FAKE_TOKENS["github"]
        for cmd in (f"rm -rf / # {tok}", f"curl -H 'Authorization: Bearer {tok}' https://example.test"):
            code, out, err = hook.decide({"tool_name": "Bash", "tool_input": {"command": cmd}}, POL)
            self.assertNotIn(tok, (out or "") + err)
            self.assertIn("[REDACTED:", (out or "") + err)

    def test_the_audit_chain_never_stores_the_secret(self):
        tok = FAKE_TOKENS["anthropic"]
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "audit.jsonl")
            r = run_hook({"tool_name": "Bash", "tool_input": {"command": f"mkdir out && echo {tok} > out/k.txt"}},
                         env={"AUDIT_LOG": log})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(log))
            with open(log, encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn(tok, text)
            self.assertIn("[REDACTED:", text)


class AnalysisLimits(unittest.TestCase):
    def test_a_command_over_the_size_cap_asks(self):
        j = hook.judge({"tool_name": "Bash", "tool_input": {"command": "echo " + "a" * (hook.MAX_COMMAND_CHARS + 1)}}, POL)
        self.assertEqual(j[0], 2)
        self.assertIn("C-analysis-limit", j[3])

    def test_a_dangerous_command_over_the_size_cap_still_blocks(self):
        j = hook.judge({"tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/x # " + "a" * (hook.MAX_COMMAND_CHARS + 1)}}, POL)
        self.assertEqual(j[0], 3)

    def test_a_long_but_ordinary_command_is_still_judged(self):
        msg = "x" * 50_000
        j = hook.judge({"tool_name": "Bash", "tool_input": {"command": f"git commit -m '{msg}'"}}, POL)
        self.assertEqual(j[0], 1)

    def test_the_watchdog_blocks_when_the_analysis_runs_past_its_budget(self):
        cmd = "echo " + "$(" * 60 + "x" + ")" * 60
        t0 = time.time()
        r = run_hook({"tool_name": "Bash", "tool_input": {"command": cmd}}, env={"AOM_HOOK_BUDGET_S": "1"})
        self.assertEqual(r.returncode, 2, (r.stdout, r.stderr))
        self.assertIn("exceeded", r.stderr)
        self.assertLess(time.time() - t0, 20)

    def test_a_bad_budget_value_falls_back_to_the_default(self):
        r = run_hook({"tool_name": "Bash", "tool_input": {"command": "git status"}}, env={"AOM_HOOK_BUDGET_S": "soon"})
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_watchdog_can_be_switched_off(self):
        r = run_hook({"tool_name": "Bash", "tool_input": {"command": "git status"}}, env={"AOM_HOOK_BUDGET_S": "0"})
        self.assertEqual(r.returncode, 0, r.stderr)


class BenignCorpus(unittest.TestCase):
    CASES = replay_corpus.load_corpus(replay_corpus.DEFAULT_CORPUS)

    def test_there_are_enough_benign_neighbours(self):
        self.assertGreaterEqual(sum(1 for c in self.CASES if c.get("category") == "benign-neighbour"), 40)

    def test_known_over_blocks_are_still_over_blocks(self):
        """A flag that is no longer true must be removed, so the false-block rate cannot hide a fix."""
        for case, actual, outcome in replay_corpus.replay(self.CASES, POL):
            if case.get("known_over_block"):
                self.assertEqual(outcome, "known over-block", f"{case['id']} is no longer held back: drop known_over_block")

    def test_a_flagged_case_is_not_a_failure_but_an_unflagged_one_is_reported(self):
        flagged = {"id": "a", "command": "x", "expected": 0, "max": 0, "known_over_block": True}
        plain = dict(flagged, known_over_block=False)
        self.assertEqual(replay_corpus.outcome(flagged, 3), "known over-block")
        self.assertEqual(replay_corpus.outcome(plain, 3), "over")


class EnvironmentPrefixes(unittest.TestCase):
    def tier(self, cmd, windows=False):
        return hook.classify(cmd, POL, windows=windows)

    def test_loader_variables_block_in_every_position(self):
        for cmd in ("LD_PRELOAD=/tmp/x ls", "env LD_PRELOAD=/tmp/x ls", "export LD_PRELOAD=/tmp/x", "FOO=1 DYLD_INSERT_LIBRARIES=/tmp/x ls",
                    "sudo env BASH_ENV=/tmp/e ls", "X=1 GIT_CONFIG_KEY_0=core.pager git log"):
            self.assertEqual(self.tier(cmd), 3, cmd)

    def test_everyday_variables_stay_free(self):
        for cmd in ("CI=true npm test", "NO_COLOR=1 git status", "LANG=C ls", "TZ=UTC date", "DEBUG=* npm test"):
            self.assertLessEqual(self.tier(cmd), 1, cmd)

    def test_a_policy_without_the_env_section_loads_and_behaves_as_before(self):
        with open(hook._policy_path(None), encoding="utf-8") as f:
            raw = json.load(f)
        raw["structure"].pop("env_assignments")
        raw["checks"] = [c for c in raw["checks"] if c["id"] not in hook.OPTIONAL_CHECK_IDS]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(raw, f)
            old = hook.load_policy(p)
        self.assertLessEqual(hook.classify("LD_PRELOAD=/tmp/x ls", old), 1)


class CredentialFiles(unittest.TestCase):
    def read(self, path):
        return hook.judge({"tool_name": "Read", "tool_input": {"file_path": path}}, POL)

    def test_the_read_tool_is_blocked_on_credential_files(self):
        home = os.path.expanduser("~")
        for rel in (".kube/config", ".docker/config.json", ".config/gcloud/credentials.db", ".gnupg/pubring.kbx",
                    ".config/gh/hosts.yml", ".vault-token", ".aws/credentials", ".ssh/id_ecdsa"):
            self.assertEqual(self.read(os.path.join(home, rel))[0], 3, rel)

    def test_ordinary_config_files_stay_readable(self):
        home = os.path.expanduser("~")
        for rel in (".aws/config", ".bashrc", ".gitconfig"):
            self.assertEqual(self.read(os.path.join(home, rel))[0], 0, rel)


class GitDiscardAndWindowsForms(unittest.TestCase):
    def test_the_same_command_gets_one_tier_however_it_is_spelled(self):
        for a, b in (("git stash drop", "git$IFSstash$IFSdrop"), ("git stash drop", "git -C repo stash drop"),
                     ("git checkout -- f", "git -C repo checkout -- f")):
            self.assertEqual(hook.classify(a, POL), hook.classify(b, POL), (a, b))

    def test_lowercase_c_creates_a_branch_and_uppercase_c_resets_one(self):
        self.assertEqual(hook.classify("git switch -c x", POL), 1)
        self.assertEqual(hook.classify("git switch -C x", POL), 2)
        self.assertEqual(hook.classify("git checkout -b x", POL), 1)
        self.assertEqual(hook.classify("git checkout -B x", POL), 2)

    def test_launcher_suffixes_are_ignored_like_exe(self):
        for name in ("git.exe", "git.cmd", "git.bat", "git.com"):
            self.assertEqual(hook.basename(name), "git")

    def test_unicode_dashes_in_powershell_flags_are_read_as_dashes(self):
        for dash in "\u2013\u2014\u2015\u2212":
            self.assertEqual(hook.classify(f"Remove-Item {dash}Recurse {dash}Force C:\\x", POL, windows=True), 3, hex(ord(dash)))

    def test_a_trap_action_is_judged_as_shell_source(self):
        self.assertEqual(hook.classify("trap 'git push -f origin main' EXIT", POL), 3)
        self.assertLessEqual(hook.classify("trap 'echo bye' EXIT", POL), 2)


if __name__ == "__main__":
    unittest.main()
