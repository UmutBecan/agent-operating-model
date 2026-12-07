"""Bypasses found by the 0.2.0 pre-release review, and the audit-chain pending buffer fixes."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
SCRIPT = os.path.join(ROOT, "scripts", "audit_chain.py")
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import audit_chain  # noqa: E402
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy(os.path.join(ROOT, "policy", "command-tiers.json"))


def tier(cmd, windows=False, cwd=None):
    return h.classify_detail(cmd, POL, windows=windows, cwd=cwd)[0]


class InChdir:
    def __init__(self, path):
        self.path, self.old = path, None

    def __enter__(self):
        self.old = os.getcwd()
        os.chdir(self.path)

    def __exit__(self, *exc):
        os.chdir(self.old)


class DestinationDirectory(unittest.TestCase):
    def test_copy_into_a_protected_directory_names_the_real_file(self):
        self.assertEqual(tier("cp /tmp/settings.json .claude/"), 2)
        self.assertEqual(tier("mv x/settings.local.json .claude"), 2)
        self.assertEqual(tier("cp -t .claude a/settings.json"), 2)
        self.assertEqual(tier("cp --target-directory=.claude/ settings.json"), 2)
        self.assertEqual(tier("Copy-Item C:\\tmp\\settings.json -Destination .claude\\", windows=True), 2)

    def test_bare_protected_directory_names_match(self):
        self.assertEqual(tier("cp evil.yml .github/workflows"), 2)
        self.assertEqual(tier("cp -r /tmp/p/. .git"), 3)
        self.assertEqual(tier("cp -r /tmp/x/.git ."), 3)
        self.assertEqual(tier("ln -s .git g"), 3)

    def test_ordinary_copies_stay_low(self):
        self.assertLessEqual(tier("cp a.txt b.txt"), 1)
        self.assertLessEqual(tier("cp -r src build/"), 1)
        self.assertLessEqual(tier("cp .gitignore backup/"), 1)


class WorkingDirectory(unittest.TestCase):
    def test_cd_in_the_same_command_is_followed(self):
        self.assertEqual(tier("cd .git && cp /tmp/x hooks/pre-commit"), 3)
        self.assertEqual(tier("cd .claude; echo '{}' > settings.json"), 2)
        self.assertEqual(tier("cd .github && cd workflows && touch ci.yml"), 2)
        self.assertEqual(tier("Set-Location .claude; Set-Content settings.json x", windows=True), 2)

    def test_cd_alone_hits_no_path_rule(self):
        hits = h.classify_detail("cd .git && git log", POL)[1]
        self.assertFalse([rid for _, rid in hits if rid.startswith(("B-", "P-"))], hits)

    def test_an_unknown_cd_target_asks(self):
        self.assertEqual(tier("cd $SOMEWHERE && cp x hooks/pre-commit"), 2)

    def test_the_session_directory_from_the_payload_is_used(self):
        root = os.path.abspath(ROOT)
        payload = {"tool_name": "Bash", "cwd": os.path.join(root, ".git"),
                   "tool_input": {"command": "cp /tmp/x hooks/pre-commit"}}
        with InChdir(root):
            old = os.environ.pop("CLAUDE_PROJECT_DIR", None)
            try:
                self.assertEqual(h.judge(payload, POL)[0], 3)
                payload["cwd"] = root
                self.assertLessEqual(h.judge(payload, POL)[0], 1)
            finally:
                if old is not None:
                    os.environ["CLAUDE_PROJECT_DIR"] = old

    def test_a_project_inside_a_directory_named_like_a_rule_is_not_caught(self):
        with tempfile.TemporaryDirectory() as d:
            project = os.path.join(d, "migrations", "app")
            os.makedirs(project)
            os.environ["CLAUDE_PROJECT_DIR"] = project
            try:
                payload = {"tool_name": "Bash", "cwd": project, "tool_input": {"command": "touch notes.txt"}}
                self.assertLessEqual(h.judge(payload, POL)[0], 1)
            finally:
                del os.environ["CLAUDE_PROJECT_DIR"]


class Expansion(unittest.TestCase):
    def test_braces_are_expanded(self):
        self.assertEqual(tier("cp x .{git,y}/hooks/pre-commit"), 3)
        self.assertEqual(tier("echo x > .claude/settings{,.local}.json"), 2)

    def test_globs_that_match_existing_files_are_expanded(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".git", "hooks"))
            open(os.path.join(d, ".git", "hooks", "pre-commit"), "w").close()  # bash expands only what exists
            open(os.path.join(d, "CLAUDE.md"), "w").close()
            with InChdir(d):
                self.assertEqual(tier("cp x .gi?/hooks/pre-commit"), 3)
                self.assertEqual(tier("echo x > CLAUDE.m?"), 2)

    def test_redirect_targets_are_variable_expanded(self):
        self.assertEqual(tier("F=CLAUDE.md; echo x > $F"), 2)
        self.assertEqual(tier("D=.git; echo x > $D/hooks/pre-commit"), 3)


class OptionsAndWriters(unittest.TestCase):
    def test_values_glued_to_options(self):
        self.assertEqual(tier("cp -t.git/hooks evil"), 3)
        self.assertEqual(tier("Copy-Item x -Destination:.github/workflows/a.yml", windows=True), 2)
        self.assertEqual(tier("Set-Content -Path:CLAUDE.md x", windows=True), 2)

    def test_sed_bundled_in_place_and_write_command(self):
        self.assertEqual(tier("sed -Ei 's/a/b/' CLAUDE.md"), 2)
        self.assertEqual(tier("sed -ni 's/a/b/p' CLAUDE.md"), 2)
        self.assertEqual(tier("sed 's/x/y/w CLAUDE.md' notes.txt"), 2)
        self.assertEqual(tier("sed -n '/x/w .git/hooks/pre-commit' notes.txt"), 3)
        hits = h.classify_detail("sed 's/a/b/' CLAUDE.md", POL)[1]  # printing a changed copy writes nothing
        self.assertNotIn("P-claude-md", [rid for _, rid in hits])

    def test_download_output_files(self):
        self.assertEqual(tier("curl -o .github/workflows/x.yml https://example.com/x"), 2)
        self.assertEqual(tier("curl -o.git/hooks/pre-commit https://example.com/x"), 3)
        self.assertEqual(tier("wget -O CLAUDE.md https://example.com/x"), 2)
        self.assertEqual(tier("Invoke-WebRequest https://example.com/x -OutFile .claude\\settings.json", windows=True), 2)

    def test_drive_relative_windows_paths(self):
        self.assertEqual(h.normalize_path("C:.git\\hooks\\pre-commit"), "C:/.git/hooks/pre-commit")
        self.assertEqual(h.path_tier("C:.git\\hooks\\pre-commit", POL), 3)
        self.assertEqual(h.normalize_path("C:\\repo\\x"), "C:/repo/x")


class PendingBuffer(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.dir.name, "audit.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def test_pending_entries_are_drained_in_order_and_the_chain_verifies(self):
        audit_chain.append(self.log, "agent", "tier1 a")
        audit_chain.buffer_pending(self.log, "agent", "tier1 b")
        audit_chain.buffer_pending(self.log, "agent", "tier1 c")
        audit_chain.append(self.log, "agent", "tier1 d")
        with open(self.log, encoding="utf-8") as f:
            actions = [json.loads(ln)["action"] for ln in f if ln.strip()]
        self.assertEqual(actions, ["tier1 a", "tier1 b", "tier1 c", "tier1 d"])
        self.assertEqual(audit_chain.verify(self.log), 0)
        self.assertFalse(os.path.exists(self.log + ".pending.jsonl"))

    def test_a_line_buffered_after_the_claim_is_kept(self):
        audit_chain.buffer_pending(self.log, "agent", "tier1 early")
        claimed, bodies = audit_chain._take_pending(self.log)
        audit_chain.buffer_pending(self.log, "agent", "tier1 late")  # arrives while a drain is in progress
        os.remove(claimed)
        self.assertEqual([b["action"] for b in bodies], ["tier1 early"])
        audit_chain.append(self.log, "agent", "tier1 next")
        with open(self.log, encoding="utf-8") as f:
            actions = [json.loads(ln)["action"] for ln in f if ln.strip()]
        self.assertEqual(actions, ["tier1 late", "tier1 next"])

    def test_a_damaged_pending_buffer_is_quarantined_not_fatal(self):
        audit_chain.append(self.log, "agent", "tier1 a")
        with open(self.log + ".pending.jsonl", "w", encoding="utf-8") as f:
            f.write("not json\n")
        audit_chain.append(self.log, "agent", "tier2 b")  # must not raise
        self.assertEqual(audit_chain.verify(self.log), 0)
        quarantined = os.listdir(os.path.join(self.dir.name, "quarantine"))
        self.assertEqual(len(quarantined), 1)

    def test_extra_keys_in_a_pending_body_are_dropped(self):
        with open(self.log + ".pending.jsonl", "w", encoding="utf-8") as f:
            f.write(json.dumps({"time": "t", "who": "a", "action": "x", "evidence": "", "hash": "forged"}) + "\n")
        audit_chain.append(self.log, "agent", "tier1 y")
        self.assertEqual(audit_chain.verify(self.log), 0)


class AnchorExitCodes(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True).returncode

    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "none.jsonl")
            self.assertEqual(self.run_cli("verify", log, "--anchor", "3:" + "a" * 64), 4)
            self.assertEqual(self.run_cli("verify", log, "--anchor", "0:" + "0" * 64), 0)
            self.assertEqual(self.run_cli("head", log), 0)

    def test_invalid_utf8_is_broken_not_a_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "bad.jsonl")
            with open(log, "wb") as f:
                f.write(b"\xff\xfe\n")
            self.assertEqual(self.run_cli("verify", log, "--anchor", "1:" + "a" * 64), 1)
            self.assertEqual(self.run_cli("head", log), 1)


if __name__ == "__main__":
    unittest.main()
