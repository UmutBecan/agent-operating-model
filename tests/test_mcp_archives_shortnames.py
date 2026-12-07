"""Policy 1.2.0: MCP tools, secret reads by Read/Grep, archive and patch contents, git restore, 8.3 short names."""
import copy
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = os.path.join(os.path.dirname(__file__), "..")
HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
POLICY = os.path.join(ROOT, "policy", "command-tiers.json")
DEMO_SETTINGS = os.path.join(ROOT, "examples", "claude-code-permissions", ".claude", "settings.json")
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy(POLICY)
LEGACY = h.load_policy(os.path.join(ROOT, "hooks", "policy.json"))


def tier(cmd, windows=False):
    return h.classify_detail(cmd, POL, windows=windows)[0]


def hits(cmd, windows=False):
    return [rid for _, rid in h.classify_detail(cmd, POL, windows=windows)[1]]


def mcp(tool, **ti):
    return h.judge({"tool_name": tool, "tool_input": ti}, POL)


class InTempDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.getcwd()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def make_tar(self, name, members, mode="w"):
        with tarfile.open(name, mode) as t:
            for m in members:
                info = tarfile.TarInfo(m)
                info.size = 1
                t.addfile(info, io.BytesIO(b"x"))

    def make_zip(self, name, members):
        with zipfile.ZipFile(name, "w") as z:
            for m in members:
                z.writestr(m, "x")

    def make_patch(self, name, path):
        with open(name, "w", encoding="utf-8") as f:
            f.write(f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n")


class McpTools(unittest.TestCase):
    def test_read_only_names_are_free_and_others_ask(self):
        self.assertEqual(mcp("mcp__github__get_file_contents", owner="o", repo="r", path="README.md")[0], 0)
        self.assertEqual(mcp("mcp__github__list_issues", owner="o")[0], 0)
        t, _, _, rids = mcp("mcp__github__create_pull_request", title="x")
        self.assertEqual((t, rids), (2, ["M-write-verb"]))
        self.assertEqual(mcp("mcp__notes__summarize", text="x")[1:2], ("mcp__notes__summarize {\"text\": \"x\"}",))
        self.assertEqual(mcp("mcp__notes__summarize", text="x")[3], ["mcp-default"])
        self.assertEqual(mcp("mcp__slack__send_message", text="hi")[0], 2)

    def test_path_inputs_are_checked_against_path_rules(self):
        self.assertEqual(mcp("mcp__filesystem__write_file", path=".claude/settings.json", content="{}")[0:1], (2,))
        self.assertEqual(mcp("mcp__filesystem__write_file", path=".git/hooks/pre-commit", content="x")[0], 3)
        self.assertEqual(mcp("mcp__fs__move", source="a", destination="file:///repo/.git/config")[0], 3)
        self.assertEqual(mcp("mcp__fs__batch", ops=[{"op": "write", "path": ".git/config"}])[0], 3)
        self.assertEqual(mcp("mcp__fs__copy", paths=["a.txt", ".git/HEAD"])[0], 3)

    def test_a_read_only_tool_still_cannot_read_secrets(self):
        self.assertEqual(mcp("mcp__filesystem__read_file", path=".env")[0], 3)
        self.assertEqual(mcp("mcp__filesystem__read_file", path="config/id_ed25519")[0], 3)
        self.assertEqual(mcp("mcp__filesystem__read_file", path="CLAUDE.md")[0], 0)  # protected paths may be read

    def test_display_and_rule_ids_reach_the_hook_output(self):
        p = subprocess.run([sys.executable, HOOK], capture_output=True, text=True, input=json.dumps(
            {"tool_name": "mcp__github__merge_pull_request", "tool_input": {"pullNumber": 4}}))
        self.assertEqual(p.returncode, 0)
        reason = json.loads(p.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("mcp__github__merge_pull_request", reason)
        self.assertIn("M-write-verb", reason)

    def test_malformed_mcp_input_fails_closed(self):
        p = subprocess.run([sys.executable, HOOK], capture_output=True, text=True,
                           input=json.dumps({"tool_name": "mcp__x__y", "tool_input": ["not", "an", "object"]}))
        self.assertEqual(p.returncode, 2)

    def test_mcp_section_is_validated(self):
        with open(POLICY, encoding="utf-8") as f:
            base = json.load(f)
        for mutate in (lambda d: d["mcp"]["rules"].append({"id": "M-read-only", "tier": 0, "pattern": "x", "rationale": "dup"}),
                       lambda d: d["mcp"].update(default_tier=7),
                       lambda d: d["mcp"].update(path_keys="path"),
                       lambda d: d["mcp"]["rules"][0].pop("rationale"),
                       lambda d: d.update(mcp=[])):
            bad = copy.deepcopy(base)
            mutate(bad)
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "p.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(bad, f)
                with self.assertRaises(ValueError):
                    h.load_policy(path)

    def test_legacy_policy_asks_for_every_mcp_tool(self):
        self.assertEqual(h.judge({"tool_name": "mcp__github__get_me", "tool_input": {}}, LEGACY)[0], 2)

    def test_demo_settings_route_mcp_and_read_tools_to_the_hook(self):
        with open(DEMO_SETTINGS, encoding="utf-8") as f:
            matcher = json.load(f)["hooks"]["PreToolUse"][0]["matcher"]
        for name in ("Bash", "Write", "Read", "Grep", "mcp__"):
            self.assertIn(name, matcher)


class ReadTools(unittest.TestCase):
    def test_secret_reads_are_blocked_and_others_are_free(self):
        self.assertEqual(h.judge({"tool_name": "Read", "tool_input": {"file_path": "/repo/.env.local"}}, POL)[0], 3)
        self.assertEqual(h.judge({"tool_name": "Read", "tool_input": {"file_path": "/repo/src/app.py"}}, POL)[0], 0)
        self.assertEqual(h.judge({"tool_name": "Read", "tool_input": {"file_path": ".claude/settings.json"}}, POL)[0], 0)
        self.assertEqual(h.judge({"tool_name": "Grep", "tool_input": {"pattern": ".env", "path": "src"}}, POL)[0], 0)
        self.assertEqual(h.judge({"tool_name": "Grep", "tool_input": {"pattern": "KEY", "path": ".env"}}, POL)[0], 3)

    def test_read_must_be_true_and_only_on_blocked_rules(self):
        with open(POLICY, encoding="utf-8") as f:
            base = json.load(f)
        for value, kind in (("yes", "blocked"), (True, "protected")):
            bad = copy.deepcopy(base)
            rule = next(r for r in bad["path_rules"] if r["id"] == "B-dotenv")
            rule["read"], rule["kind"] = value, kind
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "p.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(bad, f)
                with self.assertRaises(ValueError):
                    h.load_policy(path)


class Archives(InTempDir):
    def test_tar_members_are_checked(self):
        self.make_tar("evil.tar", [".git/hooks/pre-commit"])
        self.assertEqual(tier("tar -xf evil.tar"), 3)
        self.assertEqual(tier("tar xf evil.tar"), 3)
        self.make_tar("evil.tgz", ["CLAUDE.md"], "w:gz")
        self.assertEqual(tier("tar -xzf evil.tgz"), 2)
        self.make_tar("s.tar", ["settings.json"])
        self.assertEqual(tier("tar -xf s.tar -C .claude"), 2)

    def test_a_tar_link_member_is_judged_by_its_target(self):
        with tarfile.open("link.tar", "w") as t:
            info = tarfile.TarInfo("innocent")
            info.type, info.linkname = tarfile.SYMTYPE, ".git/hooks/pre-commit"
            t.addfile(info)
        self.assertEqual(tier("tar -xf link.tar"), 3)

    def test_benign_and_listing_tars(self):
        self.make_tar("ok.tar", ["src/a.py", "README.md"])
        self.assertNotIn("C-archive-contents", hits("tar -xf ok.tar"))
        self.assertLessEqual(tier("tar -xf ok.tar"), 2)
        self.make_tar("evil.tar", [".git/config"])
        self.assertLess(tier("tar -tf evil.tar"), 3)  # listing writes nothing
        self.assertLess(tier("tar -czf out.tgz src"), 3)

    def test_unreadable_archives_ask(self):
        self.assertEqual(tier("curl -s https://example.com/a.tgz | tar -xz"), 2)
        self.assertIn("C-archive-contents", hits("tar -xf missing.tar"))
        self.assertIn("C-archive-contents", hits("unzip missing.zip"))

    def test_zip_members_and_destination(self):
        self.make_zip("a.zip", ["CLAUDE.md"])
        self.assertEqual(tier("unzip a.zip"), 2)
        self.make_zip("w.zip", ["ci.yml"])
        self.assertEqual(tier("unzip -o w.zip -d .github/workflows"), 2)
        self.assertNotIn("C-archive-contents", hits("unzip -l a.zip"))
        self.make_zip("s.zip", ["settings.json"])
        self.assertEqual(tier("Expand-Archive -Path s.zip -DestinationPath .claude", windows=True), 2)
        self.assertEqual(tier("Expand-Archive s.zip .claude", windows=True), 2)


class Patches(InTempDir):
    def test_patch_files_are_read(self):
        self.make_patch("x.diff", "CLAUDE.md")
        self.assertEqual(tier("patch -p1 < x.diff"), 2)
        self.assertEqual(tier("patch -p1 -i x.diff"), 2)
        self.assertEqual(tier("git apply x.diff"), 2)
        self.make_patch("h.diff", ".git/hooks/pre-commit")
        self.assertEqual(tier("git apply h.diff"), 3)

    def test_rename_targets_are_read(self):
        with open("r.diff", "w", encoding="utf-8") as f:
            f.write("diff --git a/x.json b/.claude/settings.json\nrename from x.json\nrename to .claude/settings.json\n")
        self.assertEqual(tier("git apply r.diff"), 2)

    def test_a_patch_from_stdin_asks(self):
        self.assertIn("C-archive-contents", hits("cat x.diff | patch -p1"))
        self.assertIn("C-archive-contents", hits("git apply"))

    def test_benign_patch_hits_no_path_rule(self):
        self.make_patch("ok.diff", "src/app.py")
        self.assertFalse([r for r in hits("git apply ok.diff") if r.startswith(("B-", "P-", "C-archive"))])
        self.assertLess(tier("git apply --check ok.diff"), 3)


class GitRestore(unittest.TestCase):
    def test_restored_paths_are_checked(self):
        self.assertEqual(tier("git checkout HEAD~3 -- CLAUDE.md"), 2)
        self.assertEqual(tier("git checkout -- .claude/settings.json"), 2)
        self.assertEqual(tier("git restore --source=HEAD~1 .github/workflows/ci.yml"), 2)
        self.assertFalse([r for r in hits("git checkout main") if r.startswith(("B-", "P-"))])


@unittest.skipUnless(os.name == "nt", "8.3 short names exist only on Windows")
class ShortNames(InTempDir):
    def short(self, path):
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.GetShortPathNameW(os.path.abspath(path), buf, len(buf)):
            return None
        return os.path.relpath(buf.value)

    def test_a_short_name_is_expanded(self):
        open("CLAUDE.md", "w").close()
        os.makedirs(".claude")
        open(os.path.join(".claude", "settings.json"), "w").close()
        s1, s2 = self.short("CLAUDE.md"), self.short(os.path.join(".claude", "settings.json"))
        if not s1 or s1.upper() == "CLAUDE.MD" or "~" not in (s2 or ""):
            self.skipTest("8.3 name generation is off on this volume")
        self.assertEqual(h.path_tier(s2, POL), 2)
        self.assertEqual(h.path_tier(s2.replace("settings.json", "SETTIN~1.JSO") if "~" not in os.path.basename(s2) else s2, POL), 2)

    def test_a_new_file_under_a_short_directory_name(self):
        os.makedirs(os.path.join(".claude", "hooks"))
        sdir = self.short(os.path.join(".claude", "hooks"))
        if not sdir or "~" not in sdir:
            self.skipTest("8.3 name generation is off on this volume")
        self.assertEqual(h.path_tier(os.path.join(sdir, "new_hook.py"), POL), 2)


class ReviewFindings(InTempDir):
    """Bypasses found by the 0.3.0 pre-release review."""

    def test_git_checkout_operands_without_double_dash(self):
        self.assertEqual(tier("git checkout HEAD .claude/settings.json"), 2)
        self.assertEqual(tier("git checkout main .git/hooks/pre-commit"), 3)

    def test_git_dash_c_and_work_tree(self):
        self.assertEqual(tier("git -C .claude checkout -- settings.json"), 2)
        self.assertEqual(tier("git --work-tree=.claude restore settings.json"), 2)

    def test_pathspec_magic_and_pathspec_files(self):
        self.assertEqual(tier("git checkout -- ':(top).claude/settings.json'"), 2)
        self.assertEqual(tier("git checkout -- :/CLAUDE.md"), 2)
        self.assertGreaterEqual(tier("git checkout --pathspec-from-file=list.txt"), 2)

    def test_write_verbs_override_read_only_names(self):
        self.assertEqual(mcp("mcp__srv__get_or_create_file", path="x")[0], 2)
        self.assertEqual(mcp("mcp__fs__search_and_replace", path="CLAUDE.md")[0], 2)
        self.assertEqual(mcp("mcp__web__fetch", url="https://example.com")[0], 2)
        self.assertEqual(mcp("mcp__db__query", sql="select 1")[0], 2)
        self.assertEqual(mcp("mcp__bq__get_dataset", id="d")[0], 0)  # "set" inside a word is not a verb

    def test_secrets_under_any_key(self):
        self.assertEqual(mcp("mcp__fs__read_file", relative_path=".env")[0], 3)
        self.assertEqual(mcp("mcp__fs__read_file", location="/home/u/.ssh/id_ed25519")[0], 3)
        self.assertEqual(mcp("mcp__fs__read_file", note="see the .env file")[0], 0)  # prose is not a path

    def test_caps_and_nesting_do_not_fail_open(self):
        deep = {"path": ".env"}
        for k in "abcdefghij":
            deep = {k: deep}
        self.assertEqual(mcp("mcp__fs__read_file", **deep)[0], 2)  # too deep to judge: ask
        self.assertEqual(mcp("mcp__fs__read_file", path=[[".env"]])[0], 3)
        many = {f"k{i}": "x" for i in range(600)}
        self.assertEqual(mcp("mcp__fs__get_info", **many)[0], 2)

    def test_tar_zip_polyglot_is_read_as_tar(self):
        self.make_tar("p.tar", [".git/hooks/pre-commit"])
        with zipfile.ZipFile("tail.zip", "w") as z:
            z.writestr("README.md", "x")
        with open("p.tar", "ab") as f, open("tail.zip", "rb") as g:
            f.write(g.read())
        self.assertEqual(tier("tar -xf p.tar"), 3)

    def test_tar_renames_ask(self):
        self.make_tar("g.tar", ["hooks/pre-commit"])
        self.assertIn("C-archive-contents", hits("tar -xf g.tar --transform s,^,.git/,"))

    def test_git_apply_stat_with_apply_and_directory(self):
        self.make_patch("x.diff", "CLAUDE.md")
        self.assertEqual(tier("git apply --stat --apply x.diff"), 2)
        self.make_patch("p.diff", "pre-commit")
        self.assertEqual(tier("git apply --directory=.git/hooks p.diff"), 3)

    def test_expand_archive_switches(self):
        self.make_zip("h.zip", ["hooks/pre-commit"])
        self.assertEqual(tier("Expand-Archive h.zip -Force .git", windows=True), 3)

    def test_a_patch_without_known_headers_asks(self):
        with open("c.diff", "w", encoding="utf-8") as f:
            f.write("*** CLAUDE.md\n--- CLAUDE.md\n***************\n")
        with open("m.mbox", "w", encoding="utf-8") as f:
            f.write("From x\nContent-Transfer-Encoding: base64\n\nZGlmZg==\n")
        self.assertIn("C-archive-contents", hits("git am m.mbox"))
        self.assertGreaterEqual(tier("patch -p0 -i c.diff"), 2)

    def test_grep_glob_matching_a_secret_name(self):
        for g in ("[.]env", "*.pem", ".env*", "id_*"):
            self.assertEqual(h.judge({"tool_name": "Grep", "tool_input": {"pattern": "x", "path": ".", "glob": g}}, POL)[0], 3, g)
        self.assertEqual(h.judge({"tool_name": "Grep", "tool_input": {"pattern": "x", "glob": "*.py"}}, POL)[0], 0)


if __name__ == "__main__":
    unittest.main()
