"""Grep over a directory: ripgrep prints matching lines of every file below the path, so a secret file
inside the directory is read even though the path itself is not a secret. The hook asks."""
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy(os.path.join(ROOT, "policy", "command-tiers.json"))


def grep(cwd=None, **ti):
    payload = {"tool_name": "Grep", "tool_input": {"pattern": "KEY", **ti}}
    if cwd:
        payload["cwd"] = cwd
    return h.judge(payload, POL)


def touch(path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    open(path, "w").close()


class GrepScope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.getcwd()
        os.chdir(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": self.tmp.name})
        self.env.start()
        touch("src/app.py")
        touch("README.md")

    def tearDown(self):
        self.env.stop()
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_a_clean_directory_stays_free(self):
        self.assertEqual(grep(path="src")[0], 0)
        self.assertEqual(grep()[0], 0)

    def test_a_secret_below_the_path_asks(self):
        touch("config/.env")
        t, subject, shown, rids = grep(path="config")
        self.assertEqual(t, 2)
        self.assertEqual(rids, ["B-dotenv"])
        self.assertIn("config/.env", shown)

    def test_no_path_means_the_working_directory(self):
        touch(".env.local")
        self.assertEqual(grep()[0], 2)
        touch("deploy/keys/id_ed25519")
        self.assertEqual(grep(path=".")[3], ["B-dotenv"])

    def test_the_payload_cwd_is_followed(self):
        touch("svc/.env")
        self.assertEqual(grep(cwd=os.path.join(self.tmp.name, "svc"))[0], 2)
        self.assertEqual(grep(cwd=os.path.join(self.tmp.name, "src"))[0], 0)

    def test_an_absolute_path_is_scanned(self):
        touch("certs/server.pem")
        self.assertEqual(grep(path=os.path.join(self.tmp.name, "certs"))[0], 2)

    def test_a_glob_that_excludes_the_secret_stays_free(self):
        touch(".env")
        self.assertEqual(grep(glob="*.py")[0], 0)
        self.assertEqual(grep(glob="*.{py,md}")[0], 0)
        self.assertEqual(grep(glob="!.env")[0], 0)
        self.assertEqual(grep(glob="src/**")[0], 0)

    def test_a_glob_that_keeps_the_secret_asks(self):
        touch("a/.env")
        self.assertEqual(grep(glob="*")[0], 2)
        self.assertGreaterEqual(grep(glob=".*")[0], 2)  # aimed at hidden files: the glob check blocks
        self.assertEqual(grep(glob="[.]env")[0], 3)  # aimed at the secret itself
        self.assertEqual(grep(glob="!*.py")[0], 2)
        self.assertEqual(grep(glob="a/*")[0], 2)

    def test_a_type_that_cannot_select_the_secret_stays_free(self):
        touch(".env")
        touch("k/key.pem")
        self.assertEqual(grep(type="py")[0], 0)
        self.assertEqual(grep(type="env")[0], 2)
        self.assertEqual(grep(type="pem")[0], 2)

    def test_skipped_directories(self):
        touch(".git/.env")
        touch("node_modules/pkg/.env")
        self.assertEqual(grep()[0], 0)

    def test_a_secret_path_itself_is_still_blocked(self):
        touch(".env")
        self.assertEqual(grep(path=".env")[0], 3)

    def test_a_directory_too_large_to_check_asks(self):
        for i in range(12):
            touch(f"big/f{i}.txt")
        with mock.patch.object(h, "GREP_SCAN_MAX_ENTRIES", 10):
            t, _, shown, rids = grep(path="big")
        self.assertEqual((t, rids), (2, ["grep-scope-too-large"]))
        self.assertIn("too large", shown)

    def test_a_slow_walk_asks(self):
        clock = iter(range(0, 10**6, 5))
        with mock.patch.object(h.time, "monotonic", lambda: float(next(clock))):
            self.assertEqual(grep()[3], ["grep-scope-too-large"])

    def test_the_decision_names_the_rule_and_asks(self):
        touch(".env")
        code, out, _ = h.decide({"tool_name": "Grep", "tool_input": {"pattern": "KEY"}}, POL)
        self.assertEqual(code, 0)
        self.assertIn('"ask"', out)
        self.assertIn("B-dotenv", out)

    def test_policy_without_read_rules_does_not_walk(self):
        touch(".env")
        pol = dict(POL, read_paths=[])
        with mock.patch.object(h.os, "walk", side_effect=AssertionError("walked")):
            self.assertEqual(h._grep_dir_tier(".", None, None, pol)[0], 0)


if __name__ == "__main__":
    unittest.main()
