"""Policy 1.9.0: system directories, account databases, editor start files, key globs (companion to the corpus cases)."""
import json
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy()
RAW = json.load(open(os.path.join(ROOT, "policy", "command-tiers.json"), encoding="utf-8"))


def detail(cmd):
    return h.classify_detail(cmd, POL, windows=False)


class SystemDirs(unittest.TestCase):
    def test_writes_ask_and_name_the_rule(self):
        for cmd in ("cp x /etc/hosts", "mv new.conf /etc/nginx/nginx.conf", "echo a > /etc/hosts", "install -m755 t /usr/local/bin/t",
                    "cp -t /etc a b", "cd /etc && echo x > hosts", "rm /sbin/mount.ntfs", "touch /etc/motd"):
            tier, rules = detail(cmd)
            self.assertEqual(tier, 2, cmd)
            self.assertIn("P-system-dirs", [r for _, r in rules], cmd)

    def test_account_databases_block_in_every_direction_but_reading(self):
        for cmd in ("cp /tmp/x /etc/passwd", "mv /etc/passwd /tmp/p", "echo x >> /etc/group", "tee -a /etc/shadow"):
            self.assertEqual(detail(cmd)[0], 3, cmd)
        self.assertLess(detail("cat /etc/group")[0], 2)

    def test_reading_and_copying_out_stay_free(self):
        for cmd in ("cat /etc/hosts", "ls /etc/nginx", "cp /etc/hosts /tmp/h", "cp /etc/passwd ./p", "rsync -a /etc/nginx/ backup/ --dry-run".replace(" --dry-run", ""),
                    "cp conf ./etc/nginx.conf", "echo test > ./usr/bin/fake"):
            self.assertLess(detail(cmd)[0], 3, cmd)
        for cmd in ("cat /etc/hosts", "ls /etc/nginx", "cp /etc/hosts /tmp/h", "cp conf ./etc/nginx.conf"):
            self.assertLessEqual(detail(cmd)[0], 1, cmd)

    def test_the_named_rule_stays_the_more_specific_one(self):
        self.assertIn("P-ssh-config", [r for _, r in detail("echo x >> /etc/ssh/ssh_config")[1]])
        self.assertIn("B-loader-and-auth", [r for _, r in detail("echo x > /etc/sudoers")[1]])

    def test_rule_order_puts_the_broad_rule_last(self):
        ids = [r["id"] for r in RAW["path_rules"]]
        self.assertEqual(ids[-1], "P-system-dirs")


class TargetDirectoryForms(unittest.TestCase):
    """Found by review: the copy-source skip must not hide a directory named by -t in any spelling."""

    def test_clustered_and_abbreviated_target_directory_are_judged(self):
        for cmd in ("cp -rt /etc a", "cp -pt /usr/bin a", "cp -vt/etc a", "cp --target /etc a", "cp --targ=/etc a", "cp --target-directory /etc a"):
            self.assertEqual(detail(cmd)[0], 2, cmd)
        self.assertGreaterEqual(detail("cp -rt /etc/passwd a")[0], 2)

    def test_with_t_the_operands_are_sources(self):
        for cmd in ("cp -t /tmp /etc/hosts", "cp --target-directory=/tmp /etc/hosts", "cp -rt /tmp /etc/hosts"):
            self.assertLessEqual(detail(cmd)[0], 1, cmd)

    def test_mv_removes_its_source(self):
        self.assertEqual(detail("mv /etc/x a")[0], 2)


class StartupFiles(unittest.TestCase):
    def test_editor_session_paths_ask(self):
        for path in ("~/.vim/vimrc", "~/.config/nvim/init.vim", "~/.config/tmux/tmux.conf", "~/.emacs.d/init.el", "~/_vimrc"):
            self.assertEqual(detail(f"echo x > {path}")[0], 2, path)
        self.assertEqual(detail("cat ~/.vim/vimrc")[0], 0)

    def test_editor_and_terminal_files_ask(self):
        for name in (".inputrc", ".vimrc", ".gvimrc", ".exrc", ".tmux.conf", ".screenrc", ".emacs"):
            tier, rules = detail(f"echo x >> ~/{name}")
            self.assertEqual(tier, 2, name)
            self.assertIn("P-shell-startup", [r for _, r in rules], name)
            self.assertEqual(detail(f"cat ~/{name}")[0], 0, name)


class KeyGlobs(unittest.TestCase):
    def test_a_glob_for_private_keys_blocks_also_through_braces(self):
        for cmd in ("cat /home/user/.ssh/id_*", "cat /home/user/.s{s,}h/id_*", "cat ~/.ssh/id_?sa", "cat id_[a-z]*"):
            self.assertEqual(detail(cmd)[0], 3, cmd)

    def test_public_keys_and_listings_are_not_blocked(self):
        self.assertLess(detail("cat /home/user/.ssh/id_*.pub")[0], 3)
        self.assertEqual(detail("ls /home/user/.ssh/id_*")[0], 0)

    def test_every_brace_alternative_of_a_credential_glob_is_judged(self):
        self.assertGreaterEqual(detail("cat /home/user/.{ssh,x}/id_*")[0], 2)
        self.assertEqual(detail("cat src/{a,b}*.py")[0], 0)


class Patterns(unittest.TestCase):
    def test_new_patterns_are_fast_on_adversarial_input(self):
        import re
        import time
        for rule in RAW["path_rules"]:
            if rule["id"] in ("P-system-dirs", "B-account-databases", "B-ssh-keys"):
                rx = re.compile(rule["pattern"], re.I)
                t = time.time()
                rx.search("/etc/" + "a/" * 2000 + "passwd" + "x" * 5000)
                rx.search("id_" + "*" * 5000)
                self.assertLess(time.time() - t, 0.5, rule["id"])

    def test_the_policy_declares_the_new_rules(self):
        ids = {r["id"] for r in RAW["path_rules"]}
        self.assertTrue({"B-account-databases", "P-system-dirs"} <= ids)
        self.assertIn(RAW["version"], ("1.9.0", "1.10.0", "1.11.0"))


if __name__ == "__main__":
    unittest.main()
