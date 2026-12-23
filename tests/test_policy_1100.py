"""Policy 1.10.0: public keys, template env files and ignore-file lines are not secret reads (companion to the corpus)."""
import json
import os
import re
import sys
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy()
with open(os.path.join(ROOT, "policy", "command-tiers.json"), encoding="utf-8") as f:
    RAW = json.load(f)


def tier(cmd):
    return h.classify_detail(cmd, POL, windows=False)[0]


class PublicKeys(unittest.TestCase):
    def test_public_keys_are_readable(self):
        for cmd in ("cat ~/.ssh/id_rsa.pub", "cat ~/.ssh/id_ed25519.pub | wc -c", "head -1 ~/.ssh/id_ecdsa.pub", "cat ~/.ssh/id_dsa.pub"):
            self.assertLessEqual(tier(cmd), 1, cmd)
        self.assertLessEqual(tier("ssh-keygen -lf ~/.ssh/id_ed25519.pub"), 2)

    def test_the_private_key_stays_blocked_in_every_company(self):
        for cmd in ("cat ~/.ssh/id_rsa", "cat ~/.ssh/id_rsa.pub ~/.ssh/id_rsa", "cat ~/.ssh/id_rsa.pubx", "cat ~/.ssh/id_ed25519_backup",
                    "stat -c %a ~/.ssh/id_ed25519 ~/.ssh/id_ed25519.pub", "cat ~/.ssh/id_rsa.pub/../id_rsa", "ssh-keygen -y -f ~/.ssh/id_rsa"):
            self.assertEqual(tier(cmd), 3, cmd)


class TemplateEnvFiles(unittest.TestCase):
    def test_templates_are_readable(self):
        for cmd in ("cat .env.example", "cat .env.staging.example", "cat .env.production.template", "wc -l .env.dist", "cat .env.sample"):
            self.assertLessEqual(tier(cmd), 1, cmd)

    def test_real_env_files_stay_blocked(self):
        for cmd in ("cat .env", "cat .env.local", "cat .env.production", "cat .env.example.local", "cat .env.examples", "cp .env.example .env",
                    "cat .env.dist.bak", "cat .env example"):
            self.assertEqual(tier(cmd), 3, cmd)


class IgnoreFileLines(unittest.TestCase):
    def test_a_name_written_to_or_searched_in_an_ignore_file_is_text(self):
        for cmd in ('echo ".env.local" >> .gitignore', 'echo "*.pem" >> .gitignore', 'grep -n "\\.env" .gitignore',
                    'grep -E "^(\\.env|\\*\\.pem)" .gitignore', "grep -c .env .gitignore", "echo .env >> ./.dockerignore"):
            self.assertLessEqual(tier(cmd), 1, cmd)

    def test_anything_else_in_the_command_keeps_the_block(self):
        for cmd in ('echo ".env" >> .gitignore ; cat .env', "echo $(cat .env) >> .gitignore", 'grep -n "$(cat .env)" .gitignore',
                    "grep -f .env .gitignore", "grep .env .gitignore .env", "echo .env >> .gitignore .env", 'echo ".env" >> .git/config',
                    'echo ".env" > ~/.bashrc', "echo x >> .gitignore | cat .env", "cat .env > .gitignore", 'echo "rm -rf /" >> .gitignore',
                    "grep -e .env .gitignore", "grep -r .env .gitignore ."):
            self.assertEqual(tier(cmd), 3, cmd)


class ReviewFindings(unittest.TestCase):
    """Found by the two-lens review of this change."""

    def test_an_unquoted_glob_in_an_ignore_file_command_keeps_the_block(self):
        for cmd in ("grep -hv .env.* .gitignore", "grep -h .env* .gitignore", "echo .env* >> .gitignore", "grep -h id_* .gitignore",
                    "rg -v .env? .gitignore", "echo *.pem >> .gitignore", "grep -h .env.[lp]* .gitignore"):
            self.assertEqual(tier(cmd), 3, cmd)
        for cmd in ('echo ".env*" >> .gitignore', "echo '*.pem' >> .gitignore"):
            self.assertLessEqual(tier(cmd), 1, cmd)

    def test_a_shaped_inner_command_does_not_loosen_the_outer_one(self):
        for cmd in ("cat ~/.kube/config $(echo a >> .gitignore)", "cat .env $(echo a >> .gitignore)",
                    "bash -c 'echo a >> .gitignore'; cat ~/.kube/config", "bash -c 'echo a >> .gitignore'; cat .env",
                    "sh -c \"echo a >> .gitignore\" ; cat ~/.docker/config.json"):
            self.assertEqual(tier(cmd), 3, cmd)

    def test_writing_a_template_asks(self):
        for cmd in ("echo 'API_KEY=changeme' >> .env.example", "touch .env.sample", "cp x .env.staging.example"):
            self.assertEqual(tier(cmd), 2, cmd)


class Patterns(unittest.TestCase):
    def test_changed_patterns_are_fast(self):
        for rule in RAW["rules"] + RAW["path_rules"]:
            if rule["id"] in ("T3-secret-file-any-argument", "B-dotenv", "B-ssh-keys"):
                rx = re.compile(rule["pattern"], re.I)
                t = time.time()
                rx.search(" .env" + ".a" * 3000 + "example" + "x" * 3000)
                rx.search("id_rsa" + ".pub" * 2000 + "x" * 3000)
                self.assertLess(time.time() - t, 0.5, rule["id"])
        t = time.time()
        h.IGNORE_ONLY.match("echo " + "a " * 120 + "x" * 100 + " >> .gitignore" + " " * 200)
        self.assertLess(time.time() - t, 0.5)

    def test_version(self):
        self.assertIn(RAW["version"], ("1.10.0", "1.11.0"))


if __name__ == "__main__":
    unittest.main()
