"""Git hardening (policy 1.7.0): every new rule is reached by a corpus case, everyday git stays out of the way, patterns stay fast."""
import json
import os
import sys
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy()
RAW = json.load(open(os.path.join(ROOT, "policy", "command-tiers.json"), encoding="utf-8"))
NEW = ["T3-git-config-shared-code-key", "T3-git-config-shell-value", "T3-git-config-weaken", "T3-git-c-override-code", "T3-git-clone-config-code",
       "T3-git-exec-path", "T3-git-ext-transport", "T3-git-exec-option", "T3-git-clone-short-upload-pack", "T3-git-credential-read",
       "T3-git-push-delete-or-mirror", "T2-git-config", "T2-git-skip-checks", "T2-git-exec-subcommands", "T2-git-remote-and-persistence",
       "T2-git-exec-diff-flags", "B-git-global-config", "P-git-config-anywhere", "P-git-hook-managers", "B-bare-repo-internals"]


def cases():
    with open(os.path.join(ROOT, "tests", "corpus", "bypass_cases.jsonl"), encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


class Rules(unittest.TestCase):
    def test_every_new_rule_exists_and_is_named_by_a_corpus_case(self):
        ids = {r["id"] for r in RAW["rules"]} | {r["id"] for r in RAW["path_rules"]}
        self.assertEqual([i for i in NEW if i not in ids], [])
        named = set()
        for c in cases():
            if c["category"] == "git-hardening":
                named.update(r for _, r in h.classify_detail(c["command"], POL, windows=c.get("tool") == "PowerShell")[1])
        self.assertEqual([i for i in NEW if i not in named], [])

    def test_the_corpus_expectations_hold_per_case(self):
        for c in cases():
            if c["category"] == "git-hardening":
                with self.subTest(cmd=c["command"]):
                    self.assertGreaterEqual(h.classify_detail(c["command"], POL, windows=c.get("tool") == "PowerShell")[0], c["expected"])


class Everyday(unittest.TestCase):
    def test_everyday_git_is_not_blocked(self):
        for cmd in ("git status", "git commit -m 'fix: x'", "git pull --rebase", "git push -u origin feature/x", "git checkout -b x", "git merge main",
                    "git config --get core.hooksPath", "git config --list", "git -c core.fsmonitor=false status", "git -c user.name=x commit -m y",
                    "git config user.email x@users.noreply.github.com", "git clone https://github.com/x/y", "git rebase main", "git fetch origin"):
            with self.subTest(cmd=cmd):
                self.assertLess(h.classify_detail(cmd, POL)[0], 3, h.classify_detail(cmd, POL)[1])

    def test_local_config_asks_where_global_blocks(self):
        self.assertEqual(h.classify_detail("git config --global core.hooksPath /tmp/h", POL)[0], 3)
        self.assertEqual(h.classify_detail("git config core.hooksPath .githooks", POL)[0], 2)


class Speed(unittest.TestCase):
    def test_new_rule_patterns_do_not_backtrack_on_long_input(self):
        import re
        pats = [r["pattern"] for r in RAW["rules"] + RAW["path_rules"] if r["id"] in NEW]
        for text in ("git config " + "a " * 50000, "git -c " + "core." * 30000, "git " + "-c x=y " * 30000, "x/" * 100000 + ".gitconfig"):
            for p in pats:
                t0 = time.time()
                re.search(p, text, re.I)
                self.assertLess(time.time() - t0, 2.0, p[:60])


if __name__ == "__main__":
    unittest.main()
