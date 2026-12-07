"""External anchors: `head` and `verify --anchor` catch a full rewrite that `verify` alone cannot."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
SCRIPT = os.path.join(ROOT, "scripts", "audit_chain.py")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import audit_chain  # noqa: E402


def cli(*args):
    p = subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True)
    return p.returncode, p.stdout.strip()


def rewrite_whole_chain(path, new_actions):
    """What an attacker with full write access does: new entries, every hash recomputed."""
    os.remove(path)
    for action in new_actions:
        audit_chain.append(path, "agent", action)


class Anchor(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.dir.name, "audit.jsonl")
        for action in ("tier2 a", "tier3 b", "tier1 c"):
            audit_chain.append(self.log, "agent", action)

    def tearDown(self):
        self.dir.cleanup()

    def test_head_returns_count_and_last_hash(self):
        count, digest = audit_chain.head(self.log)
        with open(self.log, encoding="utf-8") as f:
            last = json.loads(f.read().splitlines()[-1])
        self.assertEqual((count, digest), (3, last["hash"]))

    def test_anchor_holds_while_the_log_only_grows(self):
        anchor = "%d:%s" % audit_chain.head(self.log)
        audit_chain.append(self.log, "agent", "tier1 d")
        self.assertEqual(audit_chain.verify_anchor(self.log, anchor), (0, True))

    def test_a_full_rewrite_passes_verify_but_fails_the_anchor(self):
        anchor = "%d:%s" % audit_chain.head(self.log)
        rewrite_whole_chain(self.log, ("tier1 harmless", "tier1 harmless", "tier1 harmless"))
        self.assertEqual(audit_chain.verify(self.log), 0)  # the chain itself is consistent
        self.assertEqual(audit_chain.verify_anchor(self.log, anchor), (0, False))

    def test_truncation_before_the_anchor_fails(self):
        anchor = "%d:%s" % audit_chain.head(self.log)
        with open(self.log, encoding="utf-8") as f:
            lines = f.read().splitlines()
        with open(self.log, "w", encoding="utf-8") as f:
            f.write("\n".join(lines[:2]) + "\n")
        self.assertEqual(audit_chain.verify_anchor(self.log, anchor), (0, False))

    def test_an_empty_log_has_the_genesis_anchor(self):
        empty = os.path.join(self.dir.name, "empty.jsonl")
        open(empty, "w").close()
        self.assertEqual(audit_chain.head(empty), (0, audit_chain.GENESIS))
        self.assertEqual(audit_chain.verify_anchor(empty, "0:" + audit_chain.GENESIS), (0, True))

    def test_head_refuses_a_broken_chain(self):
        with open(self.log, "a", encoding="utf-8") as f:
            f.write('{"broken": true}\n')
        with self.assertRaises(audit_chain.CorruptChainError):
            audit_chain.head(self.log)

    def test_malformed_anchors_are_rejected(self):
        for bad in ("", "3", "x:" + "a" * 64, "3:" + "a" * 63, "3:" + "A" * 64, "-1:" + "a" * 64):
            with self.assertRaises(ValueError, msg=bad):
                audit_chain.parse_anchor(bad)

    def test_cli_exit_codes(self):
        code, out = cli("head", self.log)
        self.assertEqual(code, 0)
        anchor = out
        self.assertEqual(cli("verify", self.log, "--anchor", anchor)[0], 0)
        rewrite_whole_chain(self.log, ("x", "y", "z"))
        self.assertEqual(cli("verify", self.log)[0], 0)
        code, out = cli("verify", self.log, "--anchor", anchor)
        self.assertEqual(code, 4)
        self.assertIn("ANCHOR MISMATCH", out)
        self.assertEqual(cli("verify", self.log, "--anchor", "nonsense")[0], 2)
        with open(self.log, "a", encoding="utf-8") as f:
            f.write("not json\n")
        self.assertEqual(cli("head", self.log)[0], 1)
        self.assertEqual(cli("verify", self.log, "--anchor", anchor)[0], 1)


if __name__ == "__main__":
    unittest.main()
