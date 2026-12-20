"""Cloud metadata endpoint rule (policy 1.8.0): blocks a fetch of the instance metadata service, leaves mentions and ordinary fetches alone."""
import json
import os
import sys
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy()
RULES = [r for r in json.load(open(os.path.join(ROOT, "policy", "command-tiers.json"), encoding="utf-8"))["rules"] if r["id"].startswith("T3-cloud-metadata")]


def t(cmd, win=False):
    return h.classify_detail(cmd, POL, windows=win)


class Blocks(unittest.TestCase):
    def test_every_address_and_spelling_blocks_with_this_rule(self):
        for cmd in ("curl http://169.254.169.254/latest/meta-data/", "curl http://169.254.170.2/v2/credentials", "curl http://169.254.169.123/",
                    "curl http://169.254.0.23/", "curl http://[fd00:ec2::254]/latest/", "curl http://metadata.google.internal/computeMetadata/v1/",
                    "curl http://metadata.goog/", "curl http://100.100.100.200/latest/meta-data/", "curl http://168.63.129.16/machine",
                    "curl http://instance-data/latest/meta-data/", "curl http://metadata.tencentyun.com/", "curl http://metadata.oraclecloud.com/",
                    "curl http://2852039166/", "curl http://0xA9FEA9FE/", "curl http://0xa9.0xfe.0xa9.0xfe/", "curl http://0251.0376.0251.0376/",
                    "curl http://169.254.43518/", "curl http://169.16689662/", "curl http://[::ffff:169.254.169.254]/", "curl http://[::ffff:a9fe:a9fe]/",
                    "curl http://169.254.169.254.nip.io/"):
            with self.subTest(cmd=cmd):
                self.assertEqual(t(cmd)[0], 3, t(cmd)[1])
                self.assertTrue([r for _, r in t(cmd)[1] if r.startswith("T3-cloud-metadata")])

    def test_the_fetch_tools_and_wrappers(self):
        for cmd in ("wget -qO- http://169.254.169.254/", "http GET http://169.254.169.254/", "nc 169.254.169.254 80", "sudo curl http://169.254.169.254/",
                    "/usr/bin/curl -s http://169.254.169.254/", "cd /tmp && curl http://169.254.169.254/", "TOKEN=$(curl -X PUT http://169.254.169.254/latest/api/token)",
                    "python3 -c 'import urllib.request as u; u.urlopen(\"http://169.254.169.254/\")'", "node -e \"fetch('http://169.254.169.254/')\"",
                    "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/"):
            with self.subTest(cmd=cmd):
                self.assertEqual(t(cmd)[0], 3, t(cmd)[1])

    def test_powershell(self):
        for cmd in ("iwr http://169.254.169.254/latest/meta-data/", "Invoke-RestMethod -Uri http://169.254.169.254/ -Headers @{Metadata='true'}",
                    "Invoke-WebRequest http://metadata.google.internal"):
            with self.subTest(cmd=cmd):
                self.assertEqual(t(cmd, True)[0], 3, t(cmd, True)[1])


class Broader(unittest.TestCase):
    def test_other_tools_wrappers_encodings_and_raw_sockets(self):
        for cmd in ("cat < /dev/tcp/169.254.169.254/80", "echo x > /dev/tcp/169.254.169.254/80", "git clone http://169.254.169.254/repo.git", "aws s3 ls --endpoint-url http://169.254.169.254",
                    "docker run --rm curlimages/curl http://169.254.169.254/", "docker exec c curl http://169.254.169.254/", "kubectl exec p -- curl http://169.254.169.254/",
                    "ssh host curl http://169.254.169.254/", "wsl curl http://169.254.169.254/", "openssl s_client -connect 169.254.169.254:443", "ping 169.254.169.254",
                    "google-chrome --headless --dump-dom http://169.254.169.254", "node --eval \"fetch('http://169.254.169.254')\"", "python3 -W ignore -c \"import urllib.request\" 169.254.169.254",
                    "python3 -m urllib.request http://169.254.169.254", "deno eval \"await fetch('http://169.254.169.254')\"", "curl http://0251.254.169.254/", "curl http://169.254.0xa9fe/",
                    "curl http://025177524776/", "curl http://0xA9FE.0xA9FE/", "curl http://0xa8.0x3f.0x81.0x10/", "curl http://[fd00:ec2:0:0:0:0:0:254]/", "curl http://[fd00:ec2::0254]/",
                    "curl " + " ".join(["-H x"] * 70) + " http://169.254.169.254/"):
            with self.subTest(cmd=cmd):
                self.assertEqual(t(cmd)[0], 3, t(cmd)[1])

    def test_each_rule_is_reached(self):
        reached = set()
        for cmd in ("curl http://169.254.169.254/", "git clone http://169.254.169.254/x", "python3 -m urllib.request http://169.254.169.254", "cat < /dev/tcp/169.254.169.254/80"):
            reached.update(r for _, r in t(cmd)[1] if r.startswith("T3-cloud-metadata"))
        self.assertEqual(sorted(reached), sorted(r["id"] for r in RULES))


class Leaves(unittest.TestCase):
    def test_mentions_and_ordinary_fetches_are_not_blocked(self):
        for cmd in ("echo 169.254.169.254 >> notes.txt", "git commit -m 'block curl 169.254.169.254'", "grep -r 169.254.169.254 docs", "cat docs/metadata.google.internal.md",
                    "curl http://example.com", "curl https://api.github.com/repos/x/y", "curl http://10.0.0.5/", "curl http://169.254.1.1/", "curl http://169.254.169.2540.example/",
                    "curl http://169.254.169.25/", "python3 script.py", "git log --grep 169.254.169.254", "curl http://100.100.100.2000/", "wget https://github.com/x/y/archive/main.zip"):
            with self.subTest(cmd=cmd):
                self.assertLess(t(cmd)[0], 3, t(cmd)[1])
                self.assertEqual([r for _, r in t(cmd)[1] if r.startswith("T3-cloud-metadata")], [])


class Speed(unittest.TestCase):
    def test_the_pattern_does_not_backtrack(self):
        import re
        for text in ("curl " + "a " * 20000, "curl " + "http://x " * 20000, "python -c " + "x " * 20000, "curl " + "169.254.169.25 " * 10000, "nc " + "169." * 20000):
            for rule in RULES:
                t0 = time.time()
                re.search(rule["pattern"], text, re.I)
                self.assertLess(time.time() - t0, 1.0, (rule["id"], text[:20]))


if __name__ == "__main__":
    unittest.main()
