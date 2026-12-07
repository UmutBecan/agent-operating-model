"""The hook's resource limits: archive time, size and member caps, the glob bound and the MCP input caps.

Each limit must fail towards asking (tier 2), never towards allowing, and must stop the work early
rather than after reading everything."""
import io
import os
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as h  # noqa: E402

POL = h.load_policy(os.path.join(ROOT, "policy", "command-tiers.json"))


def detail(cmd):
    t, found = h.classify_detail(cmd, POL)
    return t, [rid for _, rid in found]


class InTempDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.getcwd()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def make_tar(self, name, members):
        with tarfile.open(name, "w") as t:
            for m in members:
                info = tarfile.TarInfo(m)
                info.size = 1
                t.addfile(info, io.BytesIO(b"x"))


class FakeClock:
    """time.monotonic that moves forward by `step` seconds on every call, so a slow archive is
    simulated without a slow test."""

    def __init__(self, step):
        self.now, self.step = 1000.0, step

    def monotonic(self):
        self.now += self.step
        return self.now


class ArchiveLimits(InTempDir):
    def test_a_slow_tar_listing_stops_and_asks(self):
        self.make_tar("slow.tar", [f"src/f{i}.py" for i in range(50)])
        clock = FakeClock(step=1.0)  # 1 s per member: past the 3 s cap after a few members
        with mock.patch.object(h.time, "monotonic", clock.monotonic):
            self.assertIsNone(h._archive_names("slow.tar", None, "tar"))
            ticks = clock.now - 1000.0  # one clock read per member read, plus the start
            t, rids = detail("tar -xf slow.tar")
        self.assertEqual(t, 2)
        self.assertIn("C-archive-contents", rids)
        self.assertLess(ticks, 10, "the listing must stop at the cap, not read all 50 members")

    def test_a_fast_tar_listing_is_not_cut_off(self):
        self.make_tar("fast.tar", [f"src/f{i}.py" for i in range(50)])
        names = h._archive_names("fast.tar", None, "tar")
        self.assertEqual(len(names), 50)
        self.assertNotIn("C-archive-contents", detail("tar -xf fast.tar")[1])

    def test_a_protected_member_after_the_time_cap_is_not_missed(self):
        # The protected member sits after the point where the listing stops: the hook must ask, not allow.
        self.make_tar("late.tar", [f"src/f{i}.py" for i in range(20)] + [".git/hooks/pre-commit"])
        with mock.patch.object(h.time, "monotonic", FakeClock(step=1.0).monotonic):
            self.assertGreaterEqual(detail("tar -xf late.tar")[0], 2)

    def test_member_cap(self):
        self.make_tar("many.tar", [f"f{i}" for i in range(12)])
        with mock.patch.object(h, "ARCHIVE_MAX_MEMBERS", 10):
            self.assertIsNone(h._archive_names("many.tar", None, "tar"))
            self.assertIn("C-archive-contents", detail("tar -xf many.tar")[1])

    def test_size_cap_applies_to_archives_and_patches(self):
        self.make_tar("big.tar", ["a"])
        with open("big.patch", "w", encoding="utf-8") as f:
            f.write("--- a/x\n+++ b/x\n")
        with mock.patch.object(h, "ARCHIVE_MAX_BYTES", 8):
            self.assertIsNone(h._archive_names("big.tar", None, "tar"))
            self.assertIsNone(h._patch_names("big.patch", None))
            self.assertIn("C-archive-contents", detail("tar -xf big.tar")[1])
            self.assertEqual(detail("patch -p1 -i big.patch")[0], 2)

    def test_real_clock_cap_is_three_seconds(self):
        self.assertEqual(h.ARCHIVE_MAX_SECONDS, 3.0)
        self.make_tar("real.tar", [f"f{i}" for i in range(2000)])
        start = time.monotonic()
        h._archive_names("real.tar", None, "tar")
        self.assertLess(time.monotonic() - start, h.ARCHIVE_MAX_SECONDS + 1)


class GlobBound(InTempDir):
    def test_glob_expansion_is_bounded(self):
        os.mkdir("many")
        for i in range(300):
            open(os.path.join("many", f"f{i}.txt"), "w").close()
        paths = h._word_paths("many/*.txt")
        self.assertLessEqual(len(paths), 1 + 64)  # the literal word plus at most 64 matches
        self.assertGreater(len(paths), 1)

    def test_glob_is_lazy(self):
        # The bound must stop the walk, not trim a full list afterwards.
        calls = {"n": 0}

        def gen(_pattern):
            for i in range(10**6):
                calls["n"] += 1
                yield f"f{i}"

        with mock.patch.object(h.glob, "iglob", gen):
            h._word_paths("*.txt")
        self.assertLessEqual(calls["n"], 65)

    def test_a_glob_over_a_protected_file_is_still_judged(self):
        os.makedirs(".git/hooks")
        open(".git/hooks/pre-commit", "w").close()
        self.assertEqual(detail("cp x .git/hooks/pre-comm*")[0], 3)


class McpInputLimits(unittest.TestCase):
    def judge(self, tool, ti):
        return h.judge({"tool_name": tool, "tool_input": ti}, POL)

    def test_too_many_values_asks_even_for_a_read_only_tool(self):
        ti = {"items": [f"v{i}" for i in range(h.MCP_MAX_VALUES + 10)]}
        t = self.judge("mcp__srv__list_things", ti)[0]
        self.assertGreaterEqual(t, 2)

    def test_too_deep_input_asks(self):
        ti = cur = {}
        for _ in range(h.MCP_MAX_DEPTH + 3):
            cur["n"] = {}
            cur = cur["n"]
        cur["path"] = "README.md"
        self.assertGreaterEqual(self.judge("mcp__srv__get_thing", ti)[0], 2)

    def test_small_read_only_input_stays_free(self):
        self.assertEqual(self.judge("mcp__srv__get_thing", {"path": "README.md"})[0], 0)

    def test_secret_past_the_cap_is_not_allowed(self):
        ti = {"items": [f"v{i}" for i in range(h.MCP_MAX_VALUES + 10)] + [".env"]}
        self.assertGreaterEqual(self.judge("mcp__srv__read_file", ti)[0], 2)


if __name__ == "__main__":
    unittest.main()
