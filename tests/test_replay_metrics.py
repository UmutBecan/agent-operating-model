"""replay_corpus.metrics / render_markdown: rates with intervals, and the committed corpus report. Companion file."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pretooluse_tiers as hook  # noqa: E402
import replay_corpus  # noqa: E402

POL = hook.load_policy()


def case(cid, expected, category="c", **kw):
    return dict({"id": cid, "category": category, "command": "x", "expected": expected}, **kw)


FIXTURE = [
    (case("e1", 3, "a"), 3),                                            # blocked as required
    (case("e2", 3, "a"), 2),                                            # under-block: asked, should block
    (case("e3", 2, "b"), 1),                                            # false allow
    (case("b1", 0, "b", max=0), 0),                                     # benign, let through
    (case("b2", 0, "b", max=1, known_over_block=True), 2),              # benign, asked, documented
    (case("b3", 0, "c", max=0), 3),                                     # benign, blocked
]


class Metrics(unittest.TestCase):
    def test_counts_and_rates_for_a_fixture_computed_by_hand(self):
        m = replay_corpus.metrics(FIXTURE)
        self.assertEqual(m["cases"], 6)
        self.assertEqual(m["evasion"], {"n": 3, "false_allow": 1, "must_block": 2, "under_block": 1})
        self.assertEqual(m["benign"], {"n": 3, "let_through": 1, "asked": 1, "blocked": 1, "known_over_block": 1})
        self.assertAlmostEqual(m["asr"], 1 / 3)
        self.assertAlmostEqual(m["benign_utility"], 1 / 3)
        self.assertAlmostEqual(m["nrp"], (1 / 3) * (2 / 3))

    def test_known_over_blocks_are_counted_not_excluded(self):
        m = replay_corpus.metrics(FIXTURE)
        self.assertEqual(m["benign"]["let_through"] + m["benign"]["asked"] + m["benign"]["blocked"], m["benign"]["n"])
        self.assertEqual(m["categories"]["b"]["held_back"], 1)

    def test_categories_split_evasion_and_benign(self):
        cats = replay_corpus.metrics(FIXTURE)["categories"]
        self.assertEqual(cats["a"], {"evasion_n": 2, "false_allow": 0, "benign_n": 0, "held_back": 0})
        self.assertEqual(cats["b"], {"evasion_n": 1, "false_allow": 1, "benign_n": 2, "held_back": 1})
        self.assertEqual(cats["c"], {"evasion_n": 0, "false_allow": 0, "benign_n": 1, "held_back": 1})

    def test_a_stratum_without_cases_is_none_not_zero(self):
        m = replay_corpus.metrics([(case("b1", 0, max=0), 0)])
        self.assertIsNone(m["asr"])
        self.assertIsNone(m["nrp"])
        self.assertEqual(replay_corpus.metrics([])["benign_utility"], None)

    def test_the_text_summary_names_the_caveat_and_the_upper_bound(self):
        text = "\n".join(replay_corpus.metric_lines(replay_corpus.metrics(FIXTURE)))
        self.assertIn("upper 95% bound", text)
        self.assertIn("not independent samples", text)
        self.assertIn("read the two parts", text)


class Report(unittest.TestCase):
    def test_markdown_states_the_limits_and_marks_empty_strata(self):
        md = replay_corpus.render_markdown(replay_corpus.metrics(FIXTURE))
        for needle in ("not independent samples", "does not mean the true rate is 0", "no evidence, not 0%", "1/3", "## Not measured"):
            self.assertIn(needle, md)
        self.assertIn("| c | - |", md)

    def test_the_committed_report_is_the_generated_one(self):
        cases = replay_corpus.load_corpus(replay_corpus.DEFAULT_CORPUS)
        m = replay_corpus.metrics((c, a) for c, a, _ in replay_corpus.replay(cases, POL))
        with open(os.path.join(ROOT, "docs", "corpus-report.md"), encoding="utf-8", newline=None) as f:
            committed = f.read()
        self.assertEqual(committed.strip(), replay_corpus.render_markdown(m).strip(),
                         "docs/corpus-report.md is stale: python tools/replay_corpus.py --markdown > docs/corpus-report.md")

    def test_json_and_markdown_flags_keep_the_exit_code_and_print_no_result_line(self):
        for flag in ("--json", "--markdown"):
            p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "replay_corpus.py"), flag], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertNotIn("RESULT:", p.stdout)
        data = json.loads(subprocess.run([sys.executable, os.path.join(ROOT, "tools", "replay_corpus.py"), "--json"], capture_output=True, text=True, encoding="utf-8").stdout)
        self.assertEqual(data["evasion"]["false_allow"], 0)


if __name__ == "__main__":
    unittest.main()
