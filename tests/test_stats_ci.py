"""tools/stats_ci.py: the interval and test arithmetic behind the corpus report. Companion to the other test files."""
import math
import os
import sys
import unittest
from fractions import Fraction

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import stats_ci  # noqa: E402


class Wilson(unittest.TestCase):
    def test_zero_failures_upper_bound_matches_the_closed_form(self):
        z2 = stats_ci.Z95 ** 2
        for n in (100, 275, 368):
            lo, hi = stats_ci.wilson(0, n)
            self.assertEqual(lo, 0.0)
            self.assertAlmostEqual(hi, z2 / (n + z2), places=9)
        self.assertAlmostEqual(stats_ci.wilson(0, 100)[1], 0.0370, places=3)

    def test_intervals_stay_inside_zero_and_one_and_contain_the_estimate(self):
        for n in (1, 2, 5, 30, 94, 279):
            for k in range(n + 1):
                lo, hi = stats_ci.wilson(k, n)
                self.assertTrue(0.0 <= lo <= k / n <= hi <= 1.0, (k, n, lo, hi))

    def test_all_successes_have_an_upper_bound_of_one_and_a_lower_bound_below_it(self):
        lo, hi = stats_ci.wilson(50, 50)
        self.assertAlmostEqual(hi, 1.0, places=9)
        self.assertLess(lo, 1.0)

    def test_no_trials_is_no_evidence_not_zero_percent(self):
        self.assertEqual(stats_ci.wilson(0, 0), (0.0, 1.0))
        self.assertIn("no evidence", stats_ci.fmt(0, 0))
        self.assertEqual(stats_ci.fmt_upper(0, 0), "no evidence")

    def test_more_cases_give_a_narrower_interval(self):
        self.assertLess(stats_ci.wilson(0, 400)[1], stats_ci.wilson(0, 100)[1])

    def test_k_outside_the_range_is_refused(self):
        for k, n in ((-1, 5), (6, 5)):
            with self.assertRaises(ValueError):
                stats_ci.wilson(k, n)
            with self.assertRaises(ValueError):
                stats_ci.clopper_pearson_upper(k, n)


class ClopperPearson(unittest.TestCase):
    def test_zero_failures_has_the_closed_form_bound(self):
        for n in (10, 275, 368):
            self.assertAlmostEqual(stats_ci.clopper_pearson_upper(0, n), 1 - 0.05 ** (1 / n), places=6)

    def test_known_value_one_failure_in_ten(self):
        self.assertAlmostEqual(stats_ci.clopper_pearson_upper(1, 10), 0.3942, places=3)

    def test_the_bound_grows_with_the_number_of_failures(self):
        bounds = [stats_ci.clopper_pearson_upper(k, 50) for k in range(0, 10)]
        self.assertEqual(bounds, sorted(bounds))

    def test_degenerate_cases(self):
        self.assertEqual(stats_ci.clopper_pearson_upper(0, 0), 1.0)
        self.assertEqual(stats_ci.clopper_pearson_upper(7, 7), 1.0)

    def test_the_rule_of_three_is_close_to_the_exact_bound_for_large_n(self):
        n = 368
        self.assertAlmostEqual(stats_ci.rule_of_three(n), stats_ci.clopper_pearson_upper(0, n), delta=0.0005)
        self.assertEqual(stats_ci.rule_of_three(300), 0.01)
        self.assertEqual(stats_ci.rule_of_three(0), 1.0)
        self.assertEqual(stats_ci.rule_of_three(2), 1.0)


class McNemar(unittest.TestCase):
    def test_no_discordant_pairs_is_no_difference(self):
        self.assertEqual(stats_ci.mcnemar_exact(0, 0), 1.0)

    def test_values_computed_by_hand(self):
        self.assertAlmostEqual(stats_ci.mcnemar_exact(5, 0), 2 / 32)
        n, lo = 12, 2
        want = 2 * float(Fraction(sum(math.comb(n, i) for i in range(lo + 1)), 2 ** n))
        self.assertAlmostEqual(stats_ci.mcnemar_exact(10, 2), want)

    def test_symmetric_and_capped_at_one(self):
        self.assertEqual(stats_ci.mcnemar_exact(3, 9), stats_ci.mcnemar_exact(9, 3))
        self.assertEqual(stats_ci.mcnemar_exact(4, 4), 1.0)


class Format(unittest.TestCase):
    def test_fmt_shows_count_total_and_interval(self):
        self.assertEqual(stats_ci.fmt(0, 275), "0/275 (0.0-1.4%)")
        self.assertTrue(stats_ci.fmt_upper(0, 275).startswith("upper 95% bound 1.0"))


if __name__ == "__main__":
    unittest.main()
