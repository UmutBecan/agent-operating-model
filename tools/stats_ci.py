#!/usr/bin/env python3
"""Small, dependency-free statistics for reporting what a hand-written corpus can and cannot show.

    wilson(k, n)                  95% Wilson score interval for k successes in n trials
    clopper_pearson_upper(k, n)   exact one-sided upper bound (default 95%): "at most this rate is compatible with k of n"
    rule_of_three(n)              3/n, the rough 95% upper bound when k = 0
    mcnemar_exact(b, c)           exact two-sided p for two policy versions on the same cases (b, c = discordant pairs)
    fmt(k, n)                     "k/n (lo-hi)" in percent, or "no evidence" when n is 0

The corpus is written by one author and its cases are not independent samples: near-duplicate variants of one trick make
every interval narrower than it should be. The numbers describe this corpus, not the field. A rate of 0/n does not mean
the true rate is 0: the upper bound says how large it could still be.

Python standard library only.
"""
import math
from statistics import NormalDist

Z95 = NormalDist().inv_cdf(0.975)


def wilson(k, n, z=Z95):
    """(low, high) Wilson score interval; (0.0, 1.0) when n is 0."""
    if n <= 0:
        return 0.0, 1.0
    if not 0 <= k <= n:
        raise ValueError("k must be between 0 and n")
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    centre = (p + z2 / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / denom
    lo = 0.0 if k == 0 else max(0.0, centre - half)  # exact at the edges: rounding must not push 0 successes above 0
    hi = 1.0 if k == n else min(1.0, centre + half)
    return lo, hi


def _binom_cdf(k, n, p):
    """P(X <= k) for X ~ Binomial(n, p), summed in log space so n in the thousands stays accurate."""
    if p <= 0:
        return 1.0
    if p >= 1:
        return 1.0 if k >= n else 0.0
    lp, lq = math.log(p), math.log1p(-p)
    total = 0.0
    for i in range(0, k + 1):
        total += math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
    return min(1.0, total)


def clopper_pearson_upper(k, n, alpha=0.05):
    """Exact one-sided upper confidence bound for a proportion: the largest rate p with P(X <= k | p) >= alpha."""
    if n <= 0:
        return 1.0
    if not 0 <= k <= n:
        raise ValueError("k must be between 0 and n")
    if k == n:
        return 1.0
    lo, hi = k / n, 1.0
    for _ in range(80):  # bisection on a monotone function
        mid = (lo + hi) / 2
        if _binom_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def rule_of_three(n):
    return 1.0 if n <= 0 else min(1.0, 3.0 / n)


def mcnemar_exact(b, c):
    """Exact two-sided McNemar p-value from the two discordant counts (cases only policy A gets right, only B gets right)."""
    n = b + c
    if n == 0:
        return 1.0
    lo = min(b, c)
    tail = sum(math.comb(n, i) for i in range(0, lo + 1)) / (2 ** n)
    return min(1.0, 2 * tail)


def fmt(k, n):
    """"k/n (lo-hi)" with the Wilson interval in percent, or "k/0 (no evidence)" for an empty stratum."""
    if n <= 0:
        return f"{k}/{n} (no evidence)"
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({lo * 100:.1f}-{hi * 100:.1f}%)"


def fmt_upper(k, n):
    """"upper 95% bound x%" (exact one-sided); "no evidence" for n = 0."""
    if n <= 0:
        return "no evidence"
    return f"upper 95% bound {clopper_pearson_upper(k, n) * 100:.2f}%"
