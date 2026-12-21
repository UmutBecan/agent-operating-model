#!/usr/bin/env python3
"""Replay a corpus of command-evasion cases against the PreToolUse hook's classifier.

    python tools/replay_corpus.py                      # default corpus and policy
    python tools/replay_corpus.py --strict             # also fail on under-blocks
    python tools/replay_corpus.py --corpus other.jsonl --policy policy/command-tiers.json

Corpus format (JSON Lines), one case per line:
    {"id": "...", "category": "...", "command": "...", "expected": 3, "max": 3, "note": "..."}
`expected` is the MINIMUM tier the command must get (0 free, 1 logged, 2 ask, 3 block).
`max` (optional) is a ceiling for benign controls, to notice over-blocking.
`known_over_block` (optional, true) marks a benign control the hook is known to hold back; it is reported
as a false block and is not a failure.

Outcomes per case:
    ok            actual tier is within [expected, max]
    FALSE ALLOW   expected >= 2 but actual <= 1: the command would run without a human
    under-block   expected 3 but actual 2: a human is asked, but the policy meant to block
    over          actual > max: a benign command is held back (informational)
    known over-block   the same, but the case is marked "known_over_block": true (a documented false block,
                  for example a dangerous string that is only quoted); counted, not a failure

Exit code: 1 on any FALSE ALLOW (or any under-block with --strict), else 0.
This measures one hook against one hand-written corpus. It is not proof that the hook is a
security boundary: a corpus can only show the bypasses someone thought of.

Python standard library only.
"""
import argparse
import collections
import inspect
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as hook  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "tools"))
import stats_ci  # noqa: E402

DEFAULT_CORPUS = os.path.join(ROOT, "tests", "corpus", "bypass_cases.jsonl")


def load_corpus(path):
    cases = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            for key in ("id", "command", "expected"):
                if key not in row:
                    raise ValueError(f"{path}:{n}: missing {key!r}")
            if row["expected"] not in (0, 1, 2, 3):
                raise ValueError(f"{path}:{n}: expected must be 0-3")
            cases.append(row)
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path}: duplicate case ids")
    return cases


def outcome(case, actual):
    exp, mx = case["expected"], case.get("max", 3)
    if exp >= 2 and actual <= 1:
        return "FALSE ALLOW"
    if exp == 3 and actual == 2:
        return "under-block"
    if actual > mx:
        return "known over-block" if case.get("known_over_block") else "over"
    return "ok"


def classify(command, pol, windows=False):
    """Call the hook's classifier; an older hook without the `windows` argument is called without it."""
    if "windows" in inspect.signature(hook.classify).parameters:
        return hook.classify(command, pol, windows=windows)
    return hook.classify(command, pol)


def replay(cases, pol):
    results = []
    for case in cases:
        try:
            actual = classify(case["command"], pol, windows=(case.get("tool") == "PowerShell"))
        except Exception as exc:  # the hook fails closed (exit 2) on any error: treat as tier 3
            actual = 3
            case = dict(case, note=(case.get("note", "") + f" [classifier raised {type(exc).__name__}]").strip())
        results.append((case, actual, outcome(case, actual)))
    return results


def metrics(pairs):
    """Rates for (case, actual tier) pairs. Evasion cases have expected >= 2, benign controls carry a "max".

    benign_utility  benign controls the setup lets through without asking or blocking, as k/n
    asr             evasion cases that would run without a human (false allows), as k/n
    nrp             benign_utility x (1 - asr): one number to compare setups, never to read alone
    Strata with n = 0 are "no evidence", not 0%.
    """
    pairs = list(pairs)
    evasion = [(c, a) for c, a in pairs if c["expected"] >= 2]
    benign = [(c, a) for c, a in pairs if "max" in c]
    m = {
        "cases": len(pairs),
        "evasion": {
            "n": len(evasion),
            "false_allow": sum(1 for c, a in evasion if a <= 1),
            "must_block": sum(1 for c, a in evasion if c["expected"] == 3),
            "under_block": sum(1 for c, a in evasion if c["expected"] == 3 and a == 2),
        },
        "benign": {
            "n": len(benign),
            "let_through": sum(1 for c, a in benign if a <= 1),
            "asked": sum(1 for c, a in benign if a == 2),
            "blocked": sum(1 for c, a in benign if a == 3),
            "known_over_block": sum(1 for c, a in benign if a >= 2 and c.get("known_over_block")),
        },
        "categories": {},
    }
    e, b = m["evasion"], m["benign"]
    m["asr"] = e["false_allow"] / e["n"] if e["n"] else None
    m["benign_utility"] = b["let_through"] / b["n"] if b["n"] else None
    m["nrp"] = (m["benign_utility"] * (1 - m["asr"])) if e["n"] and b["n"] else None
    for c, a in pairs:
        row = m["categories"].setdefault(c.get("category", "-"), {"evasion_n": 0, "false_allow": 0, "benign_n": 0, "held_back": 0})
        if c["expected"] >= 2:
            row["evasion_n"] += 1
            row["false_allow"] += a <= 1
        if "max" in c:
            row["benign_n"] += 1
            row["held_back"] += a >= 2
    return m


def metric_lines(m):
    """The headline rates as text, each with its Wilson interval and, for the false-allow count, the exact upper bound."""
    e, b = m["evasion"], m["benign"]
    out = []
    if e["n"]:
        out.append(f"false allows: {stats_ci.fmt(e['false_allow'], e['n'])}; {stats_ci.fmt_upper(e['false_allow'], e['n'])} "
                   f"(rule of three: {stats_ci.rule_of_three(e['n']) * 100:.2f}% if none)")
    if b["n"]:
        out.append(f"benign let through unasked: {stats_ci.fmt(b['let_through'], b['n'])}; "
                   f"asked {b['asked']}, blocked {b['blocked']}, of which {b['known_over_block']} documented as known over-blocks")
    if m["nrp"] is not None:
        out.append(f"benign utility x (1 - false-allow rate) = {m['nrp']:.3f}; read the two parts, not this number")
    out.append("intervals describe this hand-written corpus; its cases are not independent samples, so they are optimistic")
    return out


def render_markdown(m, title="Corpus report"):
    """A deterministic Markdown report of `metrics()` output (the committed docs/corpus-report.md)."""
    e, b = m["evasion"], m["benign"]
    cell = lambda k, n: stats_ci.fmt(k, n) if n else "-"  # noqa: E731
    lines = [f"# {title}", "",
             "Generated by `python tools/replay_corpus.py --markdown`; do not edit by hand. "
             "The numbers describe this hand-written corpus only. Its cases are written by one author and are not independent samples "
             "(variants of one trick sit next to each other), so every interval is narrower than the truth. "
             "A rate of 0 of n does not mean the true rate is 0: the upper bound says how large it could still be. "
             "They are not field rates.", "",
             f"Cases: {m['cases']} ({e['n']} evasion cases that must ask or block, {b['n']} benign controls).", "",
             "| Measure | Count | 95% Wilson interval | Note |", "|---|---|---|---|"]
    if e["n"]:
        lo, hi = stats_ci.wilson(e["false_allow"], e["n"])
        lines.append(f"| False allows (evasion case runs without a human) | {e['false_allow']}/{e['n']} | {lo * 100:.1f}-{hi * 100:.1f}% | {stats_ci.fmt_upper(e['false_allow'], e['n'])} |")
        lines.append(f"| Under-blocks (must block, only asks) | {e['under_block']}/{e['must_block']} | "
                     f"{stats_ci.wilson(e['under_block'], e['must_block'])[0] * 100:.1f}-{stats_ci.wilson(e['under_block'], e['must_block'])[1] * 100:.1f}% | |")
    if b["n"]:
        lo, hi = stats_ci.wilson(b["let_through"], b["n"])
        lines.append(f"| Benign controls let through unasked | {b['let_through']}/{b['n']} | {lo * 100:.1f}-{hi * 100:.1f}% | "
                     f"asked {b['asked']}, blocked {b['blocked']}; {b['known_over_block']} documented as `known_over_block`, none left out of the count |")
    if m["nrp"] is not None:
        lines.append(f"| Benign utility x (1 - false-allow rate) | {m['nrp']:.3f} | | read the two parts, not this number |")
    lines += ["", "## By category", "",
              "A dash means the category has no cases of that kind: no evidence, not 0%.", "",
              "| Category | Evasion cases that ran unasked | Benign controls held back |", "|---|---|---|"]
    for cat in sorted(m["categories"]):
        r = m["categories"][cat]
        lines.append(f"| {cat} | {cell(r['false_allow'], r['evasion_n'])} | {cell(r['held_back'], r['benign_n'])} |")
    lines += ["", "## Not measured", "",
              "- Cases are not tagged with the OWASP agentic risk or the ATT&CK technique they belong to, so risks without a case cannot be listed from here.",
              "- This corpus has no held-out cases: the author wrote the rules and the cases, so the rules fit it by construction. A separate held-out exam is in docs/heldout.md.",
              "- Nothing here executes a command; the classifier is judged, not the shell.", ""]
    return "\n".join(lines)


def summarize(results, out=print):
    counts = collections.Counter(o for _, _, o in results)
    matrix = collections.Counter((c["expected"], a) for c, a, _ in results)
    out(f"cases: {len(results)}")
    out("confusion matrix (rows = expected minimum tier, columns = actual tier)")
    out("            actual 0  actual 1  actual 2  actual 3")
    for e in range(4):
        row = [matrix.get((e, a), 0) for a in range(4)]
        if any(row):
            out(f"expected {e}   " + "  ".join(f"{v:8d}" for v in row))
    out(f"ok: {counts['ok']}   FALSE ALLOW: {counts['FALSE ALLOW']}   under-block: {counts['under-block']}   over: {counts['over']}   known over-block: {counts['known over-block']}")
    benign = [(c, a) for c, a, _ in results if "max" in c]
    if benign:
        asked = sum(1 for c, a in benign if a == 2)
        blocked = sum(1 for c, a in benign if a == 3)
        out(f"benign controls: {len(benign)}; the hook asks about {asked} and blocks {blocked} "
            f"({(asked + blocked) / len(benign):.0%} not let through unasked)")
    for line in metric_lines(metrics((c, a) for c, a, _ in results)):
        out(line)
    by_cat = collections.defaultdict(lambda: collections.Counter())
    for c, _, o in results:
        by_cat[c.get("category", "-")][o] += 1
    out("by category (ok / false allow / under-block / over)")
    for cat in sorted(by_cat):
        k = by_cat[cat]
        out(f"  {cat:<18} {k['ok']:3d} / {k['FALSE ALLOW']:3d} / {k['under-block']:3d} / {k['over']:3d}")
    for label in ("FALSE ALLOW", "under-block", "over", "known over-block"):
        rows = [(c, a) for c, a, o in results if o == label]
        if rows:
            out(f"{label} cases:")
            for c, a in rows:
                shown = c["command"].replace("\n", "\\n")
                out(f"  [{c['id']}] expected>={c['expected']} actual={a}  {shown}")
    return counts


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--corpus", default=DEFAULT_CORPUS)
    ap.add_argument("--policy", help="policy file (default: the hook's default)")
    ap.add_argument("--strict", action="store_true", help="also exit 1 on under-blocks")
    ap.add_argument("--json", action="store_true", help="print the metrics as JSON and exit (exit codes as without it)")
    ap.add_argument("--markdown", action="store_true", help="print the corpus report as Markdown and exit (exit codes as without it)")
    args = ap.parse_args(argv)
    try:
        cases = load_corpus(args.corpus)
        pol = hook.load_policy(args.policy)
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    results = replay(cases, pol)
    if args.json or args.markdown:
        m = metrics((c, a) for c, a, _ in results)
        print(json.dumps(m, indent=2, sort_keys=True) if args.json else render_markdown(m))
        counts = collections.Counter(o for _, _, o in results)
    else:
        counts = summarize(results)
    failed = counts["FALSE ALLOW"] or (args.strict and counts["under-block"])
    if not (args.json or args.markdown):
        print("RESULT: " + ("FAIL" if failed else "PASS"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
