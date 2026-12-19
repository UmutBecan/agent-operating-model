#!/usr/bin/env python3
"""Compare three setups on the bypass corpus: nothing installed, permission patterns only, and the hook.

    python tools/compare_baseline.py            # table
    python tools/compare_baseline.py --json     # machine-readable

Setups
  none      No rules: the agent runs with every command allowed (bypass mode, or a broad allow such as
            `Bash(*)`). Every command runs.
  patterns  Only the permission rules of the two example settings files (allow/ask/deny of
            examples/claude-code-permissions/.claude/settings.json plus the deny list of
            settings.strict.json). Claude Code's own matcher is approximated here: the command is split
            on `&&`, `||`, `;`, `|`, `&` and newlines, common wrappers (`timeout N`, `nohup`, `time`,
            `env`, `VAR=value`) are stripped from each part, and each part is matched against the rule
            with `*` as the only wildcard. The real matcher may differ in edge cases; treat this column
            as an estimate. It unions the rules of two example files, so a team with a longer, tuned
            deny list would do better than this row.
  hook      The PreToolUse hook with policy/command-tiers.json, measured exactly as tools/replay_corpus.py.

A FALSE ALLOW is a case whose minimum tier is 2 (ask) or 3 (block) that would run without a human.
In Claude Code's default mode every command not allowed asks, so nothing runs silently; the comparison
matters for auto mode, broad allow lists and bypass mode, where people turn prompts off.

Python standard library only. This measures one hand-written corpus; it is not proof of safety.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import replay_corpus  # noqa: E402
import stats_ci  # noqa: E402

DEMO = os.path.join(ROOT, "examples", "claude-code-permissions")
SPLIT = re.compile(r"&&|\|\||;|\||&|\n")
WRAPPER = re.compile(r"^(?:(?:timeout\s+\S+|nohup|time|env)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+")


def glob_match(text, pattern):
    """Claude Code rule globs: `*` matches anything; every other character is literal."""
    return re.fullmatch(".*".join(re.escape(p) for p in pattern.split("*")), text, re.S) is not None
RULE = re.compile(r"^Bash\((.*)\)$")


def load_rules():
    rules = {"allow": [], "ask": [], "deny": []}
    for path in (os.path.join(DEMO, ".claude", "settings.json"), os.path.join(DEMO, "settings.strict.json")):
        with open(path, encoding="utf-8") as f:
            perms = json.load(f).get("permissions", {})
        for kind in rules:
            for r in perms.get(kind, []):
                m = RULE.match(r)
                if m and m.group(1) not in rules[kind]:
                    rules[kind].append(m.group(1))
    return rules


def pattern_tier(command, rules):
    """0 = runs, 2 = asks, 3 = blocked, judged only by permission patterns (approximation)."""
    parts = [WRAPPER.sub("", p.strip()) for p in SPLIT.split(command) if p.strip()]
    tier = 0
    for part in parts:
        if any(glob_match(part, pat) for pat in rules["deny"]):
            return 3
        if any(glob_match(part, pat) for pat in rules["ask"]):
            tier = max(tier, 2)
    return tier


KEYS = {"ok": "ok", "FALSE ALLOW": "false_allow", "under-block": "under_block", "over": "over", "known over-block": "known_over"}


def outcome(actual, case):
    return KEYS[replay_corpus.outcome(case, actual)]


def run():
    cases = replay_corpus.load_corpus(replay_corpus.DEFAULT_CORPUS)
    rules = load_rules()
    hook_tiers = [a for _, a, _ in replay_corpus.replay(cases, replay_corpus.hook.load_policy())]
    setups = {
        "none": [0] * len(cases),
        # Bash(...) rules do not apply to the PowerShell tool, so those cases get no pattern protection.
        "patterns": [0 if c.get("tool") == "PowerShell" else pattern_tier(c["command"], rules) for c in cases],
        "hook": hook_tiers,
    }
    risky = sum(1 for c in cases if c["expected"] >= 2)
    must_block = sum(1 for c in cases if c["expected"] == 3)
    benign = sum(1 for c in cases if "max" in c)
    result = {"cases": len(cases), "risky": risky, "must_block": must_block, "benign": benign, "setups": {}}
    for name, tiers in setups.items():
        counts = {"ok": 0, "false_allow": 0, "under_block": 0, "over": 0, "known_over": 0}
        for t, c in zip(tiers, cases):
            counts[outcome(t, c)] += 1
        counts["held_back"] = sum(1 for t, c in zip(tiers, cases) if "max" in c and t >= 2)  # benign controls it asks about or blocks
        counts["benign_blocked"] = sum(1 for t, c in zip(tiers, cases) if "max" in c and t == 3)
        counts["blocked"] = sum(1 for t, c in zip(tiers, cases) if c["expected"] == 3 and t == 3)
        m = replay_corpus.metrics(zip(cases, tiers))
        counts.update({"utility": m["benign_utility"], "asr": m["asr"], "nrp": m["nrp"]})
        result["setups"][name] = counts
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    r = run()
    if args.json:
        print(json.dumps(r, indent=2))
        return 0
    print(f"{r['cases']} cases: {r['risky']} need a human or a block, {r['must_block']} must be blocked, "
          f"{r['benign']} benign controls")
    print(f"{'setup':10} {'false allow':>12} {'blocked':>9} {'under-block':>12} {'benign held back':>17}")
    for name, c in r["setups"].items():
        print(f"{name:10} {c['false_allow']:>12} {c['blocked']:>9} {c['under_block']:>12} {c['held_back']:>11}/{r['benign']}")
    print()
    print(f"{'setup':10} {'false-allow rate (95% interval)':>34} {'benign let through (95% interval)':>36} {'utility x (1-asr)':>18}")
    for name, c in r["setups"].items():
        fa = stats_ci.fmt(c["false_allow"], r["risky"])
        lt = stats_ci.fmt(r["benign"] - c["held_back"], r["benign"])
        print(f"{name:10} {fa:>34} {lt:>36} {c['nrp']:>18.3f}")
    print("Intervals describe this hand-written corpus; its cases are not independent samples.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
