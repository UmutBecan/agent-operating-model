#!/usr/bin/env python3
"""Policy diff: a change to policy/command-tiers.json may add or tighten rules, never loosen them unnoticed.

    python tools/policy_diff.py                          # working tree against the merge base with origin/main
    python tools/policy_diff.py --base origin/main
    python tools/policy_diff.py --base-policy old.json --head-policy new.json     # two files, no git

Two checks:
  static    a rule, tool rule, path rule or check of the base is gone, its tier went down, a path rule moved from block to ask,
            or `default_tier` went down. A changed regex is reported as a note only: whether it loosens the rule is
            decided by the dynamic check.
  dynamic   every command of the corpus is classified under the base policy and the head policy with the head's hook
            code; any command whose tier went DOWN is a violation. This is a sample, not a proof: a command that is
            not in the corpus can still change tier.

A deliberate loosening is accepted only when `policy/accepted-loosening.json` lists it under the head policy's version:
{"1.10.0": {"reason": "...", "cases": {"corpus-id": [tier before, tier after]}}}. Each case must match exactly; a case
that is listed but did not change is reported as stale; any other lower tier still fails. The file is part of the
change, so the reviewer sees what was loosened and why.

Exit 1 on a violation, 2 when the base cannot be read or loaded (a shallow clone, for example): the check fails
closed. Python standard library only; git is run with an argument list, never through a shell.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import replay_corpus  # noqa: E402

POLICY_REL = "policy/command-tiers.json"
PATH_KIND_RANK = {"protected": 2, "blocked": 3}


def _by_id(items):
    return {x["id"]: x for x in items if isinstance(x, dict) and "id" in x}


def static_diff(base, head):
    """(violations, notes) from two parsed policies; each is a (id, kind, detail) tuple."""
    bad, notes = [], []
    if head.get("default_tier", 2) < base.get("default_tier", 2):
        bad.append(("default_tier", "default-lowered", f"{base.get('default_tier')} -> {head.get('default_tier')}"))
    for section in ("rules", "checks", "tools"):
        b, h = (_by_id((p.get("tools") or {}).get("rules", []) if section == "tools" else p.get(section, [])) for p in (base, head))
        for rid, rule in sorted(b.items()):
            new = h.get(rid)
            if new is None:
                bad.append((rid, f"{section}-removed", "the rule is gone"))
                continue
            if new.get("tier", 0) < rule.get("tier", 0):
                bad.append((rid, "tier-lowered", f"{rule.get('tier')} -> {new.get('tier')}"))
            if new.get("pattern") != rule.get("pattern"):
                notes.append((rid, "pattern-changed", "regex differs; the dynamic check decides whether it loosens"))
    b, h = _by_id(base.get("path_rules", [])), _by_id(head.get("path_rules", []))
    for rid, rule in sorted(b.items()):
        new = h.get(rid)
        if new is None:
            bad.append((rid, "path-rule-removed", "the path rule is gone"))
            continue
        if PATH_KIND_RANK.get(new.get("kind"), 0) < PATH_KIND_RANK.get(rule.get("kind"), 0):
            bad.append((rid, "path-kind-lowered", f"{rule.get('kind')} -> {new.get('kind')}"))
        if new.get("pattern") != rule.get("pattern"):
            notes.append((rid, "pattern-changed", "regex differs; the dynamic check decides whether it loosens"))
    return bad, notes


def dynamic_diff(cases, base_tiers, head_tiers):
    """Cases whose tier went down: (id, base tier, head tier)."""
    return [(c["id"], b, h) for c, b, h in zip(cases, base_tiers, head_tiers) if h < b]


def accepted_loosening(path, version):
    """{case id: (before, after)} accepted for this policy version, and the reason text. Missing file or version: none."""
    try:
        with open(path, encoding="utf-8") as f:
            entry = json.load(f).get(str(version))
    except (OSError, ValueError):
        return {}, ""
    if not isinstance(entry, dict) or not isinstance(entry.get("cases"), dict):
        return {}, ""
    out = {}
    for cid, pair in entry["cases"].items():
        if isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, int) for x in pair):
            out[cid] = (pair[0], pair[1])
    return out, str(entry.get("reason", ""))


def tiers_under(policy_text, cases, strict=True):
    """Classify every case under a policy given as text (written to a temp file, since the hook loads files).
    The baseline is read with strict=False: it was valid under the loader of its own time, and a loader that got stricter
    must not turn every later comparison into an error. The head side is always strict."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "policy.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(policy_text)
        pol = replay_corpus.hook.load_policy(path, strict=strict)
        out = []
        for c in cases:
            try:
                out.append(replay_corpus.classify(c["command"], pol, windows=(c.get("tool") == "PowerShell")))
            except Exception:  # the hook fails closed on an error: tier 3
                out.append(3)
        return out


def git(*args):
    p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {p.stderr.strip() or 'failed'}")
    return p.stdout


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--base-policy", help="baseline policy file instead of git")
    ap.add_argument("--head-policy", default=os.path.join(ROOT, *POLICY_REL.split("/")))
    ap.add_argument("--corpus", default=replay_corpus.DEFAULT_CORPUS)
    args = ap.parse_args(argv)
    try:
        if args.base_policy:
            with open(args.base_policy, encoding="utf-8") as f:
                base_text = f.read()
        else:
            base_text = git("show", f"{git('merge-base', args.base, 'HEAD').strip()}:{POLICY_REL}")
        with open(args.head_policy, encoding="utf-8") as f:
            head_text = f.read()
        base, head = json.loads(base_text), json.loads(head_text)
        cases = replay_corpus.load_corpus(args.corpus)
        base_tiers, head_tiers = tiers_under(base_text, cases, strict=False), tiers_under(head_text, cases)
    except Exception as exc:
        print(f"error: cannot compare with the baseline ({type(exc).__name__}: {exc}); failing closed", file=sys.stderr)
        return 2
    bad, notes = static_diff(base, head)
    down = dynamic_diff(cases, base_tiers, head_tiers)
    accepted, reason = accepted_loosening(os.path.join(os.path.dirname(os.path.abspath(args.head_policy)), "accepted-loosening.json"),
                                          head.get("version"))
    allowed = [(cid, b, h) for cid, b, h in down if accepted.get(cid) == (b, h)]
    down = [d for d in down if d not in allowed]
    stale = sorted(set(accepted) - {cid for cid, _, _ in allowed})
    print(f"policy {base.get('version')} -> {head.get('version')}: {len(bad)} static violations, "
          f"{len(down) + len(allowed)} of {len(cases)} corpus commands got a lower tier ({len(allowed)} accepted)")
    for rid, kind, detail in bad:
        print(f"  [{rid}] {kind}: {detail}")
    for rid, kind, detail in notes:
        print(f"  note [{rid}] {kind}: {detail}")
    for cid, b, h in down:
        print(f"  [{cid}] tier {b} -> {h}")
    if allowed:
        print(f"  accepted loosening ({len(allowed)}): {reason or 'no reason given'}")
        for cid, b, h in allowed:
            print(f"    [{cid}] tier {b} -> {h}")
    for cid in stale:
        print(f"  note [{cid}] listed as accepted loosening but its tier did not go down")
    print("The dynamic check is a sample of the corpus, not a proof for every command.")
    failed = bool(bad or down)
    print("RESULT: " + ("FAIL" if failed else "PASS"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
