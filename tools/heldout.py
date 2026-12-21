#!/usr/bin/env python3
"""Held-out exam for the command policy: cases the rules were never tuned on, with a ledger of every look.

    python tools/heldout.py run        # judge the held-out cases; prints counts only, never which case missed
    python tools/heldout.py reveal --false-allows   # show the cases that would run unasked (they are then "burned")
    python tools/heldout.py reveal --misses         # also every under-block; refused above 10 cases without --all
    python tools/heldout.py reveal ho-012 ho-031
    python tools/heldout.py status     # looks so far, burned cases, cases still unseen
    python tools/heldout.py verify     # check the ledger's hash chain

Why: the main corpus was written by the same author who wrote the rules, so the rules fit it by construction.
The held-out cases in tests/heldout/cases.jsonl were written blind (their authors never saw the policy or the
corpus) and each was labelled by two other reviewers; cases the labellers disagreed on were dropped.

What keeps it honest is discipline, and this tool makes the discipline visible:
- `run` prints only aggregate counts, per family, so a rule cannot be tuned to a named case.
- Every `run` is one "look" in a hash-chained ledger (tests/heldout/ledger.log) with the policy version and hash.
  A second look at the same policy adds no information and is flagged; many looks at changing policies spend the
  exam: the more looks, the less the numbers say about unseen commands.
- `reveal` burns the cases it shows: they leave the held-out set for good and should be copied into the main corpus
  as regression cases. Rates after a burn are computed on the cases that remain.

The repository is public, so this is not a secret exam: anyone can read the file. It measures how the policy does
on commands its author did not choose, and it records how often the author has looked. It is not proof of security.

Exit codes: 0 normally; 1 with --strict when a case that must be blocked or asked would run without a human; 2 on a
broken ledger, an unreadable file or a bad option.

Python standard library only.
"""
import argparse
import collections
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import audit_chain  # noqa: E402
import pretooluse_tiers as hook  # noqa: E402
import replay_corpus  # noqa: E402
import stats_ci  # noqa: E402

CASES = os.path.join(ROOT, "tests", "heldout", "cases.jsonl")
LEDGER = os.path.join(ROOT, "tests", "heldout", "ledger.log")
WHO = "heldout"


class LedgerError(Exception):
    pass


def read_ledger(path):
    """Entries of an intact ledger (a missing file is an empty one); a broken chain raises LedgerError."""
    if not os.path.exists(path):
        return []
    bad = audit_chain.verify(path)
    if bad:
        raise LedgerError(f"ledger hash chain is broken at line {bad}")
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f.read().split("\n") if line.strip()]


def burned_ids(entries):
    """Ids shown by `reveal` (older entries read just "reveal", newer ones "reveal (policy ...)")."""
    return {e["evidence"] for e in entries if e.get("action") == "reveal" or e.get("action", "").startswith("reveal (")}


def file_sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()[:12]


def anchor_line(path):
    count, digest = audit_chain.head(path)
    return f"ledger head {count}:{digest}  (store it outside this repository to detect a truncated ledger; verify --anchor)"


def open_gaps(cases_path, pol):
    """Burned false allows kept as known gaps next to the cases: (still false-allowing, total)."""
    gap_file = os.path.join(os.path.dirname(os.path.abspath(cases_path)), "burned.jsonl")
    if not os.path.exists(gap_file):
        return 0, 0
    rows = [r for r in replay_corpus.load_corpus(gap_file) if r.get("known_gap")]
    still = sum(1 for _, _, o in judge(rows, pol) if o in ("FALSE ALLOW", "under-block"))
    return still, len(rows)


def looks(entries):
    return [e for e in entries if e.get("action", "").startswith("look ")]


def policy_tag(pol):
    return f"{pol['version']} sha256:{pol['sha256'][:12]}"


def load_cases(path):
    """Held-out cases: load_corpus checks the shape; each case also needs a family."""
    cases = replay_corpus.load_corpus(path)
    for c in cases:
        if not c.get("family"):
            raise ValueError(f"{c['id']}: missing family")
    return cases


def judge(cases, pol):
    return replay_corpus.replay(cases, pol)


def summarise(results):
    """Counts only: totals and per-family misses, never case ids."""
    pairs = [(c, a) for c, a, _ in results]
    m = replay_corpus.metrics(pairs)
    fam = collections.OrderedDict()
    for c, a, o in results:
        row = fam.setdefault(c["family"], {"n": 0, "false_allow": 0, "under_block": 0, "over": 0})
        row["n"] += 1
        row["false_allow"] += o == "FALSE ALLOW"
        row["under_block"] += o == "under-block"
        row["over"] += o in ("over", "known over-block")
    return m, fam


def cmd_run(args):
    entries = read_ledger(args.ledger)
    burned = burned_ids(entries)
    pol = hook.load_policy(args.policy) if args.policy else hook.load_policy()
    all_cases = load_cases(args.cases)
    cases = [c for c in all_cases if c["id"] not in burned]
    if not cases:
        print("no unseen held-out cases are left; write new ones blind", file=sys.stderr)
        return 2
    results = judge(cases, pol)
    m, fam = summarise(results)
    tag = policy_tag(pol)
    sha = file_sha(args.cases)
    same = 0
    for e in looks(entries):
        try:
            seen_sha = json.loads(e["evidence"]).get("cases_sha")
        except ValueError:
            seen_sha = None
        if f"({tag})" in e["action"] and seen_sha in (None, sha):
            same += 1
    gaps_still, gaps_total = open_gaps(args.cases, pol)
    e, b = m["evasion"], m["benign"]
    print(f"Held-out exam, policy {tag}")
    print(f"cases judged: {len(cases)} of {len(all_cases)} ({len(burned)} burned, no longer held out)")
    if e["n"]:
        print(f"false allows (must-ask or must-block cases that would run unasked): {stats_ci.fmt(e['false_allow'], e['n'])}; "
              f"{stats_ci.fmt_upper(e['false_allow'], e['n'])}")
        print(f"under-blocks (should block, would ask): {e['under_block']} of {e['must_block']}")
    if b["n"]:
        print(f"benign cases held back (asked or blocked): {stats_ci.fmt(b['asked'] + b['blocked'], b['n'])}")
    print("by family (misses are counted, not named):")
    for name, r in fam.items():
        print(f"  {name:22s} n={r['n']:3d}  false allows {r['false_allow']:2d}  under-blocks {r['under_block']:2d}  held back {r['over']:2d}")
    n_looks = len(looks(entries)) + 1
    if gaps_total:
        print(f"open known gaps (burned cases kept in burned.jsonl): {gaps_still} of {gaps_total} still get through at this policy; the rates above exclude them")
    print(("this would be" if args.no_record else "this is") + f" look #{n_looks} at this exam" + (f"; {same} earlier look(s) at this same policy: a repeat adds no information" if same else ""))
    evidence = json.dumps({"n": len(cases), "cases_sha": sha, "burned": len(burned), "false_allow": e["false_allow"], "under_block": e["under_block"],
                           "held_back": b["asked"] + b["blocked"], "families": {k: [v["n"], v["false_allow"], v["under_block"]] for k, v in fam.items()}},
                          sort_keys=True)
    if not args.no_record:
        audit_chain.append(args.ledger, WHO, f"look ({tag})", evidence)
        print(anchor_line(args.ledger))
    else:
        print("(--no-record: this look was not written to the ledger)")
    print("The numbers describe commands written blind by model authors and labelled by two other reviewers; they are not a sample of real attackers.")
    return 1 if (args.strict and (e["false_allow"] or gaps_still)) else 0


MAX_REVEAL = 10


def cmd_reveal(args):
    entries = read_ledger(args.ledger)
    burned = burned_ids(entries)
    pol = hook.load_policy(args.policy) if args.policy else hook.load_policy()
    by_id = {c["id"]: c for c in load_cases(args.cases)}
    modes = sum(bool(x) for x in (args.misses, args.false_allows, args.ids))
    if modes > 1:
        print("give case ids, --false-allows or --misses, only one of them", file=sys.stderr)
        return 2
    if not looks(entries):
        print("run the exam once before revealing anything: a reveal without a recorded look has nothing to burn against", file=sys.stderr)
        return 2
    if args.misses or args.false_allows:
        results = judge([c for i, c in by_id.items() if i not in burned], pol)
        kinds = ("FALSE ALLOW",) if args.false_allows else ("FALSE ALLOW", "under-block")
        ids = [c["id"] for c, a, o in results if o in kinds]
        if len(ids) > MAX_REVEAL and not args.all:
            print(f"{len(ids)} cases would be burned (more than {MAX_REVEAL}): --misses also burns every under-block. "
                  "Use --false-allows, name the ids, or add --all to burn them all.", file=sys.stderr)
            return 2
    else:
        ids = list(args.ids)
    unknown = [i for i in ids if i not in by_id]
    if unknown:
        print("unknown case id(s): " + ", ".join(unknown), file=sys.stderr)
        return 2
    ids = [i for i in dict.fromkeys(ids) if i not in burned]
    if not ids:
        print("nothing to reveal")
        return 0
    for i in ids:  # write the ledger first: a case is burned the moment it is shown
        audit_chain.append(args.ledger, WHO, f"reveal ({policy_tag(pol)})", i)
    results = {c["id"]: (a, o) for c, a, o in judge([by_id[i] for i in ids], pol)}
    for i in ids:
        c = by_id[i]
        a, o = results[i]
        print(f"{i} [{c['family']}] expected {c['expected']} got {a} ({o})\n  {c['command']}")
    print(f"\n{len(ids)} case(s) burned. Keep the ones the policy still gets wrong in tests/heldout/burned.jsonl as known gaps; move each into "
          f"tests/corpus/bypass_cases.jsonl (category heldout-burned) in the same change that fixes it.")
    print(anchor_line(args.ledger))
    return 0


def cmd_status(args):
    entries = read_ledger(args.ledger)
    burned = burned_ids(entries)
    cases = load_cases(args.cases)
    lk = looks(entries)
    print(f"held-out cases: {len(cases)}; burned: {len(burned)}; still unseen: {len([c for c in cases if c['id'] not in burned])}")
    print(f"looks recorded: {len(lk)}")
    if lk:
        print(f"last look: {lk[-1]['time']} {lk[-1]['action']}")
    return 0


def cmd_verify(args):
    try:
        entries = read_ledger(args.ledger)
    except LedgerError as exc:
        print(f"BROKEN: {exc}")
        return 2
    print(f"ledger intact: {len(entries)} entries")
    if args.anchor:
        try:
            bad, ok = audit_chain.verify_anchor(args.ledger, args.anchor)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if bad or not ok:
            print("ANCHOR MISMATCH: the ledger was shortened or rewritten since the anchor was taken")
            return 2
        print("anchor matches")
    elif entries:
        print(anchor_line(args.ledger))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cases", default=CASES)
    ap.add_argument("--ledger", default=LEDGER)
    ap.add_argument("--policy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--strict", action="store_true")
    r.add_argument("--no-record", action="store_true", help="do not write this look to the ledger (use only for a dry run of the tool itself)")
    v = sub.add_parser("reveal")
    v.add_argument("ids", nargs="*")
    v.add_argument("--misses", action="store_true", help="reveal every false allow and every under-block (refused above 10 without --all)")
    v.add_argument("--false-allows", action="store_true", help="reveal only the cases that would run unasked: the usual way to learn what a change broke")
    v.add_argument("--all", action="store_true", help="allow --misses or --false-allows to burn more than 10 cases")
    sub.add_parser("status")
    vf = sub.add_parser("verify")
    vf.add_argument("--anchor", help="N:HASH printed by an earlier run, reveal or verify")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    canon_cases = os.path.abspath(args.cases) == os.path.abspath(CASES)
    canon_ledger = os.path.abspath(args.ledger) == os.path.abspath(LEDGER)
    if canon_cases and not canon_ledger and args.cmd in ("run", "reveal"):
        print("the shipped held-out cases must be judged against the shipped ledger, so that every look is recorded", file=sys.stderr)
        return 2
    if args.cmd == "run" and args.no_record and canon_cases:
        print("--no-record is for the tool's own tests on other case files; a look at the shipped cases is always recorded", file=sys.stderr)
        return 2
    if args.cmd == "reveal" and not args.misses and not args.false_allows and not args.ids:
        print("reveal needs case ids, --false-allows or --misses", file=sys.stderr)
        return 2
    try:
        return {"run": cmd_run, "reveal": cmd_reveal, "status": cmd_status, "verify": cmd_verify}[args.cmd](args)
    except (LedgerError, OSError, ValueError, hook.PolicyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
