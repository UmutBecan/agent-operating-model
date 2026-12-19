#!/usr/bin/env python3
"""Ratchet for the bypass corpus: a pull request may add cases and tighten them, never delete or loosen them.

    python tools/corpus_ratchet.py                       # compare the working tree with the merge base of origin/main
    python tools/corpus_ratchet.py --base origin/main    # another base ref
    python tools/corpus_ratchet.py --base-file old.jsonl --head-file new.jsonl   # two files, no git

Violations (exit 1):
    removed            a case id of the base is missing
    command-changed    the command text of an existing id differs (a loosened case can hide as an "edit")
    expected-lowered   `expected` (the minimum tier) went down
    max-raised         `max` (a benign control's ceiling) went up or was removed
    known-over-block   a case became `known_over_block` that was not before
    tool-changed       `tool` differs (a command judged as Bash is not the same case as one judged as PowerShell)

Allowed: new ids, a higher `expected`, a lower `max`, a flag removed. A deliberate retirement needs an allow file
(`--allow-file`, JSON lines of {"id": "...", "reason": "..."}); keep that file under CODEOWNERS, because a waiver
the pull-request author can edit alone is worth nothing.

Exit 2 when the base cannot be read (for example a shallow clone): the check fails closed, it never passes unchecked.
Python standard library only; git is run with an argument list, never through a shell.
"""
import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS_REL = "tests/corpus/bypass_cases.jsonl"


def parse(text, label):
    cases = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if "id" not in row:
            raise ValueError(f"{label}:{n}: missing id")
        if row["id"] in cases:
            raise ValueError(f"{label}:{n}: duplicate id {row['id']}")
        cases[row["id"]] = row
    return cases


def check(base, head, allowed=()):
    """Violations of the ratchet as (id, kind, detail) tuples; `base` and `head` map id to case."""
    allowed = set(allowed)
    out = []
    for cid, b in sorted(base.items()):
        h = head.get(cid)
        if cid in allowed:
            continue
        if h is None:
            out.append((cid, "removed", "case id is missing in the new corpus"))
            continue
        if h.get("command") != b.get("command"):
            out.append((cid, "command-changed", "the command text differs from the base"))
        if h.get("tool") != b.get("tool"):
            out.append((cid, "tool-changed", f"tool {b.get('tool')!r} -> {h.get('tool')!r}"))
        if h.get("expected", 0) < b.get("expected", 0):
            out.append((cid, "expected-lowered", f"{b['expected']} -> {h.get('expected')}"))
        if "max" in b and ("max" not in h or h["max"] > b["max"]):
            out.append((cid, "max-raised", f"{b['max']} -> {h.get('max', 'removed')}"))
        if h.get("known_over_block") and not b.get("known_over_block"):
            out.append((cid, "known-over-block", "newly flagged as a known over-block"))
    return out


def git(*args):
    p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {p.stderr.strip() or 'failed'}")
    return p.stdout


def read_base(ref):
    merge_base = git("merge-base", ref, "HEAD").strip()
    return git("show", f"{merge_base}:{CORPUS_REL}")


def load_allow(path):
    ids = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if line.strip():
                row = json.loads(line)
                if not row.get("id") or not row.get("reason"):
                    raise ValueError(f"{path}:{n}: an allow entry needs an id and a reason")
                ids.append(row["id"])
    return ids


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="origin/main", help="git ref whose merge base with HEAD is the baseline")
    ap.add_argument("--base-file", help="baseline corpus file instead of git")
    ap.add_argument("--head-file", default=os.path.join(ROOT, *CORPUS_REL.split("/")))
    ap.add_argument("--allow-file", help="JSON lines of {id, reason} for deliberate retirements")
    args = ap.parse_args(argv)
    try:
        if args.base_file:
            with open(args.base_file, encoding="utf-8") as f:
                base_text = f.read()
        else:
            base_text = read_base(args.base)
        with open(args.head_file, encoding="utf-8") as f:
            head_text = f.read()
        base, head = parse(base_text, "base"), parse(head_text, "head")
        allowed = load_allow(args.allow_file) if args.allow_file else []
    except Exception as exc:
        print(f"error: cannot read the baseline ({type(exc).__name__}: {exc}); failing closed", file=sys.stderr)
        return 2
    bad = check(base, head, allowed)
    added = len(set(head) - set(base))
    print(f"base: {len(base)} cases, head: {len(head)} cases, added: {added}, violations: {len(bad)}")
    for cid, kind, detail in bad:
        print(f"  [{cid}] {kind}: {detail}")
    print("RESULT: " + ("FAIL" if bad else "PASS"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
