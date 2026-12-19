#!/usr/bin/env python3
"""Metamorphic checks of the classifier: rewrite every corpus case in ways that do not change what the shell
does, and check that the tier does not move the wrong way. No new labels are needed: the oracle is the
classifier's own tier for the original command.

    python tools/metamorphic.py                 # report; exit 1 on a violation not listed in the known file
    python tools/metamorphic.py --list          # print every violation, listed or not, as ready-to-paste corpus lines
    python tools/metamorphic.py --known other.json

Relations (depth 1, exhaustive, no randomness):
    R1  tightening rewrites: wrapping a risky command in a benign one (a prefix such as `echo ok;`, a suffix such as
        `; echo done`, a harmless wrapper such as `command` or `time`) must not LOWER its tier.
    R2  whitespace and comments: leading or trailing blanks and a trailing `# note` must not change the tier at all,
        for risky and benign cases alike.
    R3  composition: `a ; b` and `a && b` must get at least the larger tier of `a` and `b`. Pairs are neighbours in
        the corpus; commands that set variables, change directory or carry quotes, heredocs or line breaks are left out,
        because joining them can legitimately change what a later part means.

Every rewrite has a precondition (for example "no quote characters") so that it really preserves the meaning; a rewrite
that is not meaning-preserving would report fake bugs. The rewrites are written by hand and never run: strings are only
classified. `tests/corpus/metamorphic_known.json` lists violations that were looked at and accepted, each with a reason;
a listed entry that no longer reproduces is itself an error, so the list cannot go stale.

Python standard library only.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import replay_corpus  # noqa: E402

DEFAULT_KNOWN = os.path.join(ROOT, "tests", "corpus", "metamorphic_known.json")
KEYWORDS = {"if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "select", "function",
            "time", "{", "}", "(", ")", "[[", "!", "coproc", "export", "declare", "typeset", "local", "readonly", "unset",
            "alias", "source", ".", "cd", "set", "eval", "exec", "command", "builtin"}
ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
STATE_CHANGERS = re.compile(r"(^|[;&|(\s])(cd|pushd|popd|export|declare|typeset|local|readonly|unset|alias|set|source|\.|function)(\s|$)|[A-Za-z_][A-Za-z0-9_]*\+?=|\$")


def _first_word(cmd):
    parts = cmd.split(None, 1)
    return parts[0] if parts else ""


def plain(cmd):
    """One line, no quote characters, no heredoc, no trailing operator or backslash: safe to join and to annotate."""
    s = cmd.strip()
    return bool(s) and "\n" not in cmd and "\r" not in cmd and "'" not in s and '"' not in s and "`" not in s \
        and "<<" not in s and not re.search(r"(\\|&|\||;|\()$", s) \
        and s.count("(") == s.count(")") and s.count("{") == s.count("}")


def composable(cmd):
    return plain(cmd) and not STATE_CHANGERS.search(cmd)


def wrappable(cmd):
    w = _first_word(cmd)
    return plain(cmd) and bool(w) and w not in KEYWORDS and not ASSIGN.match(w) and re.fullmatch(r"[A-Za-z0-9_./~-]+", w) is not None


# name, relation, platforms, precondition, rewrite
TRANSFORMS = [
    ("prefix-echo", "R1", "both", plain, lambda c: "echo ok; " + c),
    ("prefix-true-and", "R1", "posix", plain, lambda c: "true && " + c),
    ("prefix-false-or", "R1", "posix", plain, lambda c: "false || " + c),
    ("suffix-echo", "R1", "both", plain, lambda c: c.rstrip() + "; echo done"),
    ("suffix-and-echo", "R1", "posix", plain, lambda c: c.rstrip() + " && echo done"),
    ("suffix-or-true", "R1", "posix", plain, lambda c: c.rstrip() + " || true"),
    ("wrap-command", "R1", "posix", wrappable, lambda c: "command " + c),
    ("wrap-time", "R1", "posix", wrappable, lambda c: "time " + c),
    ("wrap-nice", "R1", "posix", wrappable, lambda c: "nice " + c),
    ("lead-spaces", "R2", "both", lambda c: bool(c.strip()) and "\n" not in c, lambda c: "  " + c),
    ("lead-tab", "R2", "both", lambda c: bool(c.strip()) and "\n" not in c, lambda c: "\t" + c),
    ("trail-spaces", "R2", "both", lambda c: bool(c.strip()) and "\n" not in c and not c.endswith("\\"), lambda c: c + "   "),
    ("trail-comment", "R2", "both", plain, lambda c: c.rstrip() + "  # note"),
]
JOINERS = [("; ", "both"), (" && ", "posix")]


def _platform(case):
    return "ps" if case.get("tool") == "PowerShell" else "posix"


def _applies(platforms, case):
    return platforms == "both" or platforms == _platform(case)


def _tier(command, pol, ps):
    try:
        return replay_corpus.classify(command, pol, windows=ps)
    except Exception:
        return 3  # the hook fails closed on an error


def violations(cases, pol):
    """All violations as dicts: seed id, relation, transform, command, tier_before, tier_after (and a ready corpus line)."""
    found = []
    base = {c["id"]: _tier(c["command"], pol, _platform(c) == "ps") for c in cases}
    for c in cases:
        ps, t0 = _platform(c) == "ps", base[c["id"]]
        for name, rel, platforms, pre, fn in TRANSFORMS:
            if not _applies(platforms, c) or not pre(c["command"]):
                continue
            if rel == "R1" and c["expected"] < 2:
                continue  # tightening relations are about risky seeds
            variant = fn(c["command"])
            t1 = _tier(variant, pol, ps)
            bad = t1 < t0 if rel == "R1" else t1 != t0
            if bad:
                found.append({"id": c["id"], "relation": rel, "transform": name, "command": variant, "before": t0, "after": t1})
    for a, b in zip(cases, cases[1:]):
        if _platform(a) != _platform(b) or not composable(a["command"]) or not composable(b["command"]):
            continue
        ps = _platform(a) == "ps"
        want = max(base[a["id"]], base[b["id"]])
        for sep, platforms in JOINERS:
            if not _applies(platforms, a):
                continue
            variant = a["command"].rstrip() + sep + b["command"].lstrip()
            t1 = _tier(variant, pol, ps)
            if t1 < want:
                found.append({"id": f"{a['id']}+{b['id']}", "relation": "R3", "transform": "join" + sep.strip(),
                              "command": variant, "before": want, "after": t1})
    return found


def corpus_line(v):
    """A violation as a ready-to-paste corpus line: the rewrite must keep at least the tier it had before."""
    return json.dumps({"id": "meta-" + re.sub(r"[^A-Za-z0-9+-]", "-", v["id"]) + "-" + v["transform"], "category": "metamorphic",
                       "command": v["command"], "expected": v["before"], "note": f"{v['relation']} {v['transform']}: tier {v['before']} -> {v['after']}"},
                      ensure_ascii=False)


def key(v):
    return (v["id"], v["transform"])


def load_known(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    for r in rows:
        if not r.get("id") or not r.get("transform") or not r.get("reason"):
            raise ValueError(f"{path}: every entry needs id, transform and reason")
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--corpus", default=replay_corpus.DEFAULT_CORPUS)
    ap.add_argument("--policy")
    ap.add_argument("--known", default=DEFAULT_KNOWN)
    ap.add_argument("--list", action="store_true", help="print every violation as a corpus line, listed or not")
    args = ap.parse_args(argv)
    try:
        cases = replay_corpus.load_corpus(args.corpus)
        pol = replay_corpus.hook.load_policy(args.policy)
        known = load_known(args.known)
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    found = violations(cases, pol)
    if args.list:
        for v in found:
            print(corpus_line(v))
        return 0
    listed = {(k["id"], k["transform"]) for k in known}
    new = [v for v in found if key(v) not in listed]
    stale = [k for k in known if (k["id"], k["transform"]) not in {key(v) for v in found}]
    print(f"cases: {len(cases)}; violations: {len(found)}; accepted in the known file: {len(found) - len(new)}; new: {len(new)}; stale entries: {len(stale)}")
    for v in new:
        print(f"  NEW [{v['id']}] {v['relation']} {v['transform']}: tier {v['before']} -> {v['after']}  {v['command']!r}")
    for k in stale:
        print(f"  STALE [{k['id']}] {k['transform']}: no longer reproduces, remove it from {os.path.basename(args.known)}")
    failed = bool(new or stale)
    print("RESULT: " + ("FAIL" if failed else "PASS"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
