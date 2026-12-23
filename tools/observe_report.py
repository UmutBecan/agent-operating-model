#!/usr/bin/env python3
"""Summarise an observe-mode audit log: how often the hook asks, which rules and programs cause it, and what a candidate policy would change.

    AOM_MODE=observe AUDIT_LOG=/path/audit.jsonl claude                                  # a pilot (docs/observe-mode.md)
    AOM_MODE=observe AUDIT_LOG=... AOM_SHADOW_POLICY=candidate.json claude               # also judge every call with a candidate policy
    python tools/observe_report.py /path/audit.jsonl
    python tools/observe_report.py /path/audit.jsonl --format markdown --top 20 --since 2026-12-01
    python tools/observe_report.py /path/audit.jsonl --format json > report.json

The log is a hash chain (scripts/audit_chain.py). It is verified first; a broken chain is reported and nothing is summarised.
Exit code: 0 report written, 1 the chain is broken, 2 the log or the policy file cannot be read or parsed, or an option is wrong. The tool changes
no log; verifying the chain creates the sidecar lock file (LOG.lock) that scripts/audit_chain.py uses, so the log's folder must be writable.

What the numbers mean. Observe mode records every judged call: tier 0 as "observed", tiers 1 to 3 as "decision". The ask rate (asks per 100 judged calls)
needs the tier-0 entries; a log written without observe mode has none, and the report says the rate is unknown. A shadow entry is written only
where the candidate policy's tier differs from the enforced one, so the candidate's ask rate assumes it was set for the whole period (use --since).
The report never changes a policy: a rule that asks often is a candidate for a narrower pattern or an allow rule, written, tested and reviewed like
any other change (tools/policy_diff.py, tools/corpus_ratchet.py). Command text in the log is redacted and cut at 200 characters when it is
written; the report prints it with control characters replaced.

Python standard library only.
"""
import argparse
import collections
import json
import os
import re
import sys
import unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import audit_chain  # noqa: E402
import explain  # noqa: E402
import pretooluse_tiers as hook  # noqa: E402

ACTION = re.compile(r"^tier([0-3]) (decision|observed) \(policy (\S+) sha256:([0-9a-f]+)\)(?: \[(.*)\])?(?: id:\S+)?$")
OUTCOME = re.compile(r"^outcome (ok|failed|interrupted|started|unclear)(?: \((exit -?\d+|error)\))? tool:(\S+)(?: id:\S+)?$")
SHADOW = re.compile(r"^shadow tier([0-3])->tier([0-3]) \(policy (\S+) sha256:([0-9a-f]+)\)(?: \[(.*)\])?$")
SHADOW_ERROR = re.compile(r"^shadow error \((\w+)\)$")
ENV_PREFIX = re.compile(r"^[A-Za-z_]\w*=\S*$")
NO_RULE = {"default-unknown": "No rule matched, so the command asks by default (the hook does not know it).",
           "loop-brake": "The same call had failed the same way three times in a row in one session, so the next one asked (docs/outcome-log.md)."}
HINTS = (
    "A rule or program that asks often on commands you consider safe is a candidate for a narrower pattern or a tier-1 allow rule: "
    "write it, add a corpus case and a test, and run tools/policy_diff.py and tools/corpus_ratchet.py before it ships.",
    "Read the sample commands before you act on a count: the log shows what happened, not what was right.",
    "Never lower a tier-3 rule because it fired here; a block that surprised someone is reviewed on its own.",
)


def clean(text, limit=None):
    """Printable text only: control characters (newlines, escape sequences, bidi marks) become '?', backticks become quotes (markdown code spans)."""
    out = "".join("?" if unicodedata.category(ch).startswith("C") else ch for ch in str(text)).replace("`", "'")
    return out[:limit] if limit else out


def split_rules(raw):
    return [r.strip() for r in (raw or "").split(",") if r.strip()]


def parse_entries(path, since=None):
    """(decisions, shadows, errors, other): decisions are tier entries, shadows are where a candidate policy differs, errors counts shadow errors."""
    decisions, shadows, errors, other = [], [], 0, 0
    skip = False  # a shadow entry follows the decision it belongs to: when --since drops the decision, its shadow entry goes too
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line)
            old = bool(since) and str(e.get("time", "")) < since
            action, subject = str(e.get("action", "")), str(e.get("evidence", ""))
            m = ACTION.match(action)
            if m:
                skip = old
                if old:
                    continue
                decisions.append({"time": e.get("time", ""), "tier": int(m.group(1)), "kind": m.group(2), "policy": m.group(3), "sha": m.group(4),
                                  "rules": split_rules(m.group(5)), "subject": subject})
                continue
            if old:
                continue
            m = SHADOW.match(action)
            if m:
                if skip:
                    continue
                shadows.append({"time": e.get("time", ""), "from": int(m.group(1)), "to": int(m.group(2)), "policy": m.group(3), "sha": m.group(4),
                                "rules": split_rules(m.group(5)), "subject": subject})
                continue
            if OUTCOME.match(action):  # counted by count_outcomes
                continue
            if SHADOW_ERROR.match(action):
                if not skip:
                    errors += 1
                continue
            other += 1
    return decisions, shadows, errors, other


def count_outcomes(path, since=None):
    """How the recorded calls ended: {"ok": n, "failed": n, "interrupted": n, "started": n, "unclear": n}, only what occurs."""
    counts = collections.Counter()
    with open(path, encoding="utf-8") as f:
        for e in (json.loads(line) for line in f if line.strip()):
            m = OUTCOME.match(str(e.get("action", "")))
            if m and not (since and str(e.get("time", "")) < since):
                counts[m.group(1)] += 1
    return dict(counts)


def program(subject):
    """The command name of the first shell word, without leading VAR=value assignments or a directory."""
    words = subject.split()
    while words and ENV_PREFIX.match(words[0]):
        words.pop(0)
    if not words:
        return "(none)"
    return os.path.basename(words[0].replace("\\", "/")) or words[0]


def ranked(counter, top):
    return [{"name": clean(k), "count": v} for k, v in counter.most_common(top)]


def rule_table(rows, total, has_free, rationale, top):
    per_rule, subjects = collections.Counter(), collections.defaultdict(collections.Counter)
    for e in rows:
        for rid in e["rules"] or ["(no rule id)"]:
            per_rule[rid] += 1
            subjects[rid][hook.redact(e["subject"])[:200]] += 1
    out = []
    for rid, n in per_rule.most_common(top):
        out.append({"rule": clean(rid), "count": n, "share_of_calls": round(100.0 * n / total, 1) if has_free and total else None,
                    "distinct_commands": len(subjects[rid]), "rationale": clean(rationale.get(rid) or NO_RULE.get(rid, ""), 200), "samples": ranked(subjects[rid], 3)})
    return out


def shadow_report(shadows, errors, asks, total, has_free, top):
    if not shadows and not errors:
        return None
    moves = collections.Counter((s["from"], s["to"]) for s in shadows)
    raised = sum(n for (a, b), n in moves.items() if b > a)
    lowered = sum(n for (a, b), n in moves.items() if b < a)
    cand_asks = max(0, asks - sum(n for (a, b), n in moves.items() if a == 2) + sum(n for (a, b), n in moves.items() if b == 2))
    versions = {(s["policy"], s["sha"]) for s in shadows}
    rows = []
    for (a, b), n in sorted(moves.items(), key=lambda kv: (-kv[1], kv[0])):
        subj = collections.Counter(hook.redact(s["subject"])[:200] for s in shadows if (s["from"], s["to"]) == (a, b))
        rules = collections.Counter(r for s in shadows if (s["from"], s["to"]) == (a, b) for r in (s["rules"] or ["(no rule id)"]))
        rows.append({"move": f"tier{a} -> tier{b}", "count": n, "rules": ranked(rules, 3), "samples": ranked(subj, 3)})
    return {"policies": [{"version": v, "sha256_12": h, "entries": n} for (v, h), n in collections.Counter((s["policy"], s["sha"]) for s in shadows).most_common()],
            "differing_calls": len(shadows), "errors": errors, "raised": raised, "lowered": lowered,
            "candidate_ask_per_100_calls": round(100.0 * cand_asks / total, 1) if has_free and total and len(versions) == 1 else None,
            "several_candidates": len(versions) > 1, "moves": rows[:top]}


def build_report(decisions, shadows, errors, other, rationale, top):
    total = len(decisions)
    by = collections.Counter((e["tier"], e["kind"]) for e in decisions)
    has_free = by[(0, "observed")] > 0
    asks = [e for e in decisions if e["tier"] == 2]
    blocks = [e for e in decisions if e["tier"] == 3]
    policies = collections.Counter((e["policy"], e["sha"]) for e in decisions)
    return {
        "calls": total,
        "other_entries": other,
        "window": {"first": decisions[0]["time"] if decisions else None, "last": decisions[-1]["time"] if decisions else None},
        "policies": [{"version": v, "sha256_12": s, "entries": n} for (v, s), n in policies.most_common()],
        "tiers": {f"tier{t}_{k}": n for (t, k), n in sorted(by.items())},
        "tier0_recorded": has_free,
        "asks": len(asks),
        "ask_per_100_calls": round(100.0 * len(asks) / total, 1) if has_free and total else None,
        "blocked": len(blocks),
        "ask_rules": rule_table(asks, total, has_free, rationale, top),
        "ask_programs": ranked(collections.Counter(program(e["subject"]) for e in asks), top),
        "block_rules": rule_table(blocks, total, has_free, rationale, top),
        "shadow": shadow_report(shadows, errors, len(asks), total, has_free, top),
        "hints": list(HINTS),
    }


def md_escape(text):
    return re.sub(r"([\\\[\]<>*_#|!])", r"\\\1", text)


def render_text(r, md=False):
    h = (lambda t: f"## {t}") if md else (lambda t: f"{t}\n{'-' * len(t)}")
    nm = (lambda t: f"`{t}`") if md else (lambda t: t)  # a name from the log goes in a code span in markdown, so it cannot become a link or HTML
    why = md_escape if md else (lambda t: t)
    L = ["# Observe-mode report" if md else "Observe-mode report"]
    if not r["calls"]:
        L.append("\nNo judged calls in this log (nothing matched the policy decision format).")
        return "\n".join(L) + "\n"
    L.append(f"\n{r['calls']} judged calls, {r['window']['first']} to {r['window']['last']}; {r['other_entries']} other entries (not decisions).")
    if len(r["policies"]) > 1:
        L.append("MIXED POLICIES: " + ", ".join(f"{p['version']} ({p['sha256_12']}) x{p['entries']}" for p in r["policies"]) +
                 ". Counts across different policies are not comparable; use --since to pick one.")
    else:
        L.append(f"Policy {r['policies'][0]['version']} (sha256 {r['policies'][0]['sha256_12']}).")
    L += ["", h("Outcome")]
    L += [f"- {k}: {n}" for k, n in r["tiers"].items()]
    if r["ask_per_100_calls"] is not None:
        L.append(f"- asks: {r['asks']}, {r['ask_per_100_calls']} per 100 judged calls")
    else:
        L.append(f"- asks: {r['asks']}; the ask rate is unknown: this log has no tier-0 entries (observe mode was off, or the period holds none)")
    L.append(f"- blocked (tier 3): {r['blocked']}")
    if r.get("outcomes"):
        L.append("- how recorded calls ended (outcome hook): " + ", ".join(f"{k}: {n}" for k, n in sorted(r["outcomes"].items())))

    def sample(s):
        return f"    e.g. x{s['count']}  `{s['name']}`" if md else f"    e.g. x{s['count']}  {s['name']}"

    for title, rows in (("Rules behind the asks", r["ask_rules"]), ("Rules behind the blocks", r["block_rules"])):
        L += ["", h(title)]
        if not rows:
            L.append("- none")
        for row in rows:
            share = f", {row['share_of_calls']}% of calls" if row["share_of_calls"] is not None else ""
            L.append(f"- {nm(row['rule'])}: {row['count']}{share}, {row['distinct_commands']} distinct commands")
            if row["rationale"]:
                L.append(f"    why: {why(row['rationale'])}")
            L += [sample(s) for s in row["samples"]]
    L += ["", h("Programs that ask most")]
    L += [f"- {nm(p['name'])}: {p['count']}" for p in r["ask_programs"]] or ["- none"]
    sh = r["shadow"]
    if sh:
        L += ["", h("Candidate policy (shadow)")]
        L.append("Candidate: " + ", ".join(f"{p['version']} ({p['sha256_12']}) x{p['entries']}" for p in sh["policies"]) if sh["policies"] else "Candidate: unknown (only errors were recorded)")
        L.append(f"- {sh['differing_calls']} calls where the candidate's tier differs: {sh['raised']} stricter, {sh['lowered']} looser")
        if sh["several_candidates"]:
            L.append("- SEVERAL CANDIDATE POLICIES in this log: the counts below mix them and no candidate ask rate is given; use --since to pick one")
        if sh["candidate_ask_per_100_calls"] is not None:
            L.append(f"- the candidate would ask {sh['candidate_ask_per_100_calls']} per 100 judged calls (now {r['ask_per_100_calls']}), assuming it was set for the whole period")
        if sh["errors"]:
            L.append(f"- {sh['errors']} calls where the candidate could not be loaded or judged (run tools/lint_policy.py on it)")
        for m in sh["moves"]:
            L.append(f"- {m['move']}: {m['count']}  (candidate rules: {', '.join(nm(x['name']) for x in m['rules'])})")
            L += [sample(s) for s in m["samples"]]
    L += ["", h("Reading this")]
    L += [f"- {t}" for t in r["hints"]]
    return "\n".join(L) + "\n"


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("log", help="the audit log written with AUDIT_LOG")
    ap.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    ap.add_argument("--top", type=int, default=10, help="rows per table (default 10)")
    ap.add_argument("--since", help="only entries from this UTC time on (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ)")
    ap.add_argument("--policy", help="policy file used to look up rule rationales (default: the hook's default)")
    args = ap.parse_args(argv)
    if args.top < 1:
        print("--top must be at least 1", file=sys.stderr)
        return 2
    if args.since and not re.fullmatch(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}Z)?", args.since):
        print("--since must look like 2026-12-01 or 2026-12-01T08:00:00Z", file=sys.stderr)
        return 2
    if args.policy:
        try:
            with open(args.policy, encoding="utf-8") as f:
                json.load(f)
        except (OSError, ValueError):
            print(f"cannot read or parse the policy file {args.policy}", file=sys.stderr)
            return 2
    if not os.path.isfile(args.log):  # verify() takes a lock file next to the log: a mistyped path must not leave one behind
        print(f"cannot read {args.log}: no such file", file=sys.stderr)
        return 2
    try:
        bad = audit_chain.verify(args.log)
        if bad:
            print(f"BROKEN: the audit chain fails at line {bad}; not summarising a log that may have been edited.", file=sys.stderr)
            return 1
        parsed = parse_entries(args.log, args.since)
        outcomes = count_outcomes(args.log, args.since)
    except (OSError, ValueError, UnicodeDecodeError, audit_chain.LockTimeout) as exc:
        print(f"cannot read {args.log}: {type(exc).__name__}: {str(exc)[:160]}", file=sys.stderr)
        return 2
    report = build_report(*parsed, explain.rationale_index(args.policy), args.top)
    report["outcomes"] = outcomes
    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        sys.stdout.write(render_text(report, md=args.format == "markdown"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
