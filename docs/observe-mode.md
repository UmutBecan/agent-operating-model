# Observe mode: read the cost of the policy on your own work, and try a candidate policy before you ship it

A policy that asks too often gets switched off. Observe mode lets a team run a pilot on real work and read the cost in numbers: how many calls the hook judged, how many it asked about, which rules and programs cause it, and what a candidate policy would have done instead.

**It never changes a decision.** Every call is allowed, asked or blocked exactly as without it. It adds records, nothing else. (An earlier design that skipped the asks was dropped: it saved no data, since an ask is logged either way, and it removed the human from calls that matter, such as writes to `.mcp.json` or `git push`.)

```text
AOM_MODE=observe AUDIT_LOG=/path/to/audit.jsonl claude                                   # record
AOM_MODE=observe AUDIT_LOG=/path/to/audit.jsonl AOM_SHADOW_POLICY=candidate.json claude  # record and compare
python tools/observe_report.py /path/to/audit.jsonl                                       # read
```

Set the variables for the Claude Code process: the shell, or the `env` block of the user's settings. `python tools/doctor.py` says whether observe mode is on, whether it records anything, and whether the candidate policy loads.

## What is recorded

| Tier | Enforce mode (default) | Observe mode |
|---|---|---|
| 0 free | runs, not recorded | runs, **recorded** (`tier0 observed`) |
| 1 logged | runs, recorded | unchanged (`tier1 decision`) |
| 2 ask | asked, recorded | unchanged (`tier2 decision`) |
| 3 block | blocked, recorded | unchanged (`tier3 decision`) |

With the outcome hook wired (the plugin does it), each recorded call also gets an entry that says how it ended; see [outcome-log.md](outcome-log.md). The [loop brake](outcome-log.md#loop-brake) works the same in both modes.

Tier 0 is the denominator: without it a log cannot say "this many asks per 100 calls". Observe mode is on only for `AOM_MODE=observe` (case and spaces ignored) together with a non-empty `AUDIT_LOG`; any other value, or no log, leaves everything as it was.

A tier-0 record is best effort: it waits at most 2 seconds for the log lock, and if it cannot be written (a damaged chain, a full disk, a held lock, text the log cannot hold) it is dropped, the call runs, and nothing is buffered. Tiers 1 to 3 behave exactly as before: a tier-1 record that cannot be written is buffered, a tier-2 or tier-3 record that cannot be written fails closed, and a damaged chain blocks them, as it does in enforce mode.

## Shadow policy: what would this candidate do?

`AOM_SHADOW_POLICY=FILE` (with observe mode on) makes the hook also judge every call with the candidate policy, after the real decision is final and written. Where the candidate's tier differs it adds `shadow tierA->tierB (policy VERSION sha256:...) [candidate rule ids]` with the same redacted command text. The candidate is judged in a child process that is killed after 3 seconds, so nothing it does changes or delays the real decision beyond that: a missing or invalid file is recorded as `shadow error (ExceptionType)`, a candidate that loops or backtracks as `shadow error (Timeout)`. The extra cost is one more Python start per call (about 50 to 100 ms) and up to 3 seconds for a candidate that hangs. No shadow stage runs when the real record could not be written.

The report shows how many calls the candidate would have made stricter or looser, by move (`tier2 -> tier0`) with the candidate's rule ids and sample commands, and the ask rate it would have given. The shadow entry exists only where the tier differs, so the candidate's ask rate assumes the candidate was set for the whole period: use `--since` (a decision cut off by it takes its shadow entry along). A log that holds several candidate policies is flagged and gets no candidate rate.

## The report

`python tools/observe_report.py LOG [--format text|markdown|json] [--top N] [--since 2026-12-01] [--policy FILE]`

It checks the hash chain first (a broken chain is reported and nothing is summarised; exit code 1; a missing log, or a policy file that is missing or not JSON, is exit code 2; verifying creates the chain's sidecar `LOG.lock`, so the log's folder must be writable), then prints the calls judged and the period, the policy version and hash (mixed policies are flagged, because counts across them are not comparable), the outcome per tier, asks per 100 judged calls, the rules behind the asks and the blocks with their rationale and sample commands, the programs that ask most, and the candidate section. Command text is printed with control characters replaced and backticks turned into quotes, and in markdown every name from the log sits in a code span, so a logged command cannot forge a heading, a link or HTML, or drive the terminal. A log written without observe mode has no tier-0 entries, and the report says the ask rate is unknown.

What to do with it:
- A rule or program that asks often on commands you consider safe is a candidate for a narrower pattern or a tier-1 allow rule. Write it like any policy change: a corpus case, a test, `tools/policy_diff.py` and `tools/corpus_ratchet.py` against the base branch.
- Read the sample commands before you act on a count. The log shows what happened, not what was right.
- A tier-3 rule that fired is reviewed on its own. The report never suggests lowering one.
- When the pilot is done, unset `AOM_MODE`. Keep the log: the hash chain and an anchor (`audit_chain.py head`) make it evidence.

## Limits, stated plainly

- Tier-0 entries add one locked log write per call. The log grows with the session; start a new `AUDIT_LOG` path for each pilot (a new path starts a new chain).
- The log holds the redacted command text (cut at 200 characters), so it can still contain file names, paths and project words. Treat it as sensitive, and tell the people in the pilot what is recorded.
- It does not replay a candidate policy over old logs: the stored text is cut and redacted, so a replay would be a guess. Shadow mode judges the full, live call instead; for history use `tools/replay_corpus.py` with a corpus case written from what you saw.
- Nothing here protects the log. `AUDIT_LOG` is an ordinary file the agent's own user can delete or truncate (also in enforce mode); a hash chain detects edits, not removal. Keep the file where the agent cannot write, and store anchors outside the session ([enterprise.md](enterprise.md)).
- It does not cover a tool the hook does not judge (the matcher decides which tools reach it).
