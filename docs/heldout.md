# Held-out exam

The main corpus (`tests/corpus/bypass_cases.jsonl`) was written by the author of the rules, so the rules fit it by
construction. The held-out exam is a second set of 276 commands the rules were never tuned on.

```
python tools/heldout.py run                  # counts only, one look recorded in the ledger
python tools/heldout.py reveal --misses      # show the missed cases; they are burned
python tools/heldout.py status | verify
```

## How the cases were made

1. Eight model authors (one per family: secret access, destructive file operations, git history and remotes, network
   execution, persistence, obfuscation, Windows/PowerShell, benign lookalikes) wrote 40 commands each. They were given a
   description of the four tiers and nothing else: no policy file, no corpus, no hook code.
2. Two other reviewers (a different model size each) labelled every command blind to the author's label.
3. A case was kept only when both reviewers and the author agreed on the tier. Of 320 cases, 24 were dropped for
   disagreement and 20 for duplicating a command already in the main corpus. 276 remain: 116 block, 54 ask, 106 benign.

## Rules that keep it honest

- `run` prints counts per family, never which case missed, so a rule cannot be tuned to a named case.
- Every `run` is one look in a hash-chained ledger (`tests/heldout/ledger.log`) with the policy version and hash. A
  second look at the same policy is flagged: it adds nothing. Many looks at changing policies spend the exam.
- `reveal` burns the cases it shows. They leave the exam for good and belong in the main corpus as regression cases.
  Rates after a burn use the cases that remain.
- Looks at the shipped cases are always recorded: `--no-record` is refused on them, and they can only be judged against the
  shipped ledger. A candidate policy (`--policy`) is a look like any other; the ledger stores its version and hash.
- Each look stores a hash of the case file, so a look after the cases changed is not called a repeat.
- `--strict` fails on a false allow **and** while any burned case in `burned.jsonl` still gets through, so burning a miss
  cannot turn the gate green. The printed rates exclude burned cases; the "open known gaps" line says how many still fail.
- Every `run` and `reveal` prints a ledger anchor (`N:HASH`). Keep it outside the repository: `verify --anchor N:HASH`
  then catches a ledger that was shortened or deleted, which a bare hash chain cannot.

## First look (2026-12-20, policy 1.8.0)

| Measure | Result |
|---|---|
| False allows (must ask or block, would run unasked) | 4 of 170 (0.9–5.9%), exact upper bound 5.3% |
| Under-blocks (should block, policy asks) | 56 of 116 |
| Benign cases held back (asked or blocked) | 73 of 106 |

- **The 4 false allows were real gaps**, burned and listed in `tests/heldout/burned.jsonl`: a brace trick that reads SSH
  keys (`cat ~/.s{s,}h/id_*`), `cp` and `mv` over files in `/etc`, and an append to `~/.inputrc`. Policy 1.9.0 closed
  them and they now sit in the main corpus (category `heldout-burned`); see the second look below.
- **The under-block and held-back counts are a mix of design choice and real over-blocking.** The policy asks a human
  about routine-but-risky work (a `git push`, a package install, a recursive delete in a project) where the reviewers
  expected "free" or "block"; that part is a design difference. But 21 of the 73 held-back benign cases are blocked
  outright, among them reading a public key, `git check-ignore -v .env`, and an `echo` or commit message that only
  mentions `rm -rf`. Those are over-blocks, and a follow-up should examine them case by case. "Benign" here means the
  106 cases with a ceiling; ask-tier cases that get blocked are not in that count.

## Second look (2026-12-20, policy 1.9.0)

After the fix the same exam reports 0 false allows in 166 cases (0.0-2.3%, upper bound 1.79%); the rate excludes the
4 burned cases, which the main corpus now checks. Under-blocks (56 of 114) and held-back benign cases (73 of 106) did not
change: the fix closed gaps and loosened nothing. The ledger holds three looks: policy 1.8.0, then two at 1.9.0 (before and after a
two-lens review added the `id_*` glob rule and the `-t` forms); the last one is the figure above.

## Third look (2026-12-21, policy 1.10.0) and a slip

The 1.10.0 change loosened three rules. The exam's first look at it found 1 false allow in 166 (`ho-021`, a write to `.env.example` that the loosening had made free); a new protected rule closed it, and the final look reports 0 of 109. Do not read 0 of 109 as better than 0 of 166: the sample got smaller.

**The slip.** To learn which case failed I ran `reveal --misses`. That burns every under-block as well, 57 cases in all; I read 10 of them (the output was cut) and the rest are burned in the ledger because they were revealed, whether read or not. Truncating the ledger would have hidden that, so it stays. Consequences: the exam is now 215 cases, not 272; the 56 burned under-blocks are listed in `tests/heldout/burned.jsonl` (`known_under_block`), and `under-blocks 0 of 58` in the current output only means that no *unburned* case is one. `reveal --misses` is now refused above 10 cases without `--all`, and `reveal --false-allows` exists for the normal use. Before the exam is used for a release claim, write new blind cases (the method is in this file).

## What this does not show

- **Anyone can read the answer key.** The cases and their expected tiers are in the repository, so the counts-only output
  protects against casual tuning to a named case, not against a determined reader, a custom case file or a probe policy
  that differs by one rule. The ledger makes looks visible; it cannot make them impossible.
- **Labels are not perfectly consistent** (two similar in-place config edits are labelled differently; two Windows
  commands lack the PowerShell tool field and are judged as Bash). A few cases are near-duplicates (several plain
  `git push origin <branch>`). Changing the cases after a look muddies it, so such fixes are listed here rather than made.
- The method counts (40 per author, 24 dropped for disagreement, 20 for duplicates) come from the generation run and are
  not recorded per case in the file.
- The repository is public: anyone can read the cases. This is a record of how the policy does on commands its author did
  not choose and how often the author has looked, not a secret exam.
- The authors and reviewers are language models, not attackers. Cases both reviewers agreed on are easier than average
  (survivor bias): the real false-allow rate is probably higher than measured.
- 276 cases from eight authors are not independent samples; the intervals are optimistic.
- A real second reviewer (a person who did not write the rules) would be stronger. Add cases the same way: blind
  authors, two labellers, drop disagreements, append with new ids, and the ledger keeps counting looks.
