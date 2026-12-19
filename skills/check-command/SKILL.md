---
name: check-command
description: Explain how the guard hook would judge a shell command or a file action (free, logged, ask or block) and which policy rules decided it, without running anything. Use when the user asks why a command was blocked or asked about, or wants to test a command against the policy.
---

# Check a command against the policy

The plugin root is two folders above this file (`<this skill's folder>/../..`); call it PLUGIN, and quote it (the path may contain spaces). PY is the first of `python3`, `python`, `py -3` that reports Python 3.10 or later.

1. Take the command or path from the user's message. Never run the command itself.
2. Classify it:
   - **Shell command:** write the command, exactly as given, to a temporary text file with the Write tool (for example `.claude/tmp/check-command.txt` or a path in the system temp folder). Then run `PY "PLUGIN/tools/explain.py" --file <that file>` (add `--tool PowerShell` for a PowerShell command). Passing the command inside the shell line instead would make the guard hook judge the risky text as if it were about to run, and block the check.
   - **File action:** `PY "PLUGIN/tools/explain.py" --tool Write --path <path>` (or `Edit`, `Read`).
   The guard hook asks before running `explain.py` (an unknown command is tier 2). That prompt is expected; the user approves it.
3. Report the tier and each rule id with its rationale, exactly as printed. Exit code 4 means the input could not be judged, and the hook would block it. Delete the temporary file afterwards.
4. If the user thinks the decision is wrong, explain that the policy lives in `PLUGIN/policy/command-tiers.json` and that a change needs a new corpus case and a test (`PLUGIN/policy/README.md`). Do not edit the policy inside the installed plugin; changes belong in the user's own copy or fork.
