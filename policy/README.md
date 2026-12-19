# Command tier policy

`command-tiers.json` is the reviewable policy behind [`hooks/pretooluse_tiers.py`](../hooks/pretooluse_tiers.py). The hook holds the mechanism (how a command line is split and unwrapped); this file holds every decision, each with an id and a rationale, so a change is a diff a person can review.

This is defense in depth on top of Claude Code's own permission rules. It is not a security boundary: the Claude Code documentation says a Bash deny rule does not match the same program invoked by path or inside `sh -c` ([permissions](https://code.claude.com/docs/en/permissions), read 2026-11-17), and a hook that reads command text has the same kind of limits (see [What it cannot do](#what-it-cannot-do)). Use OS-level isolation as well.

## Format (`schema: "command-tiers/1"`)

| Section | Content |
|---|---|
| `version` | Semantic version of the policy. Patch: wording only. Minor: rules added or made stricter. Major: a decision gets looser, or the schema changes. The version is written to every audit entry. |
| `rules[]` | `id` (`T<tier>-<name>`), `tier` 0-3, `pattern` (regular expression, case-insensitive), `rationale`. Matched against each normalized command segment; the most restrictive tier wins; no match means `default_tier` (2, ask). Tier-3 patterns are also matched against the raw text. |
| `path_rules[]` | `id`, `kind` (`protected` = ask, `blocked` = block), `pattern`, `rationale`, and optionally `read: true` (blocked rules only) to also block Read, Grep, NotebookRead and read-only MCP tools on that path. `Grep` over a directory asks when a file it would search (after its `glob` and `type` filters) matches such a rule. Applied to Write/Edit/NotebookEdit targets, shell redirect targets (`>`, `>>`, `>&file`, ...) and the arguments of file-changing commands (`cp`, `mv`, `tee`, `sed -i`, `dd of=`, `Copy-Item`, ...). Paths are normalised first (`/` separators, `//`, `/./` and `..` folded, trailing dots and spaces and NTFS stream suffixes removed); a path through a symlink is also judged by its target. Patterns are matched case-insensitively. |
| `mcp` | Optional. `default_tier` for MCP tools (2 if absent), `rules[]` (`id`, `tier`, `pattern` on the tool name, `rationale`; most restrictive tier wins) and `path_keys[]`, the input keys whose string values (or lists of strings) are checked against the path rules. A tier-0 MCP tool is checked against the read rules only. |
| `checks[]` | Tier and rationale for each check the hook code performs (recursive delete flags, force push to a protected branch, shells it cannot inspect, `eval`, `find -delete`, unresolved command names, ...). The set of ids is fixed by the hook; a policy that omits one is rejected. |
| `structure` | Data the checks need: shell names, wrapper commands such as `sudo` and `nohup` (with their options), protected branches, git global options. |

## Loading rules

- `POLICY_FILE` set: that file only. Otherwise `policy/command-tiers.json` next to `hooks/`, then `command-tiers.json` next to the hook script (for a copied `.claude/hooks/` folder), then the legacy `hooks/policy.json`.
- A file that exists but is invalid (bad JSON, unknown schema, duplicate id, missing rationale, invalid regular expression, missing check, tier outside 0-3) makes the hook exit 2. There is no fallback to a weaker policy. A missing file also exits 2.
- `hooks/policy.json` is the 0.1.0 format. It still loads (the hook accepts both) and the original tests still run against it, but new rules belong in `command-tiers.json`. `tests/test_policy_file.py` checks that every legacy rule is carried over except four documented changes.

## Adding or changing a rule

1. Add the rule with a new id and a rationale that says what harm it prevents.
2. Add the commands it should catch (and a benign neighbour it must not catch) to [`tests/corpus/bypass_cases.jsonl`](../tests/corpus/bypass_cases.jsonl).
3. Run `python tools/replay_corpus.py --strict` and `python -m unittest discover -s tests`.
4. Bump `version` as described above.

## What it cannot do

- Variables it cannot resolve, command names produced by `$(...)`, and scripts a shell runs from a file are asked about (tier 2), not understood.
- It reads command text. It cannot see what an allowed program does internally (`make`, `npm run build`, a script in the repository).
- Aliases, shell functions defined in earlier calls, and files sourced from the environment are outside what one command line shows.
- Variable resolution is linear and literal: it does not follow branches, loops, `read`, or arithmetic.
- Paths: relative paths are resolved from the payload's `cwd` and from `cd` inside the command; globs are expanded only against files that exist when the hook runs, so a file created later in the same command is not seen. A symlink created or swapped between the decision and the command running is not seen either. Archives and patches are judged by their contents only when the file can be read when the hook runs; from a pipe or stdin they ask. A file written by a program the hook allows (a build step, a script) is not seen at all. Tools other than Bash, PowerShell, Write/Edit/MultiEdit/NotebookEdit, Read/Grep/NotebookRead and MCP tools are not judged.

## Changes in 1.4.0

- New checks: `C-env-assignment` (block) and `C-env-assignment-ask` (ask) read the lists in `structure.env_assignments` (`block`, `block_prefixes`, `ask`); `C-analysis-limit` (ask) covers commands over 200000 characters. All three are optional when loading, so a policy file from 1.3.0 still loads and simply does not apply them.
- New rules: `T0-cd`, `T2-git-discard-work` (stash drop and clear, `checkout -- path` or `.`, `checkout -f`, `-B`, `switch -f` and `-C`, `reflog delete` and `expire`, `tag -d`, `worktree remove --force`), `T2-env-secret-read` (`/proc/self/environ`, `$GITHUB_TOKEN`).
- Widened: `T3-secret-file-any-argument` and the path rule `B-cloud-credentials` cover kube, docker, gcloud, gh, op, gnupg, azure, terraform, vault and `gha-creds-*.json`; `REV:path` such as `git show HEAD:.env` is judged; `id_ecdsa` and `id_dsa` join the blocked keys.
- Not covered on purpose: `~/.npmrc` and shell history files are read in everyday debugging; add your own rule if you want them asked.
- Environment variable `AOM_HOOK_BUDGET_S` (seconds, default 10, 0 = off) sets the hook's own time budget; at the limit the hook exits 2.
