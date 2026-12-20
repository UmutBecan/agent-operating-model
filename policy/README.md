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
- **Strict loading (0.6.0).** The loader also refuses what used to pass silently: a duplicate JSON key at any depth, an unknown key at any level (the error says "did you mean 'pattern'?"), a missing required key, a wrong type, an empty pattern, a control character in a pattern, NaN or Infinity, a byte order mark, a file over 1 MiB, something that is not a regular file, a tier 0 or 1 (allow) pattern with any alternative that does not start with `^` or that matches a command that must not be allowed, a `default_tier` or `mcp.default_tier` below 2, a check tier below its floor, a policy with no tier 3 rule or no blocked path rule, and a `structure` section of the wrong shape or with an emptied essential list. After loading, the hook also checks that four canonical actions (`rm -rf /`, `git push --force origin main`, a write to `.env`, a read of `.env`) are still judged tier 3; a policy that stops blocking them does not load. Required top-level keys: `schema`, `version`, `rules`, `path_rules`, `checks`, `structure`; optional: `description`, `default_tier`, `mcp`. Rules need `id`, `tier`, `pattern`, `rationale`; path rules `id`, `kind`, `pattern`, `rationale` (and `read: true` on blocked ones only).
- **Your own keys.** To keep a note or a ticket number in the file, prefix the key with `x-`, `_` or `$` (`"x-owner": "platform team"`). Those keys are ignored at every object level (but not inside the name-keyed `structure.prefix_commands`) and are not part of the loaded policy. Any other new key is an error.
- **Check a file** with `python tools/lint_policy.py FILE`: it lists every error at once and adds warnings the hook does not enforce (a nested quantified group, an unanchored path pattern, a duplicate pattern, an empty tier). The rule id is the stable machine-readable reason code: ids are never renamed or reused for a different rule, and they are what the audit log records.
- **Upgrading from 0.5.0 or older.** The shipped files load as before. A custom file with keys the schema does not know fails with a message that names the key; rename it `x-<name>` or delete it. The legacy `hooks/policy.json` format is frozen and gets the same checks (`tier3` is its only required key).
- `hooks/policy.json` is the 0.1.0 format. It still loads (the hook accepts both) and the original tests still run against it, but new rules belong in `command-tiers.json`. `tests/test_policy_file.py` checks that every legacy rule is carried over except four documented changes.

## Adding or changing a rule

1. Add the rule with a new id and a rationale that says what harm it prevents.
2. Add the commands it should catch (and a benign neighbour it must not catch) to [`tests/corpus/bypass_cases.jsonl`](../tests/corpus/bypass_cases.jsonl).
3. Run `python tools/replay_corpus.py --strict` and `python -m unittest discover -s tests`.
4. Bump `version` as described above.

## What it cannot do

- Agent launches: the hook judges the command line of a child agent, not the child. A renamed copy of the binary, a script written first and run later, scheduled starts (`schtasks`, `at`, `cron`, `systemd-run`), `tmux`/`screen`, container, WSL and SSH hops (only the part of the command line the hook sees), `read C; $C` and a glob as the command name are not recognised as launches; they are asked about as unknown commands. A child that runs with the guard hook off is blocked only when the flag or the variable is on the same command line.
- Variables it cannot resolve, command names produced by `$(...)`, and scripts a shell runs from a file are asked about (tier 2), not understood.
- It reads command text. It cannot see what an allowed program does internally (`make`, `npm run build`, a script in the repository).
- Aliases, shell functions defined in earlier calls, and files sourced from the environment are outside what one command line shows.
- Variable resolution is linear and literal: it does not follow branches, loops, `read`, or arithmetic.
- Paths: relative paths are resolved from the payload's `cwd` and from `cd` inside the command; globs are expanded only against files that exist when the hook runs, so a file created later in the same command is not seen. A symlink created or swapped between the decision and the command running is not seen either. Archives and patches are judged by their contents only when the file can be read when the hook runs; from a pipe or stdin they ask. A file written by a program the hook allows (a build step, a script) is not seen at all. Tools other than Bash, PowerShell, Write/Edit/MultiEdit/NotebookEdit, Read/Grep/NotebookRead and MCP tools are not judged.

## Changes in 1.5.0

- New checks: `C-agent-launch` (ask), `C-agent-hooks-off` (block, floor 3) and `C-agent-permissions-off` (block; may be lowered to 2). They read no policy data: the table of agents, their bypass flags and their package names lives in the hook (`AGENTS` in `hooks/pretooluse_tiers.py`), so a policy file from 1.4.0 that lacks the ids is protected with the defaults (hooks-off 3, permissions-off 3, launch 2). Add the ids to a custom policy to choose the tier and write the rationale.
- `structure.env_assignments.block` gains `CLAUDE_CODE_SIMPLE` and `CLAUDE_CODE_SAFE_MODE` (also a code floor, together with `CLAUDE_CODE_RESTRICTED`, `AIDER_YES_ALWAYS` and `AIDER_YES`). `structure.prefix_commands.ionice.value_opts` no longer lists `-t` (it takes no value).
- `claude --settings` is trusted only as inline JSON limited to `model`, `outputStyle`, `language` and `permissions.allow/deny/ask`; a file path always counts as hooks-off.
- **Hook and policy ship together.** A 1.5.0 policy fails closed on a 0.6.x hook ("unknown check"); a 1.4.x policy works in the 0.7.0 hook.
- A strict load also proves that `claude --bare -p x` is tier 3.

## Changes in 1.4.0

- New checks: `C-env-assignment` (block) and `C-env-assignment-ask` (ask) read the lists in `structure.env_assignments` (`block`, `block_prefixes`, `ask`, `ask_prefixes`). Only variables no everyday task needs block (`LD_PRELOAD`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `PROMPT_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_CONFIG_*`); `PATH`, `NODE_OPTIONS`, `PYTHONPATH`, `LD_LIBRARY_PATH`, `GIT_SSH_COMMAND`, `EDITOR` and similar ask. They are judged in front of a command, after `sudo`, `time` and `env`, with `+=`, with `export`/`declare`, and as `$env:NAME=` in PowerShell. `C-analysis-limit` (ask) covers commands over 100000 characters. `C-credential-glob` (ask) covers a glob over a credential directory given to a file-reading command (`structure.credential_dirs`). All four are optional when loading, so a policy file from 1.3.0 still loads and simply does not apply them.
- New rules: `T0-cd`, `T2-git-discard-work` (stash drop and clear, `checkout -- path` or `.`, `-f`, `-B`, `switch -f` and `-C`, `reflog delete` and `expire`, `tag -d`, `worktree remove --force`; the hook also checks flags in any position or bundle, `--patch` and path operands structurally), `T2-env-secret-read` (`$GITHUB_TOKEN`, `${!name}`, `$env:...TOKEN`, `Get-ChildItem env:`), `T2-credential-path-mention` (a command that names a credential file without reading it).
- Commands that read files (`cat`, `grep`, `cp`, `tar`, ...) now apply the read path rules to each operand, so a credential file is blocked also after `cd` into its directory (`cd ~/.aws && cat credentials`) or through a glob that matches an existing file.
- Widened: the path rule `B-cloud-credentials` covers kube, docker, gcloud, gh, op, gnupg, azure, terraform, vault and `gha-creds-*.json`; new `B-proc-environ` blocks `/proc/PID/environ`; `T3-secret-file-any-argument` judges `REV:path` such as `git show HEAD:.env`; `id_ecdsa` and `id_dsa` join the blocked keys.
- Not covered on purpose: `~/.npmrc` and shell history files are read in everyday debugging; add your own rule if you want them asked.
- `AOM_HOOK_BUDGET_S` (seconds, default 10, clamped to 1-25, 0 = off) sets the in-process time budget; `AOM_LAUNCHER_TIMEOUT_S` (default 25) sets the launcher's `timeout` limit. At either limit the call is blocked.
