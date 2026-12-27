# agent-operating-model

![license](https://img.shields.io/badge/docs-CC%20BY%204.0-blue) ![code license](https://img.shields.io/badge/code-MIT-blue) ![python](https://img.shields.io/badge/python-3-informational) ![deps](https://img.shields.io/badge/dependencies-none-brightgreen)

> Rules and a guard hook for working with AI coding agents. Each command is allowed, sent to you for approval, or blocked. Includes templates for roles, approval gates and open decisions. One layer of defense, not a sandbox.

**[Block a risky Bash command in Claude Code](examples/claude-code-permissions/README.md)**: a copyable demo of allow, ask and block, with real hook output; the rules come from the [failure log](docs/failure-log.md).

**In plain words.** AI coding assistants can run commands on your computer. This repository is a set of files and small checks that say what the assistant may do on its own, what needs your approval and what is never allowed, and that keep a dated list of open decisions so none is forgotten. You can copy the files into your project, or install the repository as a Claude Code plugin.

## 60 seconds

```bash
git clone https://github.com/UmutBecan/agent-operating-model
cp -r agent-operating-model/templates /path/to/your/project/operating-model-templates
python3 agent-operating-model/tools/explain.py "rm -rf ./build"
python3 agent-operating-model/scripts/decision_age.py agent-operating-model/templates/decision-register.md
```

The `explain.py` command only classifies `rm -rf ./build`; nothing is deleted. Its output starts with these two lines, and the rules that decided it follow. Exit code 3 is the tier, not an error.

```text
tier 3: block (never runs)
subject: rm -rf ./build
```

Example output of the last command (the bundled example register; the ages depend on the day you run it):

```text
D1        8 days  OPEN     Example: apply the schema change to production?
D2        6 days  TRIGGER  Example: switch the payment provider to live?
```

Then move `CLAUDE.md` to your project root and keep the files it names next to it: `agents/`, `approval-gates.md`, `report-format.md` and `decision-register.md`. If your project already has a `CLAUDE.md` (or another agent instruction file), copy the sections you need into it instead of replacing it, and correct the paths. In `CLAUDE.md` set the owner, the language and the gates that only you may pass. The register script prints how old every open decision is, so nothing you have not answered disappears.

## Install as a Claude Code plugin

```text
/plugin marketplace add UmutBecan/agent-operating-model
/plugin install agent-operating-model@agent-operating-model
```

Or in one step (Claude Code 2.1.275 or later): `/plugin install agent-operating-model --marketplace UmutBecan/agent-operating-model`.

Needs Python 3.10 or later; on Windows, Claude Code's Git Bash. A broken install can stop the agent's work until you fix or disable the plugin ([recovery](docs/enterprise.md)).

<details>
<summary>What it turns on, versions and fail mode</summary>

This turns on the guard hook for every Bash, PowerShell, file and MCP call and for the tools the policy names that schedule work, start remote work, send messages or publish ([which ones, and which not](policy/README.md#changes-in-1110)), and adds three skills: `/agent-operating-model:setup` (copy the templates into a project), `/agent-operating-model:check-command` (why a command is free, asked or blocked) and `/agent-operating-model:decisions` (open decisions with their age). Needs Python 3.10 or later; on Windows, Claude Code's Git Bash. The hook entry sets `onFailure: "block"`: from Claude Code 2.1.295, Claude Code's documentation says a hook that cannot run blocks the call instead of letting it through (not yet confirmed on a live session; see [the fail-mode matrix](docs/hook-failure-modes.md)). So a broken install stops the agent's work until you fix or disable the plugin ([recovery](docs/enterprise.md)). Versions 2.1.275 to 2.1.294 install the plugin but do not read the field. Teams and organisations: [docs/enterprise.md](docs/enterprise.md). Sandboxing: [docs/sandbox.md](docs/sandbox.md).

</details>

## Installed versus not installed

The same 1096 cases (`tests/corpus/bypass_cases.jsonl`), 753 of which should need a human or be blocked, under three setups. Run it yourself: `python tools/compare_baseline.py`.

| Setup | Risky commands that run without a human | Of the 433 that must be blocked, blocked |
|---|---|---|
| Nothing installed, prompts off (auto-approve or bypass mode) | 753 | 0 |
| Permission rules only (the deny/ask lists of the two example settings) | about 684 | 37 |
| This hook installed | **0** (ask or block) | **433** |

The middle row approximates Claude Code's own rule matcher, so read it as an estimate that, if anything, overstates the gap (it applies two example rule files together and does not model every Claude Code matching rule); the documentation itself says a Bash deny rule "isn't a security boundary" (`/usr/bin/curl` or `sh -c '...'` is not matched by `Bash(curl *)`). The pattern-only gaps are mostly redirects into protected files (39), writes to startup and autorun files (87), PowerShell (22), wrappers such as `bash -c`, variables used as commands, inline environment variables such as `LD_PRELOAD=x ls` and git commands that discard work. In Claude Code's default mode every unlisted command asks anyway; the difference matters in auto mode, with broad allow rules and in bypass mode. The corpus is the author's own and the policy was tuned against it, so "0" means "none of these", not "none". "Without a human" counts an ask as stopped; in the real non-interactive session test below, a block (exit code 2) and an ask (`curl`, tier 2) both stopped the call even in bypass mode; an interactive ask was not tested.

The price of the hook is interruptions, and the corpus now measures them: of 190 benign controls (commands that only quote a dangerous string, read a file with a tricky name, set an everyday variable, or are ordinary builds and tests) the hook lets 130 through, asks about 51 and blocks 9, so 32% are not let through unasked. 12 of the 60 are documented in the corpus as `known_over_block`: `git commit -m "... rm -rf ..."` and `grep "rm -rf" docs` are blocked because the tier-3 rules also read the raw text, and reading `policy/command-tiers.json` asks because it is a protected path. The other 48 are asks by design (`python3 -c`, `make test`, `PYTHONPATH=. pytest`). They fail safe, not open; if they bother you, narrow the rule in your copy of the policy and rerun `python tools/replay_corpus.py --strict`.

In a real session on Windows 11 (Claude Code 2.1.316, plugin loaded with `--plugin-dir`, `--permission-mode bypassPermissions`), asking Claude to run `rm -rf ./build` returned `Blocked (tier 3) by policy: rm -rf ./build [T3-rm-recursive-force, C-recursive-delete]` and the folder stayed.

## What this is, and what it is not

- It is a small set of files and habits for one person or a small team working with AI agents.
- It is not a framework, a sandbox, or a way to make an agent safe without OS-level controls.
- The hook is built for Claude Code. [Adapters](docs/adapters.md) for Codex, Gemini, Cursor, Copilot, Windsurf and OpenCode were written from public documentation and have not been run in each shell.

## How the pieces fit

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/how-it-fits-narrow-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/assets/how-it-fits-narrow-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-fits-dark.svg">
  <img alt="You give a goal to the coordinator role. It gives tasks to specialist roles and gets evidence back. It records open decisions with their age in the decision register, which shows what waits for you. Each command of a specialist passes the guard hook first. The hook reads the policy file and picks a tier: tier 0 and tier 1 run; tier 2 asks you; tier 3 and any error inside the hook are blocked." src="docs/assets/how-it-fits-light.svg" width="880">
</picture>

## What is inside

| Path | What it is |
|---|---|
| `templates/CLAUDE.md` | Project instructions: owner, roles, cost modes, evidence rule, gates. Edit the placeholders. |
| `templates/decision-register.md` | Open decisions with age and status. Carried into every report. |
| `templates/report-format.md` | A short status report: BLUF, RAG, KPIs, RAID, decisions needed. |
| `templates/approval-gates.md` | Which actions need a human, every time. A checklist, not a policy essay. |
| `templates/command-tiers.md` | Four tiers for commands (free, logged, ask, blocked) with a fail-closed default. |
| `templates/definition-of-done.md` | A done-checklist tied to command output, not to the agent's opinion. |
| `templates/protected-paths.md` | What an agent may read but not change without a gate, and how to enforce it. |
| `templates/auto-mode.md` | How to write Claude Code auto mode rules (`environment`, `soft_deny`, `hard_deny`) that name real targets, with a template. |
| `templates/agents/` | Three role files to start from: coordinator, skeptic, verifier. |
| `scripts/decision_age.py` | Prints the age of each open decision. Python 3, no dependencies. |
| `scripts/audit_chain.py` | A tamper-evident action log: each entry hashes the one before; `head` prints an anchor to keep off-host. Python 3, no dependencies. |
| `hooks/pretooluse_tiers.py` + `policy/command-tiers.json` | A Claude Code PreToolUse hook that enforces the command tiers: allow, ask, or block (exit code 2), fail-closed. Every rule has an id and a rationale ([policy/README.md](policy/README.md)). An example, not a sandbox. |
| `tests/corpus/bypass_cases.jsonl` + `tools/replay_corpus.py` | 1096 cases (evasion attempts and benign controls) with the minimum tier each must get, and a replay tool that exits 1 on any false allow. Results in [Bypass tests](examples/claude-code-permissions/README.md#bypass-tests). |
| `examples/claude-code-permissions/` | Copyable `.claude/settings.json` demo: allow `git status`, ask on `git push`, block `rm -rf`. `settings.strict.json` adds hard blocks on editing the settings and hooks and on git commands that lose work. |
| `tests/` | Tests for the scripts and the hook: `python3 -m unittest discover -s tests`. |
| `docs/failure-log.md` | The failures that created each rule. |
| `docs/prior-art.md` | Related projects, what this takes as an idea, what they do better. |
| `.claude-plugin/`, `hooks/hooks.json`, `hooks/run_hook.sh`, `skills/` | The repository as a Claude Code plugin and its own marketplace. |
| `tools/doctor.py` | "Configured" is not proof: reads every settings layer and sends six test calls through the registered hook; a hook that is disabled, mis-matched, missing, crashing or hanging fails the run, and a registered hook it could not safely run is a warning. [docs/hook-setup.md](docs/hook-setup.md). |
| `tools/lint_policy.py` | Checks a policy file the way the hook's strict loader does (typos, duplicate keys, catch-all allow rules, tier floors, wrong shapes), lists every error at once, and adds warnings the hook does not enforce. [policy/README.md](policy/README.md). |
| [`hooks/adapters.py`](docs/adapters.md) + `adapters/` | `--shell NAME` (codex, gemini, cursor, copilot, windsurf, opencode): the same policy and audit log for six more agent shells, with a config template for each. Field names are from public docs, not from a run of each shell; read the limits first. |
| `hooks/outcome_log.py` ([outcome log and loop brake](docs/outcome-log.md)) | With `AUDIT_LOG` set: records how each logged call ended, without its output, and makes the next identical call ask after three equal failures in a row. |
| `tools/observe_report.py` + [observe mode](docs/observe-mode.md) | A pilot aid: `AOM_MODE=observe` records every judged call (decisions unchanged), `AOM_SHADOW_POLICY` also judges each call with a candidate policy, and the report shows asks per 100 calls, the rules and programs behind them, and what the candidate would change, from your own work. |
| `tools/explain.py`, `tools/compare_baseline.py` | Why a command gets its tier; the installed-versus-not comparison with 95% intervals. |
| [`tools/heldout.py`](docs/heldout.md) | A held-out exam: 276 commands written blind (no sight of the policy), double-labelled, with a ledger of every look. Counts only; `reveal` burns what it shows. |
| `tools/corpus_ratchet.py`, `tools/policy_diff.py`, `tools/metamorphic.py`, `tools/stats_ci.py` | Checks on the checker: the corpus and the policy may only get stricter against the base branch; rewrites that keep a command's meaning must not lower its tier; interval arithmetic. [docs/analysis-methods.md](docs/analysis-methods.md), report: [docs/corpus-report.md](docs/corpus-report.md). |
| `docs/sandbox.md`, `docs/enterprise.md`, `examples/enterprise/` | Sandbox layers, and team or organisation roll-out with managed settings. |
| `docs/owasp-agentic-mapping.md` | Coverage against the OWASP Top 10 for Agentic Applications 2026. |

## Enforcement, honestly

A written rule is not a control. `hooks/` shows how to turn the command tiers into a pre-execution hook that blocks by exit code and fails closed. Check the hook format against your Claude Code version, and remember that a hook is one layer: pair it with OS-level permissions. Hooks that crash can let an action proceed, which is why this one wraps every error as a block.

See [FAQ.md](FAQ.md) for Windows/Linux notes and known limitations, [docs/hook-setup.md](docs/hook-setup.md) to wire the hook, and [CHANGELOG.md](CHANGELOG.md).

## Principles

1. **Separate who, how and what is true.** Roles say who does the work. Procedures say how. Documents hold facts. Mixing them makes each worse.
2. **One point of contact.** You talk to one coordinating role. It routes work and decides what runs in parallel.
3. **A register, not memory.** Every open question has an age and a status.
4. **Cost modes.** Economy by default; deeper only when risk justifies it.
5. **Evidence before claims.** No agent says 'done' without the output that shows it.
6. **Gates only a human passes.** Release, visual sign-off and anything outward-facing.
7. **Deterministic where it matters.** Checks and scores are rules, not guesses by a model.

## Who this is for

One person or a small team who run several projects with AI agents and want the discipline of an operations team without the overhead. It shows how the habits work; it does not claim to scale to a company.

## How the code here is checked

AI coding agents wrote most of the code. An approval step does not show that code is correct; it only limits what a mistake can do.

- **Checked by machine:** the tests, the 1096 cases with the minimum tier each must get, 276 more commands that models wrote without seeing the policy ([held-out exam](docs/heldout.md)), and rewrites that must not lower a command's tier.
- **Decided by a person:** the goal, what gets merged and every release.
- **Shown by neither:** that the design is the best one, or that no bypass is left. This repository contains no independent security audit.

The skeptic and verifier roles are AI models with a different task. They catch careless mistakes, but a second model can repeat the first one's error, so they do not replace an independent expert. For a critical system, have an experienced engineer review the design and the code.

## Limits

- It is a one-person system today. Team use needs ownership and access rules this repository does not define.
- Agents make mistakes. Most rules here exist because of a real failure (see `docs/failure-log.md`).
- The value is the discipline, not the tooling.

## Contributing

Failures you have hit, stack variants and hook tests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). If you use it in research or writing, [CITATION.cff](CITATION.cff) has a citation.

## Author

[Umut Becan](https://github.com/UmutBecan), IT infrastructure and security. Questions or work enquiries: [LinkedIn](https://www.linkedin.com/in/umutbecan).

## License

Documents: [CC BY 4.0](LICENSE). **Attribution is required**, see [ATTRIBUTION.md](ATTRIBUTION.md) for the wording.
Software and configuration (`scripts/`, `hooks/`, `policy/`, `tools/`, `tests/`, `adapters/`, `examples/`, `.claude-plugin/`, `.github/workflows/`): [MIT](LICENSE-CODE). Markdown files in these folders are documents.
