# Prior art and what this repository adds

Other projects solve parts of this problem. Their ideas shaped some templates here; the text and code in this repository are written independently. Check each project's own licence before reusing its code.

| Project | What it does well | What this repository takes as an idea | Note |
|---|---|---|---|
| l'Agence (agent shell with command gating) | Tiers for commands, fail-closed default, a tamper-evident decision ledger, CI guard | `templates/command-tiers.md`, `scripts/audit_chain.py` (own implementation) | Licence is MIT with a Commons Clause: not copied |
| Decapod (governance runtime for coding agents) | Intent and scope before action, completion tied to verification output, protected paths, repo-native state | `templates/definition-of-done.md`, `templates/protected-paths.md` | Licence not stated on the page I read: ideas only |
| Subagent collections (for example VoltAgent's list) | A large library of ready roles in a consistent file format | `templates/agents/` uses the same simple role-file idea, with boundaries and escalation | Collections give roles; they do not give an operating model |
| Chock (governance-as-code for coding agents) | Rules compiled into git hooks, CI gates and native pre-execution hooks | `hooks/` shows the same idea in one small file | Not copied |
| handrail (declarative guardrails, MIT) | Rule files in tiers across agent harnesses | The tier-file idea in `hooks/policy.json` | Different language; idea only |
| TaG (spending, credentials, deployment guardrails) | Cross-project isolation | none | Business Source License: source-available, not reused |
| Microsoft Agent Governance Toolkit (MIT) | Runtime policy engine (YAML, OPA Rego, Cedar), agent identity, sandboxing, pre-commit checks for plugin manifests | none so far; the policy-as-code direction confirms `policy/command-tiers.json` | Built for organisations; much larger scope |
| destructive_command_guard (Rust) | A fast PreToolUse hook that blocks destructive shell, git and filesystem commands | none | Licence not stated as a standard SPDX id: not reused |
| Trail of Bits claude-code-config | Opinionated defaults for sandboxing, permissions, hooks, skills and MCP servers, installed by one in-session command | `settings.strict.json` and `templates/auto-mode.md` follow the same "defaults you copy" idea | GitHub shows no licence: not reused |
| karanb192/claude-code-hooks (MIT) | Hooks shipped as an installable plugin marketplace, mapped to the OWASP LLM Top 10 | none so far | Same distribution idea; this repository now installs as a plugin too |
| General human-in-the-loop guidance | Why approval gates and separation of duties matter | `templates/approval-gates.md` turns the theory into a checklist | Mostly articles, not repositories |

## What is different here

- **Operating model first, tooling second.** Roles, a decision register with ages, cost modes, a report format and gates work together, in plain files.
- **Honesty rules** (no invented data, unknown stays unknown, dated results) and a log of the failures that created each rule.
- **Works with any agent.** No runtime to install; the discipline lives in files and small scripts.

## What others do better

- Approval gates and audit trails inside an agent system: Matt Abate's [life-distributable](https://github.com/mattabate/life-distributable) (MIT, read-only review, nothing run) routes money, deletion and outward messages through a proposal that needs a decider code, writes the trail row in the same transaction as the state change, and says plainly that without a separate session user the gate is a rule the agent keeps, not a wall. Taken as ideas: that honesty (see the limits in `docs/enterprise.md`) and the same-transaction rule for audit entries; it also showed that a plain `INSERT` audit table is rewritable, which `scripts/audit_chain.py` and its anchor address. Matt reported issue #1 here, which led to the audit lock.
- Enforcement: this repository ships one layer, a fail-closed PreToolUse hook with a versioned policy and a 1096-case corpus (190 of them benign controls that measure how often it interrupts). It is still one layer and not a sandbox; Trail of Bits and the Microsoft toolkit cover sandboxing, this repository does not.
- Installation: this repository installs as a Claude Code plugin; some others ship a single binary or one installer for many agents.
- Agent coverage: the hook is built for Claude Code. Adapters for six other agent shells exist, written from public documentation and not run in each shell; some projects above cover several agents natively.
- Larger role libraries and multi-agent orchestration are outside this repository's scope.

Checked 2026-12-20 against each project's GitHub page; stars and activity change, so they are not listed here.

## Scan of 2026-12-20 (ideas only, nothing copied)

Eight public projects were read statically (no code run) after the plugin release. Each gave ideas; none of their code is in this repository. Licences were checked at the time; check them again before reusing anything.

| Project (licence) | What it does well | Idea taken |
|---|---|---|
| openai/codex (Apache-2.0) | Shell-command parsing that separates strict allow from lenient deny, and flags environment-variable prefixes, Unicode dashes and `trap` actions | Env prefixes (`C-env-assignment`), Unicode dashes, `trap` actions, `.cmd`/`.bat` launchers. Codex falls back to an empty policy when a rules file fails to parse; this hook does not |
| google-gemini/gemini-cli (Apache-2.0) | Policy engine with a wrapper-depth cap, argument-expansion tests and a policy-file integrity hash | The wall-clock budget and input-size cap; the integrity hash stays on the backlog |
| anthropics/claude-plugins-official (Apache-2.0) | Marketplace with CI that validates plugins and pins sources; a content-based secret and workflow-injection check | CI ideas (backlog) |
| max-sixty/worktrunk (Apache-2.0) | Git-worktree CLI for parallel agents; data-safety principles, approve-once-re-ask-on-change | The "discard work is not recoverable" tier for git commands (`T2-git-discard-work`) |
| anthropics/sandbox-runtime (Apache-2.0) | OS-level sandbox with mandatory-deny paths, parent-directory pinning and metadata-address guards | Credential and startup-file path lists; metadata addresses stay on the backlog. This is the OS layer this repository does not have |
| nolabs-ai/nono (Apache-2.0) | Kernel sandbox, credential injection, Merkle-chained audit trail with redaction | Secret redaction before the audit chain and in messages (`redact()`), credential path list |
| snyk/agent-scan (Apache-2.0) | Scanner for agent configs, MCP servers and skills | Scope and tool-matcher coverage questions (backlog). Its guard hook fails open and sends payloads to a remote service, the opposite of this repository's rule |
| kenryu42/cc-safety-net (MIT) | Multi-agent destructive-command guard with graded git rules, secret redaction, resource budgets, a residual-risk registry | Benign controls, redaction, resource budget. Closest peer; its provider token-prefix list is data that could be reused with attribution, but the patterns here were written independently |

Not covered by any of them, and still open here: OS-level enforcement, verified behaviour of the host when a hook times out, Linux and macOS checks of the new rules (CI runs the tests on both, but the scan reviews were on Windows), supply-chain coverage of the plugin itself (signed releases, provenance), and agents other than Claude Code. The last one is on the plan: see "Planned" in the changelog.
