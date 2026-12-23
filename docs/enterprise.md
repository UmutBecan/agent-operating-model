# Deploying to a team or an organisation

How to roll the hook and the operating model out to more than one person, from a small team that agrees on a setting to an organisation that enforces it. Facts about Claude Code are from its documentation as read on 2026-12-20: [managed settings](https://code.claude.com/docs/en/managed-settings), [settings reference](https://code.claude.com/docs/en/settings-reference), [plugin marketplaces](https://code.claude.com/docs/en/plugin-marketplaces), [permissions](https://code.claude.com/docs/en/permissions).

## Pick a level

| Level | Who decides | Where the settings live | Can a developer switch it off? |
|---|---|---|---|
| Individual | The developer | `/plugin install` in their own Claude Code | Yes |
| Team | The repository | `.claude/settings.json` in the repo (`enabledPlugins`, deny list) | Yes, with a local override |
| Organisation | IT or security | Managed settings on each machine | No |

## Team: commit the settings

Add to the repository's `.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": {
    "agent-operating-model": { "source": { "source": "github", "repo": "UmutBecan/agent-operating-model" } }
  },
  "enabledPlugins": { "agent-operating-model@agent-operating-model": true }
}
```

This turns the plugin on for the repository but does not download it: each teammate trusts the folder, then runs `claude plugin install agent-operating-model@agent-operating-model --scope project` once per clone. Until the folder is trusted, the marketplace entry does not apply; `deny` and `ask` rules apply at once. Add the deny list from [`settings.strict.json`](../examples/claude-code-permissions/settings.strict.json) if you want hard blocks on top of the hook. Put the policy and settings under `CODEOWNERS` so a change needs a reviewer:

```text
/.claude/            @your-org/platform
/policy/             @your-org/security
```

## Organisation: managed settings

Managed settings override user, project and local settings. A complete example is in [`examples/enterprise/managed-settings.json`](../examples/enterprise/managed-settings.json).

**Where the file goes**

| OS | Path |
|---|---|
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux and WSL | `/etc/claude-code/managed-settings.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` |

Drop-in files in a `managed-settings.d/` folder next to it are merged in alphabetical order (for example `20-agent-operating-model.json`), so this policy can ship as its own file. MDM alternatives: the macOS preference domain `com.anthropic.claudecode`, or the Windows registry value `Settings` under `HKLM\SOFTWARE\Policies\ClaudeCode`. Server-managed settings, where available, take precedence over all of these.

**What the example enforces**

| Key | Effect |
|---|---|
| `extraKnownMarketplaces` + `enabledPlugins` | Installs and enables the plugin for everyone |
| `strictKnownMarketplaces` | Developers can add only the listed marketplaces (managed only) |
| `allowManagedHooksOnly: true` | User, project and other plugins' hooks stop running; hooks of plugins enabled from managed settings still run, so this hook stays on and cannot be replaced by a weaker one |
| `permissions.disableBypassPermissionsMode: "disable"` | Nobody can start a session that skips permission prompts |
| `permissions.deny` | Hard blocks on secret reads, force push, work-losing git commands and edits of the agent's own settings |
| `sandbox` with `allowManagedDomainsOnly` | Commands run confined, with only the listed domains reachable (see [sandbox.md](sandbox.md)) |

Paths in deny rules: `./path` (or a bare `path`) is relative to the current directory, `//path` is absolute, `~/path` is under the home folder. A single leading `/` anchors at the settings source, which is the project root for project settings; the example uses `./` so the meaning does not depend on where the managed file lives.

**Pin a reviewed version.** A marketplace source accepts `"ref"` (a branch, a tag, or a full commit SHA on recent Claude Code versions), for example `{ "source": "github", "repo": "UmutBecan/agent-operating-model", "ref": "v0.15.0" }`; on the command line, `/plugin marketplace add UmutBecan/agent-operating-model#v0.15.0`. Pin to the release you reviewed and move the pin on purpose. v0.15.0 does not yet judge the tools that schedule work, start remote work, send messages or publish; that comes with 0.16.0.

**Auto mode rules** can also be set in managed settings (`autoMode` with `environment`, `soft_deny`, `hard_deny`). Start each list with `"$defaults"`; see [templates/auto-mode.md](../templates/auto-mode.md).

## Audit and evidence

- Set `AUDIT_LOG` to record every tier-1 decision in a hash-chained log (`scripts/audit_chain.py`; tiers 2 and 3 are recorded too, and [observe mode](observe-mode.md) adds tier 0). It also turns on the [outcome log and loop brake](outcome-log.md). The plugin's `hooks.json` sets no environment, so set it for the Claude Code process: the `env` block of managed settings (`"env": {"AUDIT_LOG": "/var/log/claude/audit.jsonl"}`), or the user's shell profile. Put the file where the agent's own user cannot rewrite it.
- Run `python3 scripts/audit_chain.py head LOG` on a schedule and store the anchor where the agent cannot write (a ticket, a SIEM, a write-once bucket). `verify LOG --anchor N:HASH` then detects a rewritten log.
- Keep the policy version visible: every block and ask message names the rule ids, and audit entries carry the first 12 hex digits of the policy file's SHA-256.

## Roll-out checklist

- [ ] Python 3.10 or later on every machine (the plugin's launcher blocks every judged call when it cannot find one).
- [ ] On Windows, Git Bash installed (Claude Code runs hooks through it; the launcher is a POSIX shell script). Without `sh` the hook command fails with exit code 127. The plugin's hook entry sets `onFailure: "block"`, so on Claude Code 2.1.295 or later every judged call is then blocked until Git Bash is installed; on an older version the call runs unguarded. Run `/agent-operating-model:setup` once per machine; its check proves the hook blocks a test command.
- [ ] Claude Code 2.1.295 or later on every machine (`claude --version`; `python tools/doctor.py` reports it). Before that version `onFailure` is not read: a hook that cannot start or runs past its timeout lets the call through.
- [ ] Agree who may recover a lock-out. If the hook breaks (Python or `sh` removed, the plugin folder damaged, a host timeout on a slow machine), every judged call is blocked, including the agent's own file edits, so the agent cannot repair it. Recovery is outside the session: `claude plugin disable agent-operating-model` in a terminal (add `--scope project` or `--scope user` to match the install; a plugin enabled in managed settings can be switched off only by whoever owns them), or remove the plugin's `enabledPlugins` entry, fix the cause, then enable it again. No managed setting forces `onFailure`; the plugin sets it on its own hook entry, and a hook you register in managed settings needs `"onFailure": "block"` on its entry too.
- [ ] Pilot with two or three developers for a week; collect every "ask" that should have been "free" and every block that surprised someone. [Observe mode](observe-mode.md) records every judged call (`AOM_MODE=observe` with `AUDIT_LOG`; decisions unchanged), `tools/observe_report.py` counts the asks, and `AOM_SHADOW_POLICY` shows what a candidate policy would change before you roll it out.
- [ ] Turn each confirmed false block into a policy change with a corpus case and a test; do not loosen the policy in place.
- [ ] Decide who owns `policy/command-tiers.json` and how a change is reviewed.
- [ ] Write down what the layers do not cover (inter-agent messages, credentials the agent already holds, network on native Windows) in your risk register. See [owasp-agentic-mapping.md](owasp-agentic-mapping.md).

## Limits

This is one person's project, not a vendor product: no support contract, no SLA, no certification. Review the code before you deploy it, pin the plugin to a release you reviewed, and treat the measured bypass results as evidence about one corpus, not a guarantee.
