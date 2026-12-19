# Sandbox guide

The hook decides whether a command may run. A sandbox limits what a command can reach once it runs. Use both: the hook catches the commands someone thought of, the sandbox contains the ones nobody did. Claude Code's documentation is explicit that its sandbox is not a security boundary either; it is one more layer.

Facts below are from the Claude Code documentation as read on 2026-12-20: [sandboxing](https://code.claude.com/docs/en/sandboxing), [sandbox setup](https://code.claude.com/docs/en/sandbox-setup), [settings reference](https://code.claude.com/docs/en/settings-reference).

## What each layer covers

| | Hook (this repository) | Claude Code sandbox | Container or VM |
|---|---|---|---|
| Bash and PowerShell commands | Judged before they run | Confined while they run, with every child process | Confined |
| Read, Edit, Write tools | Judged (path rules) | **Not covered**: permission rules apply | Confined |
| MCP servers (local) | Tool calls judged by name and path inputs | **Not covered**: they run outside the sandbox | Confined if inside |
| Hooks themselves | — | **Not covered** | Confined if inside |
| Network | Network tools (`curl`, `wget`, `Invoke-WebRequest`) ask; no domain allowlist | Domain allowlist | Firewall rules |
| Platforms | macOS, Linux, Windows (Git Bash) | macOS; Linux and WSL2 with `bubblewrap` and `socat`; **not native Windows** | Any |

## Level 1: the built-in sandbox (one developer)

1. Linux or WSL2 only: `sudo apt-get install bubblewrap socat` (macOS needs nothing).
2. In Claude Code, run `/sandbox` and pick a mode:
   - *Sandbox commands, with regular permissions* (default): commands run confined and still follow your allow, ask and deny rules.
   - *Sandbox commands, with auto-allow*: commands that stay inside the sandbox run without a prompt. Keep the hook installed when you choose this; it is what still blocks a destructive command inside the project folder.
3. The choice is saved per project in `.claude/settings.local.json`.

## Level 2: a shared sandbox policy (small team)

Put the policy in the project's `.claude/settings.json` so everyone gets it. Example (adjust the domains):

```json
{
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": ["github.com", "api.github.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org"]
    },
    "filesystem": {
      "denyRead": ["~/.ssh", "~/.aws", "~/.config/gcloud"]
    }
  }
}
```

- `failIfUnavailable: true` stops the session from silently running unconfined when `bubblewrap` is missing.
- `allowUnsandboxedCommands: false` removes the escape hatch where a command asks to run outside the sandbox.
- Keep `excludedCommands` short; every entry runs unconfined.

## Level 3: enforce it (organisation)

Set the same block in managed settings and add the locks that only managed settings accept: `sandbox.network.allowManagedDomainsOnly` and `sandbox.filesystem.allowManagedReadPathsOnly`. See [docs/enterprise.md](enterprise.md).

## Windows

The built-in sandbox does not run on native Windows. Options, from least to most effort:

1. Run Claude Code inside WSL2 and use Level 1 or 2.
2. Use a dev container (VS Code Dev Containers or `docker run` with only the project folder mounted) and run Claude Code inside it.
3. Keep the hook and the strict deny list as the only layers, and say so in your risk register: commands run with your user's full rights.

## Check it

- `/sandbox` shows whether the sandbox is active.
- Inside a sandboxed session, ask Claude to run `cat ~/.ssh/id_ed25519` against a dummy key file or to `curl` a domain outside the allowlist; both should fail. Record the date and the result; an old pass is not today's pass.
