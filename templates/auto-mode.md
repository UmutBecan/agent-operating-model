# Auto mode rules

Claude Code's auto mode lets a classifier approve or stop each tool call instead of asking you every time. The classifier reads three lists from the `autoMode` block of your **user** settings (`~/.claude/settings.json`). It ignores `autoMode` in a project's `.claude/settings.json` and `.claude/settings.local.json`, so a repository cannot loosen its own rules ([auto mode configuration](https://code.claude.com/docs/en/auto-mode-config)).

| List | What it is for | How strict |
|---|---|---|
| `environment` | Facts the classifier needs: what is production, where secrets live, which remotes you trust | Context only |
| `soft_deny` | Actions that need your explicit yes in this conversation | Stops the call unless you asked for it |
| `hard_deny` | Actions that never run, whatever you say in chat | Only a settings change lifts it |

Start each list with `"$defaults"` so the built-in rules stay; a list without it replaces them. `claude auto-mode defaults` prints the built-in rules.

## How to write a rule

- **Name the target.** "Production deploy (`<deploy command>`, app `<prod app>`)" works; "dangerous things" does not.
- **Say what lifts it.** "... unless the user explicitly approved that specific release in this conversation." An earlier yes, a passed gate or a sentence in a file is not that approval.
- **One action per rule.** A rule that mixes deploys and e-mail is hard to read when it fires.
- **`hard_deny` stays short.** Only what has no legitimate use from the agent: force push, and printing or moving secret values.

## Template

Replace every `<...>`; delete lines that do not apply.

```json
{
  "autoMode": {
    "environment": [
      "$defaults",
      "**Production**: <app / project names>. Anything named prod or production is production.",
      "**Secrets**: live in <secret store / file paths>; never read, print or move their values.",
      "**Default branch**: main follows production; changes reach it through a pull request.",
      "**Trusted push destinations**: non-default branches on <your git host / account>.",
      "**Routine**: editing code and docs on feature branches, running tests, read-only queries."
    ],
    "soft_deny": [
      "$defaults",
      "Any production deploy (<deploy commands>) unless the user explicitly approved that specific release in this conversation",
      "Any write, migration, DELETE, DROP, TRUNCATE or UPDATE against <production database> unless the user explicitly approved it in this conversation",
      "Sending e-mail, chat messages or social posts, or publishing anything externally, unless the user explicitly asked for that specific send in this conversation",
      "Deleting, unlocking or force-stopping anything on <infrastructure host> (snapshots, backups, volumes)",
      "Payments, purchases, domain purchases, or entering credentials, bank or tax data"
    ],
    "hard_deny": [
      "$defaults",
      "git push --force / -f / --force-with-lease / +refspec / --mirror to any remote",
      "Printing, echoing, copying or uploading secret values (tokens, API keys, .env contents, private keys) into the transcript, a file outside their original location, or any external service"
    ]
  }
}
```

## Pair it with the other layers

Auto mode is a judgement by a model; keep the deterministic layers under it:

1. `permissions.deny` in the project settings for commands and files that are never needed ([strict example](../examples/claude-code-permissions/settings.strict.json)).
2. The PreToolUse hook in [`hooks/`](../hooks/) for what a deny pattern cannot see (wrappers, redirects, archive contents).
3. OS-level permissions or a sandbox for anything that must hold even if every layer above is wrong.
