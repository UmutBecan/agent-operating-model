---
name: setup
description: Set up the agent operating model in the current project - copy the templates (CLAUDE.md, decision register, approval gates, definition of done, role files), choose standard or strict permission settings, and check that the guard hook works. Use when the user asks to install, set up or adopt the operating model or guardrails in a project.
---

# Set up the operating model in this project

The plugin root is two folders above this file (`<this skill's folder>/../..`). Refer to it as PLUGIN below. Work step by step and show the user what you change. Never overwrite an existing file: if a target exists, show a diff and ask.

1. **Check what is there.** List `CLAUDE.md`, `.claude/settings.json`, `.claude/settings.local.json` and any `decision-register.md` in the project. Say which exist.
2. **Check Python.** Run `python3 --version`, then `python --version` and `py -3 --version`; use the first that reports 3.10 or later and call it PY below (on Windows, `python3` is often a Store stub). The hook needs Python 3.10 or later and no packages. Its launcher (`hooks/run_hook.sh`) tries `python3`, `python` and `py`; if none works it blocks every judged call, by design. If Python is missing, stop and tell the user to install it.
3. **Check the hook.** Run `PY "PLUGIN/tools/explain.py" "git status"` (expect tier 0). For the block case, follow the `check-command` skill: write `rm -rf build` to a temporary file and run `PY "PLUGIN/tools/explain.py" --file <file>` (expect tier 3); passing it inside the command line would make the hook block the check itself. Show both outputs, and quote the PLUGIN path (it may contain spaces). Then run `PY "PLUGIN/tools/doctor.py" --project <the project folder>`: it reads the settings layers and sends six test calls through the hook (a destructive command must block, a network command must ask, `git status` must pass, a write to the settings file and a read of a private key must not pass, input that is not JSON must block). Show its output and say plainly what each WARN or FAIL means; do not hide a failure. It only judges, nothing is executed. It does not run a hook command from the project's own settings, or one whose script lies in the project, unless the user adds `--trust-project`; a registered hook that was not exercised is reported as a warning (`RESULT: PASS WITH WARNINGS`), and then the probes only show that the shipped launcher works, not that the registered one does.
4. **Copy the templates** the user wants from `PLUGIN/templates/` into the project (suggest `docs/operating-model/` for everything except `CLAUDE.md`). For `CLAUDE.md`: if the project already has one, propose the sections to add instead of replacing it. Ask for the placeholders (owner, language, gates).
5. **Permissions.** Offer two choices and explain the trade-off:
   - *Standard*: keep the project's settings; the plugin hook already asks or blocks.
   - *Strict*: add the deny list from `PLUGIN/examples/claude-code-permissions/settings.strict.json` to `.claude/settings.json`. The agent then cannot edit its own settings or hooks; the user edits them by hand.
   Show the exact JSON you would add and wait for a yes before writing it.
6. **Auto mode (optional).** If the user runs auto mode, point to `PLUGIN/templates/auto-mode.md`. Auto mode rules live only in the user's `~/.claude/settings.json` or in managed settings, so give the user the block to paste; do not edit user settings yourself.
7. **Sandbox (optional).** Point to `PLUGIN/docs/sandbox.md`. On macOS, Linux and WSL2 the user can run `/sandbox`; native Windows is not supported.
8. **Report** what was copied, what was left unchanged and what the user still has to do.
