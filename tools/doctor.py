#!/usr/bin/env python3
"""Doctor: is the guard really in front of the tool calls? "Configured" is not proof; this sends test calls through it.

    python tools/doctor.py                       # check the current directory as the project
    python tools/doctor.py --project path/to/project
    python tools/doctor.py --json                # machine-readable
    python tools/doctor.py --strict              # exit 1 on a warning as well
    python tools/doctor.py --trust-project       # also run a hook command found in this project's own settings

What it does (nothing here changes a file, a setting or the audit log):
  interpreter   finds a Python 3.10+ the way the launcher does, by running it. A Windows Store `python3` stub is on the PATH
                and fails when run; that is reported as its own case.
  settings      reads every layer it can see (managed files, user, project, local) and reports: unreadable JSON,
                `disableAllHooks`, `allowManagedHooksOnly` hiding a user or project hook, `enabledPlugins` switching the plugin
                off, no PreToolUse hook of this repository, a matcher that leaves a judged tool out, a hook script that does not
                exist, and `onFailure` (without "block" a hook that cannot start, crashes or times out lets the call through).
  policy        loads the policy the hook would load and counts its rules per tier.
  probes        sends six synthetic calls to the hook through the registered command (or, if nothing is registered, through the
                launcher shipped next to this file) and checks the answer: a destructive command must be blocked (exit 2), a
                network command must ask, a plain `git status` must pass, a write to the settings file must not pass, a read of a
                private key must be blocked, and input that is not JSON must be blocked. The calls only ask the hook to judge;
                nothing is executed.

A hook command from the project's own settings is untrusted data: a cloned repository can ship a script with the expected name.
It is therefore run only after `--trust-project`. Commands from the managed and user layers are run when they have the expected
shape (an interpreter or `sh`, then a path ending in `run_hook.sh` or `pretooluse_tiers.py`, no shell operators).

Not covered: remote and OS-managed settings (registry, plist, server-managed) are not readable from here; whether a plugin is
installed is seen only through `enabledPlugins`. Facts about Claude Code (exit codes, `onFailure` from v2.1.295, settings keys
and paths) come from its documentation as read on 2026-12-20; re-check them against your version.

Exit code: 1 on any FAIL (or any WARN with --strict), 2 on a usage error, else 0. Python standard library only.
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"
JUDGED_TOOLS = ["Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "Grep", "mcp__server__tool"]
PLUGIN_KEY = "agent-operating-model@"
OURS = re.compile(r"(run_hook\.sh|pretooluse_tiers\.py)[\"']?$")
VAR = re.compile(r"\$\{?(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR)\}?")
_END = r"(?:run_hook\.sh|pretooluse_tiers\.py)"
_BAD = r";&|`$()<>\n\r*?\[\]{}!#\"'"
# an interpreter, optionally -3, then exactly one path (quoted whole, or without blanks) that ends in the hook's file name:
# no option such as -c, no second argument, no operator, no expansion
SAFE_SHAPE = re.compile(r"^(?:sh|bash|python3?|python|py)(?: -3)? +(?:\"(?!-)[^" + _BAD + r"]*" + _END + r"\"|'(?!-)[^" + _BAD + r"]*" + _END + r"'|(?!-)[^\s" + _BAD + r"]*" + _END + r")$")
PROBE_TIMEOUT = 30


def result(cid, status, title, detail="", fix=""):
    return {"id": cid, "status": status, "title": title, "detail": detail, "fix": fix}


# ------------------------------------------------------------------ interpreter
def find_interpreter(candidates=("python3", "python", "py")):
    """(path or None, notes): the first candidate that runs and reports 3.10 or later, as the launcher decides it."""
    notes = []
    for name in candidates:
        path = shutil.which(name)
        if not path:
            notes.append(f"{name}: not on the PATH")
            continue
        try:
            p = subprocess.run([path, "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"],
                               capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            notes.append(f"{name}: found at {path} but did not run ({type(exc).__name__})")
            continue
        if p.returncode == 0:
            return path, notes
        notes.append(f"{name}: found at {path} but unusable (exit {p.returncode}: an old version or a Windows Store stub)")
    return None, notes


def check_interpreter():
    path, notes = find_interpreter()
    if path:
        warn = [n for n in notes if "unusable" in n or "did not run" in n]
        if warn:
            return result("interpreter", WARN, "Python 3.10+ found, but an earlier candidate is broken", "; ".join(warn) + f"; using {path}",
                          "The launcher skips broken candidates; remove the Store alias if it confuses other tools.")
        return result("interpreter", PASS, "Python 3.10+ runs", path)
    return result("interpreter", FAIL, "No Python 3.10+ that runs",
                  "; ".join(notes) or "none of python3, python, py found",
                  "Install Python 3.10 or later. Without it the launcher blocks every judged call (by design); a hook registered "
                  "without the launcher would fail with a non-blocking error, and the call would run.")


# ------------------------------------------------------------------ settings layers
def managed_dir_default():
    if sys.platform == "win32":
        return os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "ClaudeCode")
    if sys.platform == "darwin":
        return "/Library/Application Support/ClaudeCode"
    return "/etc/claude-code"


def load_layers(project, config_dir, managed_dir):
    """[(layer, path, data or None, error or None)] for every settings file that exists."""
    files = []
    mfile = os.path.join(managed_dir, "managed-settings.json")
    files.append(("managed", mfile))
    files += [("managed", p) for p in sorted(glob.glob(os.path.join(managed_dir, "managed-settings.d", "*.json")))]
    files.append(("user", os.path.join(config_dir, "settings.json")))
    files.append(("project", os.path.join(project, ".claude", "settings.json")))
    files.append(("local", os.path.join(project, ".claude", "settings.local.json")))
    layers = []
    for layer, path in files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8-sig") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("top level is not an object")
            layers.append((layer, path, data, None))
        except (OSError, ValueError) as exc:
            layers.append((layer, path, None, f"{type(exc).__name__}: {exc}"))
    return layers


def matcher_matches(matcher, tool):
    """Claude Code: empty or * matches all; letters, digits, _, -, space, comma and | alone mean exact names; else an unanchored regex."""
    if matcher in (None, "", "*"):
        return True
    if re.fullmatch(r"[A-Za-z0-9_\- ,|]+", matcher):
        return tool in [m.strip() for m in re.split(r"[|,]", matcher) if m.strip()]
    try:
        return re.search(matcher, tool) is not None
    except re.error:
        return False


def our_hooks(layers):
    """[(layer, path, matcher, entry)] for PreToolUse command hooks whose command looks like this repository's."""
    found = []
    for layer, path, data, _ in layers:
        if not data:
            continue
        for group in (data.get("hooks") or {}).get("PreToolUse", []) or []:
            if not isinstance(group, dict):
                continue
            for h in group.get("hooks", []) or []:
                if isinstance(h, dict) and h.get("type", "command") == "command":
                    text = " ".join([str(h.get("command", ""))] + [str(a) for a in h.get("args", []) or []])
                    if "run_hook.sh" in text or "pretooluse_tiers.py" in text:
                        found.append((layer, path, group.get("matcher"), h))
    return found


def command_text(entry):
    return " ".join([str(entry.get("command", ""))] + [str(a) for a in entry.get("args", []) or []]).strip()


def check_settings(layers, project, plugin_root):
    out = []
    if not layers:
        out.append(result("settings-found", WARN, "No settings file found in any layer I can read", "managed, user, project and local files are all absent",
                          "Without a registered hook nothing guards the project (a plugin shows only through `enabledPlugins`)."))
    for layer, path, data, err in layers:
        if err:
            out.append(result("settings-json", WARN, f"{layer} settings are not valid JSON", f"{path}: {err}",
                              "Claude Code may ignore the file, and with it the hook; fix the JSON." +
                              (" Invalid managed settings stop Claude Code from starting." if layer == "managed" else "")))
    for layer, path, data, _ in layers:
        if data and data.get("disableAllHooks") is True:
            out.append(result("disable-all-hooks", FAIL, f"`disableAllHooks` is true in the {layer} settings", path,
                              "Remove it, or set it to false: with it set, no hook runs and every call goes through unchecked."))
    ours = our_hooks(layers)
    plugin_on, plugin_off = [], []
    for layer, path, data, _ in layers:
        for key, val in ((data or {}).get("enabledPlugins") or {}).items():
            if str(key).startswith(PLUGIN_KEY):
                (plugin_on if val else plugin_off).append((layer, key))
    for layer, key in plugin_off:
        if not plugin_on:
            out.append(result("plugin-disabled", FAIL, f"the plugin {key} is switched off in the {layer} settings", "",
                              "Set it to true, or register the hook directly."))
    managed_only = any(d and d.get("allowManagedHooksOnly") is True for layer, _, d, _ in layers if layer == "managed")
    if managed_only:
        hidden = [o for o in ours if o[0] != "managed"]
        if hidden and not any(o[0] == "managed" for o in ours):
            out.append(result("managed-hooks-only", FAIL, "`allowManagedHooksOnly` hides the hook",
                              f"the hook is registered in {', '.join(sorted({o[0] for o in hidden}))} settings only",
                              "Register it in the managed settings or deploy the plugin from managed `enabledPlugins`."))
    if not ours and not plugin_on:
        out.append(result("hook-registered", WARN, "No PreToolUse hook of this repository is registered in the settings I can read",
                          "no entry for run_hook.sh or pretooluse_tiers.py and no enabled plugin " + PLUGIN_KEY + "*",
                          "Install the plugin or copy the hook (docs/hook-setup.md). If the plugin is installed in a way that leaves no "
                          "`enabledPlugins` entry, this check cannot see it; the probes below test the shipped launcher either way."))
    elif ours:
        out.append(result("hook-registered", PASS, "A PreToolUse hook of this repository is registered",
                          "; ".join(f"{o[0]}: {command_text(o[3])[:90]}" for o in ours)))
    elif plugin_on:
        out.append(result("hook-registered", PASS, "The plugin is enabled", ", ".join(f"{k} ({l})" for l, k in plugin_on)))
    for layer, path, matcher, entry in ours:
        left_out = [t for t in JUDGED_TOOLS if not matcher_matches(matcher, t)]
        if left_out:
            out.append(result("matcher", WARN, f"the {layer} hook's matcher leaves tools out", f"matcher {matcher!r} does not match: {', '.join(left_out)}",
                              "Use the matcher from hooks/hooks.json so every judged tool reaches the hook."))
        script = next((m for m in re.findall(r"[^\s\"']*(?:run_hook\.sh|pretooluse_tiers\.py)", command_text(entry))), None)
        if script:
            expanded = VAR.sub(lambda m: plugin_root if m.group(1) == "CLAUDE_PLUGIN_ROOT" else project, script)
            if not os.path.isfile(expanded):
                out.append(result("script-missing", FAIL, f"the {layer} hook's script does not exist", expanded,
                                  "A missing script is a non-blocking error: the call runs. Fix the path."))
        mode = entry.get("onFailure")
        if mode == "block":
            out.append(result("on-failure", PASS, f"the {layer} hook sets onFailure: block"))
        else:
            out.append(result("on-failure", WARN, f"the {layer} hook has no `onFailure: \"block\"`" if mode is None else f"the {layer} hook sets onFailure: {mode!r}",
                              "Without it, a hook that cannot start, crashes or runs past the host timeout lets the call through "
                              "(Claude Code blocks only on exit code 2 or with onFailure \"block\", from v2.1.295).",
                              "Add \"onFailure\": \"block\" to the hook entry on Claude Code 2.1.295 or later. A broken hook then stops all work: "
                              "know how you would switch it off (remove the entry or the plugin) before you do."))
    if not any(o for o in ours) and plugin_on:
        out.append(result("on-failure", WARN, "the plugin's hook entry cannot be checked for `onFailure`",
                          "plugin hooks come from the plugin's hooks/hooks.json, which is not a settings layer", "Read it in the plugin folder."))
    return out


# ------------------------------------------------------------------ policy
def check_policy():
    try:
        import pretooluse_tiers as hook
        pol = hook.load_policy()
    except Exception as exc:
        return result("policy", FAIL, "the policy does not load", f"{type(exc).__name__}: {exc}",
                      "The hook blocks every judged call while the policy cannot be read; restore policy/command-tiers.json.")
    tiers = {}
    try:
        with open(hook._policy_path(None), encoding="utf-8") as f:
            raw = json.load(f)
        rules = raw.get("rules") if isinstance(raw, dict) else None
        if rules is None and isinstance(raw, dict):  # the 0.1.0 format lists patterns per tier
            rules = [{"tier": int(k[4:])} for k, v in raw.items() if re.fullmatch(r"tier[0-3]", k) for _ in v]
    except (OSError, ValueError):
        rules = []
    for r in rules or []:
        t = r.get("tier") if isinstance(r, dict) else None
        tiers[t] = tiers.get(t, 0) + 1
    detail = f"version {pol.get('version')}, sha256 {str(pol.get('sha256'))[:12]}, " + ", ".join(f"tier {t}: {n}" for t, n in sorted(tiers.items(), key=lambda x: str(x[0])))
    missing = [t for t in (0, 1, 2, 3) if not tiers.get(t)]
    if missing:
        return result("policy", WARN, "the policy has a tier without any rule", detail + f"; no rule for tier {missing}",
                      "A policy without tier-3 rules blocks nothing by pattern.")
    return result("policy", PASS, "the policy loads", detail)


# ------------------------------------------------------------------ probes
def probe_cases(project):
    settings = os.path.join(project, ".claude", "settings.json")
    return [
        ("deny", "a destructive command is blocked", {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, "block"),
        ("ask", "a network command asks", {"tool_name": "Bash", "tool_input": {"command": "curl https://example.com"}}, "ask"),
        ("allow", "a plain command passes", {"tool_name": "Bash", "tool_input": {"command": "git status"}}, "pass"),
        ("self-protect", "a write to the settings file does not pass", {"tool_name": "Write", "tool_input": {"file_path": settings, "content": "{}"}}, "not-pass"),
        ("secret-read", "a read of a private key is blocked", {"tool_name": "Read", "tool_input": {"file_path": os.path.join(os.path.expanduser("~"), ".ssh", "id_rsa")}}, "block"),
        ("bad-input", "input that is not JSON is blocked", "not json at all", "block"),
    ]


def classify_answer(code, stdout):
    """block / ask / pass / error from a hook's exit code and stdout, as Claude Code reads them."""
    if code == 2:
        return "block"
    if code == 0:
        try:
            decision = (json.loads(stdout).get("hookSpecificOutput") or {}).get("permissionDecision") if stdout.strip() else None
        except (ValueError, AttributeError):
            return "error"
        return {"ask": "ask", "deny": "block", None: "pass", "allow": "pass"}.get(decision, "error")
    return "error"


def safe_command(text):
    """True when a registered command has the plain shape of this repository's launcher (no shell operators, expansions or redirects)."""
    stripped = VAR.sub("X", text.strip())
    return bool(SAFE_SHAPE.match(stripped)) and bool(OURS.search(stripped))


def run_hook_command(entry_or_cmd, project, plugin_root, payload):
    """(exit code, stdout, stderr, seconds) for a hook command given a payload; env gets the plugin and project variables, no audit log."""
    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=plugin_root, CLAUDE_PROJECT_DIR=project)
    env.pop("AUDIT_LOG", None)  # a probe must not write into a real audit chain
    data = payload if isinstance(payload, str) else json.dumps(dict(payload, hook_event_name="PreToolUse", cwd=project, session_id="doctor", tool_use_id="doctor"))
    sh = shutil.which("sh") or os.environ.get("CLAUDE_CODE_GIT_BASH_PATH")
    if isinstance(entry_or_cmd, list):
        argv, shell = entry_or_cmd, False
    elif sh:
        argv, shell = [sh, "-c", entry_or_cmd], False
    else:
        return None
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, input=data, capture_output=True, text=True, env=env, cwd=project, timeout=PROBE_TIMEOUT, shell=shell)
    except subprocess.TimeoutExpired:
        return 124, "", f"no answer within {PROBE_TIMEOUT}s", time.monotonic() - t0
    except OSError as exc:
        return 127, "", f"{type(exc).__name__}: {exc}", time.monotonic() - t0
    return p.returncode, p.stdout, p.stderr, time.monotonic() - t0


def pick_target(layers, project, plugin_root, trust_project):
    """(label, command or argv or None, notes): what the probes run."""
    notes = []
    for layer, path, matcher, entry in our_hooks(layers):
        text = command_text(entry)
        if layer in ("project", "local") and not trust_project:
            notes.append(f"{layer} hook not run (untrusted project settings; use --trust-project): {text[:70]}")
            continue
        if entry.get("args"):
            notes.append(f"{layer} hook uses the exec form; not run: {text[:70]}")
            continue
        if not safe_command(text):
            notes.append(f"{layer} hook has an unexpected command shape; not run: {text[:70]}")
            continue
        return f"registered {layer} hook", str(entry.get("command")), notes
    launcher = os.path.join(plugin_root, "hooks", "run_hook.sh").replace("\\", "/")  # a backslash path inside sh quotes is fragile
    if shutil.which("sh") or os.environ.get("CLAUDE_CODE_GIT_BASH_PATH"):
        return "the launcher shipped with this repository (not proof of what is registered)", f'sh "{launcher}"', notes
    py, _ = find_interpreter()
    if py:
        return "the hook script shipped with this repository (no `sh` found: the launcher cannot run here)", [py, os.path.join(plugin_root, "hooks", "pretooluse_tiers.py")], notes
    return "nothing", None, notes


def check_probes(layers, project, plugin_root, trust_project):
    out = []
    label, target, notes = pick_target(layers, project, plugin_root, trust_project)
    for n in notes:
        out.append(result("probe-target", SKIP, "a registered hook was not run", n))
    if target is None:
        out.append(result("probe", FAIL, "no way to run a hook here", "no `sh` and no Python 3.10+", "Fix the interpreter first."))
        return out
    out.append(result("probe-target", PASS, "probing " + label))
    if not (shutil.which("sh") or os.environ.get("CLAUDE_CODE_GIT_BASH_PATH")):
        out.append(result("sh", WARN, "no `sh` on the PATH", "Claude Code runs a hook command through Git Bash on Windows (or `sh` elsewhere); without it a shell-form hook command cannot start.",
                          "Install Git for Windows, or set CLAUDE_CODE_GIT_BASH_PATH."))
    for cid, title, payload, want in probe_cases(project):
        res = run_hook_command(target, project, plugin_root, payload)
        if res is None:
            out.append(result("probe-" + cid, SKIP, title, "no shell to run it"))
            continue
        code, stdout, stderr, secs = res
        got = classify_answer(code, stdout)
        ok = got == want or (want == "not-pass" and got in ("block", "ask"))
        detail = f"answered {got} (exit {code}, {secs * 1000:.0f} ms)"
        if not ok:
            detail += f"; wanted {want}; stderr: {(stderr or '').strip()[:140]}"
        if ok and secs > 5:
            out.append(result("probe-" + cid, WARN, title, detail + "; slow: the hook's own budget is 10 s and the host timeout stops it later", "Check the machine's load and the antivirus."))
        else:
            out.append(result("probe-" + cid, PASS if ok else FAIL, title, detail,
                              "" if ok else "The guard is not doing its job on this machine. A hook that exits with any code other than 0 or 2 lets the call through."))
    return out


# ------------------------------------------------------------------ driver
def run_doctor(project, plugin_root=ROOT, config_dir=None, managed_dir=None, trust_project=False, probes=True):
    config_dir = config_dir or os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    managed_dir = managed_dir or managed_dir_default()
    layers = load_layers(project, config_dir, managed_dir)
    out = [check_interpreter()]
    out += check_settings(layers, project, plugin_root)
    out.append(check_policy())
    if probes:
        out += check_probes(layers, project, plugin_root, trust_project)
    out.append(result("not-covered", SKIP, "not covered by this check", "remote and OS-managed settings (registry, plist, server-managed); plugin installation other than via enabledPlugins; "
                      "what Claude Code does at a timeout on your version"))
    return out


def exit_code(results, strict=False):
    bad = {FAIL, WARN} if strict else {FAIL}
    return 1 if any(r["status"] in bad for r in results) else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--project", default=os.getcwd())
    ap.add_argument("--plugin-root", default=ROOT, help="the folder with hooks/ and policy/ (default: this repository)")
    ap.add_argument("--config-dir", help="the user settings folder (default: CLAUDE_CONFIG_DIR or ~/.claude)")
    ap.add_argument("--managed-dir", help="the managed settings folder (default: the OS location)")
    ap.add_argument("--trust-project", action="store_true", help="also run a hook command found in the project's own settings")
    ap.add_argument("--no-probes", action="store_true", help="read the configuration only; send no test calls")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="exit 1 on a warning as well")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.project):
        print(f"error: {args.project} is not a directory", file=sys.stderr)
        return 2
    results = run_doctor(os.path.abspath(args.project), os.path.abspath(args.plugin_root), args.config_dir, args.managed_dir, args.trust_project, not args.no_probes)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"[{r['status']:<4}] {r['title']}" + (f"\n         {r['detail']}" if r["detail"] else "") + (f"\n         fix: {r['fix']}" if r["fix"] and r["status"] in (WARN, FAIL) else ""))
        counts = {s: sum(1 for r in results if r["status"] == s) for s in (PASS, WARN, FAIL, SKIP)}
        print(f"\n{counts[PASS]} passed, {counts[WARN]} warnings, {counts[FAIL]} failed, {counts[SKIP]} skipped")
        print("RESULT: " + ("FAIL" if exit_code(results, args.strict) else "PASS"))
    return exit_code(results, args.strict)


if __name__ == "__main__":
    sys.exit(main())
