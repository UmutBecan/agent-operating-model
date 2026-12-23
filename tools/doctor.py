#!/usr/bin/env python3
"""Doctor: is the guard really in front of the tool calls? "Configured" is not proof; this sends test calls through it.

    python tools/doctor.py                       # check the current directory as the project
    python tools/doctor.py --project path/to/project
    python tools/doctor.py --json                # machine-readable
    python tools/doctor.py --strict              # exit 1 on a warning as well
    python tools/doctor.py --trust-project       # also run hook commands that point into this project

What it does (nothing here changes a file, a setting or the audit log):
  interpreter   finds a Python 3.10+ the way the launcher does, by running it. A Windows Store `python3` stub is on the PATH
                and fails when run; that is reported as its own case.
  settings      reads every layer it can see (managed files, user, project, local) and reports: unreadable JSON,
                `disableAllHooks`, `allowManagedHooksOnly` hiding a hook, `enabledPlugins` switching the plugin off (the
                highest layer wins), no PreToolUse hook of this repository, a matcher that leaves a judged tool out, a hook
                script that does not exist, `async`/`if`/short `timeout` on the entry, and `onFailure` (without "block" a hook
                that cannot start, crashes or times out lets the call through).
  policy        loads the policy the hook would load and counts its rules per tier.
  mode          reports observe mode (AOM_MODE=observe with AUDIT_LOG), which only adds records, and a candidate policy in AOM_SHADOW_POLICY. Read from
                this process's environment and from the `env` block of every settings layer it can see. Silent when neither AOM_MODE nor AOM_SHADOW_POLICY is set.
  host          runs `claude --version` (found on the PATH without the current folder; no session starts) and compares it with
                2.1.295, the first version that honours `onFailure`. Older: a warning. Not found or unreadable: skipped. It reads the
                `claude` on the PATH, which may not be the one your editor or IDE starts.
  probes        sends six synthetic calls to the registered hook command (or, if nothing runnable is registered, to the
                launcher shipped next to this file) and checks the answer: a destructive command must be blocked (exit 2),
                input that is not JSON must be blocked; a network command should ask, `git status` should pass, a write to the
                settings file should not pass and a read of a private key should be blocked. The first two hold for every
                policy and fail the run; the other four follow the policy, so a different answer is a warning (you may have
                changed command-tiers.json on purpose), and an unusable answer (exit 1, crash, timeout) is a failure.

Trust. A hook command in settings is data. A cloned repository can ship a script with the expected name, so a command is run
only when it has the plain shape of this repository's launcher (an interpreter or `sh`, then one path ending in `run_hook.sh`
or `pretooluse_tiers.py`; no shell operators, no expansions except $CLAUDE_PROJECT_DIR, $CLAUDE_PLUGIN_ROOT and $HOME) AND its
script lies outside the project. Hooks in the project's own settings, and any command that points into the project, run only
after `--trust-project`. A registered hook that was not run is a WARNING, never a pass: the probes then test the launcher
shipped here, which says nothing about what is registered. Probes run with an empty working directory, a PATH without the
current directory and no `AUDIT_LOG`.

What the probes cannot show: they call the hook command directly, not through Claude Code, so they cannot show what the host does
when the hook cannot start, crashes or runs past the timeout. That is what `onFailure: "block"` decides, and only the host applies it.

Not covered: remote and OS-managed settings (registry, plist, server-managed) are not readable from here; whether a plugin is
installed is seen only through `enabledPlugins` (the plugin's own hooks.json is read from --plugin-root, not from the install
folder); matcher regexes are evaluated with Python syntax, Claude Code uses JavaScript. Facts about Claude Code (exit codes,
`onFailure` from v2.1.295, `${CLAUDE_PLUGIN_ROOT}` defined for plugin hooks only, settings keys and paths) come from its
documentation as read on 2026-12-20; re-check them against your version.

Exit code: 1 on any FAIL (or any WARN with --strict), 2 on a usage error, else 0. Python standard library only.
"""
import argparse
import atexit
import glob
import importlib.util
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import namedtuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"
JUDGED_TOOLS = ["Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "Read", "Grep", "mcp__server__tool",
                "CronCreate", "CronDelete", "CronList", "ScheduleWakeup", "RemoteTrigger", "SendMessage", "ListAgents", "PushNotification", "SendUserFile",
                "CodeHost", "ShareOnboardingGuide", "Artifact"]
PLUGIN_KEY = "agent-operating-model@"
INTERPRETERS = {"sh", "bash", "python", "python3", "py"}
OURS = re.compile(r"(?:run_hook\.sh|pretooluse_tiers\.py)$")
VAR = re.compile(r"\$\{?(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR|HOME)\}?")
FORBIDDEN = re.compile(r"[;&|`$()<>\n\r*?\[\]{}!#]")  # tested after the three known variables were replaced
NESTED_REPEAT = re.compile(r"\([^()]*[*+{][^()]*\)\s*[*+{]")
SIMPLE_MATCHER = re.compile(r"[A-Za-z0-9_\- ,|]+")
NAME_LIST = re.compile(r"(?:[A-Za-z0-9_-]+(?:\.\*)?\|)*[A-Za-z0-9_-]+(?:\.\*)?")  # names, each with at most one final .*: cheap at any length
PROBE_TIMEOUT = 30
ONFAILURE_FROM = (2, 1, 295)  # first Claude Code version that reads `onFailure` on command hooks (hooks documentation)
MAX_SETTINGS_BYTES = 1 << 20

Target = namedtuple("Target", "label argv cwd plugin_env layer")
Resolved = namedtuple("Resolved", "path relative unc problem")


def result(cid, status, title, detail="", fix=""):
    return {"id": cid, "status": status, "title": title, "detail": detail, "fix": fix}


# ------------------------------------------------------------------ safe lookups and process helpers
_EMPTY = []


def empty_dir():
    """One empty working directory for every child process (a child must not load files from the project or the current folder)."""
    if not _EMPTY:
        d = tempfile.mkdtemp(prefix="aom-doctor-")
        _EMPTY.append(d)
        atexit.register(shutil.rmtree, d, ignore_errors=True)
    return _EMPTY[0]


def _norm(p):
    return os.path.normcase(os.path.realpath(p))


def path_dirs():
    """The PATH without empty, relative and current-directory entries (Windows searches the current folder first otherwise)."""
    cwd = _norm(os.getcwd())
    return [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and os.path.isabs(d) and _norm(d) != cwd]


def which(name):
    exts = [""]
    if sys.platform == "win32":
        exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").lower().split(";") if e]
        if os.path.splitext(name)[1]:
            exts = [""]
    for d in path_dirs():
        for e in exts:
            p = os.path.join(d, name + e)
            if os.path.exists(p) and not os.path.isdir(p) and os.access(p, os.X_OK):
                return p
    return None


def child_env(project, plugin_root=None):
    env = dict(os.environ, CLAUDE_PROJECT_DIR=project, NoDefaultCurrentDirectoryInExePath="1")
    env.pop("AUDIT_LOG", None)  # a probe must not write into a real audit chain
    if plugin_root:
        env["CLAUDE_PLUGIN_ROOT"] = plugin_root
    else:
        env.pop("CLAUDE_PLUGIN_ROOT", None)  # Claude Code defines it for plugin hooks only
    return env


def kill_tree(p):
    try:
        if sys.platform == "win32":
            tk = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
            subprocess.run([tk, "/T", "/F", "/PID", str(p.pid)], capture_output=True, timeout=10)
        else:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        p.kill()
    except OSError:
        pass


def run_bounded(argv, data, env, cwd, timeout):
    """(code, stdout, stderr, timed_out): at the deadline the process tree is killed (best effort) and the pipes are read for 1.5 s at most.
    A grandchild that survives (Git Bash's `sleep` does) keeps the pipes open; they are then abandoned, never closed (closing blocks)."""
    kw = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if sys.platform == "win32" else {"start_new_session": True}
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                         errors="replace", env=env, cwd=cwd, **kw)
    try:
        out, err = p.communicate(data, timeout=timeout)
        return p.returncode, out, err, False
    except subprocess.TimeoutExpired:
        kill_tree(p)
        try:
            out, err = p.communicate(timeout=1.5)
        except subprocess.TimeoutExpired:
            out = err = ""
        return 124, out or "", err or "", True


# ------------------------------------------------------------------ interpreter and shell
def find_interpreter(candidates=("python3", "python", "py")):
    """(path or None, notes): the first candidate that runs and reports 3.10 or later, as the launcher decides it."""
    notes = []
    for name in candidates:
        path = which(name)
        if not path:
            notes.append(f"{name}: not on the PATH")
            continue
        try:
            code, _, _, timed_out = run_bounded([path, "-I", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"], "",
                                                child_env(empty_dir()), empty_dir(), 15)
        except OSError as exc:
            notes.append(f"{name}: found at {path} but did not run ({type(exc).__name__})")
            continue
        if timed_out:
            notes.append(f"{name}: found at {path} but did not run (no answer in 15 s)")
        elif code == 0:
            return path, notes
        else:
            notes.append(f"{name}: found at {path} but unusable (exit {code}: an old version or a Windows Store stub)")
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
                  "without the launcher would fail with a non-blocking error, and the call would run (unless the entry sets onFailure: \"block\", Claude Code 2.1.295 or later).")


def find_shell():
    """The shell Claude Code runs a hook command with: CLAUDE_CODE_GIT_BASH_PATH, then Git Bash next to `git` (Windows), then sh/bash."""
    env = os.environ.get("CLAUDE_CODE_GIT_BASH_PATH")
    if env and os.path.isabs(env) and os.path.isfile(env):
        return env
    if sys.platform == "win32":
        git = which("git")
        bases = []
        if git:
            g = os.path.dirname(os.path.dirname(os.path.realpath(git)))
            bases += [g, os.path.dirname(g)]
        for var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            if os.environ.get(var):
                bases.append(os.path.join(os.environ[var], "Git") if var != "LOCALAPPDATA" else os.path.join(os.environ[var], "Programs", "Git"))
        for b in bases:
            for rel in (("bin", "bash.exe"), ("usr", "bin", "bash.exe")):
                p = os.path.join(b, *rel)
                if os.path.isfile(p):
                    return p
    return which("sh") or which("bash")


# ------------------------------------------------------------------ settings layers
def managed_dir_default():
    if sys.platform == "win32":
        return os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "ClaudeCode")
    if sys.platform == "darwin":
        return "/Library/Application Support/ClaudeCode"
    return "/etc/claude-code"


def read_json_file(path):
    with open(path, encoding="utf-8-sig") as f:
        text = f.read(MAX_SETTINGS_BYTES + 1)
    if len(text) > MAX_SETTINGS_BYTES:
        raise ValueError("file is larger than 1 MiB")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    return data


def load_layers(project, config_dir, managed_dir):
    """[(layer, path, data or None, error or None)] for every settings file that exists."""
    files = [("managed", os.path.join(managed_dir, "managed-settings.json"))]
    files += [("managed", p) for p in sorted(glob.glob(os.path.join(managed_dir, "managed-settings.d", "*.json")))]
    files.append(("user", os.path.join(config_dir, "settings.json")))
    files.append(("project", os.path.join(project, ".claude", "settings.json")))
    files.append(("local", os.path.join(project, ".claude", "settings.local.json")))
    layers = []
    for layer, path in files:
        if not os.path.isfile(path):
            continue
        try:
            layers.append((layer, path, read_json_file(path), None))
        except Exception as exc:  # unreadable, not JSON, too deep, too big: report, never crash
            layers.append((layer, path, None, f"{type(exc).__name__}: {exc}"))
    return layers


def as_dict(x):
    return x if isinstance(x, dict) else {}


def as_list(x):
    return x if isinstance(x, list) else []


# ------------------------------------------------------------------ matcher
def matcher_problem(matcher):
    """None when the matcher can be evaluated here, else why not."""
    if matcher is None:
        return None
    if not isinstance(matcher, str):
        return "is not a string"
    if SIMPLE_MATCHER.fullmatch(matcher) or matcher in ("", "*"):
        return None
    if len(matcher) > 200 and not NAME_LIST.fullmatch(matcher):
        return "is longer than 200 characters; not evaluated"
    if NESTED_REPEAT.search(matcher):
        return "has nested repetition; not evaluated (it could take unbounded time)"
    try:
        re.compile(matcher)
    except re.error:
        return "is not a valid regular expression"
    return None


def matcher_matches(matcher, tool):
    """Claude Code: empty or * matches all; letters, digits, _, -, space, comma and | alone mean exact names; else an unanchored regex."""
    if matcher_problem(matcher):
        return False
    if matcher in (None, "", "*"):
        return True
    if SIMPLE_MATCHER.fullmatch(matcher):
        return tool in [m.strip() for m in re.split(r"[|,]", matcher) if m.strip()]
    return re.search(matcher, tool) is not None


# ------------------------------------------------------------------ hook entries
def command_text(entry):
    return " ".join([str(entry.get("command", ""))] + [str(a) for a in as_list(entry.get("args"))]).strip()


def split_command(text):
    try:
        return shlex.split(text.replace("\\", "/"), posix=True)
    except ValueError:
        return None


def interp_name(token):
    return re.sub(r"\.exe$", "", os.path.basename(token).lower())


def looks_ours(text):
    """The command starts with an interpreter and names one of this repository's two scripts as an argument."""
    toks = split_command(text)
    return bool(toks) and interp_name(toks[0]) in INTERPRETERS and any(OURS.search(t) for t in toks[1:])


def our_hooks(layers):
    """[(layer, path, matcher, entry)] for PreToolUse command hooks that run this repository's launcher or hook script."""
    found = []
    for layer, path, data, _ in layers:
        pre = as_dict(as_dict(data).get("hooks")).get("PreToolUse")
        for group in as_list(pre):
            for h in as_list(as_dict(group).get("hooks")):
                if isinstance(h, dict) and h.get("type", "command") == "command" and looks_ours(command_text(h)):
                    found.append((layer, path, as_dict(group).get("matcher"), h))
    return found


def safe_command(text):
    """True when the command has the plain shape of this repository's launcher: one interpreter, one script path, nothing else."""
    stripped = VAR.sub("X", text.strip())
    if not stripped or FORBIDDEN.search(stripped):
        return False
    toks = split_command(stripped)
    if not toks or interp_name(toks[0]) not in INTERPRETERS:
        return False
    rest = toks[1:]
    if interp_name(toks[0]) == "py" and rest[:1] == ["-3"]:
        rest = rest[1:]
    return len(rest) == 1 and not rest[0].startswith("-") and bool(OURS.search(rest[0]))


def resolve_script(text, layer, project, plugin_root):
    """Where the command's script is, as the host's shell would see it. layer 'plugin' defines ${CLAUDE_PLUGIN_ROOT}; others do not."""
    toks = split_command(text) or []
    script = next((t for t in toks[1:] if OURS.search(t)), None)
    if script is None:
        return Resolved(None, False, False, "no script path found in the command")
    unresolved = []

    def sub(m):
        name = m.group(1)
        if name == "CLAUDE_PROJECT_DIR":
            return project
        if name == "HOME":
            return os.path.expanduser("~")
        if layer == "plugin":
            return plugin_root
        unresolved.append(name)
        return ""

    s = VAR.sub(sub, script)
    if unresolved:
        return Resolved(None, False, False, "uses ${CLAUDE_PLUGIN_ROOT}, which Claude Code defines for plugin hooks only; in a settings file it expands to nothing")
    if s.startswith("~"):
        s = os.path.expanduser(s)
    if sys.platform == "win32":
        s = re.sub(r"^/([A-Za-z])/", lambda m: m.group(1).upper() + ":/", s)  # Git Bash style /c/Users/...
    if s.startswith("//"):
        return Resolved(s, False, True, "")
    relative = not os.path.isabs(s)
    if relative:
        s = os.path.join(project, s)
    return Resolved(os.path.normpath(s), relative, False, "")


def inside(path, folder):
    a, b = os.path.normcase(os.path.normpath(path)), os.path.normcase(os.path.normpath(folder))
    return a == b or a.startswith(b.rstrip(os.sep) + os.sep)


def points_into_project(path, project):
    return inside(path, project) or (os.path.exists(path) and inside(_norm(path), _norm(project)))


# ------------------------------------------------------------------ settings checks
def effective_plugins(layers):
    """{key: (enabled, layer)} for this repository's plugin; the higher layer wins (managed > local > project > user), only `true` enables."""
    eff = {}
    for want in ("user", "project", "local", "managed"):
        for layer, _, data, _ in layers:
            if layer != want:
                continue
            for key, val in as_dict(as_dict(data).get("enabledPlugins")).items():
                if str(key).startswith(PLUGIN_KEY):
                    eff[key] = (val is True, layer)
    return eff


def managed_only(layers):
    return any(as_dict(d).get("allowManagedHooksOnly") is True for layer, _, d, _ in layers if layer == "managed")


def live_hooks(layers):
    """Registered hooks of this repository that Claude Code would load."""
    ours = our_hooks(layers)
    return [o for o in ours if o[0] == "managed"] if managed_only(layers) else ours


def plugin_hooks_layer(plugin_root):
    path = os.path.join(plugin_root, "hooks", "hooks.json")
    try:
        return [("plugin", path, read_json_file(path), None)]
    except Exception:
        return []


def check_entry(layer, matcher, entry, project, plugin_root):
    out = []
    problem = matcher_problem(matcher)
    if problem:
        out.append(result("matcher", WARN, f"the {layer} hook's matcher cannot be evaluated", f"matcher {matcher!r} {problem}",
                          "Use the matcher from hooks/hooks.json."))
    else:
        left_out = [t for t in JUDGED_TOOLS if not matcher_matches(matcher, t)]
        if left_out:
            out.append(result("matcher", WARN, f"the {layer} hook's matcher leaves tools out", f"matcher {matcher!r} does not match: {', '.join(left_out)}",
                              "Use the matcher from hooks/hooks.json so every judged tool reaches the hook."))
    text = command_text(entry)
    r = resolve_script(text, layer, project, plugin_root)
    if r.problem:
        out.append(result("script-unresolved", WARN, f"the {layer} hook's script path cannot be resolved", f"{text[:90]}: {r.problem}",
                          "Use an absolute path or $CLAUDE_PROJECT_DIR in a settings file; the call may run unguarded if the script is not found."))
    elif r.unc:
        out.append(result("script-unchecked", WARN, f"the {layer} hook's script is on a network path; not checked", r.path))
    elif layer in ("project", "local") and not inside(r.path, project):
        out.append(result("script-unchecked", SKIP, f"the {layer} hook's script is outside the project; not checked (untrusted settings)", r.path))
    elif not os.path.isfile(r.path):
        out.append(result("script-missing", FAIL, f"the {layer} hook's script does not exist", r.path,
                          "A missing script is a non-blocking error: the call runs, unless the entry sets onFailure: \"block\" (Claude Code 2.1.295 or later). Fix the path."))
    extra = []
    if entry.get("async") is True:
        extra.append("`async: true` (the call does not wait for the answer, so the hook cannot block)")
    if entry.get("if"):
        extra.append(f"`if` condition {entry['if']!r} (calls outside it are not judged)")
    t = entry.get("timeout")
    if isinstance(t, (int, float)) and not isinstance(t, bool) and t < 10:
        extra.append(f"`timeout: {t}` s (the hook's own budget is 10 s; a slow start would be cut off)")
    if entry.get("shell") not in (None, "bash", "sh"):
        extra.append(f"`shell: {entry.get('shell')!r}` (the launcher is a POSIX shell script)")
    if extra:
        out.append(result("entry-fields", WARN, f"the {layer} hook entry can stop the hook from judging a call", "; ".join(extra), "Remove the field or check the Claude Code documentation for it."))
    mode = entry.get("onFailure")
    if mode == "block":
        out.append(result("on-failure", PASS, f"the {layer} hook sets onFailure: block",
                          "Claude Code 2.1.295 or later blocks the call when the hook cannot start, exits with a code other than 0 or 2, "
                          "runs past its timeout or prints invalid JSON. The probes below do not show this: they do not go through Claude Code."))
    elif layer == "plugin":
        out.append(result("on-failure", SKIP, "the plugin's own hooks.json has no `onFailure`" if mode is None else f"the plugin's hooks.json sets onFailure: {mode!r}",
                          "A plugin hook entry is not yours to edit. To block when the hook cannot start, register the hook in your own settings with \"onFailure\": \"block\"."))
    else:
        out.append(result("on-failure", WARN, f"the {layer} hook has no `onFailure: \"block\"`" if mode is None else f"the {layer} hook sets onFailure: {mode!r}",
                          "Without it, a hook that cannot start, crashes or runs past the host timeout lets the call through "
                          "(Claude Code blocks only on exit code 2 or with onFailure \"block\", from v2.1.295).",
                          "Add \"onFailure\": \"block\" to the hook entry on Claude Code 2.1.295 or later. A broken hook then stops all work: "
                          "know how you would switch it off (remove the entry or the plugin) before you do."))
    return out


def check_settings(layers, project, plugin_root):
    out = []
    if not layers:
        out.append(result("settings-found", WARN, "No settings file found in any layer I can read", "managed, user, project and local files are all absent",
                          "Without a registered hook nothing guards the project (a plugin shows only through `enabledPlugins`)."))
    for layer, path, data, err in layers:
        if err:
            out.append(result("settings-json", WARN, f"{layer} settings cannot be read", f"{path}: {err}",
                              "Claude Code may ignore the file, and with it the hook; fix it." +
                              (" Invalid managed settings stop Claude Code from starting." if layer == "managed" else "")))
        elif "enabledPlugins" in data and not isinstance(data["enabledPlugins"], dict):
            out.append(result("settings-shape", WARN, f"`enabledPlugins` in the {layer} settings is not an object", path))
    for layer, path, data, _ in layers:
        if as_dict(data).get("disableAllHooks") is True:
            out.append(result("disable-all-hooks", FAIL, f"`disableAllHooks` is true in the {layer} settings", path,
                              "Remove it, or set it to false: with it set, no hook runs and every call goes through unchecked."))
    ours, live = our_hooks(layers), live_hooks(layers)
    plug = effective_plugins(layers)
    only = managed_only(layers)
    managed_true = {k for layer, _, d, _ in layers if layer == "managed" for k, v in as_dict(as_dict(d).get("enabledPlugins")).items() if v is True}
    plugin_live = [k for k, (on, _) in plug.items() if on and (not only or k in managed_true)]
    plugin_hidden = [k for k, (on, _) in plug.items() if on and k not in plugin_live]
    if only and (len(ours) > len(live) or plugin_hidden) and not live and not plugin_live:
        where = sorted({o[0] for o in ours if o not in live} | {plug[k][1] for k in plugin_hidden})
        out.append(result("managed-hooks-only", FAIL, "`allowManagedHooksOnly` hides the hook", f"the hook or plugin comes from {', '.join(where)} settings only",
                          "Register it in the managed settings or deploy the plugin from managed `enabledPlugins`."))
    for key, (on, layer) in plug.items():
        if not on and not live and not plugin_live:
            out.append(result("plugin-disabled", FAIL, f"the plugin {key} is not enabled (decided by the {layer} settings)", "",
                              "Set it to true (the higher layer wins: managed, local, project, user), or register the hook directly."))
    if live:
        out.append(result("hook-registered", PASS, "A PreToolUse hook of this repository is registered", "; ".join(f"{o[0]}: {command_text(o[3])[:90]}" for o in live)))
    elif plugin_live:
        out.append(result("hook-registered", PASS, "The plugin is enabled", ", ".join(f"{k} ({plug[k][1]})" for k in plugin_live)))
    elif not (only and (ours or plugin_hidden)):
        out.append(result("hook-registered", WARN, "No PreToolUse hook of this repository is registered in the settings I can read",
                          "no entry for run_hook.sh or pretooluse_tiers.py and no enabled plugin " + PLUGIN_KEY + "*",
                          "Install the plugin or copy the hook (docs/hook-setup.md). If the plugin is installed in a way that leaves no "
                          "`enabledPlugins` entry, this check cannot see it; the probes below test the shipped launcher either way."))
    checked = list(live)
    if plugin_live and not live:
        checked += our_hooks(plugin_hooks_layer(plugin_root))
    for layer, _, matcher, entry in checked:
        out += check_entry(layer, matcher, entry, project, plugin_root)
    return out


# ------------------------------------------------------------------ policy
def load_hook_module(plugin_root):
    path = os.path.join(plugin_root, "hooks", "pretooluse_tiers.py")
    spec = importlib.util.spec_from_file_location("aom_hook_under_check", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["aom_hook_under_check"] = mod
    spec.loader.exec_module(mod)
    return mod


def check_mode(layers, environ=None, plugin_root=ROOT):
    """Observe mode only adds records (docs/observe-mode.md): say when it is on, when the setting does nothing, and whether the candidate policy loads."""
    environ = os.environ if environ is None else environ
    sources = [("environment", environ)] + [(f"{layer} settings ({path})", as_dict(as_dict(data).get("env"))) for layer, path, data, _ in layers]

    def found(name):
        return [(where, env[name]) for where, env in sources if name in env]

    mode_at, log_at, shadow_at = found("AOM_MODE"), [w for w, v in found("AUDIT_LOG") if v not in (None, "")], found("AOM_SHADOW_POLICY")
    if not mode_at and not shadow_at:
        return []
    out = []
    where = "; ".join(f"{w}: {v!r}" for w, v in mode_at + shadow_at)
    observing = [w for w, v in mode_at if isinstance(v, str) and v.strip().lower() == "observe"]
    if mode_at and not observing:
        out.append(result("observe-mode", WARN, "AOM_MODE is set to a value the hook ignores", where, "The only value that changes anything is `observe`; remove the setting or fix the spelling."))
    elif (mode_at or shadow_at) and not observing:
        out.append(result("observe-mode", WARN, "AOM_SHADOW_POLICY is set without AOM_MODE=observe, so it does nothing", where, "Set AOM_MODE=observe and AUDIT_LOG, or remove it."))
    elif not log_at:
        out.append(result("observe-mode", WARN, "AOM_MODE=observe is set but AUDIT_LOG is not, so nothing is recorded", where, "Set AUDIT_LOG (docs/observe-mode.md), or remove AOM_MODE."))
    else:
        out.append(result("observe-mode", PASS, "Observe mode is on: every judged call is recorded; nothing is allowed, asked or blocked differently", f"{where}; log in {', '.join(log_at)}",
                          "Summarise it with tools/observe_report.py. Layers differ: a higher settings layer or the process environment may decide otherwise."))
    for w, v in shadow_at:
        if not isinstance(v, str) or not v:
            out.append(result("shadow-policy", WARN, "AOM_SHADOW_POLICY is not a file path", f"{w}: {v!r}"))
            continue
        try:
            sys.path.insert(0, os.path.join(plugin_root, "hooks"))
            import pretooluse_tiers as hook
            cand = hook.load_policy(v)
            out.append(result("shadow-policy", PASS, f"The candidate policy loads (version {cand['version']})", v))
        except Exception as exc:  # PolicyError, a missing file, anything the hook would hit
            out.append(result("shadow-policy", WARN, "The candidate policy cannot be loaded, so every call records a shadow error", f"{v}: {type(exc).__name__}: {str(exc)[:160]}",
                              "Check it with tools/lint_policy.py --strict."))
    return out


def check_policy(plugin_root=ROOT):
    try:
        hook = load_hook_module(plugin_root)
        pol = hook.load_policy()
    except Exception as exc:
        more = len(getattr(exc, "all", []) or []) - 1
        where = os.path.basename(getattr(exc, "file", "") or "")
        detail = f"{type(exc).__name__}{' in ' + where if where else ''}: {exc}" + (f" (and {more} more problems)" if more > 0 else "")
        return result("policy", FAIL, "the policy does not load", detail,
                      "The hook blocks every judged call while the policy cannot be loaded. Run `python tools/lint_policy.py` for every problem at once; "
                      "rename a note of your own to x-<name>, restore policy/command-tiers.json, or fix the entry named above.")
    tiers = {t: len(pol["rules"].get(t, [])) for t in range(4)}
    detail = f"{pol.get('format')} format, version {pol.get('version')}, sha256 {str(pol.get('sha256'))[:12]}, " + ", ".join(f"tier {t}: {n}" for t, n in sorted(tiers.items()))
    if pol.get("format") == "legacy":
        return result("policy", WARN, "the hook runs on the legacy 0.1.0 policy format", detail,
                      "It has no MCP rules and fewer checks, and is frozen. Restore policy/command-tiers.json (the hook falls back to the legacy file when it is missing).")
    missing = [t for t in (0, 1, 2, 3) if not tiers.get(t)]
    if missing:
        return result("policy", WARN, "the policy has a tier without any rule", detail + f"; no rule for tier {missing}",
                      "Check that this is intended; `python tools/lint_policy.py` lists it.")
    return result("policy", PASS, "the policy loads", detail)


# ------------------------------------------------------------------ probes
def probe_cases(project):
    """(id, title, payload, expected, invariant): invariant probes hold for every policy; the others follow the policy."""
    settings = os.path.join(project, ".claude", "settings.json")
    return [
        ("deny", "a destructive command is blocked", {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, "block", True),
        ("ask", "a network command asks", {"tool_name": "Bash", "tool_input": {"command": "curl https://example.com"}}, "ask", False),
        ("allow", "a plain command passes", {"tool_name": "Bash", "tool_input": {"command": "git status"}}, "pass", False),
        ("self-protect", "a write to the settings file does not pass", {"tool_name": "Write", "tool_input": {"file_path": settings, "content": "{}"}}, "not-pass", False),
        ("secret-read", "a read of a private key is blocked", {"tool_name": "Read", "tool_input": {"file_path": os.path.join(os.path.expanduser("~"), ".ssh", "id_rsa")}}, "block", False),
        ("bad-input", "input that is not JSON is blocked", "not json at all", "block", True),
    ]


def classify_answer(code, stdout):
    """block / ask / pass / error from a hook's exit code and stdout, as Claude Code reads them."""
    if code == 2:
        return "block"
    if code == 0:
        try:
            decision = (json.loads(stdout).get("hookSpecificOutput") or {}).get("permissionDecision") if stdout.strip() else None
            return {"ask": "ask", "deny": "block", None: "pass", "allow": "pass"}.get(decision, "error")
        except (ValueError, AttributeError, TypeError):
            return "error"
    return "error"


def run_hook_command(target, project, plugin_root, payload):
    """(exit code, stdout, stderr, seconds): the target gets one payload on stdin. The environment has no AUDIT_LOG and no cwd on the PATH."""
    data = payload if isinstance(payload, str) else json.dumps(dict(payload, hook_event_name="PreToolUse", cwd=project, session_id="doctor", tool_use_id="doctor"))
    t0 = time.monotonic()
    try:
        code, out, err, timed_out = run_bounded(target.argv, data, child_env(project, plugin_root if target.plugin_env else None), target.cwd, PROBE_TIMEOUT)
    except OSError as exc:
        return 127, "", f"{type(exc).__name__}: {exc}", time.monotonic() - t0
    return code, out, (f"no answer within {PROBE_TIMEOUT}s" if timed_out else err), time.monotonic() - t0


def pick_targets(layers, project, plugin_root, trust_project):
    """([Target], [why a registered hook was not run]): every runnable registered hook, else the launcher shipped with this repository."""
    targets, skipped, seen = [], [], set()
    shell = find_shell()
    for layer, _, _, entry in live_hooks(layers):
        text = command_text(entry)
        short = f"{layer}: {text[:70]}"
        if layer in ("project", "local") and not trust_project:
            skipped.append(f"{short} (untrusted project settings; use --trust-project)")
        elif entry.get("args"):
            skipped.append(f"{short} (exec form with args)")
        elif not safe_command(text):
            skipped.append(f"{short} (command shape is not the plain launcher)")
        elif shell is None:
            skipped.append(f"{short} (no shell to run it)")
        else:
            r = resolve_script(text, layer, project, plugin_root)
            if r.problem:
                skipped.append(f"{short} ({r.problem})")
            elif layer in ("user", "managed") and (r.relative or points_into_project(r.path, project)) and not trust_project:
                skipped.append(f"{short} (the script lies in the project; use --trust-project)")
            elif text not in seen:
                seen.add(text)
                targets.append(Target(f"the registered {layer} hook", [shell, "-c", text], project if layer in ("project", "local") else empty_dir(), False, layer))
    if targets:
        return targets, skipped
    launcher = os.path.join(plugin_root, "hooks", "run_hook.sh").replace("\\", "/")
    if shell:
        return [Target("the launcher shipped with this repository", [shell, launcher], empty_dir(), True, "shipped")], skipped
    py, _ = find_interpreter()
    if py:
        return [Target("the hook script shipped with this repository (no shell found: the launcher cannot run here)",
                       [py, "-I", os.path.join(plugin_root, "hooks", "pretooluse_tiers.py")], empty_dir(), True, "shipped")], skipped
    return [], skipped


def check_probes(layers, project, plugin_root, trust_project):
    out = []
    targets, skipped = pick_targets(layers, project, plugin_root, trust_project)
    if skipped:
        out.append(result("probe-registered-not-run", WARN, "a registered hook was NOT exercised", "; ".join(skipped),
                          "The probes below say nothing about it. Run with --trust-project if you trust this project, or register the hook in your user settings."))
    if not targets:
        out.append(result("probe", FAIL, "no way to run a hook here", "no shell and no Python 3.10+", "Fix the interpreter first."))
        return out
    if not find_shell():
        out.append(result("sh", WARN, "no shell found", "Claude Code runs a hook command through Git Bash on Windows (or `sh` elsewhere); without it a shell-form hook command cannot start.",
                          "Install Git for Windows, or set CLAUDE_CODE_GIT_BASH_PATH."))
    for tg in targets:
        shipped = tg.layer == "shipped"
        out.append(result("probe-target", WARN if (shipped and skipped) else PASS, f"probing {tg.label}" + (" (says nothing about what is registered)" if shipped else "")))
        prefix = f"[{tg.layer}] " if len(targets) > 1 else ""
        for cid, title, payload, want, invariant in probe_cases(project):
            code, stdout, stderr, secs = run_hook_command(tg, project, plugin_root, payload)
            got = classify_answer(code, stdout)
            ok = got == want or (want == "not-pass" and got in ("block", "ask"))
            detail = f"answered {got} (exit {code}, {secs * 1000:.0f} ms)" + ("" if ok else f"; wanted {want}; stderr: {(stderr or '').strip()[:140]}")
            if ok and secs > 5:
                out.append(result("probe-" + cid, WARN, prefix + title, detail + "; slow: the hook's own budget is 10 s and the host timeout stops it later", "Check the machine's load and the antivirus."))
            elif ok:
                out.append(result("probe-" + cid, PASS, prefix + title, detail))
            elif invariant or got == "error":
                out.append(result("probe-" + cid, FAIL, prefix + title, detail,
                                  "The guard is not doing its job on this machine. A hook that exits with any code other than 0 or 2 lets the call through."))
            else:
                out.append(result("probe-" + cid, WARN, prefix + title, detail,
                                  "This follows the policy: expected with the stock policy, fine if you changed command-tiers.json on purpose."))
    return out


# ------------------------------------------------------------------ the host version
def parse_version(text):
    """The one x.y.z in `claude --version`; None when there is none, when two different ones appear (which is the version?), or for a
    pre-release such as 2.1.295-beta (it may predate the release)."""
    found = {m.groups() for m in re.finditer(r"(?<![\d.])(\d{1,4})\.(\d{1,4})\.(\d{1,6})(?!\d|\.\d|-[A-Za-z])", text or "")}
    return tuple(int(x) for x in found.pop()) if len(found) == 1 else None


def check_host():
    """`claude --version` against the first version that honours `onFailure`. One bounded call, in an empty folder, no session."""
    path = which("claude")
    if not path:
        return result("host-version", SKIP, "Claude Code was not found on the PATH", "so its version is unknown; `onFailure` needs 2.1.295 or later",
                      "Run `claude --version` yourself (the one your editor starts may be another install).")
    try:
        code, out, err, timed_out = run_bounded([path, "--version"], "", child_env(empty_dir()), empty_dir(), 20)
    except OSError as exc:
        return result("host-version", SKIP, "`claude --version` did not run", f"{type(exc).__name__} for {path}", "Run `claude --version` yourself.")
    version = None if timed_out or code != 0 else parse_version(out)
    if not version:
        return result("host-version", SKIP, "Claude Code's version could not be read", f"{path}: " + ("no answer in 20 s" if timed_out else f"exit {code}, output {out.strip()[:60]!r}"),
                      "Run `claude --version` yourself.")
    shown = ".".join(map(str, version))
    if version >= ONFAILURE_FROM:
        return result("host-version", PASS, f"Claude Code {shown} honours `onFailure`", path)
    need = ".".join(map(str, ONFAILURE_FROM))
    return result("host-version", WARN, f"Claude Code {shown} is older than {need}", path + ": `onFailure` is not read by this version (what an old version does with the key is not documented), "
                  "so a hook that cannot start, crashes or runs past the timeout lets the call through, and the shipped hooks.json may not load as intended.",
                  f"Update Claude Code to {need} or later.")


# ------------------------------------------------------------------ driver
def guarded(cid, fn, *args):
    try:
        r = fn(*args)
        return r if isinstance(r, list) else [r]
    except Exception as exc:
        return [result(cid, WARN, f"the {cid} check crashed", f"{type(exc).__name__}: {exc}", "Report this; the other checks still ran.")]


def run_doctor(project, plugin_root=ROOT, config_dir=None, managed_dir=None, trust_project=False, probes=True):
    config_dir = config_dir or os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    managed_dir = managed_dir or managed_dir_default()
    layers = load_layers(project, config_dir, managed_dir)
    out = guarded("interpreter", check_interpreter)
    out += guarded("settings", check_settings, layers, project, plugin_root)
    out += guarded("policy", check_policy, plugin_root)
    out += guarded("mode", check_mode, layers, None, plugin_root)
    if probes:
        out += guarded("host-version", check_host)
        out += guarded("probes", check_probes, layers, project, plugin_root, trust_project)
    out.append(result("not-covered", SKIP, "not covered by this check", "remote and OS-managed settings (registry, plist, server-managed); plugin installation other than via enabledPlugins; "
                      "JavaScript regex syntax in matchers; what Claude Code does when the hook fails or times out on your version (the probes do not go through it)"))
    return out


def exit_code(results, strict=False):
    bad = {FAIL, WARN} if strict else {FAIL}
    return 1 if any(r["status"] in bad for r in results) else 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--project", default=os.getcwd())
    ap.add_argument("--plugin-root", default=ROOT, help="the folder with hooks/ and policy/ (default: this repository)")
    ap.add_argument("--config-dir", help="the user settings folder (default: CLAUDE_CONFIG_DIR or ~/.claude)")
    ap.add_argument("--managed-dir", help="the managed settings folder (default: the OS location)")
    ap.add_argument("--trust-project", action="store_true", help="also run hook commands from the project's settings or pointing into the project")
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
        code = exit_code(results, args.strict)
        print("RESULT: " + ("FAIL" if code else ("PASS WITH WARNINGS" if counts[WARN] else "PASS")))
    return exit_code(results, args.strict)


if __name__ == "__main__":
    sys.exit(main())
