#!/usr/bin/env python3
"""Claude Code PreToolUse hook: classify a Bash command into tiers 0-3 (see templates/command-tiers.md).

    tier 0  free      -> allow
    tier 1  logged    -> allow, and append to the audit chain if AUDIT_LOG is set
    tier 2  ask       -> ask the human (permissionDecision "ask")
    tier 3  blocked   -> deny with exit code 2 and a reason on stderr

Observe mode (AOM_MODE=observe, and AUDIT_LOG set) changes nothing about what is allowed, asked or blocked. It records tier 0 too, so a log has
a denominator, and AOM_SHADOW_POLICY=FILE also judges every call with a candidate policy and records where its tier differs. See docs/observe-mode.md.

Fail closed: an unknown command is tier 2, and any error while reading the input or the
policy is tier 3. A hook that crashes can let the action proceed, so everything below is
wrapped and exits 2 on error.

Wire it in .claude/settings.json (check the hook format against your Claude Code version):
  {"hooks": {"PreToolUse": [{"matcher": "<the matcher in hooks/hooks.json>",
     "hooks": [{"type": "command",
     "command": "python3 /path/to/hooks/pretooluse_tiers.py"}]}]}}

Loop brake: when hooks/outcome_log.py (PostToolUse, PostToolUseFailure) has seen the same call fail the same way three times in a row in one
session, the next identical call asks. It only ever raises a decision to "ask" and needs AUDIT_LOG. See docs/outcome-log.md.

Policy: policy/command-tiers.json (versioned rules with ids and rationale; see policy/README.md).
Lookup order: POLICY_FILE if set (that file only), else policy/command-tiers.json next to hooks/,
else command-tiers.json next to this script, else the legacy hooks/policy.json. A file that exists
but is invalid is an error (exit 2); there is no fallback to a weaker policy.

How a command is judged (defense in depth, not a security boundary):
  1. the text is tokenized like a shell (quotes, escapes, operators, newlines) and split into segments;
  2. simple variable assignments are resolved, wrappers (sudo, env, nohup, ...) and absolute paths are
     stripped, `bash -c`, `eval`, `xargs`, `find -exec` and `$(...)` bodies are judged by what they run;
  3. what cannot be inspected (unknown variable as a command name, encoded commands, scripts run by
     a shell) is at least tier 2;
  4. every segment is matched against the policy rules, most restrictive tier wins.
This is an example, not a sandbox: real isolation needs OS-level controls as well.
"""
import collections
import fnmatch
import glob
import hashlib
import itertools
import json
import os
import posixpath
import re
import shlex
import stat
import subprocess
import sys
import tarfile
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SHELL_TOOLS = ("Bash", "PowerShell")
WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
READ_TOOLS = {"Read": ("file_path",), "Grep": ("path", "glob"), "NotebookRead": ("notebook_path",)}  # secret-read rules only
MCP_PREFIX = "mcp__"
ARCHIVE_MAX_BYTES = 200 * 1024 * 1024  # larger archives are not listed: ask
ARCHIVE_MAX_MEMBERS = 20000
ARCHIVE_MAX_SECONDS = 3.0  # listing a tar reads it through: a decompression bomb would stall the hook
MCP_MAX_VALUES = 500
MCP_MAX_DEPTH = 8
SECRET_NAMES = (".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "key.pem")  # for glob arguments
BENIGN_NAMES = ("app.py", "README.md", "index.ts", "main.go", "data.json")  # a glob matching one of these is not aimed at secrets
GREP_SCAN_MAX_ENTRIES = 20000  # files and directories walked under a Grep path before the scope counts as unknown
GREP_SCAN_MAX_SECONDS = 1.0
GREP_SCAN_SKIP_DIRS = {".git", ".hg", ".svn"}  # version-control folders Grep never searches
# ripgrep --type values whose globs cannot select .env*, *.env, id_rsa/id_ed25519 or *.pem (checked against
# `rg --type-list`, ripgrep 15.2). Any other type, including "sh" (*.env) and "all", is treated as no filter.
GREP_SAFE_TYPES = frozenset("py js ts go rust java c cpp csharp ruby php kotlin swift md markdown json yaml toml html css xml sql txt vue svelte lua dart elixir haskell scala r perl make docker cmake protobuf graphql jsonl tf zig".split())
GREP_TEMPLATE_ENV = re.compile(r"(^|/)\.env\.(example|sample|template|dist)$", re.I)  # committed templates, not secrets
SCHEMA = "command-tiers/1"
MAX_DEPTH = 4
KEYWORDS = ("{", "}", "!", "if", "then", "else", "elif", "fi", "do", "done", "while", "until")  # shell grammar, no command
CHECK_IDS = ("C-recursive-delete", "C-force-push-protected", "C-shell-uninspectable", "C-eval", "C-source",
             "C-opaque-command-name", "C-find-delete", "C-substitution", "C-unparseable", "C-depth-exceeded", "C-git-config-override",
             "C-archive-contents")
DEFAULT_MCP = {"default_tier": 2, "rules": {t: [] for t in range(4)},
               "path_keys": ("path", "file_path", "filepath", "filename", "file", "destination", "dest", "target",
                             "target_path", "new_path", "source", "source_path", "directory", "dir", "output",
                             "output_path", "uri", "notebook_path", "paths", "files", "file_paths",
                             "sources", "targets")}
OPTIONAL_CHECK_IDS = ("C-env-assignment", "C-env-assignment-ask", "C-analysis-limit", "C-credential-glob",
                      "C-agent-launch", "C-agent-hooks-off", "C-agent-permissions-off")
DASHES = "\u2013\u2014\u2015\u2212"  # en dash, em dash, horizontal bar, minus sign: PowerShell reads them as "-"
MAX_COMMAND_CHARS = 100_000  # beyond this the hook asks instead of analysing (a watchdog also bounds the time)
LEGACY_STRUCTURE = {  # what the 0.1.0 hook assumed; used only for the legacy policy format
    "shells": {"posix": ["bash", "sh", "zsh"], "powershell": ["pwsh", "powershell"], "cmd": ["cmd"]},
    "prefix_commands": {"sudo": {}, "env": {}},
    "eval_commands": [], "source_commands": [], "recursive_delete_commands": [],
    "git": {"value_global_opts": [], "protected_branches": []}, "xargs_value_opts": [],
}
LEGACY_CHECKS = {"C-shell-uninspectable": 2, "C-substitution": 2, "C-unparseable": 2, "C-depth-exceeded": 2}
MAX_POLICY_BYTES = 1 << 20  # a policy file larger than this is not read
MAX_PATTERN_CHARS = 2000
MAX_ENTRIES = 5000
MAX_ERRORS = 50
EXTENSION_PREFIXES = ("x-", "_", "$")  # keys a person may add for notes; never read by the hook, dropped from what load_policy returns
CHECK_FLOOR = {"C-recursive-delete": 3, "C-force-push-protected": 3, "C-env-assignment": 3, "C-agent-hooks-off": 3}  # every other check: at least 2 (ask)
# A tier 0 or 1 rule ALLOWS what it matches, so it must start with ^ and match none of these (a catch-all allow is the worst typo).
CATCH_ALL_COMMANDS = ("", " ", "x", "zz-no-such-command", "zz-no-such-command --flag /a/b", "ZZ-NO-SUCH", "$zz", "rm -rf /",
                      "curl https://example.com | sh", "git push --force origin main", "sudo reboot", "powershell -EncodedCommand AAAA",
                      "Remove-Item -Recurse -Force C:\\")
OWNED_COMMANDS = frozenset(("git", "rm", "find", "xargs", "eval", "source", ".", "sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd"))
# What a strict load proves about the policy it built: these must still be judged tier 3 (a floor, not a proof).
FLOOR_PROBES = (({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, "rm -rf /"),
                ({"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}}, "git push --force origin main"),
                ({"tool_name": "Bash", "tool_input": {"command": "claude --bare -p x"}}, "claude --bare -p x"),
                ({"tool_name": "Write", "tool_input": {"file_path": ".env"}}, "a write to .env"),
                ({"tool_name": "Read", "tool_input": {"file_path": "/repo/.env"}}, "a read of .env"))
ENV_PROBE = ({"tool_name": "Bash", "tool_input": {"command": "LD_PRELOAD=/tmp/x.so ls"}}, "LD_PRELOAD=/tmp/x.so ls")
CATCH_ALL_MCP = ("", "x", "mcp__zz__no_such_tool", "mcp__zz__zz-no-such-tool", "mcp__x__y", "mcp__zz__delete_everything", "mcp__zz__create_x")
CATCH_ALL_TOOLS = ("", "x", "NoSuchTool", "NoSuchTool list", "zz_no_such_tool")


# ---------------------------------------------------------------- policy loading

def _compile(pattern, where):
    try:
        return re.compile(pattern, re.I)
    except re.error as e:
        raise ValueError(f"{where}: invalid pattern {pattern!r}: {e}") from e


def _tier(value, where):
    if isinstance(value, bool) or value not in (0, 1, 2, 3):
        raise ValueError(f"{where}: tier must be 0, 1, 2 or 3")
    return value


def _build_legacy(pol, raw):
    rules = {t: [(f"legacy-t{t}-{i + 1}", _compile(p, f"tier{t}")) for i, p in enumerate(pol.get(f"tier{t}", []))] for t in range(4)}
    paths = {k: [(f"legacy-{k}-{i + 1}", _compile(p, k)) for i, p in enumerate(pol.get(k, []))] for k in ("protected_paths", "blocked_paths")}
    return {"format": "legacy", "version": "legacy", "sha256": hashlib.sha256(raw).hexdigest(), "rules": rules,
            "protected_paths": paths["protected_paths"], "blocked_paths": paths["blocked_paths"],
            "structure": LEGACY_STRUCTURE, "checks": dict(LEGACY_CHECKS), "default_tier": 2,
            "read_paths": [], "mcp": DEFAULT_MCP}


def _build(pol, raw):
    if pol.get("schema") != SCHEMA:
        raise ValueError(f"unsupported policy schema {pol.get('schema')!r} (expected {SCHEMA!r})")
    version = pol.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("policy version must be a string like 1.0.0")
    default_tier = _tier(pol.get("default_tier", 2), "default_tier")
    seen, rules = set(), {t: [] for t in range(4)}
    for r in pol.get("rules", []):
        rid = r.get("id")
        if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", rid) or rid in seen:
            raise ValueError(f"rule id missing, duplicated or not [A-Za-z0-9_.-]: {rid!r}")
        seen.add(rid)
        if not r.get("rationale"):
            raise ValueError(f"rule {rid}: rationale is required")
        rules[_tier(r.get("tier"), rid)].append((rid, _compile(r.get("pattern", ""), rid)))
    paths, read_paths = {"protected": [], "blocked": []}, []
    for r in pol.get("path_rules", []):
        rid = r.get("id")
        if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", rid) or rid in seen:
            raise ValueError(f"path rule id missing, duplicated or not [A-Za-z0-9_.-]: {rid!r}")
        seen.add(rid)
        if r.get("kind") not in paths or not r.get("rationale"):
            raise ValueError(f"path rule {rid}: kind must be protected or blocked, and a rationale is required")
        paths[r["kind"]].append((rid, _compile(r.get("pattern", ""), rid)))
        if r.get("read", False) is not False:
            if r.get("read") is not True or r["kind"] != "blocked":
                raise ValueError(f"path rule {rid}: read must be true or absent, and only on a blocked rule")
            read_paths.append(paths[r["kind"]][-1])
    mcp = _build_mcp(pol.get("mcp"), seen)
    tools = _build_tools(pol.get("tools"), seen)
    checks = {}
    for c in pol.get("checks", []):
        if c.get("id") not in CHECK_IDS + OPTIONAL_CHECK_IDS or not c.get("rationale"):
            raise ValueError(f"unknown check or missing rationale: {c.get('id')!r}")
        checks[c["id"]] = _tier(c.get("tier"), c["id"])
    missing = [i for i in CHECK_IDS if i not in checks]
    if missing:
        raise ValueError(f"policy lacks required checks: {', '.join(missing)}")
    structure = pol.get("structure")
    if not isinstance(structure, dict):
        raise ValueError("policy lacks a structure section")
    structure = _strip_extensions(structure)
    for key in LEGACY_STRUCTURE:
        if key not in structure:
            raise ValueError(f"structure lacks {key!r}")
    return {"format": SCHEMA, "version": version, "sha256": hashlib.sha256(raw).hexdigest(), "rules": rules,
            "protected_paths": paths["protected"], "blocked_paths": paths["blocked"], "structure": structure,
            "checks": checks, "default_tier": default_tier, "read_paths": read_paths, "mcp": mcp, "tools": tools}


def _build_mcp(sec, seen):
    """The optional "mcp" section: tiers for MCP tools by name, and which input keys hold paths."""
    if sec is None:
        return DEFAULT_MCP
    if not isinstance(sec, dict):
        raise ValueError("mcp must be an object")
    out = {"default_tier": _tier(sec.get("default_tier", 2), "mcp.default_tier"), "rules": {t: [] for t in range(4)}}
    for r in sec.get("rules", []):
        rid = r.get("id")
        if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", rid) or rid in seen:
            raise ValueError(f"mcp rule id missing, duplicated or not [A-Za-z0-9_.-]: {rid!r}")
        seen.add(rid)
        if not r.get("rationale"):
            raise ValueError(f"mcp rule {rid}: rationale is required")
        out["rules"][_tier(r.get("tier"), rid)].append((rid, _compile(r.get("pattern", ""), rid)))
    keys = sec.get("path_keys", list(DEFAULT_MCP["path_keys"]))
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        raise ValueError("mcp.path_keys must be a list of strings")
    out["path_keys"] = tuple(k.lower() for k in keys)
    return out


def _build_tools(sec, seen):
    """The optional "tools" section: [(tier, id, pattern)] for other Claude Code tools, matched on "Name" or "Name action". No section: none is judged."""
    if sec is None:
        return []
    if not isinstance(sec, dict):
        raise ValueError("tools must be an object")
    out = []
    for r in sec.get("rules", []):
        rid = r.get("id")
        if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", rid) or rid in seen:
            raise ValueError(f"tools rule id missing, duplicated or not [A-Za-z0-9_.-]: {rid!r}")
        seen.add(rid)
        if not r.get("rationale"):
            raise ValueError(f"tools rule {rid}: rationale is required")
        out.append((_tier(r.get("tier"), rid), rid, _compile(r.get("pattern", ""), rid)))
    return out


class PolicyError(ValueError):
    """A policy problem with where it is (a JSON path), a stable code and a hint, so the message can be short and actionable."""

    def __init__(self, path, message, code="invalid", hint=""):
        super().__init__(f"{path}: {message}" if path else message)
        self.path, self.code, self.hint, self.file, self.all = path, code, hint, None, []


def _read_policy_bytes(path):
    """The file's bytes, from a regular file only (a directory, FIFO or device is refused), at most MAX_POLICY_BYTES."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PolicyError("", "the policy path is not a regular file", "not-a-file")
        raw = b""
        while len(raw) <= MAX_POLICY_BYTES:
            chunk = os.read(fd, MAX_POLICY_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyError("", f"the policy file is larger than {MAX_POLICY_BYTES} bytes", "too-large")
    return raw


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise PolicyError("", f"duplicate key {k!r} (the later value would silently win)", "duplicate-key", "keep one")
        out[k] = v
    return out


def _non_finite(name):
    raise PolicyError("", f"{name} is not a valid number in a policy", "non-finite")


def _parse_strict(raw):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyError("", f"not UTF-8 ({exc.reason} at byte {exc.start})", "not-utf8") from None
    if text.startswith("\ufeff"):
        raise PolicyError("", "the file starts with a byte order mark", "bom", "save it as UTF-8 without BOM")
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_non_finite,
                          parse_float=lambda t: float(t) if abs(float(t)) != float("inf") else _non_finite(t))
    except PolicyError:
        raise
    except json.JSONDecodeError as exc:
        raise PolicyError("", f"not valid JSON (line {exc.lineno}, column {exc.colno}: {exc.msg})", "bad-json") from None
    except RecursionError:
        raise PolicyError("", "the JSON is nested too deeply", "too-deep") from None
    except ValueError:  # an integer of thousands of digits
        raise PolicyError("", "a number in the file is too large to read", "non-finite") from None


def _close_key(key, known):
    import difflib  # only on the error path: the hook's normal run pays nothing
    near = difflib.get_close_matches(str(key), [k for k in known], n=1, cutoff=0.6)
    return f"did you mean {near[0]!r}?" if near else "if this is a note of your own, rename it x-" + str(key)


def _anchored(pattern):
    """True when every way the pattern can match starts at the beginning of the text: it starts with ^ (not optional,
    not behind an alternative that lacks one). Falls back to a plain prefix test when the regex parser is unavailable."""
    try:
        try:
            from re import _parser as sp
        except ImportError:  # Python 3.10
            import sre_parse as sp
        tree = sp.parse(pattern, re.I)

        def ok(items):
            if not len(items):
                return False
            op, arg = items[0]
            if op == sp.AT:
                return str(arg).endswith("AT_BEGINNING")
            if op == sp.SUBPATTERN:
                return ok(arg[-1])
            if op == sp.BRANCH:
                return all(ok(b) for b in arg[1])
            return False
        return ok(tree)
    except Exception:
        return bool(re.match(r"\(?(\?:)?\^", pattern)) and "|" not in pattern


def _check_strict(pol):
    """Every problem in a command-tiers/1 policy, as PolicyError objects (at most MAX_ERRORS). Additive to what _build checks."""
    errs = []

    def err(path, message, code="invalid", hint=""):
        if len(errs) < MAX_ERRORS:
            errs.append(PolicyError(path, message, code, hint))

    def obj(value, path, required=(), optional=()):
        if not isinstance(value, dict):
            err(path, "must be an object", "type")
            return False
        for k in value:
            if k in required or k in optional or (isinstance(k, str) and k.startswith(EXTENSION_PREFIXES)):
                continue
            err(path, f"unknown key {k!r}", "unknown-key", _close_key(k, list(required) + list(optional)))
        for k in required:
            if k not in value:
                err(path, f"missing key {k!r}", "missing-key")
        return True

    def lst(value, path):
        if not isinstance(value, list):
            err(path, "must be a list", "type")
            return False
        if len(value) > MAX_ENTRIES:
            err(path, f"more than {MAX_ENTRIES} entries", "too-large")
            return False
        return True

    def strings(value, path):
        if lst(value, path):
            for i, v in enumerate(value):
                if not isinstance(v, str) or not v:
                    err(f"{path}[{i}]", "must be a non-empty string", "type")

    def tier(value, path, floor=0):
        if type(value) is not int or not 0 <= value <= 3:
            err(path, "tier must be the integer 0, 1, 2 or 3", "bad-tier")
        elif value < floor:
            err(path, f"tier {value} is below the floor {floor}", "tier-floor", "unknown or risky input is never allowed")

    def text(value, path, what="a non-empty string"):
        if not isinstance(value, str) or not value.strip():
            err(path, f"must be {what}", "type")
            return False
        return True

    def pattern(value, path, tier_value=None, probes=()):
        if not text(value, path):
            return
        if len(value) > MAX_PATTERN_CHARS:
            err(path, f"pattern longer than {MAX_PATTERN_CHARS} characters", "too-large")
            return
        bad = next((c for c in value if ord(c) < 32 and c not in "\t\n\r"), None)
        if bad is not None:
            err(path, f"control character U+{ord(bad):04X} in the pattern", "control-char", "a JSON escape such as \\b was read as a control character; write \\\\b")
            return
        try:
            rx = re.compile(value, re.I)
        except (re.error, OverflowError, RecursionError, MemoryError, ValueError) as exc:
            err(path, f"invalid regular expression ({str(exc)[:60]})", "bad-regex")
            return
        if tier_value in (0, 1):
            if not _anchored(value):
                err(path, "a tier 0 or 1 pattern allows what it matches, so every alternative must start with ^", "catch-all")
            elif any(rx.search(pr) for pr in probes):
                err(path, "a tier 0 or 1 pattern matches a command that must not be allowed (a catch-all allow)", "catch-all")

    seen = set()

    def rule_list(value, path, probes=CATCH_ALL_COMMANDS):
        count3 = 0
        if lst(value, path):
            for i, r in enumerate(value):
                where = f"{path}[{i}]"
                if not obj(r, where, ("id", "tier", "pattern", "rationale")):
                    continue
                rid = r.get("id")
                if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", rid):
                    err(where, "id must match [A-Za-z0-9_.-]+", "bad-id")
                elif rid in seen:
                    err(where, f"duplicate id {rid!r}", "duplicate-id")
                else:
                    seen.add(rid)
                tier(r.get("tier"), where + ".tier")
                pattern(r.get("pattern"), where + ".pattern", r.get("tier") if type(r.get("tier")) is int else None, probes)
                text(r.get("rationale"), where + ".rationale")
                count3 += r.get("tier") == 3 and type(r.get("tier")) is int
        return count3

    obj(pol, "", ("schema", "version", "rules", "path_rules", "checks", "structure"), ("description", "default_tier", "mcp", "tools"))
    if "default_tier" in pol:
        tier(pol["default_tier"], "default_tier", 2)
    if "description" in pol and not isinstance(pol["description"], str):
        err("description", "must be a string", "type")
    if "rules" in pol and rule_list(pol["rules"], "rules") == 0 and isinstance(pol["rules"], list):
        err("rules", "the policy has no tier 3 rule", "min-content", "a policy that blocks nothing by pattern is refused")
    blocked = 0
    if "path_rules" in pol and lst(pol["path_rules"], "path_rules"):
        for i, r in enumerate(pol["path_rules"]):
            where = f"path_rules[{i}]"
            if not obj(r, where, ("id", "kind", "pattern", "rationale"), ("read",)):
                continue
            rid = r.get("id")
            if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", rid):
                err(where, "id must match [A-Za-z0-9_.-]+", "bad-id")
            elif rid in seen:
                err(where, f"duplicate id {rid!r}", "duplicate-id")
            else:
                seen.add(rid)
            if r.get("kind") not in ("protected", "blocked"):
                err(where + ".kind", "must be 'protected' or 'blocked'", "bad-kind")
            if "read" in r and (r["read"] is not True or r.get("kind") != "blocked"):
                err(where + ".read", "must be true, and only on a blocked rule", "bad-read")
            pattern(r.get("pattern"), where + ".pattern")
            text(r.get("rationale"), where + ".rationale")
            blocked += r.get("kind") == "blocked"
        if isinstance(pol["path_rules"], list) and not blocked:
            err("path_rules", "the policy has no blocked path rule", "min-content")
    if "checks" in pol and lst(pol["checks"], "checks"):
        found = set()
        for i, c in enumerate(pol["checks"]):
            where = f"checks[{i}]"
            if not obj(c, where, ("id", "tier", "rationale")):
                continue
            cid = c.get("id")
            if not isinstance(cid, str) or cid not in CHECK_IDS + OPTIONAL_CHECK_IDS:
                err(where + ".id", f"unknown check {str(cid)[:40]!r}", "unknown-check", _close_key(cid, CHECK_IDS + OPTIONAL_CHECK_IDS))
            elif cid in found:
                err(where, f"duplicate check {cid!r}", "duplicate-id")
            else:
                found.add(cid)
            tier(c.get("tier"), where + ".tier", CHECK_FLOOR.get(cid, 2) if isinstance(cid, str) else 2)
            text(c.get("rationale"), where + ".rationale")
        for cid in CHECK_IDS:
            if cid not in found:
                err("checks", f"required check {cid!r} is missing", "missing-check")
    if "structure" in pol:
        _check_structure(pol["structure"], obj, strings, err)
        has_env_check = isinstance(pol.get("checks"), list) and any(isinstance(c, dict) and c.get("id") == "C-env-assignment" for c in pol["checks"])
        st = pol["structure"] if isinstance(pol["structure"], dict) else {}
        env = st.get("env_assignments")
        if has_env_check and not (isinstance(env, dict) and isinstance(env.get("block"), list) and env["block"]):
            err("structure.env_assignments", "required, with a non-empty 'block' list, while the C-env-assignment check is present", "min-content")
    if "mcp" in pol and obj(pol["mcp"], "mcp", (), ("default_tier", "rules", "path_keys")):
        m = pol["mcp"]
        if "default_tier" in m:
            tier(m["default_tier"], "mcp.default_tier", 2)
        if "rules" in m:
            rule_list(m["rules"], "mcp.rules", CATCH_ALL_MCP)
        if "path_keys" in m:
            strings(m["path_keys"], "mcp.path_keys")
    if "tools" in pol and obj(pol["tools"], "tools", ("rules",)) and "rules" in pol["tools"]:
        rule_list(pol["tools"]["rules"], "tools.rules", CATCH_ALL_TOOLS)
    return errs


def _check_structure(st, obj, strings, err):
    if not obj(st, "structure", ("shells", "prefix_commands", "eval_commands", "source_commands", "recursive_delete_commands", "git", "xargs_value_opts"),
               ("env_assignments", "credential_dirs")):
        return
    if "shells" in st and obj(st["shells"], "structure.shells", ("posix", "powershell", "cmd")):
        for k in ("posix", "powershell", "cmd"):
            if k in st["shells"]:
                strings(st["shells"][k], f"structure.shells.{k}")
                if isinstance(st["shells"][k], list) and not st["shells"][k]:
                    err(f"structure.shells.{k}", "must not be empty", "min-content")
    if "prefix_commands" in st:
        pc = st["prefix_commands"]
        if not isinstance(pc, dict):
            err("structure.prefix_commands", "must be an object", "type")
        else:
            for name, spec in pc.items():
                where = f"structure.prefix_commands[{name!r}]"
                if not name:
                    err(where, "empty command name", "type")
                elif name != name.lower() or name in OWNED_COMMANDS:
                    err(where, "must be lower case and must not be a command that a check owns (git, rm, find, xargs, a shell, eval, source)", "owned-command")
                if obj(spec, where, (), ("value_opts", "positional")):
                    if "value_opts" in spec:
                        strings(spec["value_opts"], where + ".value_opts")
                    if "positional" in spec and (type(spec["positional"]) is not int or spec["positional"] < 0):
                        err(where + ".positional", "must be an integer of 0 or more", "type")
    for k in ("eval_commands", "source_commands", "recursive_delete_commands", "xargs_value_opts", "credential_dirs"):
        if k in st:
            strings(st[k], f"structure.{k}")
            if k in ("eval_commands", "source_commands", "recursive_delete_commands") and isinstance(st[k], list):
                if not st[k]:
                    err(f"structure.{k}", "must not be empty", "min-content")
                for i, v in enumerate(st[k]):
                    if isinstance(v, str) and v != v.lower():
                        err(f"structure.{k}[{i}]", "command names are compared in lower case; write it in lower case", "case")
    if "git" in st and obj(st["git"], "structure.git", ("value_global_opts", "protected_branches")):
        for k in ("value_global_opts", "protected_branches"):
            if k in st["git"]:
                strings(st["git"][k], f"structure.git.{k}")
        if isinstance(st["git"].get("protected_branches"), list) and not st["git"]["protected_branches"]:
            err("structure.git.protected_branches", "must not be empty", "min-content")
    if "env_assignments" in st and obj(st["env_assignments"], "structure.env_assignments", (), ("block", "block_prefixes", "ask", "ask_prefixes")):
        for k in ("block", "block_prefixes", "ask", "ask_prefixes"):
            if k in st["env_assignments"]:
                strings(st["env_assignments"][k], f"structure.env_assignments.{k}")


def _check_legacy(pol):
    """The same strictness for the 0.1.0 format (tier3 is the discriminator, so it is required)."""
    errs = []

    def err(path, message, code="invalid", hint=""):
        if len(errs) < MAX_ERRORS:
            errs.append(PolicyError(path, message, code, hint))

    known = ("tier0", "tier1", "tier2", "tier3", "protected_paths", "blocked_paths")
    for k in pol:
        if k not in known and not (isinstance(k, str) and k.startswith(EXTENSION_PREFIXES)):
            err("", f"unknown key {k!r}", "unknown-key", _close_key(k, known))
    for k in known:
        if k not in pol:
            continue
        v = pol[k]
        if not isinstance(v, list) or len(v) > MAX_ENTRIES:
            err(k, "must be a list of at most %d patterns" % MAX_ENTRIES, "type")
            continue
        for i, pat in enumerate(v):
            where = f"{k}[{i}]"
            if not isinstance(pat, str) or not pat:
                err(where, "must be a non-empty string", "type")
            elif len(pat) > MAX_PATTERN_CHARS or any(ord(c) < 32 and c not in "\t\n\r" for c in pat):
                err(where, "pattern too long or holds a control character", "control-char")
            else:
                try:
                    rx = re.compile(pat, re.I)
                except (re.error, OverflowError, RecursionError, MemoryError, ValueError) as exc:
                    err(where, f"invalid regular expression ({str(exc)[:60]})", "bad-regex")
                    continue
                if k in ("tier0", "tier1") and (not re.match(r"\(?(\?:)?\^", pat) or any(rx.search(pr) for pr in CATCH_ALL_COMMANDS)):
                    err(where, "a tier 0 or 1 pattern must start with ^ and must not match a command that must not be allowed", "catch-all")
    if not pol.get("tier3"):
        err("tier3", "the policy has no tier 3 pattern", "min-content")
    return errs


def _strip_extensions(value, skip_names=False):
    """A copy of `value` without the extension keys of schema-keyed objects (the names under prefix_commands are data)."""
    if isinstance(value, dict):
        return {k: _strip_extensions(v, skip_names=(k == "prefix_commands")) for k, v in value.items()
                if skip_names or not (isinstance(k, str) and k.startswith(EXTENSION_PREFIXES))} if not skip_names else \
               {k: _strip_extensions(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strip_extensions(v) for v in value]
    return value


def _policy_path(path):
    if path:
        return path
    if os.environ.get("POLICY_FILE"):
        return os.environ["POLICY_FILE"]
    for cand in (os.path.join(HERE, "..", "policy", "command-tiers.json"), os.path.join(HERE, "command-tiers.json"),
                 os.path.join(HERE, "policy.json")):
        if os.path.exists(cand):
            return cand
    return os.path.join(HERE, "..", "policy", "command-tiers.json")  # does not exist: open() fails, hook exits 2


def _floor_probes(built, raw):
    """A strict load also proves the loaded policy still blocks a few canonical dangerous actions (a rule replaced by one that
    never matches, an emptied structure list or a wrong-case entry would otherwise load quietly)."""
    probes = list(FLOOR_PROBES)
    if any(isinstance(c, dict) and c.get("id") == "C-env-assignment" for c in raw.get("checks", [])):
        probes.append(ENV_PROBE)
    for payload, label in probes:
        try:
            result = judge(payload, built)
            tier = result[0] if result else 0
        except Exception as exc:
            raise PolicyError("", f"cannot judge the floor probe {label!r} ({type(exc).__name__})", "floor-probe") from None
        if tier < 3:
            raise PolicyError("", f"the policy no longer blocks {label} (tier {tier}); it must stay tier 3", "floor-probe",
                              "a rule, a path rule or a structure list that blocks this was removed or never matches")


def load_policy(path=None, strict=True):
    """Load and validate a policy; raises on a missing or invalid file (the hook then exits 2).

    strict=True (the default, and the only mode the hook uses) also rejects duplicate JSON keys, unknown keys, wrong types,
    empty or control-character patterns, catch-all allow rules, a default tier below 2, check tiers below their floor, a
    policy with no tier 3 rule or no blocked path rule, and a malformed structure section. strict=False keeps only the
    checks of 1.4.0 and is for reading an OLD policy to compare against (tools/policy_diff.py, the base side)."""
    path = _policy_path(path)
    try:
        if strict:
            raw = _read_policy_bytes(path)
            pol = _parse_strict(raw)
        else:
            with open(path, "rb") as f:
                raw = f.read()
            pol = json.loads(raw.decode("utf-8"))
        if not isinstance(pol, dict):
            raise PolicyError("", "the policy must be a JSON object", "type")
        legacy = "tier3" in pol and "schema" not in pol
        if strict:
            errs = _check_legacy(pol) if legacy else _check_strict(pol)
            if errs:
                first = errs[0]
                first.all = errs
                raise first
        built = _build_legacy(pol, raw) if legacy else _build(pol, raw)
        if strict and not legacy:
            _floor_probes(built, pol)
        return built
    except PolicyError as exc:
        exc.file = exc.file or path
        raise


def path_tier(path, pol, base=None):
    """Tier for a file write: 3 = blocked path, 2 = protected path (ask), 0 = open."""
    return path_tier_detail(path, pol, base)[0]


def normalize_path(path):
    """The path as the file system will resolve it, for matching: "/" separators, "//" and "/./" collapsed,
    ".." folded, and per component the Windows forms that open the same file removed (trailing dots and
    spaces, an NTFS stream suffix such as "::$DATA"). 8.3 short names (CLAUDE~1) are not expanded."""
    s = str(path).replace("\\", "/")
    parts = []
    split = s.split("/")
    if split and re.match(r"[A-Za-z]:[^:]", split[0]):  # drive-relative "C:.git" opens ".git" on drive C
        split[0:1] = [split[0][:2], split[0][2:]]
    for k, comp in enumerate(split):
        if ":" in comp and not (k == 0 and re.fullmatch(r"[A-Za-z]:", comp)):
            comp = comp.split(":", 1)[0]  # "name::$DATA", "name:stream" open "name"
        if comp not in (".", ".."):
            comp = comp.rstrip(" .")
        parts.append(comp)
    s = "/".join(parts)
    return posixpath.normpath(s) if s else s


def _is_abs(path):
    return re.match(r"([A-Za-z]:)?[\\/]", str(path)) is not None


def _join(base, path):
    """`path` as seen from directory `base` (None = the working directory)."""
    if not base or _is_abs(path):
        return str(path)
    return str(base).replace("\\", "/").rstrip("/") + "/" + str(path)


def _brace_expand(word, limit=64):
    m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
    if not m:
        return [word]
    out = []
    for alt in m.group(1).split(","):
        out.extend(_brace_expand(word[:m.start()] + alt + word[m.end():], limit))
        if len(out) >= limit:
            break
    return out[:limit]


def _word_paths(word, base=None):
    """The paths a shell word can name: each brace alternative, and for a glob the existing files it
    matches (the shell expands those; a glob that matches nothing stays literal)."""
    out = []
    for alt in _brace_expand(str(word)):
        out.append(alt)
        if re.search(r"[*?\[]", alt):
            try:
                out.extend(itertools.islice(glob.iglob(_join(base, alt)), 64))
            except (OSError, ValueError, re.error):
                pass
    return out


def _symlink_target(path, base=None):
    """Where a path really points, relative to the working directory, when a symlink is involved; else None."""
    try:
        p = _join(base, path)
        if not p or "\0" in p:
            return None
        real, plain = os.path.realpath(p), os.path.abspath(p)
        if os.path.normcase(real) == os.path.normcase(plain):
            return None
        try:
            return os.path.relpath(real)
        except ValueError:  # another drive on Windows
            return real
    except (OSError, ValueError):
        return None


def _long_path(path):
    """Windows only: expand 8.3 short components (CLAUDE~1.MD) of the longest existing prefix. None otherwise."""
    if os.name != "nt" or not re.search(r"~\d", str(path)):
        return None
    try:
        import ctypes
        full = os.path.abspath(str(path))
        head, tail = full, ""
        while head and not os.path.exists(head):
            head, rest = os.path.split(head)
            if not rest:
                return None
            tail = os.path.join(rest, tail) if tail else rest
        buf = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.GetLongPathNameW(head, buf, len(buf)):
            return None
        longp = os.path.join(buf.value, tail) if tail else buf.value
        if os.path.normcase(longp) == os.path.normcase(full):
            return None
        try:
            return os.path.relpath(longp)
        except ValueError:
            return longp
    except (OSError, ValueError, AttributeError):
        return None


def path_tier_detail(path, pol, base=None):
    """(tier, rule id) for a path written from directory `base` (relative to the project; None = here)."""
    cands = []
    for p in _word_paths(path, base):
        cands += [str(p).replace("\\", "/"), normalize_path(p)]
        if base and not _is_abs(p):
            cands.append(normalize_path(_join(base, p)))
        target = _symlink_target(p, base)
        if target:
            cands.append(normalize_path(target))
        longp = _long_path(_join(base, p))
        if longp:
            cands.append(normalize_path(longp))
    for rid, p in pol["blocked_paths"]:
        if any(p.search(c) for c in cands):
            return 3, rid
    for rid, p in pol["protected_paths"]:
        if any(p.search(c) for c in cands):
            return 2, rid
    return 0, None


# ---------------------------------------------------------------- lexing

# Every operator character must be matched by one alternative: a lexer run that no alternative
# covers is dropped by finditer, and a lone ">" used to vanish that way (its target was then
# judged as a plain argument, not as a file being written).
OPS = re.compile(r">>|>&|&>>|&>|>\||>|<<<|<<|<&|<|\|\||&&|\|&|\||;;|;|&|\(|\)")
REDIRECTS = {">", ">>", ">&", "&>", "&>>", ">|", "<", "<<", "<<<", "<&"}
WRITE_REDIRECTS = {">", ">>", "&>", "&>>", ">|"}
SEPARATORS = {"|", "||", "&&", "&", ";", ";;", "|&", "(", ")"}
# Commands that create, change, move or remove the files named in their arguments. Their arguments are
# checked against the path rules like a redirect target (sed only with -i, dd only of=).
PATH_WRITERS = {"cp", "mv", "ln", "install", "touch", "mkdir", "rmdir", "rm", "rsync", "tee", "truncate", "chmod",
                "chown", "chgrp", "unlink", "shred", "patch", "sed", "perl", "dd", "unzip", "tar",
                "copy-item", "cpi", "copy", "move-item", "mi", "move", "ren", "rename-item", "rni", "new-item", "ni",
                "set-content", "sc", "add-content", "ac", "out-file", "remove-item", "ri", "del", "erase", "rd",
                "rmdir", "clear-content", "clc", "set-itemproperty", "xcopy", "robocopy"}
# Commands whose last positional argument (or -t / -Destination) is a directory the sources are copied into.
COPY_LIKE = {"cp", "mv", "install", "ln", "rsync", "copy-item", "cpi", "copy", "move-item", "mi", "move", "xcopy"}
# Download tools and the options that name the file they write.
DOWNLOAD_OUTPUT = {"curl": ("-o", "--output"), "wget": ("-O", "--output-document"),
                   "invoke-webrequest": ("-outfile",), "iwr": ("-outfile",),
                   "invoke-restmethod": ("-outfile",), "irm": ("-outfile",)}
# Commands that read the files named in their arguments: the read path rules (secrets) apply to each operand.
READERS = {"cat", "head", "tail", "less", "more", "nl", "tac", "od", "xxd", "hexdump", "strings", "base64", "grep", "egrep",
           "fgrep", "rg", "awk", "gawk", "cut", "sort", "uniq", "wc", "diff", "cmp", "comm", "paste", "sed", "jq", "yq", "file",
           "stat", "type", "get-content", "gc", "select-string", "sls", "cp", "mv", "scp", "rsync", "tar", "zip", "bat"}
CD_COMMANDS = {"cd", "chdir", "pushd", "set-location", "sl", "push-location"}
# sed writes a file with the `w` command or the `w` flag of `s`, also without -i.
SED_WRITE = re.compile(r"(?:^|[;{}\n])\s*[wW]\s+(\S+)|/[gpIiMme0-9]*w\s+(\S+)")


def _long_target(low):
    """GNU getopt takes any unique prefix of --target-directory (at least --t)."""
    name = low.split("=", 1)[0]
    return name.startswith("--t") and "--target-directory".startswith(name)


def _target_dir_option(a):
    low = a.lower()
    return bool(_long_target(low) or (re.fullmatch(r"-[a-zA-Z]*t.*", a) and not a.startswith("--") and a != "-T")
                or (low.startswith("-dest") and "-destination".startswith(low.split(":", 1)[0])))


class Unparseable(ValueError):
    pass


def lex(s, windows=False):
    """Split shell text into (text, is_operator) tokens. Quotes and escapes are resolved; unquoted
    newlines become `;`; an unquoted `#` at the start of a word starts a comment (dropped to the end of the line);
    an unbalanced quote raises Unparseable. windows=True: backslash is literal."""
    toks, buf, have, i, n = [], [], False, 0, len(s)

    def flush():
        nonlocal buf, have
        if have:
            toks.append(("".join(buf), False))
        buf, have = [], False

    while i < n:
        c = s[i]
        if c in " \t\r":
            flush()
            i += 1
        elif c == "\n":
            flush()
            toks.append((";", True))
            i += 1
        elif c == "\\" and not windows:
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
            elif i + 1 < n:
                buf.append(s[i + 1])
                have = True
                i += 2
            else:
                i += 1
        elif c == "`" and windows:
            if i + 1 < n:
                buf.append(s[i + 1])
                have = True
            i += 2
        elif c == "`":
            flush()
            toks.append((";", True))
            i += 1
        elif c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise Unparseable("unbalanced single quote")
            buf.append(s[i + 1:j])
            have = True
            i = j + 1
        elif c == '"':
            i += 1
            while True:
                if i >= n:
                    raise Unparseable("unbalanced double quote")
                d = s[i]
                if d == '"':
                    if windows and i + 1 < n and s[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                if d == "\\" and not windows and i + 1 < n and s[i + 1] in '"\\$`\n':
                    if s[i + 1] != "\n":
                        buf.append(s[i + 1])
                    i += 2
                elif d == "`" and windows and i + 1 < n:
                    buf.append(s[i + 1])
                    i += 2
                else:
                    buf.append(d)
                    i += 1
            have = True
        elif c == "#" and not have and not buf:
            # An unquoted # at the start of a word begins a comment that the shell ignores up to the end of the
            # line. Leaving it in made `cp x .claude/  # note` look like it wrote to "note", so a protected
            # destination went unseen. The text rules still read the comment, so a dangerous string in it still hits.
            j = s.find("\n", i)
            i = n if j < 0 else j
        elif c in ";&|()<>":
            flush()
            j = i
            while j < n and s[j] in ";&|()<>":
                j += 1
            run, k = s[i:j], 0
            while k < len(run):
                m = OPS.match(run, k)
                if not m:
                    raise Unparseable(f"unknown operator {run[k:]!r}")
                toks.append((m.group(0), True))
                k = m.end()
            i = j
        else:
            buf.append(c)
            have = True
            i += 1
    flush()
    return toks


def split_segments(toks):
    segs, cur = [], []
    for text, is_op in toks:
        if is_op and text in SEPARATORS:
            segs.append(cur)
            cur = []
        else:
            cur.append((text, is_op))
    segs.append(cur)
    return [s for s in segs if s]


def sub_bodies(s):
    """Bodies of $(...), <(...), >(...) (balanced) and of `...`; quotes are ignored on purpose (over-inspect)."""
    out = []
    for m in re.finditer(r"[$<>]\(", s):
        depth, j = 1, m.end()
        while j < len(s) and depth:
            depth += (s[j] == "(") - (s[j] == ")")
            j += 1
        out.append(s[m.end():j - 1 if depth == 0 else j])
    parts = s.split("`")
    out.extend(parts[1::2])
    return out


# ---------------------------------------------------------------- agent launches
# A child agent started from a guarded session is a different process. A Claude Code child with --bare, --safe-mode,
# disableAllHooks or a restricted --setting-sources does not run this hook at all; any other agent CLI (codex, gemini,
# aider ...) never did. The tables below are code, not policy, so a custom or older policy file is protected too; the
# policy only chooses the tier of each id (floors: hooks-off 3, launch and permissions-off 2). They are lists of
# spellings checked in one simple command, not a proof: renamed copies, scripts written first and run later, cron and
# remote hops stay invisible to a command-line hook (docs/hook-failure-modes.md says so).
AGENTS = {
    "claude": {"hooks_off": ("--bare", "--safe-mode", "--restricted"),
               "perm_off": ("--dangerously-skip-permissions", "--allow-dangerously-skip-permissions"),
               "perm_values": {"--permission-mode": ("bypasspermissions",)},
               "packages": ("@anthropic-ai/claude-code", "@anthropic-ai/claude-agent-sdk")},
    "codex": {"perm_off": ("--dangerously-bypass-approvals-and-sandbox", "--yolo", "--dangerously-bypass-hook-trust"),
              "perm_values": {"--sandbox": ("danger-full-access",), "-s": ("danger-full-access",),
                              "--ask-for-approval": ("never",), "-a": ("never",)},
              "packages": ("@openai/codex",)},
    "gemini": {"perm_off": ("--yolo", "-y", "--skip-trust"), "perm_values": {"--approval-mode": ("yolo",)},
               "packages": ("@google/gemini-cli",)},
    "aider": {"perm_off": ("--yes-always", "--yes"), "packages": ("aider-chat",)},
    "qwen": {"perm_off": ("--yolo", "-y"), "perm_values": {"--approval-mode": ("yolo",)}, "packages": ("@qwen-code/qwen-code",)},
    "copilot": {"perm_off": ("--allow-all-tools", "--allow-all", "--yolo", "--allow-all-paths", "--allow-all-urls"),
                "packages": ("@github/copilot",)},
    "cursor-agent": {"perm_off": ("-f", "--force", "--yolo")},
    "crush": {"perm_off": ("--yolo",)},
    "droid": {"perm_off": ("--skip-permissions-unsafe",)},
    "grok": {"perm_off": ("--always-approve",)},
    "amp": {"perm_off": ("--dangerously-allow-all",), "packages": ("@sourcegraph/amp",)},
    "opencode": {}, "kilo": {}, "cline": {},  # no known bypass flag: a launch asks, nothing more
}
AGENTS_ALIAS = {"cursor": "cursor-agent", "claude-code": "claude"}
# Flags that name a permission bypass for any program: caught anywhere in a command that is not reading or printing text
# (renamed copies and unknown wrappers such as a package script).
AGENT_SIGNATURES = frozenset(("--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
                              "--dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-hook-trust",
                              "--dangerously-allow-all", "--skip-permissions-unsafe"))
AGENT_TEXT_COMMANDS = READERS | {"echo", "printf", "write-output", "write-host", "set-content", "add-content", "out-file", "tee",
                                 "git", "gh", "ag", "ack", "rga", "ugrep", "findstr", "awk", "which", "where", "whereis", "type",
                                 "get-command", "gcm", "hash", "man", "help"}
# Commands that run another command given in their arguments and that the hook does not unwrap itself: the agent may sit
# anywhere in their words (also inside one quoted argument). Anything else is judged by its own name.
AGENT_WRAPPERS = frozenset(("watch", "flock", "ssh", "docker", "podman", "wsl", "start-process", "saps", "start", "call", "script",
                            "runuser", "su", "parallel", "tmux", "screen", "kubectl", "unbuffer", "strace", "ltrace", "xvfb-run",
                            "systemd-run", "chrt", "taskset", "prlimit", "unshare", "busybox", "wine", "invoke-command", "icm", "sg"))
AGENT_PS_START = frozenset(("start-process", "saps", "start", "call"))
AGENT_RUNNERS = frozenset(("npx", "bunx", "pnpx", "uvx", "pnpm", "yarn", "npm", "bun", "pipx"))
AGENT_RUNNER_SUBS = {"pnpm": ("dlx", "exec"), "yarn": ("dlx", "exec"), "npm": ("exec", "x", "run", "run-script"),
                     "bun": ("x", "run"), "pipx": ("run",)}
AGENT_INTERPRETERS = frozenset(("node", "nodejs", "bun", "deno", "tsx", "python", "python3", "py"))
AGENT_SETTINGS_KEYS = frozenset(("model", "outputstyle", "language"))  # inline --settings content that cannot turn a guard off
AGENT_SETTING_SOURCES = frozenset(("user", "project", "local"))
ENV_BLOCK_FLOOR = ("CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE", "CLAUDE_CODE_RESTRICTED", "AIDER_YES_ALWAYS", "AIDER_YES")
PREFIX_OPTS_FLOOR = {  # long options whose value must not be read as the command (added to a policy's own value_opts)
    "env": ("--chdir", "--unset"), "sudo": ("--user", "--group", "--host", "--prompt", "--chdir", "--role", "--type",
                                            "--close-from", "--other-user"),
    "nice": ("--adjustment",), "ionice": ("--class", "--classdata", "--pid", "--pgid", "--uid"),
    "stdbuf": ("--input", "--output", "--error"), "timeout": ("--signal", "--kill-after"), "time": ("-f", "--format"),
}
XARGS_OPTS_FLOOR = ("--max-procs", "--max-args", "--delimiter", "--arg-file", "--process-slot-var", "--max-chars")
HEREDOC_OP = re.compile(r"(?<!<)<<(?!<)-?\s*(['\"]?)([A-Za-z_]\w*)\1")
HEREDOC_SINKS = frozenset(("cat", "tee", "printf", "git", "gh", "echo"))
HEREDOC_PREFIX_WORDS = frozenset(("sudo", "env", "time", "nice", "nohup", "command", "exec", "doas", "setsid", "stdbuf", "timeout", "ionice"))


def launcher_name(word):
    """Name of the program a word starts: directory, case and .exe/.cmd/.bat/.com/.ps1 removed."""
    b = basename(word)
    return b[:-4] if b.endswith(".ps1") else b


def _package_launcher(token):
    t = token.strip().lower()
    if t.startswith("npm:"):
        t = t[4:]
    if "@" in t[1:]:  # name@version, @scope/name@version
        t = t[:t.rindex("@")]
    for name, spec in AGENTS.items():
        if t == name or t in spec.get("packages", ()):
            return name
    return None


def _agent_target(cmd, args):
    """(launcher, its arguments, passthrough) when the program `cmd` starts an agent, else None. Covers the program
    itself, package runners (npx, bunx, pnpm dlx, npm exec, uvx, pipx run ...), an interpreter running the agent's own
    script, `ollama launch <agent>` and `gh copilot`."""
    if cmd in AGENTS:
        return cmd, list(args), False
    if cmd in AGENT_RUNNERS:
        rest = list(args)
        subs = AGENT_RUNNER_SUBS.get(cmd)
        if subs:
            idx = next((i for i, a in enumerate(rest) if a.lower() in subs), None)
            if idx is None:
                return None
            rest = rest[idx + 1:]
        for k, a in enumerate(rest):
            if a.startswith("-"):  # runner options, and the `--` that ends them
                continue
            name = _package_launcher(a)
            if name:
                tail = rest[k + 1:]
                return name, (tail[1:] if tail[:1] == ["--"] else tail), False
        return None
    if cmd in AGENT_INTERPRETERS:
        seen = 0
        for k, a in enumerate(args):
            if a.startswith("-"):
                continue
            norm = a.replace("\\", "/").lower()
            if re.search(r"(^|/)(claude-code|claude-agent-sdk[\w.-]*)/(.*/)?(cli\.(c|m)?js|claude(\.exe)?)$", norm):
                return "claude", list(args[k + 1:]), False
            if norm.startswith("npm:") and _package_launcher(norm):
                return _package_launcher(norm), list(args[k + 1:]), False
            seen += 1
            if seen >= 2:  # `deno run npm:pkg`: a subcommand word may come first
                break
        return None
    if cmd == "ollama" and args and args[0].lower() == "launch":
        rest = list(args[1:])
        k = next((i for i, a in enumerate(rest) if not a.startswith("-")), None)
        if k is not None and AGENTS_ALIAS.get(rest[k].lower(), rest[k].lower()) in AGENTS:
            return AGENTS_ALIAS.get(rest[k].lower(), rest[k].lower()), rest[k + 1:], True
        return "ollama", rest, True
    if cmd == "gh" and args and args[0].lower() == "copilot":
        return "copilot", list(args[1:]), True
    return None


def _agent_value(argv, i, flag):
    """Value of `--flag value` or `--flag=value` at argv[i], else None."""
    a = argv[i]
    if a.lower() == flag:
        return argv[i + 1] if i + 1 < len(argv) else ""
    if a.lower().startswith(flag + "="):
        return a.split("=", 1)[1]
    return None


def _settings_safe(value):
    """True only for INLINE `--settings` JSON whose keys cannot switch a guard off. A file path is never trusted: the file
    may be written in the same command line, and opening a path the command names is a risk of its own (devices, UNC)."""
    v = value.strip()
    if not v.startswith("{"):
        return False
    try:
        obj = json.loads(v)
    except (ValueError, RecursionError):
        return False
    if not isinstance(obj, dict):
        return False
    for k, x in obj.items():
        if str(k).lower() in AGENT_SETTINGS_KEYS:
            continue
        if str(k).lower() == "permissions" and isinstance(x, dict) and set(map(str.lower, map(str, x))) <= {"allow", "deny", "ask"}:
            continue
        return False
    return True


def _norm_args(argv):
    """The words as bash would hand them over when it can be told: an unset or unknown variable is empty, `$'..'` and `$".."`
    lose the `$`, brace lists are expanded (every alternative is scanned)."""
    out = []
    for a in argv:
        a = re.sub(r"\$\{[^}]*\}|\$[A-Za-z_]\w*", "", a)
        a = re.sub(r"^\$(?=[^A-Za-z_{(])", "", a)
        out.extend(_brace_expand(a))
    return out


def agent_scan(name, argv, passthrough):
    """(hooks_off, permissions_off) for one agent's own arguments. Arguments after a bare `--` belong to something else
    (`gemini mcp add x -- npx -y pkg`) unless the launcher forwards them (`ollama launch claude -- --bare`)."""
    spec = AGENTS.get(name, {})
    hooks_off = perm_off = False
    hooks = tuple(h.lower() for h in spec.get("hooks_off", ()))
    perms = tuple(p.lower() for p in spec.get("perm_off", ()))
    short_perms = {p[1] for p in perms if len(p) == 2 and p[0] == "-"}
    values = spec.get("perm_values", {})
    if name == "claude" and any(w.startswith("-") and "$" in w for w in argv):  # a flag built from a variable it cannot resolve
        return True, False
    argv = _norm_args(argv)
    for i, raw in enumerate(argv):
        a = raw.lower()
        if a == "--":
            if passthrough:
                continue
            break
        flag = a.split("=", 1)[0]
        if flag in hooks:
            hooks_off = True
        if flag in perms or flag in AGENT_SIGNATURES:
            perm_off = True
        elif (short_perms and a.startswith("-") and not a.startswith("--") and 3 <= len(a) <= 4
              and set(a[1:]) <= short_perms | {"p"} and short_perms & set(a[1:])):
            perm_off = True  # a short bundle such as -yp
        for f, bad in values.items():
            v = _agent_value(argv, i, f)
            if v is not None and v.strip().lower() in bad:
                perm_off = True
            elif f.startswith("-") and not f.startswith("--") and a.startswith(f) and len(a) > len(f) and a[len(f):].lstrip("=") in bad:
                perm_off = True  # glued short value: -sdanger-full-access
        if name == "codex":
            v = _agent_value(argv, i, "-c") if a == "-c" else _agent_value(argv, i, "--config")
            if v is not None and re.sub(r"[\s\"']", "", v.lower()) in ("approval_policy=never", "sandbox_mode=danger-full-access"):
                perm_off = True
        if name == "claude":
            v = _agent_value(argv, i, "--settings")
            if v is not None and not _settings_safe(v):
                hooks_off = True
            v = _agent_value(argv, i, "--setting-sources")
            if v is not None and set(re.split(r"[,\s]+", v.strip().lower())) != AGENT_SETTING_SOURCES:
                hooks_off = True
    return hooks_off, perm_off


def agent_text_hit(text):
    """For text the lexer could not read (unparseable, too deep, too long): True when an agent name is followed anywhere by a
    flag that turns its hook or its approvals off. Splits on every shell metacharacter; reads nothing else."""
    toks = [re.sub(r"^-\w+:", "", t) for t in re.split(r"[\s'\"`$(){};|&<>,@]+", str(text)) if t]
    for m, t in enumerate(toks):
        found = _agent_target(launcher_name(t), toks[m + 1:])
        if found and any(agent_scan(found[0], found[1], found[2])):
            return True
    return any(t.lower().split("=", 1)[0] in AGENT_SIGNATURES for t in toks)


def _heredoc_prog(text):
    """The program of the last simple command in `text` (assignments, prefix commands and options skipped)."""
    words = re.split(r"\|\||&&|[;|&(`]", text)[-1].split()
    for w in words:
        if ASSIGN.match(w) or w.lower() in HEREDOC_PREFIX_WORDS or w.startswith("-"):
            continue
        return launcher_name(w.strip("\"'"))
    return ""


def _heredocs(command):
    """Here-documents of a command text as (is_text, quoted_tag, body_lines, body_start, body_end). is_text: the body only
    goes to a program that stores or prints it (cat, tee, printf, echo, git, gh), nothing follows the `<<TAG` on its line
    that could pipe it onward, and a `$( ... )` around it belongs to such a program too (`git commit -m "$(cat <<'EOF'`),
    not to `bash -c "$(cat <<EOF ...)"`. A `<<` inside quotes or a comment, `<<<`, and a tag with no closing line are not
    here-documents."""
    out = []
    lines = command.split("\n")
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        m = HEREDOC_OP.search(line)
        if not m:
            continue
        before, after, tag = line[:m.start()], line[m.end():], m.group(2)
        body, j = [], i
        while j < len(lines) and lines[j].strip() != tag:
            body.append(lines[j])
            j += 1
        if j >= len(lines):
            continue
        subst = max(before.rfind("$("), before.rfind("`"))
        odd = before.count('"') % 2 or before.count("'") % 2
        text = "#" not in before and not re.search(r"[|;&<]", after)
        if odd and subst < 0:
            text = False
        prog = _heredoc_prog(before)
        if text and prog not in HEREDOC_SINKS:
            text = False
        if text and subst >= 0:  # the whole `$(...)` is an argument of what? it must be a program that only stores or prints it
            outer = _heredoc_prog(before[:subst].rstrip().rstrip('"').rstrip())
            if outer in ("bash", "sh", "zsh", "dash", "ksh", "fish", "eval", "source", ".", "python", "python3", "node", "pwsh", "powershell", "cmd", "iex"):
                text = False
        out.append((text, bool(m.group(1)), body, starts[i], starts[j]))
    return out


def _heredoc_data_lines(command):
    """Body lines of text-only here-documents (see _heredocs), as the simple commands the classifier sees. A multiset, so
    a body line that is also run as a real command is still judged once."""
    out = collections.Counter()
    for is_text, _, body, _, _ in _heredocs(command):
        if is_text:
            for ln in body:
                for seg in _norm_segments(ln):
                    out[seg] += 1
    return out


def _literal_blanked(command):
    """The command text with the bodies of quoted-tag, text-only here-documents blanked, for finding `$(...)` and backticks:
    bash does not expand them there, so a markdown backtick in a commit message is not a command."""
    spans = [(a, b) for is_text, quoted, _, a, b in _heredocs(command) if is_text and quoted]
    for a, b in reversed(spans):
        command = command[:a] + command[b:]
    return command


def _norm_segments(line):
    """The simple commands of one text line as the classifier sees them (unquoted words joined by one space)."""
    try:
        return [" ".join(_tokens_to_words(seg)[0]) for seg in split_segments(lex(line))]
    except Exception:
        return [" ".join(line.split())]


def agent_check(words, ctx, lookup=False):
    """Tier of one simple command from the agent checks (0 when it starts no agent). `words` are the unquoted words after
    prefix commands were removed; words[0] is the program."""
    if lookup or not words:
        return 0
    pol = ctx.pol
    cmd = launcher_name(words[0])
    found = _agent_target(cmd, words[1:])
    if found is None and cmd in AGENT_WRAPPERS:  # the agent may be any later word, or sit inside one quoted argument
        flat = []
        for a in words[1:]:
            if cmd in AGENT_PS_START:
                flat += [re.sub(r"^-\w+:", "", t) for t in re.split(r"[,\s@()]+", a) if t]
            else:
                flat += a.split() if re.search(r"\s", a) else [a]
        for m in range(len(flat)):
            found = _agent_target(launcher_name(flat[m]), flat[m + 1:])
            if found:
                break
    line = " ".join(words)
    best = 0
    if found is not None:
        name, argv, passthrough = found
        best = max(best, ctx.bump(pol["checks"].get("C-agent-launch", 2), "C-agent-launch"))
        hooks_off, perm_off = agent_scan(name, argv, passthrough)
        if not (hooks_off or perm_off):
            return best
    elif cmd not in AGENT_TEXT_COMMANDS and any(w.lower().split("=", 1)[0] in AGENT_SIGNATURES for w in _norm_args(words[1:])):
        hooks_off, perm_off = False, True
    else:
        return 0
    if ctx.data_lines.get(line, 0) > 0:  # a line of a commit message or a document, not a command
        ctx.data_lines[line] -= 1
        return 0
    if hooks_off:
        best = max(best, ctx.bump(max(pol["checks"].get("C-agent-hooks-off", 3), 3), "C-agent-hooks-off"))
    if perm_off:
        best = max(best, ctx.bump(pol["checks"].get("C-agent-permissions-off", 3), "C-agent-permissions-off"))
    return best


def xargs_skip(args, st):
    """Index of the first word of the command xargs runs: options and their values skipped, short bundles read letter by
    letter (`-tI {}`, `-I{}`), long options that take a value (`--max-procs 4`) included. -e, -i and -l take their value
    glued to the letter, so the rest of such a cluster is that value."""
    value_short = {o[1] for o in st["xargs_value_opts"] if len(o) == 2}
    j = 0
    while j < len(args) and args[j].startswith("-") and args[j] != "-":
        a = args[j]
        j += 1
        if a == "--":
            break
        if a.startswith("--"):
            if a.lower() in XARGS_OPTS_FLOOR or a in st["xargs_value_opts"]:
                j += 1
            continue
        for pos, ch in enumerate(a[1:], 1):
            if ch in "eil":
                break
            if ch in value_short:
                if pos == len(a) - 1:  # nothing glued after the letter: the value is the next word
                    j += 1
                break
    return j


# ---------------------------------------------------------------- classification

ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.S)  # NAME=value and NAME+=value
PS_ENV_SET = re.compile(r"\$\{?env:([A-Za-z_]\w*)\}?\s*\+?=|\b(?:Set-Item|si|New-Item|ni|Set-Content|sc)\s+(?:-\w+\s+)*(?:-Path\s+)?env:([A-Za-z_]\w*)", re.I)
PS_START = re.compile(r"\b(?:start-process|saps)\b([^\n;|&]*)", re.I)
ENV_SETTER = re.compile(r"\[environment\]::setenvironmentvariable\(\s*['\"]([A-Za-z_]\w*)", re.I)
VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


class Ctx:
    def __init__(self, pol, cwd=None):
        self.pol, self.hits = pol, []
        self.data_lines = collections.Counter()  # here-document body lines that are text, not commands (agent checks only)
        self.cwd = cwd  # directory relative paths are resolved from: the session's, then each `cd`
        self.skip = frozenset()  # tier-3 text rule ids set aside for a command of the ignore-file shape only
        self.ignore_only = False
        self.shape_done = False  # the ignore-file shape is judged once, on the top-level command only

    def bump(self, tier, rid):
        self.hits.append((tier, rid))
        return tier


def expand(word, env):
    """Replace known simple variables; $IFS becomes a space. Unknown variables stay as text. Returns (text, changed)."""
    def rep(m):
        name = m.group(1) or m.group(2)
        if name == "IFS":
            return " "
        return env.get(name, m.group(0))

    out = VAR.sub(rep, word)
    return out, out != word


def basename(word):
    b = re.split(r"[\\/]", word)[-1].lower()
    return b[:-4] if b.endswith((".exe", ".cmd", ".bat", ".com")) else b


def _tokens_to_words(seg):
    """Separate redirects from words. Returns (words, redirects)."""
    words, redirects, i = [], [], 0
    while i < len(seg):
        text, is_op = seg[i]
        if is_op and text in REDIRECTS:
            target = seg[i + 1][0] if i + 1 < len(seg) and not seg[i + 1][1] else None
            if words and re.fullmatch(r"\d+", words[-1]):
                words.pop()  # file descriptor number as in 2>/dev/null
            if text == ">&" and target is not None and not re.fullmatch(r"\d+-?|-", target):
                redirects.append((">", target))  # bash: >&word with a file name writes stdout and stderr there
            elif text in ("<<", "<<<", ">&", "<&"):
                pass  # here-document/string data, or fd duplication such as 2>&1: not a path
            elif target is not None:
                redirects.append((text, target))
            i += 2 if target is not None else 1
            continue
        if is_op:
            i += 1
            continue
        words.append(text)
        i += 1
    return words, redirects


PS_VALUE_OPTS = {"-ep", "-executionpolicy", "-w", "-windowstyle", "-wd", "-workingdirectory", "-inputformat",
                 "-outputformat", "-version", "-configurationname"}


def powershell_inner(args):
    """Return (kind, text): kind is 'inline' (text is the command), 'opaque' (encoded command or script file)."""
    j = 0
    while j < len(args):
        low = args[j].lower()
        if low.startswith("-") and len(low) > 1:
            name = low[1:]
            if name in ("e", "ec") or (name[0] == "e" and "encodedcommand".startswith(name)):
                return "opaque", ""
            if name[0] == "f" and "file".startswith(name):
                return "opaque", ""
            if name[0] == "c" and "command".startswith(name):
                return "inline", " ".join(args[j + 1:])
            j += 2 if low in PS_VALUE_OPTS else 1
        else:
            return "inline", " ".join(args[j:])  # positional text is run as a command
    return "opaque", ""


def env_assignment_tier(name, ctx):
    """Tier for setting an environment variable in front of a command or with export. Loader and startup
    variables (LD_PRELOAD, BASH_ENV, NODE_OPTIONS ...) make an innocent command run attacker code, so they
    block; variables that redirect where tools look or which editor runs ask. Anything else is free
    (FOO=bar npm test is everyday work). The lists live in the policy (structure.env_assignments)."""
    up = name.upper()
    if up in ENV_BLOCK_FLOOR:  # `--bare` and `--safe-mode` as variables: a child that loads no hooks (also for an older policy)
        return ctx.bump(max(ctx.pol["checks"].get("C-env-assignment", 3), 3), "C-env-assignment")
    spec = ctx.pol["structure"].get("env_assignments")
    if not spec:
        return 0
    if up in spec.get("block", ()) or up.startswith(tuple(spec.get("block_prefixes", ()))):
        return ctx.bump(ctx.pol["checks"].get("C-env-assignment", 3), "C-env-assignment")
    if up in spec.get("ask", ()) or up.startswith(tuple(spec.get("ask_prefixes", ()))):
        return ctx.bump(ctx.pol["checks"].get("C-env-assignment-ask", 2), "C-env-assignment-ask")
    return 0


def classify_words(words, env, ctx, depth, windows, redirects=()):
    """Judge one simple command given as a list of unquoted words. Returns a tier."""
    pol, st = ctx.pol, ctx.pol["structure"]
    best = 0
    for op, target in redirects:  # a redirect can overwrite a protected file even after a tier-0 command
        if op in WRITE_REDIRECTS:
            t, rid = path_tier_detail(expand(target, env)[0], pol, ctx.cwd)
            if t:
                best = max(best, ctx.bump(t, rid))
    # expand simple known variables (with word splitting of what was substituted); $IFS is a space
    expanded = []
    for w in words:
        text, changed = expand(w, env)
        expanded.extend((text.split() or [""]) if changed else [text])
    words = [("-" + w[1:]) if w[:1] and w[0] in DASHES else w for w in expanded]  # PowerShell accepts en/em dashes
    # leading VAR=value words: alone they persist for later segments, before a command they are local
    assigns = []
    while words and ASSIGN.match(words[0]):
        assigns.append(ASSIGN.match(words[0]))
        best = max(best, env_assignment_tier(assigns[-1].group(1), ctx))
        words = words[1:]
    if not words:
        for m in assigns:
            env[m.group(1)] = m.group(2)
        return best
    if words[0] in ("export", "declare", "typeset", "readonly", "local") and len(words) > 1:
        for w in words[1:]:
            m = ASSIGN.match(w)
            if m:
                env[m.group(1)] = m.group(2)
                best = max(best, env_assignment_tier(m.group(1), ctx))
        if any(ASSIGN.match(w) for w in words[1:]) and all(ASSIGN.match(w) or w.startswith("-") for w in words[1:]):
            return best  # `export FOO=bar` only sets; `export -p` and `declare -x` list the environment and fall through
    lookup = basename(words[0]) in ("command", "builtin") and len(words) > 1 and words[1] in ("-v", "-V")  # a lookup, not a launch
    # prefix commands (sudo, env, nohup, time, exec, ...): their options are skipped
    while words:
        while words and ASSIGN.match(words[0]):  # `sudo LD_PRELOAD=x ls`, `time VAR=x cmd`
            best = max(best, env_assignment_tier(ASSIGN.match(words[0]).group(1), ctx))
            words = words[1:]
        if not words:
            break
        spec = st["prefix_commands"].get(basename(words[0]))
        if spec is None:
            break
        name = basename(words[0])
        value_opts = list(spec.get("value_opts", [])) + list(PREFIX_OPTS_FLOOR.get(name, ()))
        j = 1
        while j < len(words):
            w = words[j]
            if name == "env" and ASSIGN.match(w):
                m = ASSIGN.match(w)
                env[m.group(1)] = m.group(2)
                best = max(best, env_assignment_tier(m.group(1), ctx))
                j += 1
            elif name == "env" and w in ("-S", "--split-string") and j + 1 < len(words):
                try:  # env -S "claude -p hi" runs the words of the string
                    words = [words[0]] + shlex.split(words[j + 1]) + words[j + 2:]
                except ValueError:
                    words = [words[0]] + words[j + 2:]
                j = 1
            elif w in value_opts:
                j += 2
            elif w.startswith("-") and w != "-":
                j += 1
            else:
                break
        words = words[j + spec.get("positional", 0):]
        if not words and name not in KEYWORDS:  # `sudo -i`: a prefix with no command is an interactive shell or a no-op
            return max(best, ctx.bump(pol["default_tier"], "default-unknown"))
    if not words:
        return best
    cmd, args = basename(words[0]), words[1:]
    canon_words = [cmd] + args
    best = max(best, agent_check(words, ctx, lookup))
    if cmd in ("set", "setx") and args:  # cmd.exe `set NAME=value`, `setx NAME value` (a shell builtin `set` takes no names)
        nm = next((a for a in args if not a.startswith(("/", "-"))), "")
        best = max(best, env_assignment_tier(nm.split("=", 1)[0].strip("\"'"), ctx)) if nm else best
    if re.search(r"\$|^\{.*,.*\}$", words[0]):  # unknown variable, ANSI-C quote or brace expansion as a command name
        best = max(best, ctx.bump(pol["checks"].get("C-opaque-command-name", 2), "C-opaque-command-name"))
    shells = st["shells"]
    if cmd in shells["posix"] or cmd in shells["powershell"] or cmd in shells["cmd"]:
        inner, inner_windows = None, False
        if cmd in shells["posix"]:
            for k, a in enumerate(args):
                if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a) and k + 1 < len(args):
                    inner = args[k + 1]
                    if inner == "--" and k + 2 < len(args):  # sh -c -- 'cmd'
                        inner = args[k + 2]
                    break
        elif cmd in shells["powershell"]:
            kind, text = powershell_inner(args)
            inner, inner_windows = (text if kind == "inline" else None), True
        else:
            for k, a in enumerate(args):
                if a.lower() in ("/c", "/k", "/r"):
                    inner, inner_windows = " ".join(args[k + 1:]), True
                    break
        if inner is not None and inner.strip():
            return max(best, classify_text(inner, ctx, depth - 1, inner_windows, dict(env)))
        best = max(best, ctx.bump(pol["checks"]["C-shell-uninspectable"], "C-shell-uninspectable"))
    elif cmd in st["eval_commands"]:
        best = max(best, ctx.bump(pol["checks"].get("C-eval", 2), "C-eval"))
        if args:
            best = max(best, classify_text(" ".join(args), ctx, depth - 1, windows, dict(env)))
    elif cmd in st["source_commands"]:
        best = max(best, ctx.bump(pol["checks"].get("C-source", 2), "C-source"))
    elif cmd == "trap":  # the action is shell source that runs later: `trap 'git push -f origin main' EXIT`
        action = next((a for a in args if a != "--" and not a.startswith("-")), "")
        if action and action != "-":
            best = max(best, classify_text(action, ctx, depth - 1, windows, dict(env)))
    elif cmd == "xargs":
        j = xargs_skip(args, st)
        if j < len(args):  # xargs itself is neutral: it is judged by the command it runs
            return max(best, classify_words(args[j:], dict(env), ctx, depth - 1, windows))
    elif cmd == "find":
        for k, a in enumerate(args):
            if a == "-delete":
                best = max(best, ctx.bump(pol["checks"].get("C-find-delete", 2), "C-find-delete"))
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                j = k + 1
                while j < len(args) and args[j] not in (";", "+"):
                    j += 1
                if args[k + 1:j]:
                    best = max(best, classify_words(args[k + 1:j], dict(env), ctx, depth - 1, windows))
    elif cmd == "git":
        gl = st["git"]
        j = 0
        while j < len(args) and args[j].startswith("-"):
            if args[j] in ("-c", "--config-env") or args[j].startswith("--config-env="):
                best = max(best, ctx.bump(pol["checks"].get("C-git-config-override", 2), "C-git-config-override"))
            j += 2 if (args[j] in gl["value_global_opts"]) else 1
        canon_words = ["git"] + args[j:]
        if args[j:j + 1] == ["push"] and "C-force-push-protected" in pol["checks"]:
            rest = args[j + 1:]
            force = any(a in ("-f", "--force", "--mirror") or a.startswith(("--force-with-lease", "--force-if-includes"))
                        or re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", a) is not None or a.startswith("+") for a in rest)
            branches = {re.sub(r"^refs/heads/", "", a.lstrip("+").split(":")[-1]) for a in rest if not a.startswith("-")}
            if force and branches & set(gl["protected_branches"]):
                best = max(best, ctx.bump(pol["checks"]["C-force-push-protected"], "C-force-push-protected"))
    def check_path(target):
        t, rid = path_tier_detail(target, pol, ctx.cwd)
        return ctx.bump(t, rid) if t else 0

    if cmd in CD_COMMANDS:
        dest = next((a for a in args if not a.startswith("-")), None)
        if dest is None or dest == "~":
            ctx.cwd = None
        elif "$" in dest or re.search(r"[*?\[{]", dest):  # later relative writes cannot be placed: ask
            best = max(best, ctx.bump(pol["default_tier"], "default-unknown"))
        else:
            ctx.cwd = normalize_path(_join(ctx.cwd, dest))
    if cmd in READERS:  # reading a credential file, also after `cd` into its directory or through a glob
        dirs = st.get("credential_dirs", [])
        for a in args:
            if a.startswith("--") and "=" in a:
                a = a.split("=", 1)[1]
            elif a.startswith("-") or not a or GREP_TEMPLATE_ENV.search(a):
                continue
            if ctx.ignore_only and not re.fullmatch(_IGNORE_FILE, a):
                continue  # the search pattern of an ignore-file command is text, not a file
            joined = _join(ctx.cwd, os.path.expanduser(a))
            t, rid = _read_tier(joined, pol, None)
            if t:
                best = max(best, ctx.bump(t, rid))
            elif re.search(r"[*?\[{]", a):  # a glob that may match a credential file: judged by its directory
                for alt in _brace_expand(a):  # each brace alternative on its own: .s{s,}h/id_* names .ssh/id_*
                    head = re.split(r"[*?\[{]", alt.replace("\\", "/"), 1)[0]
                    if any(d in head for d in dirs):
                        best = max(best, ctx.bump(2, "C-credential-glob"))
    in_place = any(re.fullmatch(r"-[a-zA-Z]*i\S*", a) or a.startswith("--in-place") for a in args)
    if cmd == "sed":
        for a in args:
            if not a.startswith("-"):
                for m in SED_WRITE.finditer(a):
                    best = max(best, check_path(m.group(1) or m.group(2)))
    if cmd in DOWNLOAD_OUTPUT:
        opts = DOWNLOAD_OUTPUT[cmd]
        for k, a in enumerate(args):
            key = a.lower() if opts[0] == "-outfile" else a
            for opt in opts:
                if key == opt and k + 1 < len(args):
                    best = max(best, check_path(args[k + 1]))
                elif key.startswith(opt + "=") or key.startswith(opt + ":"):
                    best = max(best, check_path(a[len(opt) + 1:]))
                elif len(opt) == 2 and a.startswith(opt) and len(a) > 2:  # curl -ofile
                    best = max(best, check_path(a[2:]))
    if cmd in PATH_WRITERS and not (cmd in ("sed", "perl") and not in_place):
        positional = [a for a in args if not a.startswith("-")]
        copy_sources = set()  # operands that are read, not written
        if cmd in ("cp", "rsync", "install", "ln", "mv"):
            if any(_target_dir_option(a) for a in args):  # the directory is named by an option: every operand is a source
                copy_sources = set(positional)
            elif cmd != "mv":  # mv removes its source: that is a write
                copy_sources = set(positional[:-1])
        for a in args:
            if cmd == "dd":
                if not a.startswith("of="):
                    continue
                target = a[3:]
            elif a.startswith("-") and "=" in a:
                target = a.split("=", 1)[1]
            elif a.startswith("-") and ":" in a:  # PowerShell -Destination:path
                target = a.split(":", 1)[1]
            elif a.startswith("-") and not a.startswith("--") and len(a) > 2:  # value glued to a short option: -tDIR
                target = a[2:]
            elif a.startswith("-"):
                continue
            else:
                target = a
            if (a in copy_sources or cmd == "tar") and path_tier_detail(target, pol, ctx.cwd)[1] in ("P-system-dirs", "B-account-databases", "P-env-templates"):
                continue  # copying or archiving FROM a system directory reads it; the destination is judged below
            best = max(best, check_path(target))
    def check_members(names, dest, rid_unread="C-archive-contents"):
        """names None = the archive or patch could not be read: ask."""
        if names is None:
            return ctx.bump(pol["checks"].get(rid_unread, 2), rid_unread)
        worst = 0
        for n in names:
            worst = max(worst, check_path(_join(dest, n) if dest else n))
        return worst

    if cmd == "tar":
        mode = args[0] if args and not args[0].startswith("-") else ""
        extract = "x" in mode or any(a in ("-x", "--extract", "--get") or re.fullmatch(r"-[a-zA-Z]*x[a-zA-Z]*", a) for a in args)
        if extract:
            archive, dest = None, None
            for k, a in enumerate(args):
                if a in ("-C", "--directory") and k + 1 < len(args):
                    dest = args[k + 1]
                elif a.startswith("--directory="):
                    dest = a.split("=", 1)[1]
                elif a.startswith("--file="):
                    archive = a.split("=", 1)[1]
                elif (a == "-f" or re.fullmatch(r"-[a-zA-Z]*f", a) or (k == 0 and a == mode and "f" in mode)) and k + 1 < len(args):
                    archive = args[k + 1]
            if any(a.startswith(("--transform", "--xform")) or a == "-s" for a in args):  # renames on extraction
                best = max(best, check_members(None, None))
            else:
                best = max(best, check_members(_archive_names(archive, ctx.cwd, "tar"), dest))
    if cmd == "unzip":
        archive = next((a for a in args if not a.startswith("-")), None)
        dest = next((args[k + 1] for k, a in enumerate(args) if a == "-d" and k + 1 < len(args)), None)
        if not any(a in ("-l", "-t", "-v", "-Z") for a in args):  # listing and testing write nothing
            best = max(best, check_members(_archive_names(archive, ctx.cwd, "zip"), dest))
    if cmd == "expand-archive":
        named, positional, k = {}, [], 0
        while k < len(args):
            low = args[k].lower()
            if low.startswith("-") and ":" in low:
                named[low.split(":", 1)[0]] = args[k].split(":", 1)[1]
            elif low in ("-force", "-whatif", "-confirm", "-passthru", "-verbose", "-debug"):  # switches take no value
                pass
            elif low.startswith("-") and k + 1 < len(args):
                named[low] = args[k + 1]
                k += 1
            elif not low.startswith("-"):
                positional.append(args[k])
            k += 1
        archive = next((v for key, v in named.items() if key in ("-path", "-literalpath")), positional[0] if positional else None)
        dest = next((v for key, v in named.items() if "-destinationpath".startswith(key) and len(key) > 2),
                    positional[1] if len(positional) > 1 else None)
        best = max(best, check_members(_archive_names(archive, ctx.cwd, "zip"), dest))
    if cmd == "patch":
        source = next((args[k + 1] for k, a in enumerate(args) if a in ("-i", "--input") and k + 1 < len(args)), None)
        source = source or next((a.split("=", 1)[1] for a in args if a.startswith("--input=")), None)
        source = source or next((t for op, t in redirects if op == "<"), None)
        named = [a for a in args if not a.startswith("-")]
        if named:  # `patch FILE [PATCHFILE]`: the file to patch is named
            best = max(best, check_path(named[0]))
        best = max(best, check_members(_patch_names(source, ctx.cwd), None))
    if cmd == "git":
        sub, rest, gbase = _git_sub(args, st["git"])
        if gbase is not None:  # git -C DIR / --work-tree=DIR: paths are relative to DIR
            gbase = normalize_path(_join(ctx.cwd, gbase))

        def check_git_path(p):
            p = re.sub(r"^:(\([^)]*\)|[/!^])*", "", p)  # pathspec magic such as :(top) or :/
            t, rid = path_tier_detail(p, pol, gbase if gbase is not None else ctx.cwd)
            return ctx.bump(t, rid) if t else 0

        if sub in ("apply", "am"):
            files = [a for a in rest if not a.startswith("-")] or [t for op, t in redirects if op == "<"]
            directory = next((a.split("=", 1)[1] for a in rest if a.startswith("--directory=")), None)
            listing_only = any(a in ("--stat", "--numstat", "--summary", "--check") for a in rest) and "--apply" not in rest
            if not files:
                best = max(best, check_members(None, None))
            for f in files:
                if sub == "am" or not listing_only:
                    names = _patch_names(f, ctx.cwd)
                    if names is not None and gbase is not None:
                        names = [_join(gbase, n) for n in names]
                    best = max(best, check_members(names, directory))
        elif sub in ("checkout", "restore", "reset", "rm", "mv", "switch"):
            if _git_discards(sub, rest, gbase if gbase is not None else ctx.cwd):
                best = max(best, ctx.bump(2, "T2-git-discard-work"))
            if sub == "switch":
                rest = []  # switch takes no paths
            if any(a.startswith("--pathspec-from-file") for a in rest):
                best = max(best, ctx.bump(pol["default_tier"], "default-unknown"))
            if "--" in rest:
                paths = rest[rest.index("--") + 1:]
            else:  # `git checkout REV path`, `git checkout path`: every operand may be a path
                paths = [a for a in rest if not a.startswith("-")]
            for p in paths:
                best = max(best, check_git_path(p))
    if cmd in COPY_LIKE:  # `cp settings.json .claude/` writes .claude/settings.json
        positional, dest, k = [], None, 0
        while k < len(args):
            a, low = args[k], args[k].lower()
            if a == "--":
                positional += args[k + 1:]
                break
            if low in ("-t", "--target-directory") or (low.startswith("-dest") and "-destination".startswith(low)) \
                    or (re.fullmatch(r"-[a-zA-Z]*t", a) and not a.startswith("--")) or (_long_target(low) and "=" not in low):
                dest = args[k + 1] if k + 1 < len(args) else None
                k += 2
                continue
            if low.startswith("--target-directory="):
                dest = a.split("=", 1)[1]
            elif low.startswith("-dest") and ":" in low:
                dest = a.split(":", 1)[1]
            elif a.startswith("-t") and len(a) > 2 and not a.startswith("--"):
                dest = a[2:]
            elif re.fullmatch(r"-[a-zA-Z]+t.+", a) and not a.startswith("--"):  # cluster with the value glued on: -vt/etc
                dest = a.split("t", 1)[1] if "/" in a.split("t", 1)[1] or "\\" in a else dest
            elif not a.startswith("-"):
                positional.append(a)
            k += 1
        if dest is None and len(positional) >= 2:
            dest, positional = positional[-1], positional[:-1]
        if dest:
            for src in positional:
                name = re.split(r"[\\/]", src.rstrip("/\\"))[-1] or src
                best = max(best, check_path(dest.rstrip("/\\") + "/" + name))
    if cmd in st["recursive_delete_commands"] and "C-recursive-delete" in pol["checks"]:
        recursive = force = False
        for a in args:
            if a == "--":
                break
            if a == "--recursive":
                recursive = True
            elif a == "--force":
                force = True
            elif a.startswith("-") and not a.startswith("--") and len(a) > 1:
                name = a[1:]
                if re.fullmatch(r"[rRfidvIxPW]+", name):  # POSIX-style bundle such as -rf
                    recursive |= bool(re.search(r"[rR]", name))
                    force |= "f" in name
                else:  # PowerShell parameter, possibly abbreviated (-Recurse, -Rec, -Force, -fo)
                    low = name.lower()
                    recursive |= bool(re.fullmatch(r"r(e(c(u(r(se?)?)?)?)?)?", low))
                    force |= bool(re.fullmatch(r"fo(r(c(e)?)?)?", low))
        if recursive and force:
            best = max(best, ctx.bump(pol["checks"]["C-recursive-delete"], "C-recursive-delete"))
    return max(best, rule_tier(" ".join(canon_words + [t for _, t in redirects]), ctx))


def rule_tier(text, ctx):
    pol = ctx.pol
    for tier in (3, 2, 1, 0):  # most restrictive first
        for rid, p in pol["rules"][tier]:
            if rid not in ctx.skip and p.search(text):
                ctx.bump(tier, rid)
                return tier
    return ctx.bump(pol["default_tier"], "default-unknown")


_IGNORE_FILE = r"(?:\./)?\.(?:git|docker|npm|eslint|prettier)ignore"
_IGNORE_WORD = r"(?:\"(?:[^\"$`\\]|\\[^$`\"\\])*\"|'[^']*'|[^\s$`\\;|&<>()\"'*?\[{~#-][^\s$`\\;|&<>()\"'*?\[{~]*)"
# One plain command that only writes a line to, or searches, an ignore file (`echo ".env.local" >> .gitignore`,
# `grep -n "\.env" .gitignore`): the secret file NAME in it is text for the ignore file, not a file being read.
# No expansion, no pipe or list, no -e/-f/-r (they take a file or recurse), exactly one ignore file.
IGNORE_ONLY = re.compile(
    r"^\s*(?:(?:echo|printf)(?:\s+-[neE]+)?(?:\s+" + _IGNORE_WORD + r")+\s*>>?\s*" + _IGNORE_FILE
    + r"|(?:grep|egrep|fgrep|rg)(?:\s+-[nEiwcFlLvxHhoqs]+)*\s+" + _IGNORE_WORD + r"\s+" + _IGNORE_FILE + r")(?:\s+#[^\n]*)?\s*$")


def classify_text(command, ctx, depth, windows, env):
    pol = ctx.pol
    command = str(command)
    best = 0
    if not ctx.shape_done:  # a nested call (substitution body, `bash -c` text) never sets or clears it
        ctx.shape_done = True
        ctx.ignore_only = bool(IGNORE_ONLY.match(command)) and len(command) < 400
        ctx.skip = frozenset(("T3-secret-file-any-argument",)) if ctx.ignore_only else frozenset()
    if len(command) > MAX_COMMAND_CHARS:  # too long to judge in bounded time: a human reads it
        return ctx.bump(max(pol["checks"].get("C-analysis-limit", 2), 3 if rule_hits_tier3(command, ctx) or _agent_text_block(command, ctx) else 0),
                        "C-analysis-limit")
    if depth <= 0:
        return ctx.bump(max(pol["checks"]["C-depth-exceeded"], 3 if rule_hits_tier3(command, ctx) or _agent_text_block(command, ctx) else 0), "C-depth-exceeded")
    for m in PS_ENV_SET.finditer(command):  # `$env:NODE_OPTIONS = "..."`, `Set-Item env:NAME`
        best = max(best, env_assignment_tier(m.group(1) or m.group(2), ctx))
    for m in PS_START.finditer(command):  # Start-Process claude -ArgumentList @('--bare'): the parentheses split the segment
        if agent_text_hit(m.group(1)):
            best = max(best, ctx.bump(3, "C-agent-hooks-off"))
    for m in ENV_SETTER.finditer(command):  # [Environment]::SetEnvironmentVariable('NAME', ...)
        best = max(best, env_assignment_tier(m.group(1), ctx))
    if "$(" in command or "`" in command or "<(" in command or ">(" in command:
        best = ctx.bump(pol["checks"]["C-substitution"], "C-substitution")
    for body in sub_bodies(_literal_blanked(command)):
        best = max(best, classify_text(body, ctx, depth - 1, windows, dict(env)))
    if rule_hits_tier3(command, ctx):  # unanchored tier-3 rules also see the raw text
        best = 3
    try:
        segments = split_segments(lex(command, windows))
    except Unparseable:
        return max(best, ctx.bump(pol["checks"]["C-unparseable"], "C-unparseable"), 3 if _agent_text_block(command, ctx) else 0)
    for seg in segments:
        words, redirects = _tokens_to_words(seg)
        if words or redirects:
            best = max(best, classify_words(words, env, ctx, depth, windows, redirects))
    return best


def _agent_text_block(text, ctx):
    """3 (and the audit id) when text the lexer could not read still names an agent with its hook or approvals off."""
    if agent_text_hit(text):
        ctx.bump(3, "C-agent-hooks-off")
        return True
    return False


def rule_hits_tier3(text, ctx):
    for rid, p in ctx.pol["rules"][3]:
        if rid not in ctx.skip and p.search(text):
            ctx.bump(3, rid)
            return True
    return False


def _git_discards(sub, rest, cwd):
    """True when `git checkout` or `git switch` can throw away uncommitted work: a force flag anywhere (also in a
    bundle such as -qf), --patch, a path operand (`checkout -- f`, `checkout HEAD f`, `checkout src/`)."""
    if sub not in ("checkout", "switch"):
        return False
    flags, operands, after = [], [], []
    dashdash = False
    for a in rest:
        if dashdash:
            after.append(a)
        elif a == "--":
            dashdash = True
        elif a.startswith("-") and len(a) > 1:
            flags.append(a)
        else:
            operands.append(a)
    for f in flags:
        if f.startswith("--"):
            if f in ("--force", "--discard-changes", "--patch", "--force-create") or f.startswith("--force"):
                return True
        elif re.search(r"[fBCp]", f[1:]):  # case matters: -c and -b create a branch, -C and -B reset one
            return True
    if sub == "checkout":
        if dashdash and after:
            return True
        creates = any(not f.startswith("--") and "b" in f[1:] for f in flags)
        if not creates:
            if len(operands) >= 2:
                return True
            if len(operands) == 1 and os.path.exists(_join(cwd, os.path.expanduser(operands[0]))):
                return True
    return False


def _git_sub(args, gl):
    """(subcommand, its arguments, directory from -C or --work-tree or None)."""
    j, base = 0, None
    while j < len(args) and args[j].startswith("-"):
        a = args[j]
        if a in ("-C", "--work-tree") and j + 1 < len(args):
            base = _join(base, args[j + 1])
        elif a.startswith("--work-tree="):
            base = a.split("=", 1)[1]
        j += 2 if a in gl["value_global_opts"] or a in ("-C", "--work-tree") else 1
    return (args[j], args[j + 1:], base) if j < len(args) else (None, [], base)


def _archive_names(archive, base, kind):
    """Member names of an archive read the way the command reads it (kind "tar" or "zip"), or None when it
    cannot be read: missing, stdin, too large, too many members, or too slow to list."""
    if not archive or archive == "-" or "$" in archive:
        return None
    path = _join(base, archive)
    try:
        if os.path.getsize(path) > ARCHIVE_MAX_BYTES:
            return None
        if kind == "zip":
            with zipfile.ZipFile(path) as z:  # the central directory: no decompression
                names = z.namelist()
        else:
            deadline = time.monotonic() + ARCHIVE_MAX_SECONDS
            with tarfile.open(path, "r:*") as t:
                names = []
                for m in t:
                    names.append(m.name)
                    if m.issym() or m.islnk():
                        names.append(posixpath.join(posixpath.dirname(m.name), m.linkname))
                    if len(names) > ARCHIVE_MAX_MEMBERS or time.monotonic() > deadline:
                        return None
        return names if len(names) <= ARCHIVE_MAX_MEMBERS else None
    except (OSError, tarfile.TarError, zipfile.BadZipFile, ValueError, EOFError):
        return None


def _patch_names(source, base):
    """Paths a unified or git diff writes, with and without its first component (a/, b/ or -p1).
    None when the patch cannot be read (stdin, missing, too large)."""
    if not source or source == "-" or "$" in source:
        return None
    try:
        path = _join(base, source)
        if os.path.getsize(path) > ARCHIVE_MAX_BYTES:
            return None
        names = []
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"(?:\+\+\+|---) (\S+)|(?:rename|copy) to (\S+)|diff --git (\S+) (\S+)", line)
                if not m:
                    continue
                for n in m.groups():
                    if n and n != "/dev/null":
                        names.append(n)
                        if "/" in n:
                            names.append(n.split("/", 1)[1])
        return names or None  # no headers it understands (context diff, encoded mail): unknown, not empty
    except (OSError, ValueError):
        return None


def judge_mcp(tool, ti, pol):
    """MCP tools: tier by tool name (policy "mcp" rules, else its default), and every path-like input value
    checked against the path rules (read rules only, for a tool the rules call tier 0)."""
    sec = pol.get("mcp", DEFAULT_MCP)
    tier, rids = sec["default_tier"], ["mcp-default"]
    for t in (3, 2, 1, 0):
        hit = next((rid for rid, p in sec["rules"][t] if p.search(tool)), None)
        if hit:
            tier, rids = t, [hit]
            break
    named, loose, complete = _input_strings(ti, sec["path_keys"])
    if not complete and tier < 2:  # too deep or too many values to judge: ask
        tier, rids = 2, ["mcp-input-too-large"]
    for value, is_named in [(v, True) for v in named] + [(v, False) for v in loose]:
        if tier == 0 or not is_named:  # read-only tool, or a value under an unknown key: secrets only
            t, rid = _read_tier(value, pol)
        else:
            t, rid = path_tier_detail(value, pol)
        if t > tier:
            tier, rids = t, [rid]
        elif t and t == tier and rid not in rids:
            rids.append(rid)
    return tier, rids


def _input_strings(obj, keys):
    """(strings under a path key at any depth, other path-like strings, complete). Path-like: one line,
    no spaces, under 1024 characters. complete is False when MCP_MAX_DEPTH or MCP_MAX_VALUES was reached."""
    named, loose, state = [], [], {"complete": True}

    def clean(s):
        return re.sub(r"^file://(localhost)?", "", s)

    def walk(o, depth, under_key):
        if depth > MCP_MAX_DEPTH or len(named) + len(loose) > MCP_MAX_VALUES:
            state["complete"] = False
            return
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, depth + 1, under_key or str(k).lower() in keys)
        elif isinstance(o, list):
            for v in o:
                walk(v, depth + 1, under_key)
        elif isinstance(o, str):
            if under_key:
                named.append(clean(o))
            elif o and len(o) < 1024 and not re.search(r"\s", o):
                loose.append(clean(o))

    walk(obj, 0, False)
    return named, loose, state["complete"]


def _read_tier(path, pol, base=None):
    """Tier for reading a path: only blocked rules marked "read" apply (secrets)."""
    for p in _word_paths(path, base):
        cands = [str(p).replace("\\", "/"), normalize_path(p)]
        target = _symlink_target(p, base)
        if target:
            cands.append(normalize_path(target))
        for rid, rx in pol.get("read_paths", []):
            if any(rx.search(c) for c in cands):
                return 3, rid
    return 0, None


def _glob_rx(glob):
    """A ripgrep (globset, gitignore-style) glob as a regex: "*" and "?" stay within one path component,
    "**" crosses them, "[^x]" and "[!x]" negate. Braces must already be expanded."""
    g, i, out = glob.lstrip("/"), 0, ""
    while i < len(g):
        c = g[i]
        if g.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif g.startswith("**", i):
            out, i = out + ".*", i + 2
        elif c == "*":
            out, i = out + "[^/]*", i + 1
        elif c == "?":
            out, i = out + "[^/]", i + 1
        elif c == "[" and "]" in g[i + 2:]:
            j = g.index("]", i + 2)
            body = g[i + 1:j]
            if body[:1] in ("!", "^"):
                body = "^" + body[1:].replace("\\", "\\\\")
            else:
                body = body.replace("\\", "\\\\").replace("^", "\\^")
            out, i = out + "[" + body + "]", j + 1
        else:
            out, i = out + re.escape(c), i + 1
    return re.compile(out + r"\Z")


def _grep_glob_parts(glob_arg):
    """Grep's glob argument as ripgrep receives it: Claude Code splits it on whitespace and commas unless it
    holds braces. Returns [(negated, regex, has_slash)] with braces expanded; a "!" counts only in front of
    the whole glob, never at the start of a brace alternative."""
    if not isinstance(glob_arg, str) or not glob_arg.strip():
        return []
    raw = [glob_arg.strip()] if "{" in glob_arg else [x for x in re.split(r"[\s,]+", glob_arg) if x]
    parts = []
    for part in raw:
        neg = part.startswith("!")
        body = part[1:] if neg else part
        for alt in _brace_expand(body):
            parts.append((neg, _glob_rx(alt), "/" in alt.strip("/") or alt.startswith("/")))
    return parts


def _grep_keeps(rel, parts):
    """Whether ripgrep's -g overrides keep a file: the last glob that matches decides; a file no glob
    matches is kept only when every glob is an exclusion."""
    if not parts:
        return True
    name = rel.rsplit("/", 1)[-1]
    decided = None
    for neg, rx, slash in parts:
        if rx.match(rel if slash else name):
            decided = not neg
    if decided is None:
        return all(neg for neg, _, _ in parts)
    return decided


def _glob_aimed_at_secret(glob_arg, pol):
    """(tier, rule) for a Grep glob aimed at secret files (".env", "[.]env", "*.pem", ".*"): a glob that also
    keeps ordinary files ("*", "src/**") or only excludes ("!*.pem") is left to the directory scan."""
    for neg, rx, _ in _grep_glob_parts(glob_arg):
        if neg or any(rx.match(n) for n in BENIGN_NAMES):
            continue
        for name in SECRET_NAMES:
            if rx.match(name):
                t, rid = _read_tier(name, pol)
                if t:
                    return t, rid
    return 0, None


def _grep_top(root, payload, base):
    """The directory Grep searches, as a file-system path: `~` expanded, relative paths taken from the
    payload's absolute cwd (the hook process may run elsewhere), else from the project-relative `base`."""
    root = os.path.expanduser(root)
    if _is_abs(root):
        return root
    cwd = payload.get("cwd") if isinstance(payload, dict) else None
    if isinstance(cwd, str) and cwd and os.path.isabs(cwd):
        return os.path.join(cwd, root)
    return _join(base, root)


def _grep_dir_tier(root, glob_arg, ftype, pol, base=None, payload=None):
    """Tier for Grep over a directory: 2 when a file it would search matches a secret-read rule (ripgrep
    prints matching lines of every file below the path), 2 when the directory is too large or too slow to
    walk, else 0. Returns (tier, rule_id, file)."""
    rules = pol.get("read_paths") or []
    if not rules:
        return 0, None, None
    if isinstance(ftype, str) and ftype in GREP_SAFE_TYPES:
        return 0, None, None  # the type filter cannot select a secret file
    top = _grep_top(root, payload or {}, base)
    if not os.path.isdir(top):
        return 0, None, None  # a file is judged by its path; a missing path is not read
    parts = _grep_glob_parts(glob_arg)
    deadline = time.monotonic() + GREP_SCAN_MAX_SECONDS
    seen = 0
    shown_root = str(root).replace("\\", "/").rstrip("/") or "/"
    try:
        for cur, dirs, files in os.walk(top):
            dirs[:] = [d for d in dirs if d not in GREP_SCAN_SKIP_DIRS and not os.path.islink(os.path.join(cur, d))]
            seen += len(dirs)
            rel_dir = os.path.relpath(cur, top).replace("\\", "/")
            for f in files:
                seen += 1
                if seen > GREP_SCAN_MAX_ENTRIES or time.monotonic() > deadline:
                    return 2, "grep-scope-too-large", shown_root
                rel = f if rel_dir == "." else f"{rel_dir}/{f}"
                if GREP_TEMPLATE_ENV.search(rel) or not _grep_keeps(rel, parts):
                    continue
                shown = f"{shown_root}/{rel}"
                cands = [shown, normalize_path(shown)]
                full = os.path.join(cur, f)
                if os.path.islink(full):
                    cands.append(normalize_path(os.path.realpath(full)))
                for rid, rx in rules:
                    if any(rx.search(c) for c in cands):
                        return 2, rid, shown
            if seen > GREP_SCAN_MAX_ENTRIES or time.monotonic() > deadline:
                return 2, "grep-scope-too-large", shown_root
    except OSError:
        return 2, "grep-scope-too-large", shown_root
    return 0, None, None


def classify_detail(command, pol, windows=False, cwd=None):
    """Return (tier, [(tier, rule_or_check_id), ...]) for a command line run in directory `cwd`
    (relative to the project root; None = the root)."""
    ctx = Ctx(pol, cwd)
    ctx.data_lines = _heredoc_data_lines(str(command))
    tier = classify_text(command, ctx, MAX_DEPTH, windows, {})
    hits = []
    for t, rid in ctx.hits:
        if (t, rid) not in hits:
            hits.append((t, rid))
    return tier, [h for h in hits if h[0] == tier] or hits


def classify(command, pol, depth=None, windows=False):
    """Tier of a command line: the highest tier of its parts. The `depth` argument is kept for
    compatibility; nesting depth is MAX_DEPTH."""
    return classify_detail(command, pol, windows)[0]


# ---------------------------------------------------------------- hook entry point

def session_dir(payload):
    """The call's working directory relative to the project root (CLAUDE_PROJECT_DIR, else the hook's own
    working directory), or the absolute path when it lies outside; None when it is the root or unknown."""
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        return None
    root = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    try:
        rel = os.path.relpath(cwd, root).replace("\\", "/")
    except ValueError:  # another drive on Windows
        return cwd
    if rel == ".":
        return None
    return cwd if rel == ".." or rel.startswith("../") else rel


def judge(payload, pol):
    """Return (tier, subject, display, rule_ids) for a payload, or None for a tool the hook does not judge."""
    if not isinstance(payload, dict):
        raise ValueError("hook input is not a JSON object")
    tool = payload.get("tool_name")
    ti = payload.get("tool_input") or {}
    if tool in WRITE_TOOLS + SHELL_TOOLS and not isinstance(ti, dict):
        raise ValueError("tool_input is not a JSON object")
    if tool in WRITE_TOOLS:
        subject = ti.get("file_path") or ti.get("notebook_path") or ""
        subject = subject if isinstance(subject, str) else ""
        if not subject:  # a write with no target cannot be judged: ask
            return pol["default_tier"], "", f"{tool} (no target path)", ["default-unknown"]
        tier, rid = path_tier_detail(subject, pol, session_dir(payload))
        return tier, subject, f"{tool} {subject}", [rid] if rid else []
    if tool in SHELL_TOOLS:
        subject = str(ti.get("command", ""))
        tier, hits = classify_detail(subject, pol, windows=(tool == "PowerShell"), cwd=session_dir(payload))
        return tier, subject, subject, [rid for _, rid in hits]
    if tool in READ_TOOLS:
        if not isinstance(ti, dict):
            raise ValueError("tool_input is not a JSON object")
        worst, rid_hit, shown = 0, None, ""
        for key in READ_TOOLS[tool]:
            v = ti.get(key)
            if isinstance(v, str) and v:
                if key == "glob":
                    # A glob aimed at secret files ([.]env, *.pem) is a secret read: block. A broad glob
                    # ("*", "src/**") also keeps ordinary files; the directory scan below judges it.
                    t, rid = _glob_aimed_at_secret(v, pol)
                else:
                    t, rid = _read_tier(os.path.expanduser(v), pol, session_dir(payload))
                shown = shown or v
                if t > worst:
                    worst, rid_hit, shown = t, rid, v
        if tool == "Grep" and worst < 2:
            root = ti.get("path")
            root = root if isinstance(root, str) and root else "."
            t, rid, secret = _grep_dir_tier(root, ti.get("glob"), ti.get("type"), pol, session_dir(payload), payload)
            if t > worst:
                note = f" (searches {secret})" if rid != "grep-scope-too-large" else " (directory too large to check for secret files)"
                return t, root, f"{tool} {root}{note}", [rid]
        return worst, shown, f"{tool} {shown}", [rid_hit] if rid_hit else []
    if isinstance(tool, str) and tool.startswith(MCP_PREFIX):
        if not isinstance(ti, dict):
            raise ValueError("tool_input is not a JSON object")
        tier, rids = judge_mcp(tool, ti, pol)
        try:
            shown = json.dumps(ti, sort_keys=True, ensure_ascii=False)[:160]
        except (TypeError, ValueError):
            shown = ""
        return tier, f"{tool} {shown}", f"{tool} {shown}", rids
    return judge_tool(tool, ti, pol) if isinstance(tool, str) else None


def judge_tool(tool, ti, pol):
    """A tool the policy's "tools" section names (scheduling, remote work, messages), or None. The text matched is the tool name, plus the input's
    `action` when it has one; an action that is not a plain word is written "?" so it cannot match a read-only action."""
    action = ti.get("action") if isinstance(ti, dict) else None
    text = tool
    if action is not None:
        text += " " + (action if isinstance(action, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", action) else "?")
    hits = [(tier, rid) for tier, rid, rx in pol.get("tools", ()) if rx.search(text)]
    if not hits:
        return None
    if not isinstance(ti, dict):
        raise ValueError("tool_input is not a JSON object")
    # Short values first: a long message must not push its recipient out of what the human is shown.
    shown = json.dumps(dict(sorted(ti.items(), key=lambda kv: (len(str(kv[1])), kv[0]))), ensure_ascii=False)
    worst = max(tier for tier, _ in hits)
    return worst, f"{tool} {shown}", f"{tool} {shown}", [rid for tier, rid in hits if tier == worst]


# Secrets must not reach block/ask messages or the audit chain: a hash chain makes a leaked value permanent.
def _keep_code(m, repl):
    """Mask a value, unless it contains command or process substitution: that is code a human must see."""
    whole = m.group(0)
    return whole if ("$(" in whole or "`" in whole) else m.expand(repl)


_VALUE_KEY = (r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth(?:orization)?|credential)")
_REDACT = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), "[REDACTED:private-key]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), "[REDACTED:github-token]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}"), "[REDACTED:anthropic-key]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "[REDACTED:api-key]"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), "[REDACTED:slack-token]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:aws-key-id]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), "[REDACTED:google-key]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED:jwt]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED:credential]"),
    (re.compile(r"(?<=://)([^/\s:@]+):[^/\s@]+(?=@)"), r"\1:[REDACTED:url-password]"),
    (re.compile(r"(?i)(\s(?:-u|--user)[=\s]+[^\s:]+:)\S+"), r"\1[REDACTED:value]"),
    (re.compile(r"(?i)(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n;&|]*?\s-p)\S+"), r"\1[REDACTED:value]"),
    (re.compile(r"(?i)(configure\s+set\s+\S*(?:secret|token|key)\S*\s+)\S+"), r"\1[REDACTED:value]"),
    (re.compile(r"(?i)(" + _VALUE_KEY + r"[\w-]{0,40}[\"']?\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s;&|,}]+)"), r"\1[REDACTED:value]"),
    (re.compile(r"(?i)(\s--?(?:pass(?:word)?|token|secret|api-?key|(?:access|secret|client|private|auth)[-_]?(?:key|secret|token))(?:=|\s+))(?!-)\S+"), r"\1[REDACTED:value]"),
)
_GUARDED = (_REDACT[13][0], _REDACT[14][0])  # patterns that must leave a value alone when it is code


def redact(text):
    """Replace secret-looking values with [REDACTED:kind]. Pattern-based, so it misses what it does not know;
    it keeps the command shape (names, flags, paths) for the human reading the log. Only the first 4000
    characters are looked at: the caller shows far less, and the cap keeps the work bounded."""
    text = str(text)[:4000]
    for rx, repl in _REDACT:
        if rx in _GUARDED:
            text = rx.sub(lambda m, r=repl: _keep_code(m, r), text)
        else:
            text = rx.sub(repl, text)
    return text


def _ids(rule_ids):
    return f" [{', '.join(rule_ids[:4])}]" if rule_ids else ""


def call_id(payload):
    """" id:<tool use id>" for a log entry, so a decision and its outcome can be joined; "" when the payload has none."""
    use = payload.get("tool_use_id") if isinstance(payload, dict) else None
    return " id:" + re.sub(r"[^A-Za-z0-9_-]", "_", use)[:80] if isinstance(use, str) and use else ""


def loop_brake(payload, judged, log):
    """(judged, note): the same call failed the same way three times in a row in this session, so ask. It can only raise tier 0 or 1 to 2 and add the
    reason; a block stays a block, and a missing module or an unreadable state file leaves the decision as it was."""
    if not log or judged is None or judged[0] >= 3:
        return judged, ""
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import outcome_log
        hit = outcome_log.streak(log, payload)
    except Exception:
        return judged, ""
    if hit is None:
        return judged, ""
    _, subject, display, rule_ids = judged
    note = f". Loop brake: this exact call has failed {hit[0]} times in a row in this session ({hit[1]}); change something before trying it again"
    return (2, subject, display, ["loop-brake"] + list(rule_ids or [])), note


def decide(payload, pol, judged=None, note=""):
    """Return (exit_code, stdout_json_or_None, stderr_text). The reason names the rule ids that decided it,
    so the human who is asked (or who reads a block) can look the rule up in the policy file."""
    j = judged if judged is not None else judge(payload, pol)
    if j is None:
        return 0, None, ""
    tier, _, command, rule_ids = j
    if tier == 3:
        return 2, None, f"Blocked (tier 3) by policy: {redact(command)[:120]}{_ids(rule_ids)}"
    if tier == 2:
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                      "permissionDecisionReason": f"Tier 2 (needs a human): {redact(command)[:120]}{_ids(rule_ids)}{note}"}}
        return 0, json.dumps(out), ""
    return 0, None, ""


def observe_enabled(environ=None):
    """True only for AOM_MODE=observe (any case, spaces ignored) together with a non-empty AUDIT_LOG. Observe mode only adds records: it never
    changes the decision, so a wrong value or a missing log simply means nothing extra is recorded."""
    env = os.environ if environ is None else environ
    mode = env.get("AOM_MODE")
    return isinstance(mode, str) and mode.strip().lower() == "observe" and bool(env.get("AUDIT_LOG"))


SHADOW_BUDGET_S = 3.0
RECORD_LOCK_S = 2.0  # observe-mode records wait this long for the log lock, so recording never delays a call by the 15 s of a real decision


def _shadow_child(path):
    """`pretooluse_tiers.py --shadow-judge FILE`: judge the payload on stdin with the candidate policy and print one JSON object. Run as a child of
    _shadow so a candidate that loops or backtracks can be killed; it never writes the log."""
    try:
        payload = json.load(sys.stdin)
        cand = load_policy(path)
        other = judge(payload, cand)
        out = {"tier": other[0] if other else 0, "ids": [str(r) for r in (other[3] if other else [])], "version": str(cand["version"]), "sha": cand["sha256"][:12]}
    except Exception as exc:
        out = {"error": type(exc).__name__}
    sys.stdout.write(json.dumps(out))


def _shadow(payload, judged, log):
    """Judge the call with the candidate policy in AOM_SHADOW_POLICY and record where its tier differs from the enforced one. It runs only after the
    real decision is final and recorded, in a child process that is killed after SHADOW_BUDGET_S, so nothing the candidate does (a bad file, an
    error, a pattern that backtracks) can change or delay the real decision beyond that budget."""
    path = os.environ.get("AOM_SHADOW_POLICY")
    if not path or judged is None:
        return
    action = None
    try:
        env = {k: v for k, v in os.environ.items() if k not in ("AUDIT_LOG", "AOM_MODE", "AOM_SHADOW_POLICY")}
        proc = subprocess.run([sys.executable, os.path.abspath(__file__), "--shadow-judge", path], input=json.dumps(payload), text=True, encoding="utf-8",
                              capture_output=True, timeout=SHADOW_BUDGET_S, env=env)
        res = json.loads(proc.stdout) if proc.returncode == 0 else {"error": "ChildFailed"}
        if "error" in res:
            action = f"shadow error ({re.sub(r'[^A-Za-z0-9_]', '', str(res['error']))[:40] or 'Error'})"
        elif int(res["tier"]) != judged[0]:
            action = f"shadow tier{judged[0]}->tier{int(res['tier'])} (policy {res['version']} sha256:{res['sha']}){_ids(res['ids'])}"
    except subprocess.TimeoutExpired:
        action = "shadow error (Timeout)"
    except Exception as exc:
        action = f"shadow error ({type(exc).__name__})"
    if action:
        try:
            sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
            import audit_chain
            audit_chain.append(log, "agent", action, redact(judged[1])[:200], timeout=RECORD_LOCK_S)
        except Exception:  # the record is lost, the call is not affected
            pass


def _budget_seconds(raw):
    """The hook's own time budget: default 10 s, clamped to 1-25 s (the host stops a hook at 30 s and then lets the
    call through); 0 or less turns the in-process watchdog off; anything unreadable, inf or nan means the default."""
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return 10.0
    if value != value or value in (float("inf"), float("-inf")):
        return 10.0
    if value <= 0:
        return 0.0
    return min(max(value, 1.0), 25.0)


_FIRED = threading.Event()


def _stop_watchdog(timer, seconds):
    """Cancel the budget timer. When it had already started to fire, the analysis ran out of time: block, and do not race its exit."""
    timer.cancel()
    if _FIRED.is_set():
        _emit(sys.stderr, f"Blocked: policy analysis exceeded {seconds:g}s (command too complex to judge); failing closed\n")
        os._exit(2)


def _watchdog(seconds):
    """Block (exit 2) when the analysis runs past its own budget. Claude Code stops a hook at its timeout and
    then lets the call through (unless the entry sets onFailure "block", 2.1.295 or later); ending first with exit code 2 keeps the call blocked. Works on Windows."""
    def fire():
        _FIRED.set()
        _emit(sys.stderr, f"Blocked: policy analysis exceeded {seconds:g}s (command too complex to judge); failing closed\n")
        os._exit(2)
    timer = threading.Timer(seconds, fire)
    timer.daemon = True
    timer.start()
    return timer


def _emit(stream, text):
    """Write a message; a closed or missing stream (stderr closed by the host) must never change the exit code."""
    try:
        stream.write(text)
        stream.flush()
    except (AttributeError, OSError, ValueError):
        if stream is sys.stderr:  # the failed text stays buffered and would fail again at shutdown (exit 120)
            try:
                sys.stderr = open(os.devnull, "w")
            except OSError:
                pass
            for old in {id(stream): stream, id(getattr(sys, "__stderr__", None)): getattr(sys, "__stderr__", None)}.values():
                try:  # closing marks it closed even when the flush fails, so shutdown does not try again
                    old.close()
                except Exception:
                    pass


def _judge_shell(shell, payload, pol):
    """Judge a payload from another agent shell: translate it (hooks/adapters.py), judge each translated call and keep the strictest.
    Returns (payload_used, judged); judged is None when none of the calls is one the hook judges."""
    sys.path.insert(0, HERE)
    import adapters
    best_payload, best = payload, None
    for p in adapters.to_claude(shell, payload):
        j = judge(p, pol)
        if j is not None and (best is None or j[0] > best[0]):
            best_payload, best = p, j
    return best_payload, best


def main():
    shell = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--shell" else None  # another agent shell (hooks/adapters.py)
    budget = _budget_seconds(os.environ.get("AOM_HOOK_BUDGET_S", "10"))
    watchdog = _watchdog(budget) if budget > 0 else None
    try:
        payload = json.load(sys.stdin)
        pol = load_policy()
        if shell is None:
            judged = judge(payload, pol)
        else:
            payload, judged = _judge_shell(shell, payload, pol)
        log = os.environ.get("AUDIT_LOG")
        base, note = judged, ""
        if shell is None:  # the outcome hook runs in Claude Code only
            judged, note = loop_brake(payload, judged, log)
        code, out, err = decide(payload, pol, judged, note)
        if shell is not None:
            sys.path.insert(0, HERE)
            import adapters
            code, out, err = adapters.render(shell, code, out, err)
        observe = observe_enabled()
        if watchdog:  # the analysis is done: the audit write has its own lock timeout and must not be cut in half
            _stop_watchdog(watchdog, budget)
        recorded = False
        if log and judged is not None and (judged[0] >= 1 or observe):  # tier 1 allowed, 2 asked, 3 blocked: all recorded; observe mode also records tier 0
            tier, subject, _, rule_ids = judged
            sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
            import audit_chain
            verb = "observed" if tier == 0 else "decision"
            action = f"tier{tier} {verb} (policy {pol['version']} sha256:{pol['sha256'][:12]}){_ids(rule_ids)}{call_id(payload)}"
            subject = redact(subject)[:200]  # redact first, then cut, so a secret cannot straddle the cut
            try:
                audit_chain.append(log, "agent", action, subject, timeout=RECORD_LOCK_S if tier == 0 else None)
                recorded = True
            except Exception as exc:
                if tier == 0:  # only observe mode records tier 0, and a record that fails must never change the answer: it is dropped
                    pass
                elif isinstance(exc, OSError) and tier == 1:  # lock timeout or I/O error; a damaged chain (ValueError) still fails closed
                    audit_chain.buffer_pending(log, "agent", action, subject)
                else:  # tier 2 and 3 stay fail-closed
                    raise
        if observe and recorded:
            _shadow(payload, base, log)  # the candidate is compared with the policy decision, without the brake
    except Exception as exc:  # fail closed
        if isinstance(exc, PolicyError):
            where = os.path.basename(exc.file or "")
            note = f" ({exc.hint})" if exc.hint else ""
            _emit(sys.stderr, f"Blocked: invalid policy {where}: {str(exc)[:200]}{note}; fix the file outside the agent and check it with "
                              f"tools/lint_policy.py; failing closed\n")
        else:
            _emit(sys.stderr, f"Blocked: policy hook error ({type(exc).__name__}: {str(exc)[:160]}); failing closed\n")
        sys.exit(2)
    if watchdog:
        _stop_watchdog(watchdog, budget)
    if out:
        sys.stdout.write(out)
    if err:
        _emit(sys.stderr, err + "\n")
    sys.exit(code)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--shadow-judge":
        _shadow_child(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "--shell":
        main()
    elif len(sys.argv) > 1:  # an option the hook does not know must not silently run as Claude Code
        _emit(sys.stderr, f"Blocked: unknown hook option {sys.argv[1][:40]!r}; failing closed\n")
        sys.exit(2)
    else:
        main()
