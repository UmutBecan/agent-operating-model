#!/usr/bin/env python3
"""Check policy files: every load error at once, plus style warnings the hook itself never enforces.

    python tools/lint_policy.py                      # the shipped policy/command-tiers.json and hooks/policy.json
    python tools/lint_policy.py my-policy.json       # one or more files
    python tools/lint_policy.py --strict FILE        # warnings fail too (CI uses this on the shipped files)
    python tools/lint_policy.py --json FILE          # machine-readable findings

Errors are what the hook's strict loader would refuse (the hook then blocks every judged call). Warnings are
heuristics: a pattern shaped like catastrophic backtracking, a path pattern with no anchor, two rules with the same
pattern text, a tier without any rule, a rule id whose T<n>- prefix disagrees with its tier, the legacy format.

Exit code: 0 clean, 1 warnings under --strict, 2 errors (or a file that cannot be read).
Nothing is run and nothing is written. Python standard library only.
"""
import argparse
import importlib.util
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
DEFAULT_FILES = (os.path.join(ROOT, "policy", "command-tiers.json"), os.path.join(ROOT, "hooks", "policy.json"))

# A group whose whole body is ONE quantified atom and which is itself quantified: (a+)+  (\w*)*  ([a-z]+){2,}.
# A heuristic with a narrow target (it must stay silent on the shipped (\S+\s+)*env: and (?:[a-z0-9]+_)*): it does not see
# (a|aa)+, (\w+\s?)+ or ((a+))+. The hook's own time budget is what bounds a slow pattern at run time.
NESTED_REPEAT = re.compile(r"\((?:\?:)?(?:\\.|\[(?:\\.|[^\]\\])*\]|[^()\\|\[])[*+]\)(?:[*+]|\{)")
ANCHOR_START = re.compile(r"^\(?(?:\?:)?(?:\^|\(\^\|)")


def load_hook():
    spec = importlib.util.spec_from_file_location("aom_lint_hook", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def finding(file, path, severity, code, message):
    return {"file": file, "path": path, "severity": severity, "code": code, "message": message}


def warnings_for(raw, file):
    out = []

    def warn(path, code, message):
        out.append(finding(file, path, "warning", code, message))

    if "schema" not in raw and "tier3" in raw:
        warn("", "legacy-format", "the legacy 0.1.0 format has no MCP rules and fewer checks; it is frozen (use policy/command-tiers.json)")
        for key in ("protected_paths", "blocked_paths"):
            if key not in raw:
                warn(key, "legacy-no-paths", f"{key} is absent, so no file is protected by this policy")
        groups = [(f"{k}[{i}]", p) for k in ("tier0", "tier1", "tier2", "tier3", "protected_paths", "blocked_paths")
                  for i, p in enumerate(raw.get(k, []))]
        for path, pat in groups:
            if NESTED_REPEAT.search(pat):
                warn(path, "nested-repeat", "a quantified group inside a quantified group can backtrack catastrophically")
        return out

    seen_text, tiers = {}, set()
    for where, rules in (("rules", raw.get("rules", [])), ("mcp.rules", (raw.get("mcp") or {}).get("rules", [])),
                         ("tools.rules", (raw.get("tools") or {}).get("rules", []))):
        for i, r in enumerate(rules):
            path, pat = f"{where}[{i}]", r.get("pattern", "")
            if where == "rules":
                tiers.add(r.get("tier"))
            if NESTED_REPEAT.search(pat):
                warn(path, "nested-repeat", "a quantified group inside a quantified group can backtrack catastrophically")
            if pat in seen_text:
                warn(path, "duplicate-pattern", f"same pattern text as {seen_text[pat]}")
            seen_text.setdefault(pat, path)
            m = re.match(r"T(\d)-", str(r.get("id", "")))
            if m and where == "rules" and int(m.group(1)) != r.get("tier"):
                warn(path, "id-tier-prefix", f"id {r['id']!r} says tier {m.group(1)} but the rule is tier {r.get('tier')}")
    for t in (0, 1, 2, 3):
        if t not in tiers:
            warn("rules", "empty-tier", f"no command rule at tier {t}")
    for i, r in enumerate(raw.get("path_rules", [])):
        path, pat = f"path_rules[{i}]", r.get("pattern", "")
        if NESTED_REPEAT.search(pat):
            warn(path, "nested-repeat", "a quantified group inside a quantified group can backtrack catastrophically")
        if not ANCHOR_START.match(pat) and not pat.endswith("$"):
            warn(path, "unbounded", "the path pattern has no leading ^ or (^|/) boundary and no trailing $, so it matches inside longer names")
    return out


def lint(file, hook):
    """All findings for one file."""
    try:
        with open(file, "rb") as f:
            data = f.read(hook.MAX_POLICY_BYTES + 1)
        if len(data) > hook.MAX_POLICY_BYTES:
            return [finding(file, "", "error", "too-large", "the policy file is larger than the loader accepts")]
        raw = hook._parse_strict(data)
    except hook.PolicyError as exc:
        return [finding(file, exc.path, "error", exc.code, str(exc))]
    except (OSError, ValueError, RecursionError) as exc:
        return [finding(file, "", "error", "unreadable", f"{type(exc).__name__}: {exc}")]
    if not isinstance(raw, dict):
        return [finding(file, "", "error", "type", "the policy must be a JSON object")]
    legacy = "tier3" in raw and "schema" not in raw
    try:
        errors = hook._check_legacy(raw) if legacy else hook._check_strict(raw)
    except Exception as exc:  # the checks themselves must not crash the report
        return [finding(file, "", "error", "invalid", f"{type(exc).__name__}: {exc}")]
    out = [finding(file, e.path, "error", e.code, str(e) + (f" ({e.hint})" if e.hint else "")) for e in errors]
    if not errors:
        try:  # what the schema check does not cover (version format, schema id, floor probes) is caught by the real load
            hook.load_policy(file)
        except Exception as exc:
            out.append(finding(file, getattr(exc, "path", ""), "error", getattr(exc, "code", "invalid"), f"{type(exc).__name__}: {exc}"))
    if out:  # warnings assume a well-formed file; report the errors only
        return out
    try:
        return warnings_for(raw, file)
    except Exception as exc:
        return [finding(file, "", "error", "lint-crash", f"{type(exc).__name__}: {exc}")]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("files", nargs="*", help="policy files (default: the two shipped files)")
    ap.add_argument("--strict", action="store_true", help="warnings make the exit code 1")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    args = ap.parse_args(argv)
    try:
        hook = load_hook()
    except Exception as exc:  # cannot even load the hook module
        print(f"error: cannot load the hook ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 2
    files = args.files or [f for f in DEFAULT_FILES if os.path.exists(f)]
    env = os.environ.get("POLICY_FILE")
    if not args.files and env:
        files.append(env)
    findings = [f for file in files for f in lint(file, hook)]
    errors = [f for f in findings if f["severity"] == "error"]
    warns = [f for f in findings if f["severity"] == "warning"]
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings[:200]:
            where = f" {f['path']}:" if f["path"] else ""
            print(f"{f['severity'].upper():7} {os.path.basename(f['file'])}{where} [{f['code']}] {f['message']}")
        print(f"{len(files)} file(s): {len(errors)} error(s), {len(warns)} warning(s)")
    return 2 if errors else (1 if warns and args.strict else 0)


if __name__ == "__main__":
    sys.exit(main())
