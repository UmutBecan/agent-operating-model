"""The strict policy loader: what it refuses, what it still accepts, and that it never changes what the shipped policy means."""
import copy
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import pretooluse_tiers as h  # noqa: E402
import lint_policy  # noqa: E402

POLICY = os.path.join(ROOT, "policy", "command-tiers.json")
LEGACY = os.path.join(ROOT, "hooks", "policy.json")
HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
with open(POLICY, encoding="utf-8") as _f:
    BASE = json.load(_f)
with open(LEGACY, encoding="utf-8") as _f:
    LEGACY_BASE = json.load(_f)


def write(d, obj, name="p.json"):
    path = os.path.join(d, name)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(obj if isinstance(obj, str) else json.dumps(obj))
    return path


class Tmp(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def load(self, obj, **kw):
        return h.load_policy(write(self.dir, obj), **kw)

    def refuse(self, obj, code=None, where=None):
        with self.assertRaises(h.PolicyError) as cm:
            self.load(obj)
        if code:
            self.assertEqual(cm.exception.code, code, str(cm.exception))
        if where:
            self.assertIn(where, str(cm.exception))
        return cm.exception

    def mutated(self, fn):
        d = copy.deepcopy(BASE)
        fn(d)
        return d


class ShippedFiles(unittest.TestCase):
    def test_both_shipped_files_load_strictly(self):
        self.assertEqual(h.load_policy(POLICY)["format"], "command-tiers/1")
        self.assertEqual(h.load_policy(LEGACY)["format"], "legacy")

    def test_the_two_patterns_a_naive_redos_check_would_reject_still_load(self):
        pats = {r["id"]: r["pattern"] for r in BASE["rules"] + BASE["mcp"]["rules"]}
        self.assertIn(r"(\S+\s+)*env:", pats["T2-env-secret-read"])
        self.assertIn(r"(?:[a-z0-9]+_)*", pats["M-write-verb"])

    def test_the_shipped_policy_has_every_kind_of_rule(self):
        tiers = {r["tier"] for r in BASE["rules"]}
        self.assertEqual(tiers, {0, 1, 2, 3})
        self.assertTrue(any(r["kind"] == "blocked" for r in BASE["path_rules"]))
        self.assertTrue(any(r["kind"] == "protected" for r in BASE["path_rules"]))

    def test_lint_finds_nothing_in_the_shipped_policy(self):
        hook = lint_policy.load_hook()
        self.assertEqual(lint_policy.lint(POLICY, hook), [])
        self.assertEqual([f["code"] for f in lint_policy.lint(LEGACY, hook)], ["legacy-format"])

    def test_extension_keys_are_accepted_and_never_reach_the_loaded_policy(self):
        d = copy.deepcopy(BASE)
        d["x-owner"] = "team"
        d["_note"] = "n"
        d["$comment"] = "c"
        d["rules"][0]["x-ticket"] = "ABC-1"
        d["path_rules"][0]["_why"] = "w"
        d["checks"][0]["x-n"] = 1
        d["mcp"]["x-m"] = 1
        d["structure"]["x-s"] = {"a": 1}
        d["structure"]["git"]["x-g"] = []
        d["structure"]["prefix_commands"]["sudo"]["x-p"] = 1
        with tempfile.TemporaryDirectory() as t:
            got = h.load_policy(write(t, d))
        want = h.load_policy(POLICY)
        self.assertEqual(got["structure"]["git"], want["structure"]["git"])
        self.assertNotIn("x-s", got["structure"])
        self.assertEqual([r for r in got["rules"]], [r for r in want["rules"]])

    def test_a_strict_load_equals_a_lenient_load_for_the_shipped_files(self):
        def norm(x):
            if isinstance(x, dict):
                return {k: norm(v) for k, v in x.items()}
            if isinstance(x, (list, tuple)):
                return [norm(v) for v in x]
            return (x.pattern, x.flags) if hasattr(x, "pattern") else x
        for p in (POLICY, LEGACY):
            self.assertEqual(norm(h.load_policy(p)), norm(h.load_policy(p, strict=False)))


class Parsing(Tmp):
    def test_a_duplicate_key_at_any_depth_is_refused(self):
        text = json.dumps(BASE)
        self.refuse(text.replace('"schema"', '"x-a": 1, "x-a"', 1).replace('"x-a": 1,', '"x-a": 1, "x-a": 2,', 1), "duplicate-key")
        deep = json.dumps(BASE).replace('"id": "T0-read-basic"', '"id": "T0-read-basic", "id": "T0-other"', 1)
        self.refuse(deep, "duplicate-key")

    def test_nan_and_infinity_are_refused(self):
        for const in ("NaN", "Infinity", "-Infinity"):
            self.refuse(json.dumps(BASE).replace('"default_tier": 2', f'"default_tier": {const}', 1), "non-finite")

    def test_a_huge_exponent_is_refused_not_turned_into_infinity(self):
        self.refuse(json.dumps(BASE).replace('"default_tier": 2', '"default_tier": 1e999', 1), "non-finite")

    def test_a_byte_order_mark_and_bad_utf8_are_refused(self):
        p = os.path.join(self.dir, "bom.json")
        with open(p, "wb") as f:
            f.write(b"\xef\xbb\xbf" + json.dumps(BASE).encode())
        with self.assertRaises(h.PolicyError) as cm:
            h.load_policy(p)
        self.assertEqual(cm.exception.code, "bom")
        with open(p, "wb") as f:
            f.write(b'{"schema": "\xff"}')
        with self.assertRaises(h.PolicyError) as cm:
            h.load_policy(p)
        self.assertEqual(cm.exception.code, "not-utf8")

    def test_a_file_over_the_limit_a_directory_and_malformed_json_are_refused(self):
        p = os.path.join(self.dir, "big.json")
        with open(p, "wb") as f:
            f.write(b" " * (h.MAX_POLICY_BYTES + 1))
        with self.assertRaises(h.PolicyError) as cm:
            h.load_policy(p)
        self.assertEqual(cm.exception.code, "too-large")
        with self.assertRaises((h.PolicyError, OSError)):
            h.load_policy(self.dir)
        self.refuse("{ broken", "bad-json")
        self.refuse("[1, 2]", "type")

    @unittest.skipIf(not hasattr(os, "mkfifo"), "no FIFOs on this platform")
    def test_a_fifo_is_refused_without_hanging(self):
        p = os.path.join(self.dir, "fifo")
        os.mkfifo(p)
        self.assertTrue(stat.S_ISFIFO(os.stat(p).st_mode))
        with self.assertRaises(h.PolicyError) as cm:
            h.load_policy(p)
        self.assertEqual(cm.exception.code, "not-a-file")

    def test_anything_that_is_not_a_regular_file_is_refused(self):
        from unittest import mock
        fake = os.stat_result((stat.S_IFCHR | 0o600,) + (0,) * 9)
        with mock.patch.object(h.os, "fstat", return_value=fake):
            with self.assertRaises(h.PolicyError) as cm:
                h.load_policy(POLICY)
        self.assertEqual(cm.exception.code, "not-a-file")

    def test_a_deeply_nested_document_is_refused_cleanly(self):
        self.refuse("[" * 100000 + "]" * 100000, None)


class Keys(Tmp):
    def test_every_schema_key_misspelled_is_refused_and_named(self):
        """Walks the shipped policy; renames each schema-fixed key at every object level. The names under
        structure.prefix_commands are data, not schema, and are skipped."""
        checked = 0

        def walk(node, path, in_names=False):
            nonlocal checked
            if isinstance(node, list):
                seen_shapes = set()
                for i, v in enumerate(node):
                    shape = tuple(sorted(v)) if isinstance(v, dict) else None
                    if shape in seen_shapes:
                        continue
                    seen_shapes.add(shape)
                    walk(v, f"{path}[{i}]")
                return
            if not isinstance(node, dict):
                return
            for k in list(node):
                if isinstance(k, str) and k.startswith(h.EXTENSION_PREFIXES):
                    continue
                if not in_names:
                    d = copy.deepcopy(BASE)
                    target = d
                    for step in re.findall(r"\[(\d+)\]|\.?([^.\[\]]+)", path):
                        target = target[int(step[0])] if step[0] else target[step[1]]
                    target[k + "x"] = target.pop(k)
                    err = self.refuse(d)
                    self.assertIn(k + "x", str(err), (path, k))
                    checked += 1
                walk(node[k], f"{path}.{k}" if path else k, in_names=(k == "prefix_commands" and not in_names) or (in_names and False))

        walk(BASE, "")
        self.assertGreater(checked, 50)
        self.refuse(self.mutated(lambda d: next(r for r in d["path_rules"] if "read" in r).update(reed=True)))

    def test_a_close_key_gets_a_did_you_mean_hint(self):
        err = self.refuse(self.mutated(lambda d: d["rules"][3].update(pattren=d["rules"][3].pop("pattern"))), "unknown-key")
        self.assertIn("pattern", err.hint)
        self.assertIn("rules[3]", str(err))

    def test_a_note_of_your_own_gets_the_rename_hint(self):
        err = self.refuse(self.mutated(lambda d: d.update(owner="me")), "unknown-key")
        self.assertIn("x-owner", err.hint)

    def test_every_required_key_missing_is_refused(self):
        required = {"": ("schema", "version", "rules", "path_rules", "checks", "structure"),
                    "rules[0]": ("id", "tier", "pattern", "rationale"),
                    "path_rules[0]": ("id", "kind", "pattern", "rationale"),
                    "checks[0]": ("id", "tier", "rationale"),
                    "structure": ("shells", "prefix_commands", "eval_commands", "source_commands", "recursive_delete_commands", "git", "xargs_value_opts"),
                    "structure.git": ("value_global_opts", "protected_branches"),
                    "structure.shells": ("posix", "powershell", "cmd")}
        for where, keys in required.items():
            for k in keys:
                d = copy.deepcopy(BASE)
                node = d
                for part in filter(None, re.split(r"[.]", where)):
                    m = re.match(r"(\w+)\[(\d+)\]", part)
                    node = node[m.group(1)][int(m.group(2))] if m else node[part]
                node.pop(k)
                self.refuse(d)

    def test_every_optional_key_missing_still_loads(self):
        optional = {"": ("description", "default_tier", "mcp"), "mcp": ("default_tier", "rules", "path_keys"),
                    "structure": ("env_assignments", "credential_dirs"), "path_rules[0]": ("read",)}
        for where, keys in optional.items():
            for k in keys:
                d = copy.deepcopy(BASE)
                node = d
                for part in filter(None, re.split(r"[.]", where)):
                    m = re.match(r"(\w+)\[(\d+)\]", part)
                    node = node[m.group(1)][int(m.group(2))] if m else node[part]
                node.pop(k, None)
                if where == "structure" and k == "env_assignments":  # the optional checks go with it, as an older policy had
                    d["checks"] = [c for c in d["checks"] if c["id"] not in h.OPTIONAL_CHECK_IDS]
                self.load(d)


class Values(Tmp):
    def test_types_and_ranges(self):
        cases = {
            "tier as a string": lambda d: d["rules"][0].update(tier="3"),
            "tier as a bool": lambda d: d["rules"][0].update(tier=True),
            "tier as a float": lambda d: d["rules"][0].update(tier=3.0),
            "tier 4": lambda d: d["rules"][0].update(tier=4),
            "pattern a list": lambda d: d["rules"][0].update(pattern=["x"]),
            "pattern empty": lambda d: d["rules"][5].update(pattern=""),
            "pattern blank": lambda d: d["rules"][5].update(pattern="   "),
            "rationale blank": lambda d: d["rules"][0].update(rationale=" "),
            "id with a newline": lambda d: d["rules"][0].update(id="T0-x\nforged"),
            "id duplicated": lambda d: d["rules"][1].update(id=d["rules"][0]["id"]),
            "id shared with a path rule": lambda d: d["path_rules"][0].update(id=d["rules"][0]["id"]),
            "rules a dict": lambda d: d.update(rules={}),
            "rules missing entirely": lambda d: d.pop("rules"),
            "pattern too long": lambda d: d["rules"][5].update(pattern="a" * 2001),
            "invalid regex": lambda d: d["rules"][5].update(pattern="(unclosed"),
            "path kind unknown": lambda d: d["path_rules"][0].update(kind="mostly"),
            "read on a protected rule": lambda d: next(r for r in d["path_rules"] if r["kind"] == "protected").update(read=True),
            "read false": lambda d: next(r for r in d["path_rules"] if r["kind"] == "blocked").update(read=False),
            "check unknown id": lambda d: d["checks"][0].update(id="C-nope"),
            "check duplicated": lambda d: d["checks"].append(copy.deepcopy(d["checks"][0])),
            "required check removed": lambda d: d.update(checks=[c for c in d["checks"] if c["id"] != h.CHECK_IDS[0]]),
            "mcp path_keys a string": lambda d: d["mcp"].update(path_keys="path"),
            "schema wrong": lambda d: d.update(schema="command-tiers/2"),
            "version malformed": lambda d: d.update(version="1.4"),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    self.load(self.mutated(fn))

    def test_a_json_escape_typo_that_became_a_control_character_is_refused(self):
        text = json.dumps(BASE)
        self.assertIn(r"\\b", text)
        fixed = text.replace(r"\\b", r"\b", 1)  # "\b" in JSON is a backspace character
        err = self.refuse(fixed, "control-char")
        self.assertIn("U+0008", str(err))

    def test_a_policy_with_no_tier_3_rule_or_no_blocked_path_rule_is_refused(self):
        self.refuse(self.mutated(lambda d: d.update(rules=[r for r in d["rules"] if r["tier"] != 3])), "min-content")
        self.refuse(self.mutated(lambda d: d.update(path_rules=[r for r in d["path_rules"] if r["kind"] != "blocked"])), "min-content")

    def test_default_tier_below_ask_is_refused_for_the_policy_and_for_mcp(self):
        for v in (0, 1):
            self.refuse(self.mutated(lambda d, v=v: d.update(default_tier=v)), "tier-floor")
            self.refuse(self.mutated(lambda d, v=v: d["mcp"].update(default_tier=v)), "tier-floor")
        self.load(self.mutated(lambda d: d.update(default_tier=3)))

    def test_a_check_cannot_be_set_below_its_floor(self):
        for c in BASE["checks"]:
            floor = h.CHECK_FLOOR.get(c["id"], 2)
            for v in range(floor):
                d = copy.deepcopy(BASE)
                next(x for x in d["checks"] if x["id"] == c["id"])["tier"] = v
                err = self.refuse(d, "tier-floor")
                self.assertIn("checks[", str(err))
        for cid in ("C-recursive-delete", "C-force-push-protected", "C-env-assignment"):
            d = copy.deepcopy(BASE)
            next(x for x in d["checks"] if x["id"] == cid)["tier"] = 2
            self.refuse(d, "tier-floor")


class CatchAll(Tmp):
    def rule(self, pattern, tier=0, mcp=False):
        def fn(d):
            target = d["mcp"]["rules"] if mcp else d["rules"]
            target.append({"id": "T-new", "tier": tier, "pattern": pattern, "rationale": "a new rule for the test"})
        return self.mutated(fn)

    def test_allow_rules_that_match_everything_are_refused(self):
        for pat in ("x", ".*", "", "^", "^.*", "(?:)", "^(?!rm)", "git", "(ls|pwd)", "\\w*"):
            with self.subTest(pat):
                with self.assertRaises(ValueError):
                    self.load(self.rule(pat))
                with self.assertRaises(ValueError):
                    self.load(self.rule(pat, tier=1))

    def test_a_normal_anchored_allow_rule_loads(self):
        self.load(self.rule(r"^(ls|pwd)(\s|$)"))
        self.load(self.rule(r"^mcp__github__(get|list)_", mcp=True))

    def test_allow_rules_that_match_a_dangerous_command_are_refused(self):
        for pat in (r"^(git|rm)\b", r"^sudo", r"^curl\b"):
            with self.assertRaises(ValueError):
                self.load(self.rule(pat))

    def test_mcp_catch_all_allow_is_refused(self):
        for pat in ("^mcp__", "^mcp__.+", "^mcp__.+__.+"):
            with self.assertRaises(ValueError):
                self.load(self.rule(pat, mcp=True))

    def test_blocking_and_asking_rules_are_not_probed(self):
        self.load(self.rule("x", tier=3))
        self.load(self.rule(".*", tier=2))


class Structure(Tmp):
    def test_bad_shapes_in_structure_are_refused(self):
        cases = {
            "git a list": lambda d: d["structure"].update(git=[]),
            "protected_branches a string": lambda d: d["structure"]["git"].update(protected_branches="main"),
            "eval_commands a string": lambda d: d["structure"].update(eval_commands="eval"),
            "an empty list entry": lambda d: d["structure"]["eval_commands"].append(""),
            "a number in a list": lambda d: d["structure"]["source_commands"].append(7),
            "positional negative": lambda d: d["structure"]["prefix_commands"]["sudo"].update(positional=-1),
            "positional a bool": lambda d: d["structure"]["prefix_commands"]["sudo"].update(positional=True),
            "value_opts a string": lambda d: d["structure"]["prefix_commands"]["sudo"].update(value_opts="-u"),
            "prefix spec unknown key": lambda d: d["structure"]["prefix_commands"]["sudo"].update(positonal=1),
            "prefix_commands a list": lambda d: d["structure"].update(prefix_commands=[]),
            "env block a string": lambda d: d["structure"]["env_assignments"].update(block="LD_PRELOAD"),
            "shells missing a member": lambda d: d["structure"]["shells"].pop("cmd"),
            "unknown structure key": lambda d: d["structure"].update(eval_command=["eval"]),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    self.load(self.mutated(fn))

    def test_empty_lists_are_allowed_as_the_built_in_defaults_have_them(self):
        d = copy.deepcopy(BASE)
        d["structure"]["xargs_value_opts"] = []
        self.load(d)


class Legacy(Tmp):
    def test_the_legacy_form_is_checked_as_strictly(self):
        cases = {
            "unknown key": lambda d: d.update(tier_3=[]),
            "a pattern that does not compile": lambda d: d["tier3"].append("(oops"),
            "an empty pattern": lambda d: d["tier3"].append(""),
            "a non-string pattern": lambda d: d["tier2"].append(5),
            "a list given as a string": lambda d: d.update(blocked_paths="\\.env"),
            "no tier 3 pattern": lambda d: d.update(tier3=[]),
            "a catch-all allow": lambda d: d["tier0"].append(".*"),
            "control character": lambda d: d["tier3"].append("a\u0008b"),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                d = copy.deepcopy(LEGACY_BASE)
                fn(d)
                with self.assertRaises(ValueError):
                    self.load(d)

    def test_the_oldest_form_without_path_lists_still_loads(self):
        d = {"_comment": "0.1.0", "tier0": ["^ls\\b"], "tier1": [], "tier2": [], "tier3": ["rm\\s+-rf\\s+/"]}
        self.assertEqual(self.load(d)["format"], "legacy")
        d["x-note"] = "ok"
        self.load(d)


class Lenient(Tmp):
    def test_lenient_mode_reads_an_old_file_that_strict_mode_refuses(self):
        d = self.mutated(lambda d: d.update(**{"old_note": "from 1.3"}))
        with self.assertRaises(h.PolicyError):
            self.load(d)
        self.assertEqual(self.load(d, strict=False)["format"], "command-tiers/1")

    def test_policy_diff_reads_the_base_leniently_and_the_head_strictly(self):
        import policy_diff
        old = json.dumps(self.mutated(lambda d: d.update(old_note="x")))
        cases = [{"id": "c1", "command": "git status", "tool": "Bash"}]
        self.assertEqual(len(policy_diff.tiers_under(old, cases, strict=False)), 1)
        with self.assertRaises(h.PolicyError):
            policy_diff.tiers_under(old, cases)

    def test_no_environment_switch_makes_the_hook_lenient(self):
        bad = write(self.dir, self.mutated(lambda d: d.update(owner="x")), "typo.json")
        env = dict(os.environ, POLICY_FILE=bad, AOM_LENIENT="1", AOM_STRICT="0", STRICT="0", LENIENT="1", AOM_POLICY_STRICT="0")
        p = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
                           capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(p.returncode, 2)

    def test_nothing_in_the_hook_selects_lenient_mode(self):
        with open(HOOK, encoding="utf-8") as f:
            src = f.read()
        main_src = src[src.index("def main()"):]
        self.assertNotIn("strict=False", main_src)
        self.assertNotIn("environ.get(\"AOM_LENIENT", src)


class HookBehaviour(Tmp):
    def test_a_broken_policy_exits_2_and_the_message_names_the_file_the_path_and_the_fix(self):
        path = write(self.dir, self.mutated(lambda d: d["rules"][3].update(pattren=d["rules"][3].pop("pattern"))), "mine.json")
        p = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
                           capture_output=True, text=True, env=dict(os.environ, POLICY_FILE=path), timeout=30)
        self.assertEqual(p.returncode, 2)
        for needle in ("mine.json", "rules[3]", "pattren", "pattern", "lint_policy.py", "failing closed"):
            self.assertIn(needle, p.stderr)

    def hook_with_closed_stderr(self, policy_path, payload):
        """Runs the hook with the READ end of its stderr pipe closed, so its write fails (a host that stopped listening)."""
        env = dict(os.environ, POLICY_FILE=policy_path)
        env.pop("AUDIT_LOG", None)
        proc = subprocess.Popen([sys.executable, HOOK], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        proc.stderr.close()
        try:
            proc.stdin.write(json.dumps(payload).encode())
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=30)
        finally:
            proc.stdout.close()
        return proc.returncode

    def test_a_closed_stderr_still_exits_2_for_a_broken_policy_and_for_a_block(self):
        bad = write(self.dir, "{ broken", "x.json")
        self.assertEqual(self.hook_with_closed_stderr(bad, {"tool_name": "Bash", "tool_input": {"command": "ls"}}), 2)
        self.assertEqual(self.hook_with_closed_stderr(POLICY, {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}), 2)

    def test_the_time_budget_still_blocks_with_a_closed_stderr(self):
        slow = write(self.dir, self.mutated(lambda d: d["rules"].append({"id": "X-slow", "tier": 2, "pattern": "^(a+)+$", "rationale": "slow on purpose"})), "slow.json")
        env = dict(os.environ, POLICY_FILE=slow, AOM_HOOK_BUDGET_S="1")
        env.pop("AUDIT_LOG", None)
        proc = subprocess.Popen([sys.executable, HOOK], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        proc.stderr.close()
        try:
            proc.stdin.write(json.dumps({"tool_name": "Bash", "tool_input": {"command": "a" * 25 + "!"}}).encode())
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=60)
        finally:
            proc.stdout.close()
        # Whether the budget (1 s) or the regex finishes first is a race; either way the exit code must be 2 (blocked) or 0 (an ask on stdout), never 120.
        self.assertIn(proc.returncode, (0, 2), proc.returncode)

    def test_a_finished_analysis_after_the_budget_fired_is_blocked_not_raced(self):
        code = ("import sys, threading; sys.path.insert(0, %r); import pretooluse_tiers as h; "
                "t = threading.Timer(60, lambda: None); t.start(); h._FIRED.set(); h._stop_watchdog(t, 1); sys.exit(0)") % os.path.join(ROOT, "hooks")
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 2)
        self.assertIn("exceeded", p.stderr)

    def test_emit_survives_a_stream_that_fails_or_is_missing(self):
        class Broken:
            def write(self, _):
                raise OSError("closed")
            flush = write
        h._emit(Broken(), "x")
        h._emit(None, "x")

    def test_the_hook_runs_with_only_its_own_file_and_the_policy_next_to_it(self):
        import shutil
        d = os.path.join(self.dir, "copy")
        os.makedirs(d)
        shutil.copy(HOOK, d)
        shutil.copy(POLICY, os.path.join(d, "command-tiers.json"))
        p = subprocess.run([sys.executable, os.path.join(d, "pretooluse_tiers.py")],
                           input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}}),
                           capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "POLICY_FILE"}, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_a_good_policy_still_judges_the_same_way(self):
        env = dict(os.environ, POLICY_FILE=POLICY)
        env.pop("AUDIT_LOG", None)
        p = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}}),
                           capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("invalid policy", p.stderr)
        self.assertNotIn("policy hook error", p.stderr)
        self.assertIn("C-force-push-protected", p.stderr)


class Lint(Tmp):
    def codes(self, obj, name="p.json"):
        return [f["code"] for f in lint_policy.lint(write(self.dir, obj, name), lint_policy.load_hook())]

    def test_every_error_is_reported_at_once(self):
        d = self.mutated(lambda d: (d["rules"][0].update(tier=9), d.update(owner=1), d["rules"][5].update(pattern="(x")))
        found = [f for f in lint_policy.lint(write(self.dir, d), lint_policy.load_hook()) if f["severity"] == "error"]
        self.assertGreaterEqual(len(found), 3)

    def test_warnings(self):
        d = self.mutated(lambda d: (d["rules"].append({"id": "T3-dup", "tier": 3, "pattern": d["rules"][-1]["pattern"], "rationale": "same text"}),
                                    d["rules"].append({"id": "T0-wrong", "tier": 2, "pattern": r"(a+)+$", "rationale": "nested repeat"}),
                                    d["path_rules"].append({"id": "B-loose", "kind": "blocked", "pattern": "secret", "rationale": "unanchored"})))
        got = self.codes(d)
        for code in ("duplicate-pattern", "nested-repeat", "id-tier-prefix", "unbounded"):
            self.assertIn(code, got)

    def test_main_exit_codes(self):
        good = write(self.dir, BASE, "good.json")
        warn = write(self.dir, self.mutated(lambda d: d["path_rules"].append({"id": "B-loose", "kind": "blocked", "pattern": "secret", "rationale": "unanchored"})), "warn.json")
        bad = write(self.dir, "{ broken", "bad.json")
        self.assertEqual(lint_policy.main([good, "--strict"]), 0)
        self.assertEqual(lint_policy.main([warn]), 0)
        self.assertEqual(lint_policy.main([warn, "--strict"]), 1)
        self.assertEqual(lint_policy.main([bad]), 2)

    def test_the_narrow_nested_repeat_check_flags_real_cases_and_not_the_shipped_ones(self):
        for pat in (r"(a+)+$", r"(a*)*", r"(\w+)*x", r"(?:a+)+", r"([a-z]+)+$", r"(x+){2,}"):
            self.assertTrue(lint_policy.NESTED_REPEAT.search(pat), pat)
        for pat in (r"(\S+\s+)*env:", r"(?:[a-z0-9]+_)*", r"(\*)+", r"([*])+"):
            self.assertFalse(lint_policy.NESTED_REPEAT.search(pat), pat)


class ReviewFindings(Tmp):
    """Cases found by the independent review of the first implementation."""

    def test_an_allow_pattern_with_an_unanchored_alternative_is_refused(self):
        for pat in ("^ls$|echo", "(^ls$|echo)", r"^ls\b|foo", r"(^|;)\s*echo", "(?:^)?destroy", "^ls|destroy"):
            with self.subTest(pat):
                for tier in (0, 1):
                    d = self.mutated(lambda d, pat=pat, tier=tier: d["rules"].append({"id": "T-x", "tier": tier, "pattern": pat, "rationale": "a rule for the test"}))
                    with self.assertRaises(ValueError):
                        self.load(d)
        self.load(self.mutated(lambda d: d["rules"].append({"id": "T-x", "tier": 0, "pattern": r"^(ls|echo)(\s|$)", "rationale": "ok rule"})))
        self.load(self.mutated(lambda d: d["rules"].append({"id": "T-x", "tier": 0, "pattern": r"^ls$|^echo$", "rationale": "ok rule"})))

    def test_the_env_section_is_required_while_its_check_is_present(self):
        for fn in (lambda d: d["structure"].pop("env_assignments"), lambda d: d["structure"].update(env_assignments={}),
                   lambda d: d["structure"]["env_assignments"].update(block=[])):
            self.refuse(self.mutated(fn), "min-content")

    def test_structure_lists_cannot_be_emptied_or_mis_cased(self):
        cases = {"protected branches empty": lambda d: d["structure"]["git"].update(protected_branches=[]),
                 "recursive delete empty": lambda d: d["structure"].update(recursive_delete_commands=[]),
                 "recursive delete upper case": lambda d: d["structure"]["recursive_delete_commands"].append("RM"),
                 "shell list empty": lambda d: d["structure"]["shells"].update(posix=[]),
                 "eval empty": lambda d: d["structure"].update(eval_commands=[]),
                 "git as a prefix command": lambda d: d["structure"]["prefix_commands"].update(git={}),
                 "a shell as a prefix command": lambda d: d["structure"]["prefix_commands"].update(bash={}),
                 "upper-case prefix command": lambda d: d["structure"]["prefix_commands"].update(Sudo={})}
        for name, fn in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    self.load(self.mutated(fn))

    def test_replacing_blocking_rules_with_ones_that_never_match_is_refused(self):
        def never(d):
            for r in d["rules"]:
                if r["tier"] == 3:
                    r["pattern"] = "(?!)"
        err = self.refuse(self.mutated(lambda d: (never(d), d["structure"].update(recursive_delete_commands=["zz"]), d["structure"]["git"].update(protected_branches=["zz"]))), "floor-probe")
        self.assertIn("tier 3", str(err))
        self.refuse(self.mutated(lambda d: [r.update(pattern="(?!)") for r in d["path_rules"] if r["kind"] == "blocked"]), "floor-probe")

    def test_a_tab_or_newline_in_a_pattern_is_still_allowed(self):
        d = self.mutated(lambda d: d["rules"].append({"id": "T3-tab", "tier": 3, "pattern": "zzq\tbar", "rationale": "a literal tab is fine"}))
        self.load(d)

    def test_an_unhashable_check_id_is_a_policy_error_with_a_path(self):
        err = self.refuse(self.mutated(lambda d: d["checks"][0].update(id=["x"])), "unknown-check")
        self.assertIn("checks[0]", str(err))

    def test_a_number_of_thousands_of_digits_is_a_clean_refusal(self):
        text = json.dumps(BASE)[:-1] + ', "x-big": ' + "9" * 5000 + "}"
        self.refuse(text)
        self.assertEqual(lint_policy.main([write(self.dir, text, "big.json")]), 2)

    def test_lint_never_crashes_on_wrong_types(self):
        for obj in ({"schema": "command-tiers/1", "version": "1.0.0", "rules": ["x"], "path_rules": {"a": 1}, "checks": 5, "structure": []},
                    {"schema": "command-tiers/1", "rules": [{"id": 1, "tier": [], "pattern": 5, "rationale": None}]},
                    {"tier3": 5}, {"tier3": ["a"], "tier0": [None]}, [], "text", 5, None):
            with self.subTest(str(obj)[:40]):
                self.assertEqual(lint_policy.main([write(self.dir, obj, "w.json")]), 2)


class History(unittest.TestCase):
    """Policy revisions that shipped before this change still load under the strict loader."""

    def test_every_committed_historical_revision_loads_strictly(self):
        base = os.path.join(ROOT, "tests", "fixtures", "policies")
        names = sorted(os.listdir(base))
        self.assertGreaterEqual(len(names), 5)
        for name in names:
            with self.subTest(name):
                self.assertIn(h.load_policy(os.path.join(base, name))["format"], ("command-tiers/1", "legacy"))


class Unchanged(unittest.TestCase):
    def test_the_shipped_policy_still_classifies_the_corpus_the_same(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import replay_corpus
        cases = replay_corpus.load_corpus(replay_corpus.DEFAULT_CORPUS)
        strict, lenient = h.load_policy(POLICY), h.load_policy(POLICY, strict=False)
        for c in cases:
            win = c.get("tool") == "PowerShell"
            self.assertEqual(replay_corpus.classify(c["command"], strict, windows=win),
                             replay_corpus.classify(c["command"], lenient, windows=win), c["command"])


if __name__ == "__main__":
    unittest.main()
