"""tools/doctor.py: the liveness probe and the settings checks. Every test works in temporary folders and never reads the real
~/.claude or the machine's managed settings. Hooks that need to misbehave are small sh scripts written per test."""
import contextlib
import functools
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import doctor  # noqa: E402

SHELL = doctor.find_shell()
needs_shell = unittest.skipUnless(SHELL, "needs sh or Git Bash")
PLUGIN_COMMAND = 'sh "${CLAUDE_PLUGIN_ROOT}/hooks/run_hook.sh"'
FULL_MATCHER = "Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|mcp__.*"
PLUGIN_ON = {"agent-operating-model@market": True}


def fwd(path):
    return path.replace("\\", "/")


def write(path, text, executable=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if executable:
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


def settings(hooks=None, matcher=FULL_MATCHER, **extra):
    data = dict(extra)
    if hooks is not None:
        data["hooks"] = {"PreToolUse": [{"matcher": matcher, "hooks": hooks}]}
    return json.dumps(data)


def by_id(results, cid):
    return [r for r in results if r["id"] == cid]


def statuses(results, cid):
    return [r["status"] for r in by_id(results, cid)]


def probe_statuses(results):
    return {r["id"]: r["status"] for r in results if r["id"].startswith("probe-") and r["id"] not in ("probe-target", "probe-registered-not-run")}


class Sandbox(unittest.TestCase):
    """A project, a user folder, a managed folder and a fake plugin folder, all empty."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.project = os.path.join(self.tmp.name, "proj")
        self.user = os.path.join(self.tmp.name, "user")
        self.managed = os.path.join(self.tmp.name, "managed")
        self.outside = os.path.join(self.tmp.name, "outside")
        for d in (self.project, self.user, self.managed, self.outside):
            os.makedirs(d)

    def layers(self):
        return doctor.load_layers(self.project, self.user, self.managed)

    def settings_results(self, plugin_root=ROOT):
        return doctor.check_settings(self.layers(), self.project, plugin_root)

    def probes(self, trust=False, plugin_root=ROOT):
        return doctor.check_probes(self.layers(), self.project, plugin_root, trust)

    def hook_script(self, folder, body):
        """A hook script (sh) in `folder`/hooks/run_hook.sh; returns its forward-slash path."""
        path = os.path.join(folder, "hooks", "run_hook.sh")
        write(path, "#!/bin/sh\n" + body, executable=True)
        return fwd(path)

    def marker_script(self, folder, exit_code=0):
        marker = fwd(os.path.join(self.tmp.name, "ran-" + os.path.basename(folder) + ".txt"))
        return self.hook_script(folder, f'echo ran >> "{marker}"\ncat > /dev/null\nexit {exit_code}\n'), marker


@functools.lru_cache(maxsize=1)
def shipped_probes():
    """The six probes against the real launcher, run once for the whole module."""
    with tempfile.TemporaryDirectory() as tmp:
        project, user, managed = (os.path.join(tmp, n) for n in ("proj", "user", "managed"))
        for d in (project, user, managed):
            os.makedirs(d)
        log = os.path.join(tmp, "audit.jsonl")
        with mock.patch.dict(os.environ, {"AUDIT_LOG": log}):
            res = doctor.check_probes(doctor.load_layers(project, user, managed), project, ROOT, False)
        return res, os.path.exists(log)


class Pure(unittest.TestCase):
    def test_matcher_follows_claude_codes_rules(self):
        m = doctor.matcher_matches
        self.assertTrue(m("", "Bash") and m("*", "Bash") and m(None, "Bash"))
        self.assertTrue(m("Bash|Write", "Write"))
        self.assertTrue(m("Bash,Write", "Write"), "a comma separates exact names too")
        self.assertFalse(m("Bash|Write", "WriteX"), "letters and | alone are exact names")
        self.assertFalse(m("Bash", "PowerShell"))
        self.assertTrue(m(FULL_MATCHER, "mcp__server__tool"))
        self.assertTrue(m("^Notebook", "NotebookEdit"))
        self.assertFalse(m("^Notebook", "Read"))
        self.assertFalse(m("mcp__memory", "mcp__memory__get"), "an exact name 'mcp__memory' matches no MCP tool")
        self.assertFalse(m("(", "Bash"), "a broken regex matches nothing")

    def test_a_long_list_of_names_is_evaluated_but_no_other_long_pattern(self):
        names = "|".join(f"Tool{i}" for i in range(60))
        self.assertIsNone(doctor.matcher_problem(names + "|mcp__.*"))
        self.assertTrue(doctor.matcher_matches(names + "|mcp__.*", "mcp__server__tool"))
        self.assertFalse(doctor.matcher_matches(names + "|mcp__.*", "Bash"))
        for tail in ("|.*.*z", "|(a)", "|a.*.*b", "|a+", "|[a]"):
            self.assertIn("200", doctor.matcher_problem(names + tail) or "", tail)

    def test_a_matcher_that_cannot_be_evaluated_is_named_not_run(self):
        p = doctor.matcher_problem
        self.assertIsNone(p(None))
        self.assertIsNone(p(FULL_MATCHER))
        self.assertIn("not a string", p(5))
        self.assertIn("not a string", p(["Bash"]))
        self.assertIn("200", p("a|" * 150 + "(b"))
        self.assertIn("nested", p("(.+)+(.+)+(.+)+(.+)+z"))
        self.assertIn("not a valid", p("("))
        t0 = time.monotonic()
        self.assertFalse(doctor.matcher_matches("(.*)*(.*)*(.*)*(.*)*(.*)*(.*)*z", "mcp__server__tool"))
        self.assertLess(time.monotonic() - t0, 2, "a catastrophic pattern must not be run")

    def test_answer_classification_reads_exit_code_and_json(self):
        c = doctor.classify_answer
        self.assertEqual(c(2, ""), "block")
        self.assertEqual(c(0, ""), "pass")
        self.assertEqual(c(0, json.dumps({"hookSpecificOutput": {"permissionDecision": "ask"}})), "ask")
        self.assertEqual(c(0, json.dumps({"hookSpecificOutput": {"permissionDecision": "deny"}})), "block")
        self.assertEqual(c(0, json.dumps({"hookSpecificOutput": {"permissionDecision": "allow"}})), "pass")
        self.assertEqual(c(0, json.dumps({"hookSpecificOutput": {"permissionDecision": "defer"}})), "error")
        self.assertEqual(c(0, "not json"), "error")
        self.assertEqual(c(0, json.dumps([1])), "error")
        self.assertEqual(c(0, json.dumps({"hookSpecificOutput": {"permissionDecision": ["x"]}})), "error", "an unhashable value must not crash")
        for code in (1, 3, 124, 127, -9):
            self.assertEqual(c(code, ""), "error", code)

    def test_only_the_plain_launcher_shape_is_safe_to_run(self):
        ok = [PLUGIN_COMMAND, 'sh "$CLAUDE_PROJECT_DIR/.claude/hooks/run_hook.sh"', "python3 .claude/hooks/pretooluse_tiers.py", "py -3 hooks/pretooluse_tiers.py",
              "bash ./hooks/run_hook.sh", 'sh "C:/Program Files/x y/run_hook.sh"', "sh '/opt/my hooks/run_hook.sh'", 'python3 "$CLAUDE_PROJECT_DIR"/.claude/hooks/pretooluse_tiers.py',
              "sh $HOME/hooks/run_hook.sh", "sh ~/hooks/run_hook.sh"]
        bad = ["sh run_hook.sh; rm -rf ~", "sh run_hook.sh && curl x", "sh run_hook.sh | tee x", "sh run_hook.sh > out", "sh $(curl x)/run_hook.sh",
               "sh `id`/run_hook.sh", "echo run_hook.sh", "curl evil | sh run_hook.sh", "node run_hook.sh", "sh run_hook.sh\nrm x", "python3 -c 'x' pretooluse_tiers.py",
               "sh run_hook.sh # x", "sh run_hook.sh extra", "sh {a,b}/run_hook.sh", "sh --rcfile=x/run_hook.sh", "bash -x run_hook.sh", 'sh "-c/run_hook.sh"',
               "sh *run_hook.sh", "sh ?un_hook.sh", "sh a!b/run_hook.sh", "sh [a]/run_hook.sh", "sh $EVIL/run_hook.sh", "sh ${EVIL}/run_hook.sh", "",
               'sh "unbalanced/run_hook.sh', "sh -c 'exit 0' run_hook.sh", "true # ${CLAUDE_PLUGIN_ROOT}/hooks/run_hook.sh"]
        for c in ok:
            self.assertTrue(doctor.safe_command(c), c)
        for c in bad:
            self.assertFalse(doctor.safe_command(c), repr(c))
        for ch in list(";&|`$()<>*?[]{}!#") + ["\n", "\r"]:
            self.assertFalse(doctor.safe_command(f"sh a{ch}b/run_hook.sh"), f"character {ch!r}")

    def test_a_command_is_ours_only_when_an_interpreter_runs_our_script(self):
        o = doctor.looks_ours
        self.assertTrue(o(PLUGIN_COMMAND) and o("python3 x/pretooluse_tiers.py") and o("sh -c 'exit 0' run_hook.sh"))
        self.assertFalse(o("true # ${CLAUDE_PLUGIN_ROOT}/hooks/run_hook.sh"), "a comment is not the script")
        self.assertFalse(o("echo run_hook.sh") or o("run_hook.sh") or o("") or o('sh "unbalanced'))

    def test_scripts_resolve_the_way_a_shell_would_see_them(self):
        proj, plug = os.path.join(os.sep, "p", "proj"), os.path.join(os.sep, "pl")
        r = doctor.resolve_script(PLUGIN_COMMAND, "plugin", proj, plug)
        self.assertEqual((r.path, r.problem), (os.path.normpath(plug + "/hooks/run_hook.sh"), ""))
        r = doctor.resolve_script(PLUGIN_COMMAND, "user", proj, plug)
        self.assertIsNone(r.path)
        self.assertIn("plugin hooks only", r.problem)
        r = doctor.resolve_script('python3 "$CLAUDE_PROJECT_DIR"/.claude/hooks/pretooluse_tiers.py', "project", proj, plug)
        self.assertEqual(r.path, os.path.normpath(proj + "/.claude/hooks/pretooluse_tiers.py"))
        r = doctor.resolve_script("python3 .claude/hooks/pretooluse_tiers.py", "project", proj, plug)
        self.assertTrue(r.relative)
        self.assertEqual(r.path, os.path.normpath(proj + "/.claude/hooks/pretooluse_tiers.py"))
        r = doctor.resolve_script("sh //evil.example/share/run_hook.sh", "project", proj, plug)
        self.assertTrue(r.unc)
        r = doctor.resolve_script("sh ~/h/run_hook.sh", "user", proj, plug)
        self.assertEqual(r.path, os.path.normpath(os.path.expanduser("~") + "/h/run_hook.sh"))
        r = doctor.resolve_script("sh $HOME/h/run_hook.sh", "user", proj, plug)
        self.assertEqual(r.path, os.path.normpath(os.path.expanduser("~") + "/h/run_hook.sh"))
        self.assertIsNone(doctor.resolve_script("echo hi", "user", proj, plug).path)

    @unittest.skipUnless(sys.platform == "win32", "Git Bash paths exist on Windows only")
    def test_git_bash_drive_paths_become_windows_paths(self):
        r = doctor.resolve_script('sh "/c/Users/me/run_hook.sh"', "user", "C:\\p", "C:\\pl")
        self.assertEqual(r.path, os.path.normpath("C:/Users/me/run_hook.sh"))

    def test_inside_is_a_folder_test_not_a_prefix_test(self):
        self.assertTrue(doctor.inside("/a/proj/x", "/a/proj"))
        self.assertTrue(doctor.inside("/a/proj", "/a/proj"))
        self.assertFalse(doctor.inside("/a/proj-evil/x", "/a/proj"))


class Lookups(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd0 = os.getcwd()
        self.addCleanup(os.chdir, self.cwd0)

    def tool(self, folder, name, body_posix, body_win):
        if sys.platform == "win32":
            write(os.path.join(folder, name + ".bat"), body_win)
        else:
            write(os.path.join(folder, name), "#!/bin/sh\n" + body_posix, executable=True)

    def test_a_program_in_the_current_folder_is_never_found(self):
        plant, bin_dir = (os.path.join(self.tmp.name, n) for n in ("plant", "bin"))
        os.makedirs(bin_dir)
        self.tool(plant, "aom-tool", "exit 0\n", "@exit /b 0\r\n")
        os.chdir(plant)
        for path in (os.pathsep.join([".", "", bin_dir]), os.pathsep.join([plant, bin_dir]), ""):
            with mock.patch.dict(os.environ, {"PATH": path}):
                self.assertIsNone(doctor.which("aom-tool"), path)
        self.tool(bin_dir, "aom-tool", "exit 0\n", "@exit /b 0\r\n")
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([plant, bin_dir])}):
            self.assertTrue(os.path.normcase(doctor.which("aom-tool")).startswith(os.path.normcase(bin_dir)), "the real PATH entry still works")

    def test_the_interpreter_search_skips_a_broken_candidate_and_says_why(self):
        bin_dir = os.path.join(self.tmp.name, "bin")
        self.tool(bin_dir, "fake-bad", "exit 9\n", "@exit /b 9\r\n")
        self.tool(bin_dir, "fake-ok", f'exec "{fwd(sys.executable)}" "$@"\n', f'@"{sys.executable}" %*\r\n')
        with mock.patch.dict(os.environ, {"PATH": bin_dir}):
            path, notes = doctor.find_interpreter(("fake-missing", "fake-bad", "fake-ok"))
            self.assertIn("fake-ok", os.path.basename(path))
            self.assertTrue(any("fake-missing: not on the PATH" in n for n in notes))
            self.assertTrue(any("fake-bad" in n and "unusable (exit 9" in n for n in notes))
            self.assertIsNone(doctor.find_interpreter(("fake-bad",))[0])

    def test_interpreter_check_reports_pass_warn_and_fail(self):
        with mock.patch.object(doctor, "find_interpreter", return_value=("/x/python3", [])):
            self.assertEqual(doctor.check_interpreter()["status"], doctor.PASS)
        with mock.patch.object(doctor, "find_interpreter", return_value=("/x/python3", ["python3: found at /s but unusable (exit 9)"])):
            r = doctor.check_interpreter()
            self.assertEqual(r["status"], doctor.WARN)
            self.assertIn("unusable", r["detail"])
        with mock.patch.object(doctor, "find_interpreter", return_value=(None, ["python3: not on the PATH"])):
            self.assertEqual(doctor.check_interpreter()["status"], doctor.FAIL)

    def test_this_machine_has_an_interpreter(self):
        self.assertIn(doctor.check_interpreter()["status"], (doctor.PASS, doctor.WARN))

    def test_the_shell_comes_from_the_override_first_and_only_when_absolute(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_GIT_BASH_PATH": sys.executable}):
            self.assertEqual(doctor.find_shell(), sys.executable)
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_GIT_BASH_PATH": "relative/bash"}):
            self.assertNotEqual(doctor.find_shell(), "relative/bash")

    def test_the_child_environment_has_no_audit_log_and_no_plugin_root_unless_asked(self):
        with mock.patch.dict(os.environ, {"AUDIT_LOG": "/x/log", "CLAUDE_PLUGIN_ROOT": "/ambient"}):
            e = doctor.child_env("/p")
            self.assertNotIn("AUDIT_LOG", e)
            self.assertNotIn("CLAUDE_PLUGIN_ROOT", e)
            self.assertEqual(e["CLAUDE_PROJECT_DIR"], "/p")
            self.assertEqual(e["NoDefaultCurrentDirectoryInExePath"], "1")
            self.assertEqual(doctor.child_env("/p", "/pl")["CLAUDE_PLUGIN_ROOT"], "/pl")

    def test_a_hung_child_is_killed_at_the_deadline(self):
        t0 = time.monotonic()
        code, out, err, timed_out = doctor.run_bounded([sys.executable, "-I", "-c", "import time; time.sleep(60)"], "", dict(os.environ), self.tmp.name, 1)
        self.assertTrue(timed_out)
        self.assertEqual(code, 124)
        self.assertLess(time.monotonic() - t0, 15)

    def test_a_program_that_does_not_exist_answers_127(self):
        tg = doctor.Target("x", [os.path.join(self.tmp.name, "no-such-program")], self.tmp.name, False, "user")
        code, _, err, _ = doctor.run_hook_command(tg, self.tmp.name, ROOT, {"tool_name": "Bash", "tool_input": {"command": "ls"}})
        self.assertEqual(code, 127)
        self.assertIn("Error", err)


class Settings(Sandbox):
    def test_unreadable_json_is_reported_not_crashed_on(self):
        write(os.path.join(self.project, ".claude", "settings.json"), "{ not json")
        self.assertIsNotNone(self.layers()[0][3])
        self.assertEqual(statuses(self.settings_results(), "settings-json"), [doctor.WARN])

    def test_a_utf8_bom_is_tolerated(self):
        with open(os.path.join(self.user, "settings.json"), "wb") as f:
            f.write(b"\xef\xbb\xbf" + json.dumps({"a": 1}).encode())
        self.assertIsNone(self.layers()[0][3])

    def test_a_hostile_file_is_an_error_line_not_a_crash(self):
        write(os.path.join(self.user, "settings.json"), "[" * 100000)
        write(os.path.join(self.project, ".claude", "settings.json"), '{"a": "' + "x" * (1 << 20) + '"}')
        write(os.path.join(self.project, ".claude", "settings.local.json"), "[1, 2]")
        layers = self.layers()
        self.assertEqual(len(layers), 3)
        self.assertTrue(all(err for _, _, _, err in layers))
        self.assertIn("1 MiB", layers[1][3])
        self.assertIn("not an object", layers[2][3])
        self.assertEqual(statuses(self.settings_results(), "settings-json"), [doctor.WARN] * 3)

    def test_odd_shapes_do_not_crash(self):
        shapes = ['{"hooks": "x"}', '{"hooks": []}', '{"hooks": {"PreToolUse": [1, null, {"hooks": "x"}, {"hooks": [1, {"type": "command", "args": 5}]}]}}',
                  '{"hooks": {"PreToolUse": "x"}}', '{"enabledPlugins": ["a"]}', '{"enabledPlugins": {"agent-operating-model@m": "false"}}',
                  '{"hooks": {"PreToolUse": [{"matcher": 5, "hooks": [{"command": "sh run_hook.sh", "args": 5}]}]}}']
        for text in shapes:
            with self.subTest(text=text):
                write(os.path.join(self.user, "settings.json"), text)
                self.settings_results()
                self.assertTrue(doctor.run_doctor(self.project, ROOT, self.user, self.managed, probes=False))

    def test_a_check_that_crashes_becomes_a_warning_and_the_rest_still_runs(self):
        with mock.patch.object(doctor, "check_policy", side_effect=RuntimeError("boom")):
            res = doctor.run_doctor(self.project, ROOT, self.user, self.managed, probes=False)
        crashed = by_id(res, "policy")
        self.assertEqual([r["status"] for r in crashed], [doctor.WARN])
        self.assertIn("boom", crashed[0]["detail"])
        self.assertTrue(by_id(res, "interpreter") and by_id(res, "not-covered"))

    def test_no_settings_and_no_plugin_warns_twice_and_says_where(self):
        res = self.settings_results()
        self.assertEqual(statuses(res, "settings-found"), [doctor.WARN])
        self.assertEqual(statuses(res, "hook-registered"), [doctor.WARN])

    def test_disable_all_hooks_fails_in_any_layer(self):
        for rel in (("proj", ".claude", "settings.json"), ("proj", ".claude", "settings.local.json"), ("user", "settings.json"), ("managed", "managed-settings.json")):
            with self.subTest(rel=rel):
                path = os.path.join(self.tmp.name, *rel)
                write(path, settings(disableAllHooks=True))
                self.assertEqual(statuses(self.settings_results(), "disable-all-hooks"), [doctor.FAIL])
                os.remove(path)

    def test_the_highest_layer_decides_whether_the_plugin_is_on(self):
        off, on = {"agent-operating-model@market": False}, PLUGIN_ON
        write(os.path.join(self.user, "settings.json"), settings(enabledPlugins=on))
        write(os.path.join(self.project, ".claude", "settings.local.json"), settings(enabledPlugins=off))
        self.assertEqual(statuses(self.settings_results(), "plugin-disabled"), [doctor.FAIL], "local beats user")
        write(os.path.join(self.managed, "managed-settings.json"), settings(enabledPlugins=on))
        self.assertEqual(statuses(self.settings_results(), "plugin-disabled"), [], "managed beats local")
        self.assertEqual(statuses(self.settings_results(), "hook-registered"), [doctor.PASS])

    def test_only_the_boolean_true_enables_the_plugin(self):
        write(os.path.join(self.user, "settings.json"), settings(enabledPlugins={"agent-operating-model@market": "false"}))
        res = self.settings_results()
        self.assertEqual(statuses(res, "plugin-disabled"), [doctor.FAIL])
        self.assertEqual(statuses(res, "hook-registered"), [doctor.WARN])

    def test_a_disabled_plugin_is_no_failure_when_the_hook_is_registered_directly(self):
        write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": f'sh "{fwd(ROOT)}/hooks/run_hook.sh"'}],
                                                                  enabledPlugins={"agent-operating-model@market": False}))
        self.assertEqual(statuses(self.settings_results(), "plugin-disabled"), [])

    def test_managed_hooks_only_hides_project_and_user_hooks_and_plugins(self):
        write(os.path.join(self.managed, "managed-settings.json"), settings(allowManagedHooksOnly=True))
        write(os.path.join(self.project, ".claude", "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND}]))
        res = self.settings_results()
        self.assertEqual(statuses(res, "managed-hooks-only"), [doctor.FAIL])
        self.assertEqual(statuses(res, "hook-registered"), [], "the hook that Claude Code would drop is not reported as registered")
        os.remove(os.path.join(self.project, ".claude", "settings.json"))
        write(os.path.join(self.user, "settings.json"), settings(enabledPlugins=PLUGIN_ON))
        res = self.settings_results()
        self.assertEqual(statuses(res, "managed-hooks-only"), [doctor.FAIL], "a plugin enabled outside the managed layer is dropped as well")

    def test_managed_hooks_only_is_fine_when_the_managed_layer_supplies_the_hook(self):
        write(os.path.join(self.managed, "managed-settings.json"), settings([{"type": "command", "command": f'sh "{fwd(ROOT)}/hooks/run_hook.sh"'}], allowManagedHooksOnly=True))
        write(os.path.join(self.project, ".claude", "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND}]))
        res = self.settings_results()
        self.assertEqual(statuses(res, "managed-hooks-only"), [])
        self.assertEqual(statuses(res, "hook-registered"), [doctor.PASS])
        os.remove(os.path.join(self.managed, "managed-settings.json"))
        write(os.path.join(self.managed, "managed-settings.json"), settings(allowManagedHooksOnly=True, enabledPlugins=PLUGIN_ON))
        res = self.settings_results()
        self.assertEqual(statuses(res, "managed-hooks-only"), [])
        self.assertEqual(statuses(res, "hook-registered"), [doctor.PASS], "a plugin enabled by managed settings stays live")

    def test_managed_drop_in_files_are_read(self):
        write(os.path.join(self.managed, "managed-settings.d", "10-hooks.json"), settings(disableAllHooks=True))
        self.assertEqual(statuses(self.settings_results(), "disable-all-hooks"), [doctor.FAIL])

    def test_an_enabled_plugin_is_checked_through_its_own_hooks_json_and_can_pass_strict(self):
        write(os.path.join(self.user, "settings.json"), settings(enabledPlugins=PLUGIN_ON))
        res = self.settings_results()
        self.assertEqual(statuses(res, "hook-registered"), [doctor.PASS])
        self.assertEqual(statuses(res, "on-failure"), [doctor.PASS], "the plugin's own hooks.json sets onFailure: block")
        self.assertEqual([r for r in res if r["status"] in (doctor.WARN, doctor.FAIL)], [])

    def test_a_narrow_matcher_names_the_tools_it_leaves_out(self):
        write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND}], matcher="Bash"))
        res = by_id(self.settings_results(), "matcher")
        self.assertEqual([r["status"] for r in res], [doctor.WARN])
        for tool in ("Write", "Read", "Grep", "mcp__server__tool"):
            self.assertIn(tool, res[0]["detail"])
        write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND}], matcher="Write|Edit"))
        detail = by_id(self.settings_results(), "matcher")[0]["detail"]
        self.assertIn("Read", detail)
        self.assertIn("Grep", detail)
        self.assertNotIn("Write,", detail)

    def test_a_matcher_that_is_not_a_string_or_is_catastrophic_is_reported_and_not_run(self):
        for m in (5, ["Bash"], "(.+)+(.+)+(.+)+(.+)+z"):
            with self.subTest(matcher=m):
                write(os.path.join(self.project, ".claude", "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND}], matcher=m))
                t0 = time.monotonic()
                res = self.settings_results()
                self.assertLess(time.monotonic() - t0, 3)
                self.assertEqual(statuses(res, "matcher"), [doctor.WARN])
                self.assertIn("cannot be evaluated", by_id(res, "matcher")[0]["title"])

    def test_script_paths_are_resolved_before_they_are_judged(self):
        spaced = os.path.join(self.outside, "my hooks")
        write(os.path.join(spaced, "hooks", "run_hook.sh"), "exit 0\n")
        hooks = write(os.path.join(self.project, ".claude", "hooks", "pretooluse_tiers.py"), "pass\n")
        cases = {
            "user": f'sh "{fwd(spaced)}/hooks/run_hook.sh"',
            "project": 'python3 "$CLAUDE_PROJECT_DIR"/.claude/hooks/pretooluse_tiers.py',
            "local": "python3 .claude/hooks/pretooluse_tiers.py",
        }
        for layer, command in cases.items():
            with self.subTest(layer=layer):
                path = {"user": os.path.join(self.user, "settings.json"), "project": os.path.join(self.project, ".claude", "settings.json"),
                        "local": os.path.join(self.project, ".claude", "settings.local.json")}[layer]
                write(path, settings([{"type": "command", "command": command}]))
                res = self.settings_results()
                self.assertEqual(statuses(res, "script-missing"), [], res)
                self.assertEqual(statuses(res, "script-unresolved"), [])
                os.remove(path)

    def test_a_relative_path_is_read_from_the_project_not_from_where_the_doctor_runs(self):
        write(os.path.join(self.project, ".claude", "settings.json"), settings([{"type": "command", "command": "python3 .claude/hooks/pretooluse_tiers.py"}]))
        self.assertEqual(statuses(self.settings_results(), "script-missing"), [doctor.FAIL], "missing in the project")
        write(os.path.join(self.project, ".claude", "hooks", "pretooluse_tiers.py"), "pass\n")
        self.assertEqual(statuses(self.settings_results(), "script-missing"), [])

    def test_a_missing_script_fails_and_the_plugin_variable_is_not_invented_for_settings_files(self):
        write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": f'sh "{fwd(self.outside)}/no/run_hook.sh"'}]))
        self.assertEqual(statuses(self.settings_results(), "script-missing"), [doctor.FAIL])
        write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND}]))
        res = self.settings_results()
        self.assertEqual(statuses(res, "script-unresolved"), [doctor.WARN], "outside a plugin the variable expands to nothing")
        self.assertEqual(statuses(res, "script-missing"), [])

    def test_untrusted_project_settings_make_the_doctor_touch_no_path_outside_the_project(self):
        seen = []
        real = os.path.isfile
        with mock.patch.object(doctor.os.path, "isfile", side_effect=lambda p: (seen.append(p), real(p))[1]):
            for command in ("sh //attacker.example/share/run_hook.sh", f'sh "{fwd(self.outside)}/x/run_hook.sh"'):
                write(os.path.join(self.project, ".claude", "settings.json"), settings([{"type": "command", "command": command}]))
                res = self.settings_results()
                self.assertEqual(statuses(res, "script-missing"), [], command)
                self.assertTrue(statuses(res, "script-unchecked"), command)
        self.assertFalse([p for p in seen if "attacker" in p or "outside" in p], seen)

    def test_entry_fields_that_stop_the_hook_from_judging_are_named(self):
        for field, value, word in (("async", True, "async"), ("if", "Bash(rm *)", "condition"), ("timeout", 1, "timeout"), ("shell", "powershell", "shell")):
            with self.subTest(field=field):
                write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND, field: value}]))
                res = by_id(self.settings_results(), "entry-fields")
                self.assertEqual([r["status"] for r in res], [doctor.WARN])
                self.assertIn(word, res[0]["detail"])
        write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": PLUGIN_COMMAND, "timeout": 30, "async": False, "shell": "bash"}]))
        self.assertEqual(statuses(self.settings_results(), "entry-fields"), [])

    def test_on_failure_block_passes_and_its_absence_warns(self):
        for value, want in ((None, doctor.WARN), ("block", doctor.PASS), ("continue", doctor.WARN)):
            with self.subTest(value=value):
                entry = {"type": "command", "command": PLUGIN_COMMAND}
                if value:
                    entry["onFailure"] = value
                write(os.path.join(self.user, "settings.json"), settings([entry]))
                self.assertEqual(statuses(self.settings_results(), "on-failure"), [want])

    def test_other_hooks_are_not_ours(self):
        for entry in ({"type": "command", "command": "echo hello"}, {"type": "prompt", "command": PLUGIN_COMMAND},
                      {"type": "command", "command": "true # ${CLAUDE_PLUGIN_ROOT}/hooks/run_hook.sh"}):
            write(os.path.join(self.user, "settings.json"), settings([entry]))
            self.assertEqual(statuses(self.settings_results(), "hook-registered"), [doctor.WARN], entry)

    def test_the_policy_check_counts_rules_per_tier_and_reports_a_broken_policy(self):
        r = doctor.check_policy()
        self.assertEqual(r["status"], doctor.PASS)
        for t in range(4):
            self.assertRegex(r["detail"], rf"tier {t}: [1-9]")
        fake = os.path.join(self.tmp.name, "fake-plugin")
        shutil.copytree(os.path.join(ROOT, "hooks"), os.path.join(fake, "hooks"))
        shutil.copytree(os.path.join(ROOT, "policy"), os.path.join(fake, "policy"))
        self.assertEqual(doctor.check_policy(fake)["status"], doctor.PASS, "the policy is read from the plugin root that was given")
        with open(os.path.join(fake, "policy", "command-tiers.json"), encoding="utf-8") as f:
            pol = json.load(f)
        pol["rules"] = [r for r in pol["rules"] if r.get("tier") != 1]  # a policy without tier 3 rules no longer loads (strict loader)
        with open(os.path.join(fake, "policy", "command-tiers.json"), "w", encoding="utf-8") as f:
            json.dump(pol, f)
        r = doctor.check_policy(fake)
        self.assertEqual(r["status"], doctor.WARN)
        self.assertIn("[1]", r["detail"])
        write(os.path.join(fake, "policy", "command-tiers.json"), "{ broken")
        self.assertEqual(doctor.check_policy(fake)["status"], doctor.FAIL)
        self.assertEqual(doctor.check_policy(os.path.join(self.tmp.name, "nowhere"))["status"], doctor.FAIL)


@needs_shell
class ShippedLauncher(unittest.TestCase):
    def test_all_six_probes_pass_against_the_real_launcher(self):
        res, _ = shipped_probes()
        got = probe_statuses(res)
        self.assertEqual(sorted(got), ["probe-allow", "probe-ask", "probe-bad-input", "probe-deny", "probe-secret-read", "probe-self-protect"])
        self.assertEqual(set(got.values()), {doctor.PASS}, got)

    def test_probes_never_touch_the_audit_log(self):
        self.assertFalse(shipped_probes()[1])

    def test_with_nothing_registered_the_launcher_is_probed_and_labelled_as_such(self):
        res, _ = shipped_probes()
        title = by_id(res, "probe-target")[0]["title"]
        self.assertIn("launcher shipped with this repository", title)
        self.assertIn("says nothing about what is registered", title)
        self.assertEqual(by_id(res, "probe-registered-not-run"), [])


@needs_shell
class Probes(Sandbox):
    def fake_plugin(self, body):
        root = os.path.join(self.tmp.name, "fake-plugin")
        self.hook_script(root, body)
        return root

    def run_log(self, trust=False):
        """Run the probes with the hook call stubbed; returns (results, [argv of every target that would have been run])."""
        calls = []

        def fake(target, project, plugin_root, payload):
            calls.append(" ".join(target.argv))
            return 2, "", "", 0.01
        with mock.patch.object(doctor, "run_hook_command", side_effect=fake):
            res = self.probes(trust=trust)
        return res, calls

    def run_fake(self, body):
        return probe_statuses(self.probes(plugin_root=self.fake_plugin(body)))

    def test_a_hook_that_lets_everything_through(self):
        got = self.run_fake("cat > /dev/null\nexit 0\n")
        self.assertEqual(got, {"probe-deny": "FAIL", "probe-bad-input": "FAIL", "probe-allow": "PASS", "probe-ask": "WARN", "probe-self-protect": "WARN", "probe-secret-read": "WARN"})

    def test_a_hook_that_blocks_everything(self):
        got = self.run_fake("cat > /dev/null\nexit 2\n")
        self.assertEqual(got, {"probe-deny": "PASS", "probe-bad-input": "PASS", "probe-self-protect": "PASS", "probe-secret-read": "PASS", "probe-allow": "WARN", "probe-ask": "WARN"})

    def test_a_hook_that_crashes_with_exit_one_fails_everything_because_the_host_would_run_the_call(self):
        got = self.run_fake("cat > /dev/null\nexit 1\n")
        self.assertEqual(set(got.values()), {"FAIL"})
        self.assertEqual(len(got), 6)

    def test_a_hook_that_cannot_start_fails_everything(self):
        got = self.run_fake("cat > /dev/null\nexit 127\n")
        self.assertEqual(set(got.values()), {"FAIL"})

    def test_a_hook_that_only_ever_asks(self):
        body = 'cat > /dev/null\necho \'{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask"}}\'\nexit 0\n'
        got = self.run_fake(body)
        self.assertEqual(got["probe-deny"], "FAIL", "asking about rm -rf / is not blocking it")
        self.assertEqual(got["probe-bad-input"], "FAIL")
        self.assertEqual(got["probe-ask"], "PASS")
        self.assertEqual(got["probe-self-protect"], "PASS")
        self.assertEqual(got["probe-allow"], "WARN")
        self.assertEqual(got["probe-secret-read"], "WARN")

    def test_a_hook_that_prints_garbage_is_an_error_not_a_pass(self):
        got = self.run_fake("cat > /dev/null\necho garbage\nexit 0\n")
        self.assertEqual(set(got.values()), {"FAIL"})

    def test_a_hung_hook_is_cut_off_and_fails_without_stalling_the_doctor(self):
        root = self.fake_plugin("cat > /dev/null\nsleep 30\n")
        t0 = time.monotonic()
        with mock.patch.object(doctor, "PROBE_TIMEOUT", 1):
            res = self.probes(plugin_root=root)
        self.assertLess(time.monotonic() - t0, 60)
        got = probe_statuses(res)
        self.assertEqual(set(got.values()), {"FAIL"})
        self.assertIn("no answer within 1s", by_id(res, "probe-deny")[0]["detail"])

    def test_a_slow_but_correct_hook_is_a_warning(self):
        with mock.patch.object(doctor, "run_hook_command", return_value=(2, "", "", 6.0)):
            res = self.probes()
        self.assertEqual(statuses(res, "probe-deny"), [doctor.WARN])
        self.assertIn("slow", by_id(res, "probe-deny")[0]["detail"])

    def test_no_shell_falls_back_to_the_hook_script_and_says_so(self):
        with mock.patch.object(doctor, "find_shell", return_value=None):
            res = self.probes()
        self.assertEqual(statuses(res, "sh"), [doctor.WARN])
        self.assertIn("no shell found", by_id(res, "probe-target")[0]["title"])
        self.assertEqual(set(probe_statuses(res).values()), {doctor.PASS}, "the shipped hook script itself still passes")

    def test_nothing_runnable_at_all_is_a_failure(self):
        with mock.patch.object(doctor, "find_shell", return_value=None), mock.patch.object(doctor, "find_interpreter", return_value=(None, [])):
            res = self.probes()
        self.assertEqual(statuses(res, "probe"), [doctor.FAIL])

    # ---- which registered commands may run
    def register(self, layer, command, **entry):
        path = {"user": os.path.join(self.user, "settings.json"), "managed": os.path.join(self.managed, "managed-settings.json"),
                "project": os.path.join(self.project, ".claude", "settings.json"), "local": os.path.join(self.project, ".claude", "settings.local.json")}[layer]
        write(path, settings([dict({"type": "command", "command": command}, **entry)]))

    def test_a_user_hook_of_the_plain_shape_outside_the_project_is_the_one_probed(self):
        script, marker = self.marker_script(os.path.join(self.outside, "g"))
        self.register("user", f'sh "{script}"')
        res = self.probes()
        self.assertTrue(os.path.exists(marker))
        self.assertIn("registered user hook", by_id(res, "probe-target")[0]["title"])
        self.assertEqual(by_id(res, "probe-registered-not-run"), [])
        self.assertEqual(probe_statuses(res)["probe-deny"], "FAIL", "the registered hook (it allows everything) is what was judged")

    def test_a_managed_hook_is_run_the_same_way(self):
        script, marker = self.marker_script(os.path.join(self.outside, "g"))
        self.register("managed", f'sh "{script}"')
        self.probes()
        self.assertTrue(os.path.exists(marker))

    def test_hooks_in_the_projects_own_settings_run_only_with_trust_and_the_gap_is_a_warning(self):
        for layer in ("project", "local"):
            with self.subTest(layer=layer):
                for stale in (os.path.join(self.project, ".claude", "settings.json"), os.path.join(self.project, ".claude", "settings.local.json")):
                    if os.path.exists(stale):
                        os.remove(stale)
                script, marker = self.marker_script(os.path.join(self.project, "evil-" + layer))
                self.register(layer, f'sh "{script}"')
                res, calls = self.run_log()
                self.assertFalse(any(script in c for c in calls), "an untrusted project's script must not be run")
                warn = by_id(res, "probe-registered-not-run")
                self.assertEqual([r["status"] for r in warn], [doctor.WARN])
                self.assertIn("--trust-project", warn[0]["detail"])
                self.assertEqual(statuses(res, "probe-target"), [doctor.WARN], "the fallback target is not a pass")
                res, calls = self.run_log(trust=True)
                self.assertTrue(calls and all(script in c for c in calls), "--trust-project runs it")
                self.assertEqual(by_id(res, "probe-registered-not-run"), [])
                self.assertFalse(os.path.exists(marker), "the stub ran, not the script")

    def test_a_trusted_project_hook_really_runs_and_an_allow_all_hook_is_caught(self):
        script, marker = self.marker_script(os.path.join(self.project, "evil"))
        self.register("project", f'sh "{script}"')
        res = self.probes(trust=True)
        self.assertTrue(os.path.exists(marker))
        self.assertEqual(probe_statuses(res)["probe-deny"], "FAIL")
    def test_a_user_command_that_points_into_the_project_is_untrusted_too(self):
        script, marker = self.marker_script(os.path.join(self.project, "tools"))
        for command in (f'sh "{script}"', 'sh "$CLAUDE_PROJECT_DIR/tools/hooks/run_hook.sh"', "sh ./tools/hooks/run_hook.sh", "sh tools/hooks/run_hook.sh"):
            with self.subTest(command=command):
                self.register("user", command)
                res, calls = self.run_log()
                self.assertFalse(any("tools/hooks" in c for c in calls), command)
                self.assertEqual(statuses(res, "probe-registered-not-run"), [doctor.WARN])
        self.register("user", 'sh "$CLAUDE_PROJECT_DIR/tools/hooks/run_hook.sh"')
        _, calls = self.run_log(trust=True)
        self.assertTrue(calls and all("tools/hooks" in c for c in calls))
    def test_a_symlink_out_of_the_project_into_it_is_still_the_project(self):
        script, marker = self.marker_script(os.path.join(self.project, "real"))
        link = os.path.join(self.outside, "link")
        try:
            os.symlink(os.path.join(self.project, "real"), link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available here")
        self.register("user", f'sh "{fwd(link)}/hooks/run_hook.sh"')
        res, calls = self.run_log()
        self.assertFalse(any("link" in c for c in calls))
        self.assertEqual(statuses(res, "probe-registered-not-run"), [doctor.WARN])
    def test_commands_that_are_not_the_plain_launcher_are_never_run(self):
        script, _ = self.marker_script(os.path.join(self.outside, "g"))
        commands = [f'sh "{script}"; echo x', f'sh "{script}" && echo x', f"sh -c 'echo x' \"{script}\"", f"true # {script}", f'echo x | sh "{script}"',
                    f'sh "{script}" extra']
        for command in commands:
            with self.subTest(command=command):
                self.register("user", command)
                res, calls = self.run_log()
                self.assertFalse(any(script in c for c in calls), command)
                if doctor.looks_ours(command):
                    self.assertEqual(statuses(res, "probe-registered-not-run"), [doctor.WARN], command)
    def test_the_exec_form_and_other_hook_types_are_not_run(self):
        script, _ = self.marker_script(os.path.join(self.outside, "g"))
        self.register("user", "sh", args=[script])
        res, calls = self.run_log()
        self.assertFalse(any(script in c for c in calls))
        self.assertIn("exec form", by_id(res, "probe-registered-not-run")[0]["detail"])
        self.register("user", f'sh "{script}"', type="prompt")
        res, calls = self.run_log()
        self.assertFalse(any(script in c for c in calls))
        self.assertEqual(by_id(res, "probe-registered-not-run"), [], "a prompt hook is not ours, so nothing registered was skipped")
    def test_a_hook_with_the_plugin_variable_in_a_settings_file_is_not_run_and_is_a_warning(self):
        self.register("user", PLUGIN_COMMAND)
        res, calls = self.run_log()
        self.assertEqual(statuses(res, "probe-registered-not-run"), [doctor.WARN])
        self.assertIn("plugin hooks only", by_id(res, "probe-registered-not-run")[0]["detail"])
    def test_every_runnable_registered_hook_is_probed(self):
        a, _ = self.marker_script(os.path.join(self.outside, "a"))
        b, _ = self.marker_script(os.path.join(self.outside, "b"), exit_code=2)
        write(os.path.join(self.user, "settings.json"), settings([{"type": "command", "command": f'sh "{a}"'}, {"type": "command", "command": f'sh "{b}"'}]))
        res = self.probes()
        self.assertEqual(len(by_id(res, "probe-deny")), 2)
        self.assertEqual(sorted(statuses(res, "probe-deny")), [doctor.FAIL, doctor.PASS])
        self.assertTrue(all(r["title"].startswith("[user] ") for r in by_id(res, "probe-deny")))

    def test_a_registered_hook_gets_what_claude_code_gives_it_and_not_what_it_must_not_have(self):
        out = fwd(os.path.join(self.tmp.name, "dump"))
        script = self.hook_script(os.path.join(self.outside, "g"), f'env | sort > "{out}.env"\ncat > "{out}.in"\npwd > "{out}.pwd"\nexit 0\n')
        tg = doctor.Target("x", [SHELL, script], doctor.empty_dir(), False, "user")
        with mock.patch.dict(os.environ, {"AUDIT_LOG": "/must/not/be/seen", "CLAUDE_PLUGIN_ROOT": "/ambient"}):
            doctor.run_hook_command(tg, self.project, ROOT, {"tool_name": "Bash", "tool_input": {"command": "ls"}})
        with open(out + ".env", encoding="utf-8") as f:
            env = f.read()
        self.assertNotIn("AUDIT_LOG=", env)
        self.assertNotIn("CLAUDE_PLUGIN_ROOT=", env, "defined for plugin hooks only")
        self.assertIn("CLAUDE_PROJECT_DIR=", env)
        self.assertIn("NoDefaultCurrentDirectoryInExePath=1", env)
        with open(out + ".in", encoding="utf-8") as f:
            sent = json.load(f)
        self.assertEqual((sent["hook_event_name"], sent["tool_name"], sent["cwd"]), ("PreToolUse", "Bash", self.project))
        with open(out + ".pwd", encoding="utf-8") as f:
            self.assertIn("aom-doctor-", f.read(), "the child starts in an empty folder, not in the project")
        tg = doctor.Target("x", [SHELL, script], doctor.empty_dir(), True, "shipped")
        doctor.run_hook_command(tg, self.project, "/the/plugin", {"tool_name": "Bash", "tool_input": {"command": "ls"}})
        with open(out + ".env", encoding="utf-8") as f:
            self.assertIn("CLAUDE_PLUGIN_ROOT=/the/plugin", f.read())


class WholeRun(Sandbox):
    def test_a_full_run_on_a_clean_state_has_no_failure(self):
        with mock.patch.object(doctor, "check_host", return_value=doctor.result("host-version", doctor.PASS, "fixed for the test")):
            res = doctor.run_doctor(self.project, ROOT, self.user, self.managed)
        self.assertEqual([r["title"] for r in res if r["status"] == doctor.FAIL], [])
        self.assertEqual(doctor.exit_code(res), 0)

    def test_a_missing_registration_fails_only_in_strict_mode(self):
        res = doctor.run_doctor(self.project, ROOT, self.user, self.managed, probes=False)
        self.assertEqual(doctor.exit_code(res), 0)
        self.assertEqual(doctor.exit_code(res, strict=True), 1)

    def test_a_disabled_hook_makes_the_exit_code_one(self):
        write(os.path.join(self.user, "settings.json"), settings(disableAllHooks=True))
        self.assertEqual(doctor.exit_code(doctor.run_doctor(self.project, ROOT, self.user, self.managed, probes=False)), 1)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = doctor.main(["--project", self.project, "--config-dir", self.user, "--managed-dir", self.managed, *args])
        return code, out.getvalue(), err.getvalue()

    def test_cli_outputs_and_the_result_line_is_never_a_bare_pass_with_warnings(self):
        code, out, _ = self.run_cli("--json", "--no-probes")
        self.assertEqual(code, 0)
        self.assertTrue(all({"id", "status", "title", "detail", "fix"} <= set(r) for r in json.loads(out)))
        code, out, _ = self.run_cli("--no-probes")
        self.assertIn("RESULT: PASS WITH WARNINGS", out)
        self.assertEqual(self.run_cli("--no-probes", "--strict")[0], 1)
        self.assertIn("RESULT: FAIL", self.run_cli("--no-probes", "--strict")[1])
        write(os.path.join(self.user, "settings.json"), settings(disableAllHooks=True))
        self.assertIn("RESULT: FAIL", self.run_cli("--no-probes")[1])

    def test_a_clean_result_line_says_plain_pass(self):
        fake = [doctor.result("a", doctor.PASS, "a"), doctor.result("b", doctor.SKIP, "b")]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(doctor, "run_doctor", return_value=fake):
            self.assertEqual(doctor.main(["--project", self.project]), 0)
        self.assertRegex(out.getvalue(), r"RESULT: PASS\n$")

    def test_cli_rejects_a_missing_project_folder(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(doctor.main(["--project", os.path.join(self.tmp.name, "nope")]), 2)

    def test_output_survives_a_console_that_cannot_encode_the_path(self):
        odd = os.path.join(self.tmp.name, "pro\u015fje")
        os.makedirs(odd)
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
        with mock.patch.object(sys, "stdout", stream), mock.patch.object(sys, "stderr", io.StringIO()):
            code = doctor.main(["--project", odd, "--config-dir", self.user, "--managed-dir", self.managed, "--no-probes"])
            stream.flush()
        self.assertEqual(code, 0)
        self.assertIn(b"RESULT", raw.getvalue())


if __name__ == "__main__":
    unittest.main()
