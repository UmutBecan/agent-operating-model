"""The outcome hook (PostToolUse, PostToolUseFailure) and the loop brake: three equal failures in a row of one call make the next one ask."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
OUTCOME = os.path.join(ROOT, "hooks", "outcome_log.py")
for part in ("hooks", "tools", "scripts"):
    sys.path.insert(0, os.path.join(ROOT, part))
import audit_chain  # noqa: E402
import observe_report  # noqa: E402
import pretooluse_tiers as h  # noqa: E402

SH = shutil.which("sh")
SECRET = "ghp_" + "b" * 36


def env_for(log, **extra):
    env = {k: v for k, v in os.environ.items() if k not in ("AOM_MODE", "AUDIT_LOG", "AOM_SHADOW_POLICY", "POLICY_FILE")}
    if log:
        env["AUDIT_LOG"] = log
    env.update(extra)
    return env


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.log = os.path.join(self.dir, "audit.jsonl")
        self.state = self.log + ".outcomes.json"
        self.n = 0

    def payload(self, event, command="ls missing", session="s1", tool="Bash", ti=None, **extra):
        self.n += 1
        return dict({"session_id": session, "hook_event_name": event, "tool_name": tool, "tool_use_id": f"toolu_{self.n:04d}", "cwd": self.dir,
                     "tool_input": ti if ti is not None else {"command": command, "description": f"try {self.n}"}}, **extra)

    def pre(self, command="ls missing", env=None, **kw):
        p = subprocess.run([sys.executable, HOOK], input=json.dumps(self.payload("PreToolUse", command, **kw)), capture_output=True, text=True,
                           env=env or env_for(self.log), timeout=60)
        ask = json.loads(p.stdout)["hookSpecificOutput"] if p.stdout.strip() else None
        return p.returncode, ask and ask["permissionDecision"], ask and ask["permissionDecisionReason"] or p.stderr

    def post(self, payload, env=None):
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        p = subprocess.run([sys.executable, OUTCOME], input=raw, capture_output=True, text=True, env=env or env_for(self.log), timeout=60)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""), "the outcome hook must never block or speak")

    def failed(self, command="ls missing", error="Exit code 2\nls: cannot access", **kw):
        p = self.payload("PostToolUseFailure", command, error=error, is_interrupt=False, **kw)
        self.post(p)
        return p

    def ok(self, command="ls missing", response=None, **kw):
        p = self.payload("PostToolUse", command, tool_response={"stdout": ""} if response is None else response, **kw)
        self.post(p)
        return p

    def entries(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def assertFree(self, *a, **kw):
        self.assertEqual(self.pre(*a, **kw)[:2], (0, None))

    def assertBraked(self, *a, **kw):
        code, decision, reason = self.pre(*a, **kw)
        self.assertEqual((code, decision), (0, "ask"))
        self.assertIn("loop-brake", reason)
        return reason


class Brake(Base):
    def test_the_fourth_identical_call_asks_and_says_why(self):
        for _ in range(3):
            self.assertFree()
            self.failed()
        reason = self.assertBraked()
        self.assertIn("failed 3 times in a row", reason)
        self.assertIn("exit 2", reason)
        self.assertEqual(self.entries()[-1]["action"].split(" (")[0], "tier2 decision")

    def test_success_resets(self):
        for _ in range(3):
            self.failed()
        self.ok()
        self.assertFree()
        self.failed()
        self.assertFree()

    def test_a_different_call_resets(self):
        for _ in range(3):
            self.failed()
        self.ok("pwd")
        self.assertFree()

    def test_a_different_failure_restarts_the_count(self):
        self.failed()
        self.failed()
        self.failed(error="Exit code 1\nx")
        self.assertFree()

    def test_only_the_same_call_asks(self):
        for _ in range(3):
            self.failed()
        self.assertFree("ls other")
        self.assertFree(session="s2")
        self.assertFree(agent_id="agent-7")

    def test_parallel_subagents_do_not_reset_each_other(self):
        for _ in range(3):
            self.failed(agent_id="a1")
            self.ok("pwd", agent_id="a2")
        self.assertBraked(agent_id="a1")

    def test_an_interrupt_neither_counts_nor_resets(self):
        self.failed()
        self.failed()
        self.post(self.payload("PostToolUseFailure", error="aborted", is_interrupt=True))
        self.assertFree()
        self.failed()
        self.assertBraked()

    def test_a_background_start_is_not_a_success(self):
        for name, ti, response in (("asked for", {"command": "make x", "run_in_background": True}, {"stdout": "", "stderr": "", "backgroundTaskId": "b1"}),
                                   ("asked for, no id in the result", {"command": "make y", "run_in_background": True}, {"stdout": "", "stderr": ""}),
                                   ("moved at its timeout", {"command": "make z"}, {"stdout": "", "backgroundTaskId": "b2", "timedOutAfterMs": 120000})):
            with self.subTest(name):
                kw = {"ti": ti, "session": name}
                for _ in range(2):
                    self.failed(**kw)
                self.ok(response=response, **kw)
                self.assertNotIn("loop-brake", self.pre(**kw)[2] or "", "a start does not count as a failure")
                self.failed(**kw)
                self.assertBraked(**kw)
                self.ok(response=response, **kw)
                self.assertBraked(**kw)

    def test_a_background_start_of_a_different_call_resets(self):
        for _ in range(3):
            self.failed()
        self.ok(ti={"command": "make x", "run_in_background": True}, response={"stdout": "", "backgroundTaskId": "b1"})
        self.assertFree()

    def test_a_background_call_that_could_not_start_is_a_failure(self):
        kw = {"ti": {"command": "make x", "run_in_background": True}}
        for _ in range(2):
            self.failed(**kw)
        self.post(self.payload("PostToolUse", tool_response="Exit code 2\nx", **kw))
        self.assertBraked(**kw)

    def test_a_foreground_success_with_an_empty_task_id_still_resets(self):
        for extra in ({"backgroundTaskId": None}, {"backgroundTaskId": ""}):
            for _ in range(3):
                self.failed()
            self.ok(response=dict({"stdout": ""}, **extra))
            self.assertFree()

    def test_a_block_stays_a_block_and_an_ask_stays_an_ask(self):
        for cmd, want in (("rm -rf /", (2, None)), ("some-unknown-tool --x", (0, "ask"))):
            for _ in range(3):
                self.failed(cmd)
            code, decision, reason = self.pre(cmd)
            self.assertEqual((code, decision), want)
            if decision:
                self.assertIn("failed 3 times", reason)

    def test_one_failure_reported_by_both_events_counts_once(self):
        for _ in range(2):
            p = self.failed()
            self.post(dict(p, hook_event_name="PostToolUse", tool_response="Exit code 2\nls: cannot access"))
        self.assertFree()
        self.post(self.payload("PostToolUse", tool_response="Exit code 2\nls: cannot access"))
        self.assertBraked()

    def test_an_mcp_text_result_is_a_success_unless_the_failure_event_follows(self):
        kw = {"tool": "mcp__db__get_row", "ti": {"id": 1}}
        for _ in range(2):
            self.failed(error="boom", **kw)
        p = self.ok(response="some text", **kw)
        self.post(dict(p, hook_event_name="PostToolUseFailure", error="boom"))
        self.assertBraked(**kw)
        self.ok(response="some text", **kw)
        self.assertFree(**kw)

    def test_without_a_log_there_is_no_state_and_no_brake(self):
        env = env_for(None)
        for _ in range(3):
            self.post(self.payload("PostToolUseFailure", error="Exit code 2"), env=env)
        self.assertEqual(os.listdir(self.dir), [])
        self.assertEqual(self.pre(env=env)[:2], (0, None))


class State(Base):
    def test_a_damaged_state_file_changes_no_decision_and_is_replaced(self):
        for bad in (b"", b"{", b"[]", b'{"v":1,"sessions":[]}', b'{"v":1,"sessions":{"x":5}}', b"\xff\xfe\x00", b"[" * 100000, b" " * (1 << 21)):
            with self.subTest(bad[:20]):
                with open(self.state, "wb") as f:
                    f.write(bad)
                self.assertFree()
                self.assertEqual(self.pre("rm -rf /")[0], 2)
                self.assertEqual(self.pre("some-unknown-tool --x")[:2], (0, "ask"))
                for _ in range(3):
                    self.failed()
                self.assertBraked()

    def test_a_state_path_that_cannot_be_read_changes_no_decision(self):
        os.mkdir(self.state)
        self.failed()
        self.assertFree()
        self.assertEqual(self.pre("rm -rf /")[0], 2)

    def test_the_state_holds_hashes_only_and_stays_small(self):
        import outcome_log
        self.failed("ls " + SECRET, error=f"Exit code 2\n{SECRET}")
        for i in range(300):
            outcome_log.update(self.log, {"session_id": f"s{i}", "hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "t" * 5000,
                                          "tool_input": {"command": "ls"}, "error": "Exit code 1"})
        with open(self.state, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn(SECRET, text)
        self.assertNotIn("ls", text)
        self.assertLess(len(text), outcome_log.MAX_STATE_BYTES)
        self.assertLessEqual(len(json.loads(text)["sessions"]), outcome_log.MAX_SESSIONS)

    def test_concurrent_failures_are_all_counted(self):
        payloads = [self.payload("PostToolUseFailure", error="Exit code 2", session=f"s{i % 4}") for i in range(12)]
        errors = []

        def run(p):
            try:
                self.post(p)
            except AssertionError as exc:
                errors.append(exc)
        threads = [threading.Thread(target=run, args=(p,)) for p in payloads]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        for i in range(4):
            self.assertBraked(session=f"s{i}")
        self.assertEqual(audit_chain.verify(self.log), 0)


class Log(Base):
    def test_the_outcome_joins_its_decision_and_holds_no_output(self):
        pre = self.payload("PreToolUse", "git add -A")
        subprocess.run([sys.executable, HOOK], input=json.dumps(pre), capture_output=True, text=True, env=env_for(self.log), timeout=60)
        self.post(dict(pre, hook_event_name="PostToolUseFailure", error=f"Exit code 128\nfatal {SECRET}"))
        decision, outcome = self.entries()
        self.assertTrue(decision["action"].endswith(" id:" + pre["tool_use_id"]), decision)
        self.assertEqual(outcome["action"], f"outcome failed (exit 128) tool:Bash id:{pre['tool_use_id']}")
        self.assertEqual(outcome["evidence"], "")
        self.assertNotIn("fatal", json.dumps(self.entries()))
        self.assertEqual(audit_chain.verify(self.log), 0)

    def test_success_failure_interrupt_and_unclear_have_their_own_words(self):
        self.ok("git add -A")
        self.failed("git add -A", error="could not start the shell")
        self.post(self.payload("PostToolUseFailure", "git add -A", error="x", is_interrupt=True))
        self.ok(tool="mcp__x__create_y", ti={}, response="text")
        self.assertEqual([e["action"].split(" tool:")[0] for e in self.entries()],
                         ["outcome ok", "outcome failed (error)", "outcome interrupted", "outcome unclear"])

    def test_a_background_start_is_logged_as_started_and_reported(self):
        self.ok(ti={"command": "git add -A", "run_in_background": True}, response={"stdout": "", "backgroundTaskId": SECRET})
        entry, = self.entries()
        self.assertTrue(entry["action"].startswith("outcome started tool:Bash id:"), entry)
        self.assertNotIn(SECRET, json.dumps(entry))
        self.assertEqual(observe_report.count_outcomes(self.log), {"started": 1})
        self.assertEqual(observe_report.parse_entries(self.log)[3], 0)

    def test_free_calls_are_logged_in_observe_mode_only(self):
        self.ok("ls")
        self.assertEqual(self.entries(), [])
        self.post(self.payload("PostToolUse", "ls", tool_response={}), env=env_for(self.log, AOM_MODE="observe"))
        self.assertEqual(len(self.entries()), 1)

    def test_a_tool_the_hook_does_not_judge_is_not_logged(self):
        self.post(self.payload("PostToolUse", tool="WebFetch", ti={"url": "x"}, tool_response={}), env=env_for(self.log, AOM_MODE="observe"))
        self.assertEqual(self.entries(), [])

    def test_a_forged_id_or_tool_name_cannot_write_into_the_entry(self):
        self.post(dict(self.payload("PostToolUse", tool="mcp__x__create\noutcome ok", ti={}, tool_response={}), tool_use_id="a b\nid:forged" + "x" * 500))
        action = self.entries()[0]["action"]
        self.assertNotIn("\n", action)
        self.assertLess(len(action), 200)
        self.assertEqual(action.count(" id:"), 1)

    def test_the_hook_survives_anything_silently(self):
        for raw in ("", "garbage", "[]", "null", "5", '{"tool_name": 5, "tool_input": [], "session_id": {}, "hook_event_name": "PostToolUse"}',
                    json.dumps(self.payload("PreToolUse")), json.dumps(self.payload("PostToolUseFailure", error=None))):
            self.post(raw)
        with open(self.log, "w", encoding="utf-8") as f:
            f.write("damaged\n")
        self.failed("git add -A")
        self.post(self.payload("PostToolUse", tool_response={}), env=env_for(self.dir))
        self.post(self.payload("PostToolUse", tool_response={}), env=env_for(self.log, POLICY_FILE=os.path.join(self.dir, "none.json")))

    def test_the_report_counts_outcomes(self):
        env = env_for(self.log, AOM_MODE="observe")
        for _ in range(3):
            self.pre(env=env)
            self.post(self.payload("PostToolUseFailure", error="Exit code 2"), env=env)
        self.pre(env=env)
        parsed = observe_report.parse_entries(self.log)
        self.assertEqual((len(parsed[0]), parsed[3]), (4, 0))
        self.assertEqual(parsed[0][-1]["rules"][0], "loop-brake")
        p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "observe_report.py"), self.log], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("failed: 3", p.stdout)
        self.assertIn("loop-brake", p.stdout)


class Wiring(Base):
    FILES = ("hooks/hooks.json", "examples/claude-code-permissions/.claude/settings.json", "examples/claude-code-permissions/settings.strict.json")

    def test_both_events_are_wired_synchronously_with_the_same_matcher(self):
        for rel in self.FILES:
            with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
                hooks = json.load(f)["hooks"]
            for event in ("PostToolUse", "PostToolUseFailure"):
                group, = hooks[event]
                self.assertEqual(group["matcher"], hooks["PreToolUse"][0]["matcher"], rel)
                entry, = group["hooks"]
                self.assertNotIn("async", entry, "an async outcome could arrive after the next call was judged")
                self.assertNotEqual(entry.get("onFailure"), "block")
                self.assertLessEqual(entry["timeout"], 15)

    @unittest.skipUnless(SH, "needs a POSIX sh")
    def test_the_launcher_never_blocks_and_never_speaks(self):
        with open(os.path.join(ROOT, "hooks", "hooks.json"), encoding="utf-8") as f:
            cmd = json.load(f)["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
        plugin = os.path.join(self.dir, "plugin with space")
        for rel in ("hooks", "policy", "scripts"):
            shutil.copytree(os.path.join(ROOT, rel), os.path.join(plugin, rel), ignore=shutil.ignore_patterns("__pycache__"))

        def run(env):
            p = subprocess.run([SH, "-c", cmd], input=json.dumps(self.payload("PostToolUse", "git add -A", tool_response={})), capture_output=True, text=True,
                               env=dict(env, CLAUDE_PLUGIN_ROOT=plugin.replace("\\", "/")), timeout=60)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))
        run(env_for(self.log))
        self.assertEqual(len(self.entries()), 1)
        with open(os.path.join(plugin, "hooks", "outcome_log.py"), "w", encoding="utf-8") as f:
            f.write("def broken(:\n")
        run(env_for(self.log))

    @unittest.skipUnless(SH, "needs a POSIX sh")
    def test_no_python_is_silent(self):
        empty = os.path.join(self.dir, "empty")
        os.mkdir(empty)
        p = subprocess.run([SH, os.path.join(ROOT, "hooks", "run_outcome.sh")], input="{}", capture_output=True, text=True, env=dict(os.environ, PATH=empty), timeout=60)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))

    def test_the_new_hook_files_are_protected(self):
        pol = h.load_policy(os.path.join(ROOT, "policy", "command-tiers.json"))
        for path in ("hooks/outcome_log.py", "hooks/run_outcome.sh"):
            self.assertEqual(h.path_tier(path, pol), 2, path)

    def test_a_missing_outcome_module_never_changes_a_decision(self):
        hooks = os.path.join(self.dir, "copy", "hooks")
        os.makedirs(hooks)
        shutil.copy(HOOK, hooks)
        shutil.copy(os.path.join(ROOT, "policy", "command-tiers.json"), hooks)
        shutil.copytree(os.path.join(ROOT, "scripts"), os.path.join(self.dir, "copy", "scripts"), ignore=shutil.ignore_patterns("__pycache__"))
        for cmd, want in (("ls", 0), ("rm -rf /", 2)):
            p = subprocess.run([sys.executable, os.path.join(hooks, "pretooluse_tiers.py")], input=json.dumps(self.payload("PreToolUse", cmd)), capture_output=True,
                               text=True, env=env_for(self.log), timeout=60)
            self.assertEqual((p.returncode, p.stdout), (want, ""), p.stderr)


if __name__ == "__main__":
    unittest.main()
