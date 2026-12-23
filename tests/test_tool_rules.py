"""The policy's `tools` section: Claude Code tools that schedule work, start remote work or send messages are judged by name (and by `action`)."""
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import doctor  # noqa: E402
import lint_policy  # noqa: E402
import policy_diff  # noqa: E402
import pretooluse_tiers as h  # noqa: E402

HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")
POLICY = os.path.join(ROOT, "policy", "command-tiers.json")
with open(POLICY, encoding="utf-8") as f:
    RAW = json.load(f)
POL = h.load_policy(POLICY)
ASK = ("CronCreate", "CronDelete", "ScheduleWakeup", "RemoteTrigger", "SendMessage", "PushNotification", "SendUserFile", "CodeHost", "ShareOnboardingGuide", "Artifact")
FREE = ("CronList", "ListAgents")


def judge(tool, ti=None, pol=None):
    return h.judge({"tool_name": tool, "tool_input": {} if ti is None else ti}, pol or POL)


def load(pol):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "p.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(pol, f)
        return h.load_policy(path)


def mutated(fn):
    pol = copy.deepcopy(RAW)
    fn(pol)
    return pol


class Defaults(unittest.TestCase):
    def test_tools_that_schedule_start_or_send_ask(self):
        for tool in ASK:
            with self.subTest(tool):
                judged = judge(tool, {"prompt": "x"})
                self.assertIsNotNone(judged)
                self.assertEqual(judged[0], 2)
                self.assertTrue(judged[3], "the ask must name a rule")

    def test_read_only_relatives_are_free(self):
        for tool in FREE:
            self.assertEqual(judge(tool)[0], 0, tool)

    def test_remote_trigger_is_free_only_for_its_read_actions(self):
        for action in ("list", "get", "list_runs", "get_run_log"):
            self.assertEqual(judge("RemoteTrigger", {"action": action})[0], 0, action)
        for ti in ({"action": "create"}, {"action": "update"}, {"action": "run"}, {"action": "create_webhook_trigger"}, {"action": "brand_new"}, {},
                   {"action": None}, {"action": ["list"]}, {"action": "list\n"}, {"action": "list run"}, {"action": "list; run"}, {"action": ""}):
            self.assertEqual(judge("RemoteTrigger", ti)[0], 2, ti)

    def test_artifact_is_free_only_for_its_list_action(self):
        self.assertEqual(judge("Artifact", {"action": "list"})[0], 0)
        for ti in ({"file_path": "a.html"}, {"action": "publish"}, {"action": "brand_new"}, {"action": None}, {"action": ["list"]}, {"action": "list\n"}):
            self.assertEqual(judge("Artifact", ti)[0], 2, ti)

    def test_acting_under_the_users_name_and_publishing_have_their_own_rules(self):
        self.assertEqual(judge("CodeHost", {"action": "list"})[3], ["X-code-host"])
        self.assertEqual(judge("ShareOnboardingGuide")[3], ["X-publish"])
        self.assertEqual(judge("Artifact", {"action": "publish"})[3], ["X-publish"])

    def test_an_action_on_another_tool_cannot_make_it_free(self):
        self.assertEqual(judge("SendMessage", {"action": "list"})[0], 2)
        self.assertEqual(judge("CronCreate", {"action": "list"})[0], 2)

    def test_tools_no_rule_names_are_still_not_judged(self):
        for tool in ("WebFetch", "Glob", "Agent", "SubagentHandback", "CronCreateX", "XSendMessage", None, 5):
            self.assertIsNone(judge(tool), tool)

    def test_a_covered_tool_with_an_input_that_is_not_an_object_is_an_error(self):
        with self.assertRaises(ValueError):
            judge("SendMessage", ["x"])

    def test_the_question_shows_the_recipient_first_and_masks_secrets(self):
        ti = {"message": "long text " * 60, "to": "worker-1", "token": "ghp_" + "a" * 30}
        out = h.decide({"tool_name": "SendMessage", "tool_input": ti}, POL)
        reason = json.loads(out[1])["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("worker-1", reason)
        self.assertNotIn("ghp_aaa", reason)
        self.assertIn("X-send-message", reason)

    def test_through_the_real_hook(self):
        for tool, asks in (("CronCreate", True), ("CronList", False)):
            p = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": tool, "tool_input": {}}), capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual('"ask"' in p.stdout, asks, tool)


class Override(unittest.TestCase):
    def test_send_message_alone_can_be_lowered_in_the_policy(self):
        for tier in (0, 1):
            pol = load(mutated(lambda d, t=tier: next(r for r in d["tools"]["rules"] if r["id"] == "X-send-message").update(tier=t)))
            self.assertEqual(judge("SendMessage", {"to": "a"}, pol)[0], tier)
            self.assertEqual(judge("CronCreate", {}, pol)[0], 2)
            self.assertEqual(judge("RemoteTrigger", {"action": "run"}, pol)[0], 2)

    def test_a_rule_can_be_raised_to_block_and_the_strictest_rule_wins(self):
        pol = load(mutated(lambda d: d["tools"]["rules"].append({"id": "X-no-remote", "tier": 3, "pattern": "^RemoteTrigger", "rationale": "test"})))
        self.assertEqual(judge("RemoteTrigger", {"action": "list"}, pol)[0], 3)

    def test_version(self):
        self.assertEqual(RAW["version"], "1.11.0")

    def test_a_policy_without_the_section_judges_none_of_them(self):
        pol = load(mutated(lambda d: d.pop("tools")))
        for tool in ASK + FREE:
            self.assertIsNone(judge(tool, {}, pol), tool)
        legacy = h.load_policy(os.path.join(ROOT, "hooks", "policy.json"))
        self.assertIsNone(judge("SendMessage", {}, legacy))

    def test_the_section_is_loaded_strictly(self):
        rule = {"id": "X-t", "tier": 0, "pattern": "^Foo$", "rationale": "r"}
        load(mutated(lambda d: d["tools"]["rules"].append(dict(rule))))
        bad = {
            "a list": lambda d: d.update(tools=[]),
            "unknown key": lambda d: d["tools"].update(rule=[]),
            "no rules": lambda d: d["tools"].pop("rules"),
            "no rationale": lambda d: d["tools"]["rules"].append({k: v for k, v in rule.items() if k != "rationale"}),
            "duplicate id": lambda d: d["tools"]["rules"].append(dict(rule, id="X-send-message")),
            "id of a command rule": lambda d: d["tools"]["rules"].append(dict(rule, id=d["rules"][0]["id"])),
            "tier 4": lambda d: d["tools"]["rules"].append(dict(rule, tier=4)),
            "not anchored": lambda d: d["tools"]["rules"].append(dict(rule, pattern="Foo")),
            "catch-all allow": lambda d: d["tools"]["rules"].append(dict(rule, pattern="^.*")),
            "catch-all word": lambda d: d["tools"]["rules"].append(dict(rule, pattern=r"^\w+")),
            "bad regex": lambda d: d["tools"]["rules"].append(dict(rule, pattern="^(")),
        }
        for name, fn in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                load(mutated(fn))


class Wiring(unittest.TestCase):
    def matchers(self):
        for rel in ("hooks/hooks.json", "examples/claude-code-permissions/.claude/settings.json", "examples/claude-code-permissions/settings.strict.json"):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
                hooks = json.load(f)["hooks"]
            for event, groups in hooks.items():
                for g in groups:
                    yield rel, event, g["matcher"]

    def test_every_matcher_routes_the_named_tools_to_the_hook(self):
        for rel, event, m in self.matchers():
            for tool in ASK + FREE + ("Bash", "Read", "mcp__a__b"):
                self.assertIsNotNone(re.fullmatch(m, tool), (rel, event, tool))
            for tool in ("WebFetch", "SubagentHandback"):
                self.assertIsNone(re.search(m, tool), (rel, event, tool))
            self.assertIsNone(doctor.matcher_problem(m), rel)

    def test_the_doctor_names_a_matcher_that_leaves_them_out(self):
        res = doctor.check_entry("user", "Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|mcp__.*",
                                 {"type": "command", "command": "sh /x/run_hook.sh"}, os.getcwd(), ROOT)
        detail = next(r["detail"] for r in res if r["id"] == "matcher")
        self.assertIn("SendMessage", detail)

    def test_the_documents_give_the_same_matcher(self):
        with open(os.path.join(ROOT, "hooks", "hooks.json"), encoding="utf-8") as f:
            m = json.load(f)["hooks"]["PreToolUse"][0]["matcher"]
        for rel in ("docs/hook-setup.md", "docs/hook-failure-modes.md"):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
                self.assertIn(m, f.read(), rel)

    def test_the_documents_say_how_to_override_send_message(self):
        with open(os.path.join(ROOT, "policy", "README.md"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("X-send-message", text)
        self.assertIn("other sessions", text)


class Tools(unittest.TestCase):
    def test_lint_warns_about_the_section_too(self):
        raw = mutated(lambda d: d["tools"]["rules"].append({"id": "X-n", "tier": 2, "pattern": "^(a+)+$", "rationale": "r"}))
        self.assertIn("tools.rules", " ".join(w["path"] for w in lint_policy.warnings_for(raw, "x")))
        self.assertEqual(lint_policy.warnings_for(RAW, "x"), [])

    def test_policy_diff_sees_a_lowered_or_removed_tool_rule(self):
        low = mutated(lambda d: next(r for r in d["tools"]["rules"] if r["id"] == "X-send-message").update(tier=0))
        self.assertIn(("X-send-message", "tier-lowered", "2 -> 0"), policy_diff.static_diff(RAW, low)[0])
        gone = mutated(lambda d: d.pop("tools"))
        self.assertIn("X-send-message", [b[0] for b in policy_diff.static_diff(RAW, gone)[0]])
        self.assertEqual(policy_diff.static_diff(gone, RAW)[0], [])


if __name__ == "__main__":
    unittest.main()
