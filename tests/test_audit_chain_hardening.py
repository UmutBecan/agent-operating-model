import json, os, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import audit_chain  # noqa: E402

HOOK = os.path.join(ROOT, "hooks", "pretooluse_tiers.py")


def _chain(path, n):
    prev = audit_chain.GENESIS
    with open(path, "w", encoding="utf-8") as f:
        for i in range(n):
            body = {"time": "2026-12-02T00:00:00Z", "who": "t", "action": f"a{i}", "evidence": ""}
            entry = dict(body, prev=prev, hash=audit_chain._hash(prev, body))
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            prev = entry["hash"]
    return prev


class TailRead(unittest.TestCase):
    def test_last_line_of_large_file_without_full_read(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            last = _chain(p, 3000)
            self.assertEqual(audit_chain._tail_hash(p), last)

    def test_trailing_blank_lines_and_empty_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            last = _chain(p, 2)
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n\n  \n")
            self.assertEqual(audit_chain._tail_hash(p), last)
            open(os.path.join(d, "empty.jsonl"), "w").close()
            self.assertEqual(audit_chain._tail_hash(os.path.join(d, "empty.jsonl")), audit_chain.GENESIS)


class PendingBuffer(unittest.TestCase):
    def test_buffered_records_drain_in_order_on_next_append(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            audit_chain.append(p, "agent", "first")
            audit_chain.buffer_pending(p, "agent", "p1")
            audit_chain.buffer_pending(p, "agent", "p2")
            audit_chain.append(p, "agent", "last")
            self.assertEqual(audit_chain.verify(p), 0)
            actions = [json.loads(x)["action"] for x in open(p, encoding="utf-8")]
            self.assertEqual(actions, ["first", "p1", "p2", "last"])
            self.assertFalse(os.path.exists(p + ".pending.jsonl"))


class CorruptTail(unittest.TestCase):
    def test_append_refuses_damaged_tail(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            audit_chain.append(p, "agent", "ok")
            with open(p, "a", encoding="utf-8") as f:
                f.write('{"time": "2026')
            with self.assertRaises(audit_chain.CorruptChainError):
                audit_chain.append(p, "agent", "new")
            self.assertTrue(issubclass(audit_chain.CorruptChainError, ValueError))


class Repair(unittest.TestCase):
    def _damaged(self, d):
        p = os.path.join(d, "a.jsonl")
        audit_chain.append(p, "agent", "one")
        audit_chain.append(p, "agent", "two")
        with open(p, "a", encoding="utf-8") as f:
            f.write('{"time": "2026')
        return p

    def test_needs_confirm_does_not_change_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._damaged(d)
            before = open(p, "rb").read()
            self.assertEqual(audit_chain.repair(p)[0], "needs-confirm")
            self.assertEqual(open(p, "rb").read(), before)

    def test_confirm_quarantines_and_writes_recovery_entry(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._damaged(d)
            self.assertEqual(audit_chain.repair(p, confirm=True)[0], "repaired")
            self.assertEqual(audit_chain.verify(p), 0)
            last = json.loads(open(p, encoding="utf-8").read().splitlines()[-1])
            self.assertTrue(last["action"].startswith("RECOVERY"))
            q = os.listdir(os.path.join(d, "quarantine"))
            self.assertEqual(len(q), 1)
            self.assertIn('{"time": "2026', open(os.path.join(d, "quarantine", q[0])).read())

    def test_tampered_last_line_is_never_repaired(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            audit_chain.append(p, "agent", "one")
            lines = open(p, encoding="utf-8").read().splitlines()
            entry = json.loads(lines[-1])
            entry["action"] = "edited"
            open(p, "w", encoding="utf-8").write(json.dumps(entry, sort_keys=True) + "\n")
            self.assertEqual(audit_chain.repair(p, confirm=True)[0], "tampered")

    def test_mid_chain_damage_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            audit_chain.append(p, "agent", "one")
            audit_chain.append(p, "agent", "two")
            lines = open(p, encoding="utf-8").read().splitlines()
            lines[0] = '{"broken'
            open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
            self.assertEqual(audit_chain.repair(p, confirm=True)[0], "mid-chain")


class HookFallback(unittest.TestCase):
    """A lock that cannot be opened (a directory sits at the sidecar path) simulates an I/O failure."""

    def _run(self, command, d):
        log = os.path.join(d, "a.jsonl")
        os.mkdir(log + ".lock")
        env = dict(os.environ, AUDIT_LOG=log)
        r = subprocess.run([sys.executable, HOOK], input=json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": command}}),
            capture_output=True, text=True, env=env)
        return r.returncode, log

    def test_tier1_io_failure_allows_and_buffers(self):
        with tempfile.TemporaryDirectory() as d:
            code, log = self._run("git commit -m x", d)
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(log + ".pending.jsonl"))

    def test_tier2_io_failure_stays_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            code, log = self._run("git push origin x", d)
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(log + ".pending.jsonl"))


if __name__ == "__main__":
    unittest.main()
