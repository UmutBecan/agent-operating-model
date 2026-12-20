#!/usr/bin/env python3
"""A tamper-evident, append-only action log: each entry carries the SHA-256 of the previous one.

    python3 audit_chain.py append LOG "who" "action" ["evidence"]
    python3 audit_chain.py verify LOG
    python3 audit_chain.py repair LOG [--confirm]
    python3 audit_chain.py head LOG
    python3 audit_chain.py verify LOG --anchor N:HASH

Changing, deleting or reordering any earlier entry breaks every hash after it, so `verify`
reports the first bad line. This detects edits; it does not prevent them (keep the file
where agents have append-only access, and copy it off-host). No dependencies.

Anchors: whoever can write the whole file can also rewrite every entry and recompute every
hash, and `verify` alone cannot see that. `head` prints the entry count and the hash of the
last entry ("N:HASH"); store that line somewhere the agent cannot write (a ticket, another
repository, a message). `verify LOG --anchor N:HASH` then also checks that entry N still has
that hash. A rewrite of any entry up to N fails the check; entries after N are covered only by
the next anchor.

Concurrency: `append`, `verify` and `repair` hold an exclusive lock on a separate sidecar file
(LOG + ".lock"). The log itself is never locked, so on Windows (where byte-range locks are
mandatory) a reader cannot be blocked by, or block, a writer on the log file.
- POSIX: fcntl.flock(LOCK_EX | LOCK_NB) polled until the deadline (never hangs forever).
- Windows: msvcrt.LK_NBLCK polled with 50-150 ms jitter until the deadline.
- Both raise LockTimeout after 15 s.

Failure policy (used by the hook): a LockTimeout or I/O error may be buffered in
LOG + ".pending.jsonl" by `buffer_pending`; the next successful append drains that buffer into
the chain, in order. A damaged last line raises CorruptChainError and is never chained onto; it
is moved aside only by `repair --confirm`, which writes a RECOVERY entry.
"""
import hashlib
import json
import os
import random
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone

GENESIS = "0" * 64
LOCK_TIMEOUT = 15.0


class LockTimeout(TimeoutError):
    """The sidecar lock was not acquired within LOCK_TIMEOUT seconds."""


class CorruptChainError(ValueError):
    """The last log line is damaged; appending would chain onto the damage and hide it."""


def _hash(prev, body):
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(prev.encode("ascii") + payload).hexdigest()


def _body(who, action, evidence="", now=None):
    return {
        "time": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "who": who,
        "action": action,
        "evidence": evidence,
    }


@contextmanager
def _log_lock(path, timeout=LOCK_TIMEOUT):
    """Exclusive, cross-process lock held on the sidecar file, never on the log."""
    lock_path = path + ".lock"
    os.makedirs(os.path.dirname(os.path.abspath(lock_path)), exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        deadline = time.monotonic() + timeout
        if os.name == "nt":
            import msvcrt
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise LockTimeout(f"audit log lock not acquired within {timeout:.0f}s")
                    time.sleep(random.uniform(0.05, 0.15))
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise LockTimeout(f"audit log lock not acquired within {timeout:.0f}s")
                    time.sleep(random.uniform(0.02, 0.08))
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _read_last_line(path, chunk_size=8192):
    """Last non-blank line of the file, read backwards in blocks (O(1) in file size)."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        buf = b""
        while pos > 0:
            read_len = min(chunk_size, pos)
            pos -= read_len
            f.seek(pos)
            buf = f.read(read_len) + buf
            lines = [ln for ln in buf.splitlines() if ln.strip()]
            if len(lines) >= 2 or (pos == 0 and lines):
                return lines[-1].decode("utf-8")
    return None


def _tail_hash(path):
    line = _read_last_line(path)
    if line is None:
        return GENESIS
    try:
        entry = json.loads(line)
        h = entry["hash"]
        if not isinstance(h, str):
            raise TypeError("hash is not a string")
    except (ValueError, KeyError, TypeError) as exc:
        raise CorruptChainError(
            f"audit log tail is not a valid entry ({type(exc).__name__}); not appending"
        ) from exc
    return h


def _pending_path(path):
    return path + ".pending.jsonl"


_BODY_KEYS = ("time", "who", "action", "evidence")


def _take_pending(path):
    """Move the pending buffer aside atomically and return (claimed file, bodies). A line buffered after
    the move goes to a new buffer and is drained next time, so nothing written meanwhile is lost.
    A buffer with a damaged line is moved to quarantine/ instead of blocking every later append."""
    pp = _pending_path(path)
    if not os.path.exists(pp):
        return None, []
    claimed = f"{pp}.{os.getpid()}.{random.randrange(1 << 30)}.draining"
    try:
        os.replace(pp, claimed)
    except OSError:  # held open by a writer (Windows); drain next time
        return None, []
    try:
        with open(claimed, encoding="utf-8") as f:
            bodies = [json.loads(ln) for ln in f if ln.strip()]
        if not all(isinstance(b, dict) and all(isinstance(b.get(k), str) for k in _BODY_KEYS) for b in bodies):
            raise ValueError("pending entry has the wrong shape")
    except (OSError, ValueError):
        qdir = os.path.join(os.path.dirname(os.path.abspath(path)), "quarantine")
        os.makedirs(qdir, exist_ok=True)
        os.replace(claimed, os.path.join(qdir, os.path.basename(claimed) + ".bad"))
        return None, []
    return claimed, [{k: b[k] for k in _BODY_KEYS} for b in bodies]


def _drain_pending(path, prev, bodies):
    """Chain buffered bodies (written while the lock was unavailable) onto `prev`, in order."""
    entries = []
    for body in bodies:
        entry = dict(body, prev=prev, hash=_hash(prev, body))
        entries.append(entry)
        prev = entry["hash"]
    return prev, entries


def _append_unlocked(path, body):
    """Caller holds the lock. Drains the pending buffer first, then writes the new entry."""
    tail = _tail_hash(path)
    claimed, bodies = _take_pending(path)
    prev, pending = _drain_pending(path, tail, bodies)
    entry = dict(body, prev=prev, hash=_hash(prev, body))
    try:
        with open(path, "a", encoding="utf-8") as f:
            for e in pending + [entry]:
                f.write(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        if claimed:  # put the claimed bodies back so a later append drains them
            with open(_pending_path(path), "a", encoding="utf-8") as f:
                for b in bodies:
                    f.write(json.dumps(b, sort_keys=True, ensure_ascii=False) + "\n")
            os.remove(claimed)
        raise
    if claimed:
        os.remove(claimed)
    return entry


def append(path, who, action, evidence="", now=None, timeout=None):
    body = _body(who, action, evidence, now)
    with _log_lock(path, LOCK_TIMEOUT if timeout is None else timeout):
        return _append_unlocked(path, body)


def buffer_pending(path, who, action, evidence="", now=None):
    """Record a decision without the lock (only when the lock or the log is unavailable)."""
    body = _body(who, action, evidence, now)
    with open(_pending_path(path), "a", encoding="utf-8") as f:
        f.write(json.dumps(body, sort_keys=True, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return body


def _line_status(line, prev):
    """'ok', 'unparseable' (damaged) or 'mismatch' (parses, but the chain is broken or edited)."""
    try:
        entry = json.loads(line)
        body = {k: entry[k] for k in ("time", "who", "action", "evidence")}
    except (ValueError, KeyError, TypeError):
        return "unparseable"
    if entry.get("prev") == prev and entry.get("hash") == _hash(prev, body):
        return "ok"
    return "mismatch"


def _first_bad_line(lines):
    """1-based number of the first bad non-blank line, or 0 if the chain is intact."""
    prev = GENESIS
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if _line_status(line, prev) != "ok":
            return n
        prev = json.loads(line)["hash"]
    return 0


def verify(path):
    """Return 0 if the chain is intact, otherwise the 1-based number of the first bad line."""
    with _log_lock(path):
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")  # not splitlines(): U+2028, U+2029 and U+0085 are not line ends of this file
    return _first_bad_line(lines)


def _entry_hashes(lines):
    return [json.loads(line)["hash"] for line in lines if line.strip()]


def parse_anchor(text):
    """'N:HASH' -> (N, HASH). N counts entries (non-blank lines); 0:GENESIS is the empty log."""
    count, sep, digest = text.strip().partition(":")
    if not sep or not count.isdigit() or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("anchor must look like N:<64 lowercase hex digits>")
    return int(count), digest


def head(path):
    """(entry count, hash of the last entry) of an intact chain, for storing off-host as an anchor.

    Raises CorruptChainError if the chain does not verify: an anchor of a broken chain is useless.
    """
    with _log_lock(path):
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")  # not splitlines(): U+2028, U+2029 and U+0085 are not line ends of this file
    bad = _first_bad_line(lines)
    if bad:
        raise CorruptChainError(f"chain is broken at line {bad}; not printing an anchor")
    hashes = _entry_hashes(lines)
    return len(hashes), (hashes[-1] if hashes else GENESIS)


def verify_anchor(path, anchor):
    """Return (first bad line or 0, anchor_ok). anchor is 'N:HASH' or a (N, HASH) tuple."""
    count, digest = parse_anchor(anchor) if isinstance(anchor, str) else anchor
    with _log_lock(path):
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")  # not splitlines(): U+2028, U+2029 and U+0085 are not line ends of this file
    bad = _first_bad_line(lines)
    if bad:
        return bad, False
    hashes = _entry_hashes(lines)
    if count == 0:
        return 0, digest == GENESIS
    return 0, count <= len(hashes) and hashes[count - 1] == digest


def repair(path, confirm=False, now=None):
    """Move a damaged LAST line to quarantine/ and continue the chain with a RECOVERY entry.

    Returns (status, line): 'intact', 'needs-confirm', 'repaired', 'tampered' (the last line
    parses but its hash is wrong; never auto-repaired) or 'mid-chain' (damage before the last).
    """
    with _log_lock(path):
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")  # not splitlines(): U+2028, U+2029 and U+0085 are not line ends of this file
        bad = _first_bad_line(lines)
        if bad == 0:
            return "intact", 0
        nonblank = [i for i, ln in enumerate(lines, 1) if ln.strip()]
        if bad != nonblank[-1]:
            return "mid-chain", bad
        prev = GENESIS
        for ln in lines[:bad - 1]:
            if ln.strip():
                prev = json.loads(ln)["hash"]
        damaged = lines[bad - 1]
        if _line_status(damaged, prev) != "unparseable":
            return "tampered", bad
        if not confirm:
            return "needs-confirm", bad
        qdir = os.path.join(os.path.dirname(os.path.abspath(path)), "quarantine")
        os.makedirs(qdir, exist_ok=True)
        stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
        qpath = os.path.join(qdir, f"{os.path.basename(path)}.line{bad}.{stamp}.bad")
        with open(qpath, "x", encoding="utf-8") as q:
            q.write(damaged + "\n")
            q.flush()
            os.fsync(q.fileno())
        tmp = path + ".repair.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in lines[:bad - 1]))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        digest = hashlib.sha256(damaged.encode("utf-8")).hexdigest()
        _append_unlocked(path, _body("repair", f"RECOVERY: quarantined damaged line {bad}",
                                     f"sha256={digest}", now))
        return "repaired", bad


def main(argv):
    if len(argv) >= 5 and argv[1] == "append":
        append(argv[2], argv[3], argv[4], argv[5] if len(argv) > 5 else "")
        return 0
    if len(argv) == 3 and argv[1] == "verify":
        bad = verify(argv[2])
        print("OK: chain intact" if bad == 0 else f"BROKEN at line {bad}")
        return 0 if bad == 0 else 1
    if len(argv) == 5 and argv[1] == "verify" and argv[3] == "--anchor":
        try:
            bad, anchor_ok = verify_anchor(argv[2], argv[4])
        except FileNotFoundError:
            if argv[4].startswith("0:"):
                print("OK: no log yet, which matches an empty anchor")
                return 0
            print("ANCHOR MISMATCH: the log does not exist")
            return 4
        except UnicodeDecodeError:
            print("BROKEN: the log is not valid UTF-8")
            return 1
        except ValueError as exc:
            print(f"ERROR: {exc}")
            return 2
        if bad:
            print(f"BROKEN at line {bad}")
            return 1
        if not anchor_ok:
            print("ANCHOR MISMATCH: the log was rewritten or truncated before the anchored entry")
            return 4
        print("OK: chain intact and matches the anchor")
        return 0
    if len(argv) == 3 and argv[1] == "head":
        try:
            count, digest = head(argv[2])
        except (CorruptChainError, UnicodeDecodeError) as exc:
            print(f"BROKEN: {exc}")
            return 1
        except FileNotFoundError:
            print(f"0:{GENESIS}")
            return 0
        print(f"{count}:{digest}")
        return 0
    if len(argv) in (3, 4) and argv[1] == "repair":
        confirm = len(argv) == 4 and argv[3] == "--confirm"
        status, line = repair(argv[2], confirm=confirm)
        print(f"{status} (line {line})")
        if status in ("intact", "repaired"):
            return 0
        if status == "needs-confirm":
            print("Run again with --confirm to move the damaged last line to quarantine/.")
            return 1
        return 3
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
