"""Wirelog — the SQLite evidence store for the mcp-bridge.

Design (settled 2026-12-31, user rulings):
- Hybrid schema: one `events` table with indexed common columns plus a
  JSON `detail` payload column. No DDL generated from server-published
  shapes; the canonical schema JSON is the authoritative record.
- Append-only: SHA-512 hash chain across event rows (`prev_hash` column).
  Tampering or truncation is detectable after the fact. SHA-512 is the
  one algorithm everywhere, per standing rule.
- Per-server database file, WAL mode, busy timeout.
- Evidence before action: `open()` commits and verifies the session_start
  row BEFORE anything else happens; if it cannot, the bridge refuses to run.
- Reading B recording: healthy emissions are pin-only (path + sha512 +
  success); failed emissions carry the full payload.

This module adds no tool logic and no error translation. It talks nothing;
it records.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

# ---------------------------------------------------------------- constants

WIRELOG_SCHEMA_VERSION = 1

_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    session_id  TEXT    NOT NULL,
    server      TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    tool        TEXT,
    outcome     TEXT,
    payload     TEXT,               -- full payload, failed emissions only
    payload_sha512 TEXT,            -- canonical SHA-512 pin, all emissions
    prev_hash   TEXT,               -- SHA-512 of the previous event row
    detail      TEXT                -- JSON, per-kind fields
);

CREATE INDEX IF NOT EXISTS idx_events_server ON events(server);
CREATE INDEX IF NOT EXISTS idx_events_kind   ON events(kind);
CREATE INDEX IF NOT EXISTS idx_events_tool   ON events(tool);

-- Forensics view: denormalized, one row per FAILED emission. Joins the
-- failure row (schema_validation_failed / failure_payload) with the halt
-- row that points at it (via detail->>'$.failure_seq'), so forensics can
-- query a single table for everything needed to diagnose a bad packet:
-- what was delivered (payload), what rule it broke (errors), why the
-- bridge halted (halt message + code), and the addressable row pointers
-- for both. Healthy emissions are NOT in this view — they are pin-only
-- by design (Reading B), so there is no payload to diagnose.
CREATE VIEW IF NOT EXISTS forensics_failures AS
SELECT
    f.seq             AS failure_seq,
    f.ts              AS failure_ts,
    f.session_id      AS session_id,
    f.server          AS server,
    f.tool            AS tool,
    f.payload         AS delivered_payload,
    f.payload_sha512  AS payload_sha512,
    f.detail          AS failure_detail,
    h.seq             AS halt_seq,
    h.outcome         AS halt_code,
    json_extract(h.detail, '$.message')   AS halt_message,
    json_extract(h.detail, '$.failure_seq') AS halt_points_at
FROM events f
LEFT JOIN events h
    ON h.kind = 'halt'
    AND json_extract(h.detail, '$.failure_seq') = f.seq
WHERE f.kind IN ('schema_validation_failed', 'failure_payload');
"""


# ---------------------------------------------------------------- canonicalization

def canonical_bytes(obj: Any) -> bytes:
    """Canonical serialization of a JSON value: sorted keys, tight
    separators, UTF-8, no trailing whitespace. The whole dedup/pin scheme
    rests on this definition being stable; two identical schemas must
    produce identical bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha512_hex(data: bytes) -> str:
    """The one hash algorithm for this project. SHA-512, everywhere."""
    import hashlib
    return hashlib.sha512(data).hexdigest()


def sha512_of(obj: Any) -> str:
    """SHA-512 over the canonical bytes of a JSON value."""
    return sha512_hex(canonical_bytes(obj))


def _now() -> float:
    return time.time()


# ---------------------------------------------------------------- wirelog

class Wirelog:
    """Per-(caller, server) append-only evidence log, backed by SQLite.

    Opens (and commits a session_start row) before anything else; refuses
    to run if it cannot. Every event is chained: `prev_hash` is the SHA-512
    of the previous row's serialized fields, so the chain is verifiable
    end-to-end and truncation/tampering is detectable.

    Recording policy (user ruling 2026-12-31): the HEALTHY path is not
    recorded by default. `verbose=False` (the default) drops events marked
    `success=True` — schema_validated, the request pin, ok responses,
    args_read, args_pruned, per-step batch rows, ping, tools_listed.
    Failure-path events and session structure are ALWAYS recorded.
    The mechanism exists so success logging can be toggled on at will;
    the default keeps the everyday log small.
    """

    def __init__(self, path: Path, server: str, session_id: str,
                 verbose: bool = False):
        self.path = Path(path)
        self.server = server
        self.session_id = session_id
        self.verbose = verbose
        self._conn: Optional[sqlite3.Connection] = None
        # Serializes event()'s read-then-insert critical section. The SHA-512
        # hash chain requires strictly ordered inserts; without this lock, two
        # threads (e.g. the main thread and the stderr-drain daemon) could
        # both read the same chain head and fork it. See issue #14.
        self._lock = threading.Lock()
        self._open()

    # -- lifecycle ---------------------------------------------------------

    def _open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: the bridge's stderr-drain daemon thread
        # calls event() from a non-main thread (issue #14). SQLite's default
        # True rejects that cross-thread use with a ProgrammingError, killing
        # the drain thread and silently losing all subsequent stderr.
        #
        # Cross-thread use is safe HERE because event() holds self._lock
        # across its entire read-then-insert: the SHA-512 hash chain requires
        # strictly ordered inserts, and without the lock two threads could
        # both read the same chain head, compute the same prev_hash, and fork
        # the chain (demonstrated in scratch/_repro_race.py). The lock makes
        # the critical section atomic. WAL mode still permits concurrent
        # reads; the lock only serializes writes, which is what the chain
        # demands anyway.
        conn = sqlite3.connect(str(self.path), timeout=5.0,
                               check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.executescript(_EVENTS_DDL)
        conn.commit()
        self._conn = conn
        # Evidence before action: commit and verify session_start NOW,
        # before the server is spawned or anything else happens.
        self.event("session_start", session_id=self.session_id,
                   schema_version=WIRELOG_SCHEMA_VERSION)
        row = self._conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='session_start' "
            "AND session_id=?", (self.session_id,)).fetchone()
        if not row or row[0] < 1:
            raise RuntimeError(
                f"wirelog {self.path}: session_start row missing after commit")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.commit()
            self._conn.close()
            self._conn = None

    # -- events ------------------------------------------------------------

    def event(self, kind: str, *, tool: Optional[str] = None,
              outcome: Optional[str] = None,
              payload: Optional[Any] = None,
              payload_sha512: Optional[str] = None,
              detail: Optional[dict] = None,
              success: bool = False,
              **extra: Any) -> Optional[int]:
        """Append one event row. Returns its seq, or None if dropped.

        `payload` is recorded verbatim for FAILED emissions (Reading B);
        healthy emissions are pin-only. `payload_sha512` pins the canonical
        form of the payload for every emission that had one.

        `detail` is a dict of per-kind fields. `**extra` is merged into it
        (extra wins on collision), so both call styles work.

        `success=True` marks a healthy-path event. When `self.verbose` is
        False (the default), such events are DROPPED — not recorded. This
        is the toggle: the mechanism exists, the default is off. Failure-path
        and structural events pass `success=False` and are always recorded.
        """
        if success and not self.verbose:
            return None

        conn = self._conn
        if conn is None:
            raise RuntimeError("wirelog is closed")

        # The lock serializes the read-then-insert below. The SHA-512 hash
        # chain requires strictly ordered inserts: prev_hash is derived from
        # the latest committed row, so two threads inserting concurrently
        # without the lock could both read the same head and fork the chain
        # (issue #14, demonstrated in scratch/_repro_race.py). The lock makes
        # the critical section atomic. It is held only for the insert, not
        # for any external work, so contention is minimal.
        with self._lock:
            # Chain: prev_hash is the SHA-512 over the canonical bytes of the
            # previous row's STORED fields (ts included). Derived from stored
            # state on every insert, so it always matches what verify_chain()
            # recomputes — no in-memory cache to drift.
            row = conn.execute(
                "SELECT seq, ts, kind, detail FROM events "
                "ORDER BY seq DESC LIMIT 1").fetchone()
            if row:
                prev = sha512_of({
                    "seq": row[0], "ts": row[1], "kind": row[2],
                    "detail": json.loads(row[3]) if row[3] else None,
                })
            else:
                prev = sha512_hex(b"")

            merged = dict(detail) if detail else {}
            merged.update(extra)
            detail_json = json.dumps(
                merged, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False) if merged else None
            payload_json = (canonical_bytes(payload).decode("utf-8")
                            if payload is not None else None)

            cur = conn.execute(
                "INSERT INTO events (ts, session_id, server, kind, tool,"
                " outcome, payload, payload_sha512, prev_hash, detail)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (_now(), self.session_id, self.server, kind, tool, outcome,
                 payload_json, payload_sha512, prev, detail_json))
            conn.commit()
            seq = cur.lastrowid
            return seq

    # -- verification ------------------------------------------------------

    def verify_chain(self) -> tuple[bool, Optional[str]]:
        """Walk the chain end-to-end. Returns (ok, first_bad_seq_or_None).

        The verifier recomputes each row's hash from the STORED fields
        (ts included), which is why event() must not rely on its own
        in-memory _now() for the chain head.
        """
        conn = self._conn
        if conn is None:
            raise RuntimeError("wirelog is closed")
        rows = conn.execute(
            "SELECT seq, ts, kind, detail, prev_hash FROM events "
            "ORDER BY seq ASC").fetchall()
        expected_prev = sha512_hex(b"")
        for seq, ts, kind, detail_json, prev_hash in rows:
            if prev_hash != expected_prev:
                return False, seq
            detail = json.loads(detail_json) if detail_json else None
            expected_prev = sha512_of({"seq": seq, "ts": ts, "kind": kind,
                                       "detail": detail})
        return True, None