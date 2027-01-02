"""Schema registry — versioned, content-deduplicated schema store.

Design (settled 2026-12-31, user rulings):
- The canonicalized schema JSON is the AUTHORITATIVE record. No DDL is ever
  generated from a server-published shape; a hand-maintained transcription
  would drift invisibly from the source of truth.
- Shapes accumulate across imports (merge, never replace), de-duplicated by
  content: SHA-512 over the canonical bytes of the shape. Identical shapes
  share one body; registry entries hold pointers.
- Version-keyed per tool: the running server's version is read eagerly from
  the initialize handshake; shapes load lazily per tool on first use.
- Unregistered version or tool = HALT. Never a fallback.
- Pointers are verified to resolve before use; the resolved shape hash is
  pinned into the wirelog at validation time.

SHARED across all clients (user ruling 2026-12-31): this is the one artifact
that spans clients. It is safe to share because the key is
(server, tool, version) — version is in the key, so two clients on different
server versions point at different shapes and never collide. Dedup works
ACROSS clients: identical shapes from any caller collapse to one body.

Storage layout: one SQLite database, two tables:
  shapes   — the deduplicated shape bodies (shape_sha512 PRIMARY KEY, body)
  registry — per-server, per-tool, per-version pointer rows
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Optional

from mcp_bridge.wirelog import canonical_bytes, sha512_of

REGISTRY_SCHEMA_VERSION = 2

_DDL = """
CREATE TABLE IF NOT EXISTS shapes (
    shape_sha512 TEXT PRIMARY KEY,
    body         TEXT NOT NULL,          -- canonical JSON of the shape
    imported_at  REAL NOT NULL,
    source_version TEXT NOT NULL         -- server version this import saw
);

CREATE TABLE IF NOT EXISTS registry (
    server       TEXT NOT NULL,
    tool         TEXT NOT NULL,
    version      TEXT NOT NULL,
    shape_sha512 TEXT NOT NULL,
    imported_at  REAL NOT NULL,
    PRIMARY KEY (server, tool, version),
    FOREIGN KEY (shape_sha512) REFERENCES shapes(shape_sha512)
);

CREATE INDEX IF NOT EXISTS idx_registry_server ON registry(server);
"""


def compute_schema_fingerprint(tools: list[dict]) -> str:
    """SHA-512 fingerprint of a server's ENTIRE schema set, deterministic.

    Concatenates every tool's canonicalized inputSchema in deterministic
    order (sorted by tool name) and hashes the result. Same schema set →
    same fingerprint, regardless of the order the tools arrived in. A
    changed schema → a different fingerprint, which is the honest signal
    that the server's published contract moved.

    Used as the version key for version-less servers AND as the identity
    shims pass exclusively (--schema-fingerprint), so the shim's contract
    is content-addressed rather than label-addressed.
    """
    import hashlib
    from mcp_bridge.wirelog import canonical_bytes

    # Deterministic order: sort by tool name.
    named = sorted(
        ((t.get("name", ""), t.get("inputSchema")) for t in tools),
        key=lambda x: x[0])
    parts = []
    for name, schema in named:
        parts.append(canonical_bytes({"name": name, "schema": schema}))
    blob = b"".join(parts)
    return hashlib.sha512(blob).hexdigest()


class SchemaRegistryError(RuntimeError):
    """Fail-closed: an unregistered version/tool or an unresolvable pointer."""


class SchemaRegistry:
    """SHARED schema registry spanning all clients, keyed by
    (server, tool, version)."""

    def __init__(self, path: Path, server: str):
        self.server = server
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=5.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(_DDL)
        self._conn.commit()
        self._shape_cache: dict[str, Any] = {}   # shape_sha512 -> parsed body
        self._tool_cache: dict[str, str] = {}    # tool -> shape_sha512 (lazy)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.commit()
            self._conn.close()
            self._conn = None

    # -- import ------------------------------------------------------------

    def import_tool(self, tool: str, version: str, schema: Any) -> str:
        """Register (server, tool, version) -> shape, accumulating and
        deduplicating across all clients.

        Returns the shape_sha512 pointer. Identical shapes collapse to one
        body; a changed shape gets its own body and the version points at it.
        """
        if not isinstance(tool, str) or not tool:
            raise SchemaRegistryError(f"tool name must be a non-empty string: {tool!r}")
        if not isinstance(version, str) or not version:
            raise SchemaRegistryError(f"version must be a non-empty string: {version!r}")

        shape_sha = sha512_of(schema)
        body = canonical_bytes(schema).decode("utf-8")

        # Dedup: insert the shape body only if it isn't already stored.
        self._conn.execute(
            "INSERT OR IGNORE INTO shapes (shape_sha512, body, imported_at, source_version)"
            " VALUES (?,?,?,?)",
            (shape_sha, body, time.time(), version))

        # Accumulate: the registry is a pointer per (server, tool, version). An
        # existing pointer for the same version is overwritten ONLY if the
        # shape changed — merge means accumulate, never silently drop.
        self._conn.execute(
            "INSERT OR REPLACE INTO registry (server, tool, version, shape_sha512, imported_at)"
            " VALUES (?,?,?,?,?)",
            (self.server, tool, version, shape_sha, time.time()))
        self._conn.commit()

        # Invalidate the lazy cache for this tool so the next call reloads.
        self._tool_cache.pop(tool, None)
        return shape_sha

    # -- lookup ------------------------------------------------------------

    def registered_versions(self, tool: str) -> list[str]:
        rows = self._conn.execute(
            "SELECT version FROM registry WHERE server=? AND tool=? "
            "ORDER BY version",
            (self.server, tool)).fetchall()
        return [r[0] for r in rows]

    def get_shape(self, tool: str, version: str) -> Any:
        """Resolve (server, tool, version) -> parsed schema. Fail-closed: an
        unregistered tool or version is a loud halt, never a fallback.
        The pointer is verified to resolve before use.
        """
        cache_key = f"{tool}@{version}"
        if cache_key in self._tool_cache:
            shape_sha = self._tool_cache[cache_key]
            body = self._shape_cache.get(shape_sha)
            if body is not None:
                return body

        row = self._conn.execute(
            "SELECT shape_sha512 FROM registry WHERE server=? AND tool=? "
            "AND version=?",
            (self.server, tool, version)).fetchone()
        if row is None:
            known = self.registered_versions(tool)
            if not known:
                raise SchemaRegistryError(
                    f"tool {tool!r} has no registered schema for server "
                    f"{self.server!r} at any version")
            raise SchemaRegistryError(
                f"tool {tool!r} has no registered schema for server "
                f"{self.server!r} version {version!r};"
                f" registered versions: {known}")

        shape_sha = row[0]
        srow = self._conn.execute(
            "SELECT body FROM shapes WHERE shape_sha512=?", (shape_sha,)).fetchone()
        if srow is None:
            raise SchemaRegistryError(
                f"dangling pointer: registry ({self.server!r}, {tool!r}, "
                f"{version!r}) -> {shape_sha} but no shape body stored")

        body = json.loads(srow[0])
        self._shape_cache[shape_sha] = body
        self._tool_cache[cache_key] = version
        return body

    def shape_sha_for(self, tool: str, version: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT shape_sha512 FROM registry WHERE server=? AND tool=? "
            "AND version=?",
            (self.server, tool, version)).fetchone()
        return row[0] if row else None