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

Storage layout: one SQLite file per server, two tables:
  shapes   — the deduplicated shape bodies (shape_sha512 PRIMARY KEY, body)
  registry — per-tool, per-version pointer rows (tool, version -> shape)
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

from mcp_bridge.wirelog import canonical_bytes, sha512_of

REGISTRY_SCHEMA_VERSION = 1

_DDL = """
CREATE TABLE IF NOT EXISTS shapes (
    shape_sha512 TEXT PRIMARY KEY,
    body         TEXT NOT NULL,          -- canonical JSON of the shape
    imported_at  REAL NOT NULL,
    source_version TEXT NOT NULL         -- server version this import saw
);

CREATE TABLE IF NOT EXISTS registry (
    tool         TEXT NOT NULL,
    version      TEXT NOT NULL,
    shape_sha512 TEXT NOT NULL,
    imported_at  REAL NOT NULL,
    PRIMARY KEY (tool, version),
    FOREIGN KEY (shape_sha512) REFERENCES shapes(shape_sha512)
);
"""


class SchemaRegistryError(RuntimeError):
    """Fail-closed: an unregistered version/tool or an unresolvable pointer."""


class SchemaRegistry:
    def __init__(self, path: Path):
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
        """Register (tool, version) -> shape, accumulating and deduplicating.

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
            (shape_sha, body, __import__("time").time(), version))

        # Accumulate: the registry is a pointer per (tool, version). An
        # existing pointer for the same version is overwritten ONLY if the
        # shape changed — merge means accumulate, never silently drop.
        self._conn.execute(
            "INSERT OR REPLACE INTO registry (tool, version, shape_sha512, imported_at)"
            " VALUES (?,?,?,?)",
            (tool, version, shape_sha, __import__("time").time()))
        self._conn.commit()

        # Invalidate the lazy cache for this tool so the next call reloads.
        self._tool_cache.pop(tool, None)
        return shape_sha

    # -- lookup ------------------------------------------------------------

    def registered_versions(self, tool: str) -> list[str]:
        rows = self._conn.execute(
            "SELECT version FROM registry WHERE tool=? ORDER BY version",
            (tool,)).fetchall()
        return [r[0] for r in rows]

    def get_shape(self, tool: str, version: str) -> Any:
        """Resolve (tool, version) -> parsed schema. Fail-closed: an
        unregistered tool or version is a loud halt, never a fallback.
        The pointer is verified to resolve before use.
        """
        if tool in self._tool_cache and self._tool_cache[tool] == version:
            shape_sha = self._tool_cache[tool]
            body = self._shape_cache.get(shape_sha)
            if body is not None:
                return body

        row = self._conn.execute(
            "SELECT shape_sha512 FROM registry WHERE tool=? AND version=?",
            (tool, version)).fetchone()
        if row is None:
            known = self.registered_versions(tool)
            if not known:
                raise SchemaRegistryError(
                    f"tool {tool!r} has no registered schema at any version")
            raise SchemaRegistryError(
                f"tool {tool!r} has no registered schema for version {version!r};"
                f" registered versions: {known}")

        shape_sha = row[0]
        srow = self._conn.execute(
            "SELECT body FROM shapes WHERE shape_sha512=?", (shape_sha,)).fetchone()
        if srow is None:
            raise SchemaRegistryError(
                f"dangling pointer: registry ({tool!r}, {version!r}) -> "
                f"{shape_sha} but no shape body stored")

        body = json.loads(srow[0])
        self._shape_cache[shape_sha] = body
        self._tool_cache[tool] = version
        return body

    def shape_sha_for(self, tool: str, version: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT shape_sha512 FROM registry WHERE tool=? AND version=?",
            (tool, version)).fetchone()
        return row[0] if row else None