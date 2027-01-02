"""Central bridge database — client registrations and per-caller state.

Design (settled 2026-12-31, user rulings):
- The bridge is a tool, like git or python. Its state lives in its own
  domain, not scattered into the projects it serves. Project repos hold
  only their own source and their shims.
- One central database (~/.mcp-bridge/bridge.db), SQLite, WAL mode.
  Bridge-owned; project repos never touch it. Holds CLIENTS ONLY — the
  alias -> workspace index.
- Per-caller artifacts live under ~/.mcp-bridge/clients/<alias>/:
  servers.db, wirelogs/<server>.db, allowlists/<server>.json.
  Server config is caller-specific: a complex server's spawn command can
  carry project state, so the bridge cannot know which parts are portable.
- The SHARED schema registry is the one thing spanning clients, safe to
  share because its key is (server, version, tool) — version is in the
  key, so clients on different versions never collide.
- Workspace path is INFORMATIONAL: where the project source lives, for
  human reference and generator shim placement. The bridge reads nothing
  from it at runtime.
- No CWD fallback. Register or halt, every invocation.

This module adds no tool logic and no error translation. It stores.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------- location

def bridge_home() -> Path:
    """The bridge's central state directory.

    Default: ~/.mcp-bridge/. Overridable via MCP_BRIDGE_HOME env var.
    Created on first access if it doesn't exist.
    """
    env = os.environ.get("MCP_BRIDGE_HOME")
    p = Path(env) if env else Path.home() / ".mcp-bridge"
    p.mkdir(parents=True, exist_ok=True)
    return p


def bridge_db_path() -> Path:
    """Central client registry database."""
    return bridge_home() / "bridge.db"


def client_dir(alias: str) -> Path:
    """Per-caller directory: servers.db, wirelogs/, allowlists/."""
    p = bridge_home() / "clients" / alias
    p.mkdir(parents=True, exist_ok=True)
    return p


def client_servers_db(alias: str) -> Path:
    return client_dir(alias) / "servers.db"


def client_wirelog_path(alias: str, server: str) -> Path:
    d = client_dir(alias) / "wirelogs"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{server}.db"


def client_allowlist_path(alias: str, server: str) -> Path:
    d = client_dir(alias) / "allowlists"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{server}.json"


def schema_registry_dir() -> Path:
    """SHARED across clients: deduped shapes + (server, version, tool) registry."""
    p = bridge_home() / "schema_registry"
    p.mkdir(parents=True, exist_ok=True)
    return p


def shapes_db_path() -> Path:
    return schema_registry_dir() / "shapes.db"


def shape_registry_db_path() -> Path:
    return schema_registry_dir() / "schema_registry.db"


def client_emit_payload_dir(alias: str) -> Path:
    """Resolve a client's registered emit-payload directory.

    HARD-REJECTS (raising ValueError) when:
      - no emit-payload path is registered for the alias,
      - the resolved path escapes the client's workspace,
      - the directory does not already exist.

    The bridge NEVER creates this directory: it is caller-facing evidence
    space inside the workspace, and "never creates" applies to it doubly.
    The caller creates the directory; the bridge only writes into it.
    """
    db = CentralDB()
    try:
        client = db.get_client(alias)
    finally:
        db.close()

    if client is None:
        raise ValueError(f"alias {alias!r} is not registered")

    rel = client.get("emit_payload_path")
    if not rel:
        raise ValueError(
            f"alias {alias!r} has no emit-payload directory registered. "
            f"Register one: mcp-bridge register --alias {alias} "
            f"--emit-payload <relpath> (the directory must already exist"
            f" inside the workspace)")

    workspace = Path(client["workspace"]).resolve()
    resolved = (workspace / rel).resolve()

    # Hard-reject any path that escapes the workspace.
    try:
        resolved.relative_to(workspace)
    except ValueError:
        raise ValueError(
            f"emit-payload path {rel!r} for alias {alias!r} resolves to "
            f"{resolved}, which is OUTSIDE the workspace {workspace}. "
            f"The emit-payload directory must be inside the workspace.")

    if not resolved.is_dir():
        raise ValueError(
            f"emit-payload directory {resolved} for alias {alias!r} does not "
            f"exist. The bridge never creates it — create the directory "
            f"yourself, then retry.")

    return resolved


# ---------------------------------------------------------------- schema

_CLIENTS_DDL = """
CREATE TABLE IF NOT EXISTS clients (
    alias             TEXT PRIMARY KEY,
    workspace         TEXT NOT NULL,
    registered        REAL NOT NULL,
    note              TEXT,
    emit_payload_path TEXT
);
"""

# Migration: add emit_payload_path to databases created before this column
# existed. SQLite supports ADD COLUMN; existing rows get NULL.
_MIGRATIONS = (
    ("emit_payload_path",
     "ALTER TABLE clients ADD COLUMN emit_payload_path TEXT"),
)

_SERVERS_DDL = """
CREATE TABLE IF NOT EXISTS servers (
    name               TEXT PRIMARY KEY,
    command            TEXT NOT NULL,
    expected_version   TEXT,
    auto_delete        TEXT,
    success_logging    INTEGER NOT NULL DEFAULT 0,
    schema_fingerprint TEXT
);
"""

# Migration: add schema_fingerprint to servers created before this column
# existed. SQLite supports ADD COLUMN; existing rows get NULL.
_SERVER_MIGRATIONS = (
    ("schema_fingerprint",
     "ALTER TABLE servers ADD COLUMN schema_fingerprint TEXT"),
)

# Shim-emission tracking: the bridge version stamped into the shims generated
# for a given (alias, server). One `generate` run stamps every shim from it,
# so the granularity is per-(alias, server), not per-tool. The bridge compares
# a shim's declared build version against the installed version and rejects
# mismatches before any other validation.
_SHIM_EMISSIONS_DDL = """
CREATE TABLE IF NOT EXISTS shim_emissions (
    alias      TEXT NOT NULL,
    server     TEXT NOT NULL,
    version    TEXT NOT NULL,
    emitted_at REAL NOT NULL,
    PRIMARY KEY (alias, server)
);
"""


# ---------------------------------------------------------------- errors

class ClientExistsError(RuntimeError):
    pass


class ClientNotFoundError(RuntimeError):
    pass


class ServerExistsError(RuntimeError):
    pass


class ServerNotFoundError(RuntimeError):
    pass


# ---------------------------------------------------------------- central DB

class CentralDB:
    """Bridge-central state: the alias -> workspace index (clients only)."""

    def __init__(self, path: Optional[Path] = None):
        self.path = path or bridge_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=5.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(_CLIENTS_DDL)
        self._conn.executescript(_SHIM_EMISSIONS_DDL)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Add columns introduced after a database was first created."""
        cols = {row[1] for row in
                self._conn.execute("PRAGMA table_info(clients)")}
        for col, ddl in _MIGRATIONS:
            if col not in cols:
                self._conn.execute(ddl)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.commit()
            self._conn.close()
            self._conn = None

    # -- clients -----------------------------------------------------------

    def register_client(self, alias: str, workspace: str,
                        note: Optional[str] = None,
                        emit_payload_path: Optional[str] = None) -> None:
        """Register a client. Halts if alias already exists (no silent
        overwrite). Literal strict == on alias — no normalization.

        `emit_payload_path` is a workspace-relative path to the directory
        where failed-emission payloads are written. It is NOT created here:
        the directory must already exist inside the workspace.
        """
        if not isinstance(alias, str) or not alias:
            raise ClientExistsError("alias must be a non-empty string")
        existing = self._conn.execute(
            "SELECT alias FROM clients WHERE alias=?", (alias,)).fetchone()
        if existing:
            raise ClientExistsError(
                f"alias {alias!r} is already registered; remove it first "
                f"or choose a different alias")
        self._conn.execute(
            "INSERT INTO clients (alias, workspace, registered, note, "
            "emit_payload_path) VALUES (?,?,?,?,?)",
            (alias, workspace, time.time(), note, emit_payload_path))
        self._conn.commit()

    def set_emit_payload_path(self, alias: str, rel_path: str) -> None:
        """(Re-)register a client's emit-payload path. Halts if the alias
        is unknown. The directory itself is NOT created."""
        if self.get_client(alias) is None:
            raise ClientNotFoundError(f"alias {alias!r} is not registered")
        self._conn.execute(
            "UPDATE clients SET emit_payload_path=? WHERE alias=?",
            (rel_path, alias))
        self._conn.commit()

    def get_client(self, alias: str) -> Optional[dict]:
        """Look up a client by alias. Returns dict or None."""
        row = self._conn.execute(
            "SELECT alias, workspace, registered, note, emit_payload_path "
            "FROM clients WHERE alias=?", (alias,)).fetchone()
        if row is None:
            return None
        return {"alias": row[0], "workspace": row[1],
                "registered": row[2], "note": row[3],
                "emit_payload_path": row[4]}

    def require_client(self, alias: str) -> dict:
        """Look up a client, halting loudly if unknown. Literal strict ==."""
        client = self.get_client(alias)
        if client is None:
            known = [c["alias"] for c in self.list_clients()]
            raise ClientNotFoundError(
                f"alias {alias!r} is not registered"
                + (f"; known aliases: {known}" if known
                   else "; no clients are registered yet — run:"
                        " mcp-bridge register --alias <name> --workspace <path>"))
        return client

    def list_clients(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT alias, workspace, registered, note, emit_payload_path "
            "FROM clients ORDER BY alias").fetchall()
        return [{"alias": r[0], "workspace": r[1], "registered": r[2],
                 "note": r[3], "emit_payload_path": r[4]} for r in rows]

    def remove_client(self, alias: str) -> None:
        """Remove a client registration. Halts if not found."""
        if self.get_client(alias) is None:
            raise ClientNotFoundError(f"alias {alias!r} is not registered")
        self._conn.execute("DELETE FROM clients WHERE alias=?", (alias,))
        self._conn.commit()

    # -- shim emissions -----------------------------------------------------

    def record_shim_emission(self, alias: str, server: str,
                             version: str) -> None:
        """Record the bridge version stamped into the shims generated for
        (alias, server). One `generate` run stamps every shim from it, so
        this is per-(alias, server), overwriting the previous emission."""
        self._conn.execute(
            "INSERT OR REPLACE INTO shim_emissions "
            "(alias, server, version, emitted_at) VALUES (?,?,?,?)",
            (alias, server, version, time.time()))
        self._conn.commit()

    def get_shim_emission(self, alias: str, server: str) -> Optional[dict]:
        """Return the last shim-emission record for (alias, server), or
        None if no shims have been generated for it."""
        row = self._conn.execute(
            "SELECT alias, server, version, emitted_at FROM shim_emissions "
            "WHERE alias=? AND server=?", (alias, server)).fetchone()
        if row is None:
            return None
        return {"alias": row[0], "server": row[1], "version": row[2],
                "emitted_at": row[3]}


# ---------------------------------------------------------------- servers DB

class ServersDB:
    """Per-caller server definitions. Caller-specific because a complex
    server's spawn command can carry project state — the bridge cannot know
    which parts are portable, so everything about a server is per-caller."""

    def __init__(self, alias: str, path: Optional[Path] = None):
        self.alias = alias
        self.path = path or client_servers_db(alias)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=5.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(_SERVERS_DDL)
        self._migrate_servers()
        self._conn.commit()

    def _migrate_servers(self) -> None:
        """Add columns introduced after a database was first created."""
        cols = {row[1] for row in
                self._conn.execute("PRAGMA table_info(servers)")}
        for col, ddl in _SERVER_MIGRATIONS:
            if col not in cols:
                self._conn.execute(ddl)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.commit()
            self._conn.close()
            self._conn = None

    def register_server(self, name: str, command: list[str],
                        expected_version: Optional[str] = None,
                        auto_delete: Optional[dict] = None,
                        success_logging: bool = False) -> None:
        """Register a server for this caller. Halts if it already exists.

        `success_logging` defaults to False: healthy-path events are NOT
        recorded unless explicitly toggled on.
        """
        if not isinstance(name, str) or not name:
            raise ServerExistsError("server name must be a non-empty string")
        if not isinstance(command, list) or not command:
            raise ServerExistsError(
                f"command must be a non-empty list of strings: {command!r}")
        existing = self._conn.execute(
            "SELECT name FROM servers WHERE name=?", (name,)).fetchone()
        if existing:
            raise ServerExistsError(
                f"server {name!r} is already registered for alias "
                f"{self.alias!r}")
        auto_json = json.dumps(auto_delete, sort_keys=True,
                               separators=(",", ":")) if auto_delete else None
        self._conn.execute(
            "INSERT INTO servers (name, command, expected_version, "
            "auto_delete, success_logging) VALUES (?,?,?,?,?)",
            (name, json.dumps(command), expected_version, auto_json,
             1 if success_logging else 0))
        self._conn.commit()

    def get_server(self, name: str) -> Optional[dict]:
        row = self._conn.execute(
            "SELECT name, command, expected_version, auto_delete, "
            "success_logging, schema_fingerprint FROM servers WHERE name=?",
            (name,)).fetchone()
        if row is None:
            return None
        return self._row_to_dict(row)

    def require_server(self, name: str) -> dict:
        """Look up a server, halting loudly if unknown. Literal strict ==."""
        srv = self.get_server(name)
        if srv is None:
            known = [s["name"] for s in self.list_servers()]
            raise ServerNotFoundError(
                f"server {name!r} is not registered for alias "
                f"{self.alias!r}"
                + (f"; known servers: {known}" if known
                   else "; no servers are registered — run:"
                        " mcp-bridge register-server --alias <alias>"
                        " --server <name> --command <cmd>"))
        return srv

    def list_servers(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT name, command, expected_version, auto_delete, "
            "success_logging, schema_fingerprint FROM servers "
            "ORDER BY name").fetchall()
        return [self._row_to_dict(r) for r in rows]

    def remove_server(self, name: str) -> None:
        if self.get_server(name) is None:
            raise ServerNotFoundError(
                f"server {name!r} is not registered for alias "
                f"{self.alias!r}")
        self._conn.execute("DELETE FROM servers WHERE name=?", (name,))
        self._conn.commit()

    @staticmethod
    def _row_to_dict(row) -> dict:
        return {
            "name": row[0],
            "command": json.loads(row[1]),
            "expected_version": row[2],
            "auto_delete": json.loads(row[3]) if row[3] else None,
            "success_logging": bool(row[4]),
            "schema_fingerprint": row[5],
        }

    # -- schema fingerprint --------------------------------------------------

    def set_schema_fingerprint(self, name: str, fingerprint: str) -> None:
        """Store the content fingerprint of this server's schema contract.

        Computed at import time from the full tool set (all tools' schemas,
        canonicalized, hashed together in deterministic order). Shims pass
        this fingerprint exclusively; the bridge checks it before schema
        validation. Fingerprint takes priority over version in all lookup
        paths.
        """
        if self.get_server(name) is None:
            raise ServerNotFoundError(
                f"server {name!r} is not registered for alias "
                f"{self.alias!r}")
        self._conn.execute(
            "UPDATE servers SET schema_fingerprint=? WHERE name=?",
            (fingerprint, name))
        self._conn.commit()

    def get_schema_fingerprint(self, name: str) -> Optional[str]:
        """Return the stored schema fingerprint for this server, or None if
        not yet imported (no fingerprint computed)."""
        row = self._conn.execute(
            "SELECT schema_fingerprint FROM servers WHERE name=?",
            (name,)).fetchone()
        if row is None:
            raise ServerNotFoundError(
                f"server {name!r} is not registered for alias "
                f"{self.alias!r}")
        return row[0]