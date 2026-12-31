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


# ---------------------------------------------------------------- schema

_CLIENTS_DDL = """
CREATE TABLE IF NOT EXISTS clients (
    alias      TEXT PRIMARY KEY,
    workspace  TEXT NOT NULL,
    registered REAL NOT NULL,
    note       TEXT
);
"""

_SERVERS_DDL = """
CREATE TABLE IF NOT EXISTS servers (
    name             TEXT PRIMARY KEY,
    command          TEXT NOT NULL,
    expected_version TEXT,
    auto_delete      TEXT,
    success_logging  INTEGER NOT NULL DEFAULT 0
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
        self._conn.commit()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.commit()
            self._conn.close()
            self._conn = None

    # -- clients -----------------------------------------------------------

    def register_client(self, alias: str, workspace: str,
                        note: Optional[str] = None) -> None:
        """Register a client. Halts if alias already exists (no silent
        overwrite). Literal strict == on alias — no normalization."""
        if not isinstance(alias, str) or not alias:
            raise ClientExistsError("alias must be a non-empty string")
        existing = self._conn.execute(
            "SELECT alias FROM clients WHERE alias=?", (alias,)).fetchone()
        if existing:
            raise ClientExistsError(
                f"alias {alias!r} is already registered; remove it first "
                f"or choose a different alias")
        self._conn.execute(
            "INSERT INTO clients (alias, workspace, registered, note) "
            "VALUES (?,?,?,?)",
            (alias, workspace, time.time(), note))
        self._conn.commit()

    def get_client(self, alias: str) -> Optional[dict]:
        """Look up a client by alias. Returns dict or None."""
        row = self._conn.execute(
            "SELECT alias, workspace, registered, note FROM clients "
            "WHERE alias=?", (alias,)).fetchone()
        if row is None:
            return None
        return {"alias": row[0], "workspace": row[1],
                "registered": row[2], "note": row[3]}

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
            "SELECT alias, workspace, registered, note FROM clients "
            "ORDER BY alias").fetchall()
        return [{"alias": r[0], "workspace": r[1], "registered": r[2],
                 "note": r[3]} for r in rows]

    def remove_client(self, alias: str) -> None:
        """Remove a client registration. Halts if not found."""
        if self.get_client(alias) is None:
            raise ClientNotFoundError(f"alias {alias!r} is not registered")
        self._conn.execute("DELETE FROM clients WHERE alias=?", (alias,))
        self._conn.commit()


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
        self._conn.commit()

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
            "success_logging FROM servers WHERE name=?", (name,)).fetchone()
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
            "success_logging FROM servers ORDER BY name").fetchall()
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
        }