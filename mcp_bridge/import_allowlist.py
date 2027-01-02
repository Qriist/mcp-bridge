"""import_allowlist.py — separate script, per the settled posture rule.

The bridge "talks, it records, it halts. It never creates, repairs, or
retries." Importing writes config files (allowlist + schema registry), so
it lives OUTSIDE the bridge. This script is unambiguously a config tool.

Derivation (settled): names AND schemas come from the bridge's OWN logged
`tools_listed` evidence — not a re-implemented MCP client, so there is no
second place bugs can live, and the allowlist is demonstrably derived from
evidence: you can audit where each name came from, and each schema is the
server's own words, verbatim.

Usage:
  mcp-bridge-import --alias <alias> <server>

Prerequisite: run `mcp-bridge --alias <alias> <server> list` first, so a
tools_listed event exists in that caller's wirelog. This script reads that
event, extracts tool names + inputSchemas verbatim, and writes:
  - ~/.mcp-bridge/clients/<alias>/allowlists/<server>.json
        (JSON array of exact names, verbatim)
  - ~/.mcp-bridge/schema_registry/schema_registry.db
        (SHARED across clients; versioned, content-deduplicated shapes)

The server version seen is recorded alongside the names (version pinning:
evidence must not span versions unnoticed).

NOTE: success logging is OFF by default, so `tools_listed` is only recorded
when the caller's server config has success_logging enabled. If the wirelog
has no tools_listed event, enable it, re-run `list`, then import.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

from mcp_bridge.central_db import (CentralDB, ClientNotFoundError,
                                   ServersDB, ServerNotFoundError,
                                   client_allowlist_path,
                                   client_wirelog_path,
                                   shape_registry_db_path)
from mcp_bridge.schema_registry import SchemaRegistry


def latest_tools_listed(alias: str, server: str) -> dict:
    """Read the most recent tools_listed event from this caller's wirelog.

    Fail-closed: no wirelog, no event — loud halt naming what is missing.
    """
    db = client_wirelog_path(alias, server)
    if not db.is_file():
        raise SystemExit(
            f"import_allowlist: HALT — no wirelog for alias {alias!r} / "
            f"server {server!r} at {db}; run"
            f" `mcp-bridge --alias {alias} {server} list` first")
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT detail FROM events WHERE kind='tools_listed'"
        " ORDER BY seq DESC LIMIT 1").fetchone()
    conn.close()
    if row is None:
        raise SystemExit(
            f"import_allowlist: HALT — no tools_listed event in {db} for"
            f" alias {alias!r} / server {server!r}."
            f"\n  Success logging is OFF by default, so tools_listed is not"
            f" recorded unless enabled."
            f"\n  Enable it in the server config, re-run"
            f" `mcp-bridge --alias {alias} {server} list`, then import again.")
    return json.loads(row["detail"])


def main(argv: list[str]) -> None:
    args = argv[1:]

    # --alias <alias> <server>
    if "--alias" not in args:
        raise SystemExit(
            "usage: mcp-bridge-import --alias <alias> <server>\n"
            "  --alias is required (no CWD fallback).")
    idx = args.index("--alias")
    if idx + 1 >= len(args):
        raise SystemExit("import_allowlist: HALT — --alias requires a value")
    alias = args[idx + 1]
    rest = args[:idx] + args[idx + 2:]
    if not rest:
        raise SystemExit(
            f"usage: mcp-bridge-import --alias {alias} <server>")
    server = rest[0]

    # Resolve alias + server through the central DB (fail-closed).
    db = CentralDB()
    srv_db: ServersDB | None = None
    try:
        try:
            db.require_client(alias)
        except ClientNotFoundError as e:
            raise SystemExit(f"import_allowlist: HALT — {e}")
        srv_db = ServersDB(alias)
        try:
            srv_db.require_server(server)
        except ServerNotFoundError as e:
            raise SystemExit(f"import_allowlist: HALT — {e}")
        finally:
            srv_db.close()
    finally:
        db.close()

    allowlist_file = client_allowlist_path(alias, server)
    registry_file = shape_registry_db_path()

    evidence = latest_tools_listed(alias, server)
    tools = evidence.get("tools", [])
    names = evidence.get("names", [])

    if not tools:
        raise SystemExit(
            f"import_allowlist: HALT — tools_listed event has no 'tools' "
            f"records; re-run `mcp-bridge --alias {alias} {server} list`")

    version = evidence.get("version") or "unknown"

    # Compute the schema fingerprint FIRST: SHA-512 over the entire tool
    # set's canonicalized schemas, deterministic order. This is the
    # content-addressed identity shims pass exclusively, and it is the
    # REGISTRY KEY (the fingerprint takes priority over version in all
    # lookup paths). The server-reported version is kept for human
    # legibility and the mismatch warning, but the registry rows are keyed
    # by fingerprint.
    from mcp_bridge.schema_registry import compute_schema_fingerprint
    fingerprint = compute_schema_fingerprint(tools)

    print(f"import_allowlist: {len(tools)} tool(s) from evidence for "
          f"alias {alias!r} / server {server!r} @ {version}")
    print(f"  schema fingerprint: {fingerprint[:32]}...")

    # Write the allowlist: exact names, verbatim, as a JSON array.
    allowlist_file.parent.mkdir(parents=True, exist_ok=True)
    allowlist_file.write_text(
        json.dumps(names, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(f"  wrote {allowlist_file} ({len(names)} names)")

    # Write the SHARED schema registry: keyed by FINGERPRINT (the
    # content-addressed identity), content-deduplicated shapes.
    reg = SchemaRegistry(registry_file, server)
    try:
        for t in tools:
            name = t.get("name")
            schema = t.get("inputSchema")
            if not isinstance(name, str) or not name:
                raise SystemExit(
                    f"import_allowlist: HALT — tool record missing name: {t!r}")
            if schema is None:
                raise SystemExit(
                    f"import_allowlist: HALT — tool {name!r} has no inputSchema")
            shape_sha = reg.import_tool(name, fingerprint, schema)
            print(f"  registered {name!r} @ {fingerprint[:16]}... "
                  f"-> {shape_sha[:16]}...")
    finally:
        reg.close()

    print(f"  wrote {registry_file} (shared)")

    # Store the fingerprint in the server registration for the mismatch
    # check and for shims to bake in.
    srv_db = ServersDB(alias)
    try:
        srv_db.set_schema_fingerprint(server, fingerprint)
    finally:
        srv_db.close()

    print("import_allowlist: done")


def cli() -> None:
    """Zero-arg console-script entry: reads sys.argv."""
    main(sys.argv)


if __name__ == "__main__":
    cli()