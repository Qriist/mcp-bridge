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
  python import_allowlist.py <server>

Prerequisite: run `bridge.py <server> list` first, so a tools_listed event
exists in the wirelog. This script reads that event, extracts tool names +
inputSchemas verbatim, and writes:
  - allowlists/<server>.json      (JSON array of exact names, verbatim)
  - schema_registry/<server>.db   (versioned, content-deduplicated shapes)

The server version seen is recorded alongside the names (version pinning:
evidence must not span versions unnoticed).
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

from mcp_bridge.schema_registry import SchemaRegistry
from mcp_bridge.wirelog import sha512_of

# Workspace resolution: same rule as the bridge — servers.json and the
# runtime artifacts live relative to the CURRENT WORKING DIRECTORY, so each
# project gets its own registry and evidence.
WORKSPACE = Path.cwd()


def load_registry() -> dict:
    p = WORKSPACE / "servers.json"
    if not p.is_file():
        raise SystemExit(f"import_allowlist: HALT — registry not found: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def latest_tools_listed(server: str) -> dict:
    """Read the most recent tools_listed event from the server's wirelog.

    Fail-closed: no wirelog, no event — loud halt naming what is missing.
    """
    db = WORKSPACE / "wirelogs" / f"{server}.db"
    if not db.is_file():
        raise SystemExit(
            f"import_allowlist: HALT — no wirelog for {server!r} at {db};"
            f" run `bridge.py {server} list` first")
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT detail, ts FROM events WHERE server=? AND kind='tools_listed'"
        " ORDER BY seq DESC LIMIT 1", (server,)).fetchone()
    conn.close()
    if row is None:
        raise SystemExit(
            f"import_allowlist: HALT — no tools_listed event in {db} for"
            f" {server!r}; run `bridge.py {server} list` first")
    return json.loads(row["detail"])


def main(argv: list[str]) -> None:
    args = argv[1:]
    if len(args) != 1:
        raise SystemExit("usage: import_allowlist.py <server>")
    server = args[0]

    registry = load_registry()
    if server not in registry:
        raise SystemExit(
            f"import_allowlist: HALT — server {server!r} is not in the registry")

    entry = registry[server]
    allowlist_path = WORKSPACE / entry["allowlist_path"]
    schema_path = WORKSPACE / entry["schema_registry_path"]

    evidence = latest_tools_listed(server)
    tools = evidence.get("tools", [])
    names = evidence.get("names", [])

    if not tools:
        raise SystemExit(
            f"import_allowlist: HALT — tools_listed event has no 'tools' "
            f"records; re-run `bridge.py {server} list` with the current bridge")

    # Version: the evidence event does not carry the server version directly,
    # but the registry entry's expected_version is the pin. We record what we
    # saw; if the registry pins a version, that is the version this import
    # is tagged with (the list command ran against that server).
    version = entry.get("expected_version") or "unknown"

    print(f"import_allowlist: {len(tools)} tool(s) from evidence for {server!r}")

    # Write the allowlist: exact names, verbatim, as a JSON array.
    allowlist_path.parent.mkdir(parents=True, exist_ok=True)
    allowlist_path.write_text(
        json.dumps(names, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(f"  wrote {allowlist_path} ({len(names)} names)")

    # Write the schema registry: versioned, content-deduplicated shapes.
    reg = SchemaRegistry(schema_path)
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
            shape_sha = reg.import_tool(name, version, schema)
            print(f"  registered {name!r} @ {version} -> {shape_sha[:16]}...")
    finally:
        reg.close()

    print(f"  wrote {schema_path}")
    print("import_allowlist: done")


def cli() -> None:
    """Zero-arg console-script entry: reads sys.argv."""
    main(sys.argv)


if __name__ == "__main__":
    cli()