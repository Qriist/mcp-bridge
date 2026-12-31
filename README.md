# mcp-bridge

A generic stdio MCP client: one harness-side tool that lets ANY harness
without native MCP support drive ANY stdio MCP server over newline-delimited
JSON-RPC 2.0.

## Install

```bash
pip install -e .
```

This gives you two commands:

- `mcp-bridge` — the bridge itself
- `mcp-bridge-import` — seeds the allowlist and schema registry for a server

## Usage

The bridge resolves its workspace from the **current working directory**: it
reads `./servers.json` and writes `./wirelogs/`, `./allowlists/`, and
`./schema_registry/` there. Run it from each project's folder to get per-project
registries and evidence.

```bash
# Check a server is reachable and report its version
mcp-bridge uuid_md ping

# List the server's tools (also seeds the evidence import reads)
mcp-bridge uuid_md list

# Seed the allowlist + schema registry from the logged evidence
mcp-bridge-import uuid_md

# Call a tool. Arguments travel as a JSON file on disk, never inline.
mcp-bridge uuid_md call md_list_sections scratch/args.json

# Call with a corruption-free result readback (UTF-8 file, not stdout)
mcp-bridge uuid_md --result-file scratch/result.txt call md_get scratch/args.json

# Batch: ordered steps, aborts at first failure
mcp-bridge uuid_md batch scratch/ops.json
```

### Flags

- `--timeout SECONDS` — per-call timeout, default 120
- `--result-file PATH` — write each call's result text to PATH as UTF-8. In
  batch, each step writes to `PATH.<step>` unless the op carries its own
  `result_file`.

## Design

- **Registry-gated.** `servers.json` maps server names to spawn commands.
  Unknown name = loud halt. Duplicate keys = halt. No default branch.
- **Literal strict `==` gates.** Server name, tool name, verb — exact strings,
  no normalizing. A tool name is an address point; `"md_write "` is not
  `"md_write"`. Near-miss hints are report-only.
- **Schema-validated.** Arguments are checked against the server's own
  published `inputSchema`, cached per (tool, version) in a content-deduplicated
  store. Validate, never coerce or repair.
- **Fail-closed.** Unknown server, unknown tool, malformed args, unregistered
  version, dangling pointer — all halt loudly, naming the exact value.
- **Evidence-first.** The wirelog (SQLite, SHA-512 hash-chained) opens and
  commits `session_start` before the server is spawned.
- **Arguments as files.** Arguments travel as JSON files on disk, never through
  shell quoting. Results can be read back from a UTF-8 file via `--result-file`.

See `AGENTS.md` for the full design record and standing rules.