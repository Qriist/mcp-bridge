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

## Adding an MCP server

The bridge is generic by design: adding a new server is a registry entry plus
an import — never bespoke code.

**1. Register it.** Add an entry to `servers.json`:

```json
{
  "some_server": {
    "command": ["some-server-mcp"],
    "expected_version": "1.2.3",
    "allowlist_path": "allowlists/some_server.json",
    "schema_registry_path": "schema_registry/some_server.db",
    "auto_delete": { "default": true, "tools": [] }
  }
}
```

The bridge refuses to run an entry missing `allowlist_path` or
`schema_registry_path` — "no allowlist" is a decision, not a mode to fall
into. `expected_version` is the pin; a mismatch is a logged warning, never
silent. `auto_delete` is a fixed-schema object (`default` bool + `tools` list
of exact names); unknown keys halt.

**2. Generate the evidence.** Run `list` so the bridge logs the server's
actual `tools/list` response:

```bash
mcp-bridge some_server list
```

This spawns the server, completes the handshake, and records a `tools_listed`
event in `wirelogs/some_server.db` carrying every tool's name **and**
`inputSchema` verbatim.

**3. Import the allowlist + schemas.** Seed the gate and the schema store
from that evidence:

```bash
mcp-bridge-import some_server
```

This reads the `tools_listed` event and writes `allowlists/some_server.json`
(exact names, verbatim) and `schema_registry/some_server.db` (version-keyed,
content-deduplicated shapes). Done — the server is callable.

**Verify:**

```bash
mcp-bridge some_server ping
mcp-bridge some_server call some_tool scratch/args.json
```

### Picking up new tools from an existing server

If a server publishes new tools (a new version, new capabilities), the bridge
needs no code change. Re-run the import:

```bash
mcp-bridge uuid_md list          # regenerate evidence against the new version
mcp-bridge-import uuid_md        # accumulate the new tool's shape
```

The import **merges and accumulates**: it registers each tool's shape against
the version it saw, de-duplicates identical shapes, and never overwrites
existing versions. Old versions' shapes stay on disk as evidence. If you call
with a version that has no registered shape, the bridge halts — fail-closed,
never a fallback to a nearest version.

## Instructions for an AI assistant

If you are an AI working in a project that uses mcp-bridge, this is your
briefing:

**Workspace.** Run the bridge from this project's folder. It reads
`./servers.json` and writes `./wirelogs/`, `./allowlists/`, and
`./schema_registry/` here — this project gets its own registry and evidence,
isolated from other projects.

**Calling a tool.** Write the arguments to a JSON file, then:

```bash
mcp-bridge <server> call <tool> <args_file.json>
```

Never put arguments on the command line. Arguments travel as files on disk,
never through shell quoting.

**Reading results reliably.** Add `--result-file <path>` and read the result
back from that file:

```bash
mcp-bridge <server> --result-file <path> call <tool> <args_file.json>
```

The result is written as UTF-8 to the file, immune to shell/codepage
mangling. Stdout is best-effort; the file and the wirelog are the witnesses.
(For projects with non-ASCII content — literary corpora, accented text, CJK —
this is the path. Do not trust stdout decoding.)

**Batch.** `mcp-bridge <server> batch <ops_file.json>` runs ordered steps and
aborts at the first failure. Remaining steps are recorded as not-run.

**If a call fails.** The wirelog (`wirelogs/<server>.db`) and the args file
are your witnesses. Do not trust your own recall of what was sent — the
wirelog and the disk are the ground truth. A failed emission keeps its full
payload in the wirelog and its args file on disk; a healthy emission is
pin-only (SHA-512) and its args file is pruned.

**Adding a server.** Add an entry to `servers.json`, then:

```bash
mcp-bridge <server> list
mcp-bridge-import <server>
```

**Picking up new tools.** Re-run those two commands. The bridge never needs
code changes — it is generic by design.

**The gates are strict.** Tool names are matched with literal strict `==`;
`"md_write "` is not `"md_write"`. If a call halts on a name, the name is
wrong — do not "fix" it by normalizing. The halt names the exact offending
value and may offer a report-only near-miss hint.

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