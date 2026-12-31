# mcp-bridge

A generic stdio MCP client: one harness-side tool that lets ANY harness
without native MCP support drive ANY stdio MCP server over newline-delimited
JSON-RPC 2.0.

## Install

```bash
pip install -e .
```

This gives you three commands:

- `mcp-bridge` — the bridge itself (verbs: `ping`, `list`, `call`, `batch`,
  `generate`)
- `mcp-bridge-import` — seeds the allowlist and schema registry for a server
- `mcp-bridge-generate-shims` — emits best-effort CLI shim templates for a
  server's tools, each paired with its verbatim source schema. Also available
  as the bridge verb: `mcp-bridge <server> generate --out DIR`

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

# Generate best-effort CLI shim templates + verbatim schemas (--out required)
mcp-bridge uuid_md generate --out shims/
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

## Generating shim templates

For projects that want per-tool CLI wrappers, the generator emits
**best-effort templates** — mechanical, correct-but-minimal starting points —
one per tool, each paired with its verbatim source schema. Two equivalent
invocations:

```bash
mcp-bridge uuid_md list                                # refresh evidence
mcp-bridge uuid_md generate --out shims/               # bridge verb
mcp-bridge-generate-shims uuid_md --out shims/         # standalone command
```

Both dispatch to the same generator module; the bridge verb does not spawn a
server (it reads the wirelog's `tools_listed` evidence directly).

`--out` has **no default**: shims are written only where you point them, so
multiple projects drive to their own locations. The output is:

```
shims/
  bridge_call.py            shared wrapper that invokes the bridge
  <tool>.py                 best-effort CLI shim template per tool
  <tool>.schema.json        the tool's inputSchema, verbatim
```

The generated shims are derived from the bridge's own logged `tools_listed`
evidence — the server's actual words, not a re-implementation. Each template
maps required properties to positional argv slots and optional properties to
`--kebab-case` flags with type coercion.

**They are templates, not finished tools.** They deliberately omit batching
and content-file ergonomics, which are convenience decisions the schema does
not state. Adapt them as needed. The `.schema.json` beside each shim is the
authoritative contract — it is the durable reference that outlives the bridge,
useful for anyone adapting the tooling to a different transport or a future
harness with native MCP support.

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

To diagnose a failure, query the **`forensics_failures`** view — one row per
failed emission, denormalized so you don't have to join the events table by
hand:

```sql
SELECT failure_seq, tool, delivered_payload, halt_code, halt_message
FROM forensics_failures
ORDER BY failure_seq DESC;
```

Each row gives you the addressable failure row (`failure_seq`), the full
malformed arguments (`delivered_payload`), the validation errors or failure
reason (`failure_detail`), and the halt that followed (`halt_seq`,
`halt_code`, `halt_message`). The halt row carries `detail.failure_seq`
pointing back at the payload row, and the view exposes it as
`halt_points_at`, so the link is bidirectional. Healthy emissions are
deliberately absent — they are pin-only, so there is no payload to diagnose.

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
- **Linked failures.** A failed emission writes two rows: the failure row
  holding the full malformed payload, and the halt row whose `detail.failure_seq`
  points back at it. The `forensics_failures` view denormalizes the join so one
  query returns everything needed to diagnose a bad packet.
- **Arguments as files.** Arguments travel as JSON files on disk, never through
  shell quoting. Results can be read back from a UTF-8 file via `--result-file`.

See `AGENTS.md` for the full design record and standing rules.