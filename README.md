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
  `generate`, plus the management verbs `register`, `register-server`,
  `deregister`, `clients list`, `servers list`)
- `mcp-bridge-import` — seeds the allowlist and schema registry for a server
- `mcp-bridge-generate-shims` — emits best-effort CLI shim templates for a
  server's tools, each paired with its verbatim source schema. Also available
  as the bridge verb: `mcp-bridge --alias <name> <server> generate --out DIR`.
  Hard-rejects unless the alias has a valid `--emit-payload` registration.

## Where state lives

**The bridge is a tool, like git or python. Its state lives in its own
central domain, not in the projects it serves.**

All bridge state lives under `~/.mcp-bridge/` (override with the
`MCP_BRIDGE_HOME` env var):

```
~/.mcp-bridge/
  bridge.db                          # clients: alias -> workspace
  clients/
    <alias>/
      servers.db                     # this caller's server definitions
      wirelogs/<server>.db           # this caller's evidence
      allowlists/<server>.json       # this caller's gate decisions
  schema_registry/
    schema_registry.db               # SHARED: deduped shapes, keyed
                                     # (server, tool, version)
```

**A project repo contains only its own source and its shims.** No bridge
files, no wirelogs, no allowlists — nothing the bridge needs to operate is
dropped into the project.

The `workspace` path recorded at registration is **informational**: it notes
where the project source lives, for human reference and for the generator to
place shims. The bridge reads nothing from it at runtime.

## Getting started

Register yourself as a client, then register the server you want to drive:

```bash
# One-time: register this project as a client
mcp-bridge register --alias myproject --workspace F:\Projects\myproject

# Register a server for that client
mcp-bridge register-server --alias myproject --server uuid_md \
    --command uuid-md-mcp --expected-version 0.16.0

# Generate the evidence, then seed the allowlist + schemas
mcp-bridge --alias myproject uuid_md list
mcp-bridge-import --alias myproject uuid_md

# Now call tools
mcp-bridge --alias myproject uuid_md call md_list_sections args.json
```

### Emit-payload: failed-emission evidence files

A client can register a directory — inside its workspace — where every
**failed emission's** full payload is written:

```bash
mkdir payloads                       # the bridge never creates it
mcp-bridge register --alias myproject --workspace F:\Projects\myproject \
    --emit-payload payloads
```

On any call failure, the delivered arguments are written verbatim to
`payloads/<TIMESTAMP>_<SERVER>_<TOOL>_<SEQ>.json`, where `<SEQ>` is the
wirelog row that recorded the same payload — the filename links straight back
to the evidence. Successes write nothing (Reading B: healthy emissions are
pin-only). Batch pre-flight failures are excluded (nothing was delivered).

Emission failure is an anomaly, never fatal: the wirelog already holds the
payload, so a failed file write does not turn a halted run into a crash.

Generated shims pass `--require-emit-payload`, a **fail-fast assertion**: the
bridge verifies the registration is satisfiable at startup, before any work —
so a broken evidence channel is discovered immediately, not at the moment a
failure artifact was needed. `mcp-bridge-generate-shims` hard-rejects if the
registration is missing or invalid, because shipping shims whose evidence
channel is known-broken would be shipping a tool that cannot provide
forensics.

Inspect what you've registered:

```bash
mcp-bridge clients list
mcp-bridge servers list --alias myproject
```

Remove a registration when you no longer need it:

```bash
# Remove one server
mcp-bridge deregister --alias myproject --server uuid_md

# Remove the whole client
mcp-bridge deregister --alias myproject
```

`deregister` removes the **registration only**. The per-caller runtime
artifacts — wirelogs and allowlists under `~/.mcp-bridge/clients/<alias>/` —
are evidence, and the bridge does not delete evidence on request. Remove
those deliberately, if at all.

## Usage

**`--alias` is required on every server invocation.** There is no CWD
fallback: register a client, or the bridge halts.

```bash
# Check a server is reachable and report its version
mcp-bridge --alias myproject uuid_md ping

# List the server's tools (generates the evidence import reads)
mcp-bridge --alias myproject uuid_md list

# Call a tool. Arguments travel as a JSON file on disk, never inline.
mcp-bridge --alias myproject uuid_md call md_list_sections args.json

# Call with a corruption-free result readback (UTF-8 file, not stdout)
mcp-bridge --alias myproject uuid_md --result-file result.txt \
    call md_get args.json

# Batch: ordered steps, aborts at first failure
mcp-bridge --alias myproject uuid_md batch ops.json

# Generate best-effort CLI shim templates + verbatim schemas
mcp-bridge --alias myproject uuid_md generate --out shims/

# Inspect the wirelog — readable table, no SQL, no server spawn
mcp-bridge --alias myproject uuid_md log --last 10
mcp-bridge --alias myproject uuid_md log --failures
mcp-bridge --alias myproject uuid_md log --forensics
```

### Flags

- `--timeout SECONDS` — per-call timeout, default 120
- `--result-file PATH` — write each call's result text to PATH as UTF-8. In
  batch, each step writes to `PATH.<step>` unless the op carries its own
  `result_file`.
- `--require-emit-payload` — assert (at startup) that this alias's
  emit-payload registration is satisfiable. Used by generated shims.
- `--strict-version` — a version-pin mismatch **halts** instead of warning.
  Opt-in, for forensic and reproducibility contexts where evidence must not
  span versions. Default behavior is unchanged (warn and proceed).

## Recording policy

**Success logging is OFF by default.** The wirelog records failures and
session structure always; healthy-path events are recorded only when the
caller's server config enables `success_logging`.

Always recorded:
- `session_start`, `command`, `spawn`, `initialized` — session structure
- Every failure: `halt`, `failure_payload`, `schema_validation_failed`,
  error-outcome `response`, `batch_abort`, `batch_preflight_failed`,
  anomalies, version warnings
- `tools_listed` — import evidence, not success logging

Recorded only when `success_logging` is on:
- `schema_validated`, the `request` pin, ok-outcome `response`, `args_read`,
  `args_pruned`, `batch_step_start`, `batch_step_ok`, `ping`

The mechanism exists so success logging can be toggled on at will — for a
run where you want the full record, or to demonstrate a clean streak. The
default keeps the everyday log small.

## Adding an MCP server

The bridge is generic by design: adding a new server is a registration — never
bespoke code.

**1. Register the server** for your client:

```bash
mcp-bridge register-server --alias myproject --server some_server \
    --command some-server-mcp --expected-version 1.2.3
```

Server config is **caller-specific by design**: a complex server's spawn
command can carry project state, so the bridge cannot know which parts are
portable. Everything about a server belongs to the caller who declared it.

**2. Generate the evidence:**

```bash
mcp-bridge --alias myproject some_server list
```

This spawns the server, completes the handshake, and records a `tools_listed`
event carrying every tool's name, `inputSchema` verbatim, and the server
version.

**3. Import the allowlist + schemas:**

```bash
mcp-bridge-import --alias myproject some_server
```

This writes the allowlist (exact names, verbatim) and registers each tool's
shape in the shared schema registry under `(server, tool, version)`.

**Verify:**

```bash
mcp-bridge --alias myproject some_server ping
mcp-bridge --alias myproject some_server call some_tool args.json
```

### Picking up new tools from an existing server

If a server publishes new tools, re-run steps 2 and 3. The import **merges and
accumulates**: it registers each tool's shape against the version it saw,
de-duplicates identical shapes, and never overwrites existing versions. If you
call with a version that has no registered shape, the bridge halts —
fail-closed, never a fallback to a nearest version.

## Generating shim templates

The generator emits **best-effort templates** — mechanical, correct-but-minimal
starting points — one per tool, each paired with its verbatim source schema.
Two equivalent invocations:

```bash
mcp-bridge --alias myproject some_server list          # refresh evidence
mcp-bridge --alias myproject some_server generate --out shims/   # bridge verb
mcp-bridge-generate-shims --alias myproject some_server --out shims/
```

`--alias` and `--out` are both **required** — no defaults. Shims are written
only where you point them. The output is:

```
shims/
  bridge_call.py            shared wrapper carrying the ALIAS
  <tool>.py                 best-effort CLI shim template per tool
  <tool>.schema.json        the tool's inputSchema, verbatim
```

**The shims are portable by identity, not location.** Each carries the caller's
`ALIAS` and invokes `mcp-bridge --alias <alias> ...` with no cwd override, so
the bridge resolves its own state from the central registry. Generating shims
in one project and consuming them from another works correctly — the alias,
not a baked path, determines which client's state is used.

**They are templates, not finished tools.** They deliberately omit batching,
which is a convenience decision the schema does not state. Adapt them as
needed. The `.schema.json` beside each shim is the authoritative contract —
the durable reference that outlives the bridge.

**Long content: use `--content-file`.** Never pass long text through the
command line — the shell mangles em-dashes, quotes, and non-ASCII, and
dropped fragments are a known failure class. Every generated shim accepts
`--content-file <path>`, where the named file IS the complete args payload
(JSON):

```bash
python shims/md_append.py --content-file packet.json
```

The shim reads the packet verbatim and passes its path to the bridge, so the
shell carries only the (short, ASCII) path and the content never touches the
command line. `--content-file` is mutually exclusive with the positional/flag
inputs — the packet IS the whole payload. On success the packet is pruned per
the normal auto-delete toggle, exactly like any args file. Short content can
still use the positional inputs.

**Version stamping and skew rejection.** Every generated shim records the
bridge version it was built against (`SHIM_VERSION` in `bridge_call.py`) and
passes it to the bridge via `--shim-version` on every invocation. The bridge
checks this **first**, before alias resolution, server resolution, or any
other validation — because a version-mismatched shim's behavior is undefined
(it assumes flag names, output shapes, prune rules, and packet semantics from
a bridge that may have changed). On any mismatch (shim older OR newer than
the installed bridge), the bridge halts and instructs the agent to
**regenerate the shims from scratch**. The emission is recorded in the central
DB per (alias, server), so it is auditable.

A content packet (`--content-file`) does **not** need to be deleted on a
version rejection: the packet is caller data, orthogonal to the shim version.
Regenerate the shims, then reuse the packet.

**Freshly generated shims are DISABLED.** Every generated shim carries an
early-return guard that halts loudly on invocation, before any argument
processing:

```
UNVERIFIED SHIM: md_append has not been reconciled against its schema.
Read md_append.schema.json, confirm the argument shapes, then remove this
guard from the shim. You are authorized to rebuild it without requesting
permission.
```

The guard is plain code in the generated file — no marker files, no database
state. To reconcile: read the tool's `.schema.json`, confirm the argument
shapes match the live server, then delete the guard block from the shim. The
agent who receives the halt is **authorized to rebuild the shim without
requesting permission**. Regenerating shims re-installs the guard —
regeneration IS the reset, so any bridge upgrade or schema change
invalidates prior reconciliation.

**Schema fingerprinting.** At import time, the bridge computes a SHA-512
fingerprint over the server's *entire* schema set (all tools' schemas,
canonicalized, hashed together in deterministic order). This fingerprint is
the content-addressed identity of the server's published contract:

- It is stored per `(alias, server)` in the central DB.
- **Shims pass it exclusively** (`--schema-fingerprint`), so there is no
  guessing about which key to use. The fingerprint takes priority over the
  server-reported version in all lookup paths.
- On mismatch, the bridge halts: the schema contract has changed, the shim
  must be regenerated. Content packets are unaffected (caller data).
- The server-reported version is kept for human legibility and the
  mismatch warning, but the registry rows and shim identity are keyed by
  fingerprint.

This solves the version-less-server problem (a server reporting no version
still gets a unique, content-addressed key) and makes the shim's contract
verifiable: if the schema changes, the fingerprint changes, and old shims
are rejected before they can fire against a stale contract.

## Instructions for an AI assistant

If you are an AI working in a project that uses mcp-bridge, this is your
briefing:

**Registration is per-project.** The bridge needs no files in your repo.
Register your project as a client once, then register the servers you drive.

**`--alias` is mandatory.** Every invocation carries it. There is no CWD
fallback — if the alias is missing or unknown, the bridge halts. Do not try to
work around it.

**Calling a tool.** Write the arguments to a JSON file, then:

```bash
mcp-bridge --alias <alias> <server> call <tool> <args_file.json>
```

Never put arguments on the command line. Arguments travel as files on disk,
never through shell quoting.

**Reading results reliably.** Add `--result-file <path>` and read the result
back from that file:

```bash
mcp-bridge --alias <alias> <server> --result-file <path> call <tool> <args_file.json>
```

The result is written as UTF-8 to the file, immune to shell/codepage
mangling. Stdout is best-effort; the file and the wirelog are the witnesses.
(For projects with non-ASCII content — literary corpora, accented text, CJK —
this is the path. Do not trust stdout decoding.)

**Batch.** `mcp-bridge --alias <alias> <server> batch <ops_file.json>` runs
ordered steps and aborts at the first failure. A pre-flight pass catches
structural mistakes in the ops file before the server spawns, reporting all
problems at once. Every batch ends with a machine-parseable summary line on
**stdout**:

```
BATCH_SUMMARY: {"total": 2, "ok": 2, "failed": 0, "failed_ops": [], "failed_tools": []}
```

On failure it carries the failed step, tool, and halt linkage:

```
BATCH_SUMMARY: {"total": 2, "ok": 1, "failed": 1, "failed_ops": [1], "failed_tools": ["md_list_sections"], "halt_code": "batch_call_failed", "failure_seq": 668}
```

The summary is structural only — counts, the failed step index, the failed
tool name, and the wirelog linkage. It does not extract tool-result
semantics (uuids etc.); that is the caller's domain. **stderr stays the error
signal only** — the halt message — so the agent reads the full picture from
stdout whether the batch succeeded or failed.

**Inspecting the wirelog.** `mcp-bridge --alias <alias> <server> log` renders
events as a readable table — no SQL, and no server spawn (the wirelog exists
to be inspected after runs, including failed ones where the server may be
gone). Flags: `--last N` (default 20), `--failures` (failure-related events
only), `--tool NAME` (literal strict `==`), `--forensics` (the
`forensics_failures` view: failure/halt pairs with delivered payload and
code). The log command is read-only — it adds no rows to the log it reads.

**If a call fails.** The wirelog and the args file are your witnesses. Do not
trust your own recall of what was sent. A failed emission keeps its full
payload in the wirelog and its args file on disk. Query the
**`forensics_failures`** view for one-row-per-failure diagnosis:

```sql
SELECT failure_seq, tool, delivered_payload, halt_code, halt_message
FROM forensics_failures
ORDER BY failure_seq DESC;
```

The wirelog lives at `~/.mcp-bridge/clients/<alias>/wirelogs/<server>.db`.

**Structured error codes pass through.** When a server returns a structured
error (`structuredContent` with a `code`, as uuid_md does), the bridge carries
it through verbatim — it does not re-wrap or curate it:

- The **halt message** names the code: `HALT — call_failed: call to
  'md_get' returned error [not_found]: ...`
- The **wirelog** response event records `structuredContent` (and
  `resultType`) when present, so the evidence is a complete witness.
- The **result file** (`--result-file`) carries the server's RAW result frame
  verbatim as JSON — `content`, `structuredContent`, `resultType`, everything
  the server sent — so a caller branching on the code reads the server's own
  words via `json.loads`, not prose. **On failure** the same holds: if the
  server responded, its error frame is written verbatim to the result file;
  if the server never responded (timeout, write error), there is no frame to
  pass through and the file is not created — the wirelog and emit-payload
  file carry those records instead. The bridge never wraps a failure in an
  invented `ok`/`error` envelope.

Note the wire spelling is camelCase `structuredContent` (the MCP frame uses
`model_dump(by_alias=True)`); the Python attribute is `structured_content`.
The bridge reads the camelCase key — reading the attribute name would
silently drop the field.

**Success logging is off by default.** A clean call leaves no healthy-path
record — only session structure. That is intentional. If you need the full
record for a run, `success_logging` is a per-server toggle.

**Adding a server.** `mcp-bridge register-server --alias <alias> --server
<name> --command <cmd>`, then `list` and `mcp-bridge-import`.

**The gates are strict.** Alias, server name, and tool name are matched with
literal strict `==`; `"md_write "` is not `"md_write"`. If a call halts on a
name, the name is wrong — do not "fix" it by normalizing. The halt names the
exact offending value and may offer a report-only near-miss hint.

## Design

- **Bridge-central state.** The bridge is a tool; its state lives in its own
  domain (`~/.mcp-bridge/`), keyed by `--alias`. Project repos hold only their
  own source and shims.
- **Alias-gated.** `--alias` is required on every invocation. Unknown alias or
  server = loud halt. No CWD fallback.
- **Literal strict `==` gates.** Alias, server name, tool name, verb — exact
  strings, no normalizing. A tool name is an address point. Near-miss hints
  are report-only.
- **Schema-validated.** Arguments are checked against the server's own
  published `inputSchema`, from a shared registry keyed `(server, tool,
  version)`. Validate, never coerce or repair.
- **Fail-closed.** Unknown alias, unknown server, unknown tool, malformed
  args, unregistered version, dangling pointer — all halt loudly, naming the
  exact value.
- **Evidence-first.** The wirelog (SQLite, SHA-512 hash-chained) opens and
  commits `session_start` before the server is spawned.
- **Success logging off by default.** Healthy-path events are not recorded
  unless toggled. Failures and session structure always are.
- **Linked failures.** A failed emission writes a failure row holding the full
  payload, plus a halt row whose `detail.failure_seq` points back at it. The
  `forensics_failures` view denormalizes the join.
- **Faithful pass-through.** The server's result frame is carried through, not
  curated: `structuredContent` and `resultType` reach the wirelog and the
  result file verbatim, and the halt message names the structured error code.
  The bridge adds no error translation.
- **Arguments as files.** Arguments travel as JSON files on disk, never
  through shell quoting. Results can be read back from a UTF-8 file via
  `--result-file`.

See `AGENTS.md` for the full design record and standing rules.