"""mcp-bridge — generic stdio MCP client.

One harness-side tool that lets ANY harness without native MCP support drive
ANY stdio MCP server over newline-delimited JSON-RPC 2.0.

Design (settled 2026-12-31, user rulings; see session record):
- Bridge-central state: the bridge is a tool, like git or python. Its state
  lives in its own domain (~/.mcp-bridge/, or MCP_BRIDGE_HOME), keyed by
  --alias. Project repos hold only their own source and their shims.
- Alias-gated: --alias is REQUIRED on every server invocation. Unknown alias
  or server = loud halt. No CWD fallback — register a client, or halt.
- Literal strict `==` gates: alias, server name, tool name, verb. No
  normalizing for acceptance. Near-miss hint is report-only.
- Schema-validated: every call's arguments are validated against the
  server's own published inputSchema, from the SHARED schema registry keyed
  (server, tool, version). Validate, NEVER coerce or repair.
- Fail-closed everywhere: unknown alias, unknown server, unknown tool,
  malformed args, unregistered version, dangling pointer — all halt loudly,
  naming the exact offending value.
- Evidence-first: the wirelog opens and commits session_start BEFORE the
  server is spawned. If it cannot, the bridge refuses to run.
- Reading B recording: healthy emissions are pin-only; failed emissions
  carry the full payload.
- Success logging is OFF by default: healthy-path events are not recorded
  unless the caller's server config enables it. The mechanism exists; the
  default keeps the everyday log small.
- Auto-delete: on success (bridge validation clean AND endpoint clean), the
  bridge deletes the args file by default, per-tool toggleable. A batch
  prunes nothing mid-flight; all step files are deleted only if the whole
  batch completed clean. Deletion failure is an anomaly, never a failed call.
- Arguments travel as files on disk, never through shell quoting.

Usage:
  mcp-bridge register --alias <name> --workspace <path> [--note <text>]
  mcp-bridge register-server --alias <name> --server <name> --command <cmd>
  mcp-bridge clients list
  mcp-bridge servers list --alias <name>
  mcp-bridge --alias <name> <server> ping
  mcp-bridge --alias <name> <server> list
  mcp-bridge --alias <name> <server> call <tool_name> <args_file.json>
  mcp-bridge --alias <name> <server> batch <ops_file.json>
  mcp-bridge --alias <name> <server> generate --out DIR

  (optional) --timeout SECONDS      per-call timeout, default 120
  (optional) --result-file PATH     write each call's result text to PATH as
                                    UTF-8 — a corruption-free readback path
                                    for callers whose harness decodes stdout
                                    with a non-UTF-8 codepage. In batch, each
                                    step writes to PATH.<step> unless the op
                                    carries its own "result_file".
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

from mcp_bridge.gate import GateError, check_name, load_allowlist
from mcp_bridge.schema_registry import SchemaRegistry, SchemaRegistryError
from mcp_bridge.wirelog import Wirelog, sha512_of, canonical_bytes

BRIDGE_VERSION = "0.3.4"


def bridge_version() -> str:
    """The version of the INSTALLED bridge — the ground truth for shim
    version-skew checks.

    Prefers the package metadata (importlib.metadata), because the check's
    whole purpose is "does the installed bridge match what the shim was
    built against," and the package version is what is actually installed.
    Falls back to the BRIDGE_VERSION constant if metadata is unavailable
    (e.g. running from a source tree without installation).
    """
    try:
        from importlib.metadata import version as _pkg_version
        return _pkg_version("mcp-bridge")
    except Exception:
        return BRIDGE_VERSION

# State resolution (user ruling 2026-12-31): the bridge is a tool, like git or
# python. Its state lives in its OWN central domain (~/.mcp-bridge/, or
# MCP_BRIDGE_HOME), keyed by --alias. There is NO CWD-based workspace and no
# fallback: register a client, or the bridge halts. Project repos hold only
# their own source and their shims — never bridge files.

# The one hash algorithm for this project: SHA-512, everywhere.
# (Imported from wirelog so there is exactly one place it is chosen.)


class HaltWithFailure(SystemExit):
    """Raised when a call fails AND the wirelog row holding the full
    payload has already been recorded. Carries that row's seq so the
    caller's halt() can point at it. Subclasses SystemExit so existing
    `except SystemExit` handlers still catch it."""

    def __init__(self, failure_seq: int):
        super().__init__(2)
        self.failure_seq = failure_seq


# Registry/allowlist key charset: exact, tight. A key outside this halts.
_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

# Verb whitelist: exact strings. No abbreviations, no case folding.
# `generate` dispatches to the sibling generator module (mcp_bridge.generate_shims)
# rather than writing code inline — the bridge stays free of generation logic.
VERBS = {"ping", "list", "call", "batch", "generate", "log"}

DEFAULT_TIMEOUT = 120.0


# ---------------------------------------------------------------- fail

def halt(wire: Optional[Wirelog], code: str, message: str,
         failure_seq: Optional[int] = None) -> None:
    """Fail loud. Record the halt in the wirelog if it is open, then raise.

    `failure_seq`: the seq of the event row that recorded the malformed
    payload (e.g. schema_validation_failed, failure_payload). When given,
    the halt row carries a pointer to it, so forensics can jump from the
    halt straight to the row holding the full payload.
    """
    if wire is not None:
        try:
            detail: dict[str, Any] = {"message": message}
            if failure_seq is not None:
                detail["failure_seq"] = failure_seq
            wire.event("halt", outcome=code, detail=detail)
        except Exception:
            pass
    print(f"mcp-bridge: HALT — {code}: {message}", file=sys.stderr)
    raise SystemExit(2)


# ---------------------------------------------------------------- client

class McpClient:
    """Newline-delimited JSON-RPC 2.0 over the server's stdio."""

    def __init__(self, wire: Wirelog, cmd: list[str], timeout: float,
                 alias: str = "", server: str = "",
                 schema_fingerprint: Optional[str] = None):
        self.wire = wire
        self.timeout = timeout
        self.alias = alias
        self.server = server
        self.schema_fingerprint = schema_fingerprint
        self._rid = 0
        self._proc: Optional[subprocess.Popen] = None
        self._cv = threading.Condition()
        self._pending: dict[int, dict] = {}
        self._server_version: Optional[str] = None
        self._last_result_frame: Optional[dict] = None
        self._spawn(cmd)

    def _spawn(self, cmd: list[str]) -> None:
        self.wire.event("spawn", detail={"cmd": cmd})
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=os.getcwd(),
            )
        except OSError as e:
            halt(self.wire, "spawn_failed", f"cannot spawn {cmd!r}: {e}")
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._drain_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        proc = self._proc
        assert proc and proc.stdout
        while True:
            line = proc.stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8", "replace"))
            except json.JSONDecodeError:
                self.wire.event("anomaly", outcome="malformed_stdout",
                                detail={"line": line.decode("utf-8", "replace")[:500]})
                continue
            with self._cv:
                self._pending.setdefault(msg.get("id"), msg)
                self._cv.notify_all()

    def _drain_stderr(self) -> None:
        proc = self._proc
        assert proc and proc.stderr
        while True:
            line = proc.stderr.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip()
            if text:
                self.wire.event("server_stderr", detail={"line": text[:1000]})

    def _send(self, obj: dict) -> None:
        proc = self._proc
        assert proc and proc.stdin
        data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            proc.stdin.write(data)
            proc.stdin.flush()
        except OSError as e:
            halt(self.wire, "write_failed", f"cannot write to server stdin: {e}")

    def _await(self, rid: int, what: str) -> dict:
        deadline = time.monotonic() + self.timeout
        with self._cv:
            while rid not in self._pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    halt(self.wire, "timeout", f"no response to {what} within {self.timeout}s")
                self._cv.wait(min(remaining, 1.0))
            return self._pending.pop(rid)

    def _next_rid(self) -> int:
        self._rid += 1
        return self._rid

    def initialize(self) -> str:
        rid = self._next_rid()
        self._send({
            "jsonrpc": "2.0", "id": rid, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-bridge", "version": BRIDGE_VERSION},
            },
        })
        resp = self._await(rid, "initialize")
        if "error" in resp:
            halt(self.wire, "initialize_error", f"initialize failed: {resp['error']}")
        info = resp.get("result", {}).get("serverInfo", {})
        self._server_version = info.get("version")
        self.wire.event("initialized", outcome="ok",
                        detail={"serverInfo": info,
                                "version": self._server_version})
        # Notify initialized.
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self._server_version or ""

    @property
    def server_version(self) -> str:
        return self._server_version or ""

    def list_tools(self) -> list[dict]:
        rid = self._next_rid()
        self._send({"jsonrpc": "2.0", "id": rid, "method": "tools/list",
                    "params": {}})
        resp = self._await(rid, "tools/list")
        if "error" in resp:
            halt(self.wire, "tools_list_error", f"tools/list error: {resp['error']}")
        return resp.get("result", {}).get("tools", [])

    def call_tool(self, name: str, arguments: dict) -> tuple[bool, Any, Optional[int], Optional[dict], Optional[str]]:
        """Returns (is_error, result, failure_seq, structured, result_type).
        Records request/response in the wirelog. Does NOT decide success —
        the caller judges.

        Reading B: the request event is PIN-ONLY (payload_sha512, no
        payload). The full payload is recorded only if this emission
        FAILS (rpc_error, isError, or timeout), via failure_payload.
        A healthy emission leaves no payload in the log.

        `failure_seq` is the seq of the wirelog row holding the full
        payload when the emission failed, else None. The caller passes it
        to halt() so the halt row points at the payload row.

        FAITHFULNESS (issue #11): the server's result frame is carried
        through, not curated. `structured` is the server's structuredContent
        (a dict with a branchable `code`, or None) and `result_type` is the
        spec-relevant resultType. Both are recorded in the wirelog response
        event when present, so the evidence is a complete witness of what
        the server said. The wire spelling is camelCase `structuredContent`
        (model_dump(by_alias=True)); the Python attribute is structured_content
        — reading the wrong key would silently re-drop the field, which is
        the exact bug this fixes.
        """
        rid = self._next_rid()
        args_sha = sha512_of(arguments)
        self.wire.event("request", tool=name, payload=None,
                        payload_sha512=args_sha, success=True,
                        detail={"id": rid})
        self._send({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}})
        try:
            resp = self._await(rid, f"tools/call {name}")
        except SystemExit:
            # Timeout or write failure: record the payload before it halts.
            failure_seq = self._record_failure_payload(
                name, arguments, args_sha, rid, "timeout_or_write_failure")
            raise HaltWithFailure(failure_seq)
        if "error" in resp:
            failure_seq = self._record_failure_payload(
                name, arguments, args_sha, rid, "rpc_error")
            self.wire.event("response", tool=name, outcome="rpc_error",
                            detail={"id": rid, "error": resp["error"]})
            return True, resp["error"], failure_seq, None, None
        result = resp.get("result", {})
        is_error = bool(result.get("isError", False))
        content = result.get("content", [])
        # The wire spelling is camelCase; see the docstring for why.
        structured = result.get("structuredContent")
        result_type = result.get("resultType")
        # Keep the server's raw frame for faithful result-file output.
        self._last_result_frame = result
        failure_seq = None
        if is_error:
            failure_seq = self._record_failure_payload(
                name, arguments, args_sha, rid, "isError")
        detail: dict = {"id": rid, "isError": is_error, "content": content}
        if structured is not None:
            detail["structuredContent"] = structured
        if result_type is not None:
            detail["resultType"] = result_type
        self.wire.event("response", tool=name,
                        outcome="error" if is_error else "ok",
                        success=not is_error, detail=detail)
        return is_error, content, failure_seq, structured, result_type

    def _record_failure_payload(self, name: str, arguments: dict,
                                args_sha: str, rid: int, reason: str) -> int:
        """Reading B: a FAILED emission records its full payload. Returns
        the seq of the row that holds it, so the caller can point the halt
        at it.

        Also writes the payload to the alias's emit-payload directory, if
        registered. The filename carries the seq, linking the file back to
        this row. Emission failure is an anomaly, never fatal.
        """
        seq = self.wire.event("failure_payload", tool=name, outcome="fail",
                              payload=arguments, payload_sha512=args_sha,
                              detail={"id": rid, "reason": reason})
        emit_payload_file(self.alias, self.server, name, seq, arguments)
        return seq

    def close(self) -> None:
        """Terminate the server process cleanly."""
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        self._proc = None


# ---------------------------------------------------------------- args

def read_args_file(wire: Wirelog, path_str: str, expect: str) -> Any:
    """Read an args file from disk. The ONLY channel arguments travel
    through. Fail-closed: missing, empty, malformed, wrong-shape all halt,
    naming the exact offending value."""
    p = Path(path_str)
    resolved = p.resolve()
    wire.event("args_read", success=True,
               detail={"path_given": path_str,
                                    "path_resolved": str(resolved)})
    if not p.exists():
        halt(wire, "args_file_missing", f"args file not found: {path_str}")
    if not p.is_file():
        halt(wire, "args_file_not_regular", f"args path is not a regular file: {path_str}")
    try:
        raw = p.read_bytes()
    except OSError as e:
        halt(wire, "args_file_unreadable", f"cannot read {path_str}: {e}")
    if not raw:
        halt(wire, "args_file_empty", f"args file is 0 bytes: {path_str}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        halt(wire, "args_file_malformed", f"args file {path_str} is not valid JSON: {e}")
    if expect == "object" and not isinstance(data, dict):
        halt(wire, "args_file_wrong_shape",
             f"args file {path_str} must contain an object, got {type(data).__name__}")
    if expect == "list" and not isinstance(data, list):
        halt(wire, "args_file_wrong_shape",
             f"args file {path_str} must contain a list, got {type(data).__name__}")
    return data


# ---------------------------------------------------------------- validation

def validate_arguments(wire: Wirelog, registry: SchemaRegistry,
                      tool: str, version: str, arguments: dict,
                      alias: str = "", server: str = "",
                      fingerprint: Optional[str] = None) -> None:
    """Validate arguments against the server's own published inputSchema.

    Validate, NEVER coerce or repair. The bridge may reject arguments; it
    may not fix them — no trimming, no dropping unknown keys, no filling
    defaults, no type coercion. This keeps schema validation on the right
    side of 'the bridge adds no tool logic'.
    """
    # Fingerprint takes priority over version in all lookup paths (issue
    # #16): the fingerprint is the content-addressed identity of the schema
    # contract the shim was generated against. Version is the fallback for
    # callers that don't carry a fingerprint.
    lookup_key = fingerprint if fingerprint else version
    try:
        schema = registry.get_shape(tool, lookup_key)
    except SchemaRegistryError as e:
        halt(wire, "schema_unregistered", str(e))

    shape_sha = registry.shape_sha_for(tool, lookup_key)
    wire.event("schema_validated", tool=tool, outcome="start", success=True,
               detail={"version": version, "shape_sha512": shape_sha})

    import jsonschema
    validator_cls = jsonschema.validators.validator_for(schema)
    validator = validator_cls(schema)
    errors = sorted(validator.iter_errors(arguments), key=lambda e: e.path)
    if errors:
        # Record the FULL payload — this is a failed emission (Reading B).
        failure_seq = wire.event("schema_validation_failed", tool=tool,
                                 outcome="fail",
                                 payload=arguments,
                                 payload_sha512=sha512_of(arguments),
                                 detail={"errors": [
                                     {"path": list(e.path), "message": e.message}
                                     for e in errors[:20]]})
        # Emit the payload to the alias's emit-payload directory, if
        # registered. The filename carries the seq, linking file to row.
        emit_payload_file(alias, server, tool, failure_seq, arguments)
        halt(wire, "schema_validation_failed",
             f"arguments for {tool!r} violate the published schema: "
             + "; ".join(f"{'/'.join(map(str, e.path)) or '<root>'}: {e.message}"
                         for e in errors[:5]),
             failure_seq=failure_seq)
    wire.event("schema_validated", tool=tool, outcome="ok", success=True,
               detail={"version": version, "shape_sha512": shape_sha})


# ---------------------------------------------------------------- emit-payload

def _emit_timestamp() -> str:
    """Filesystem-safe, sortable local timestamp: YYYYMMDDTHHMMSS."""
    return time.strftime("%Y%m%dT%H%M%S", time.localtime())


def emit_payload_file(alias: str, server: str, tool: str, seq: Optional[int],
                      payload: Any) -> Optional[Path]:
    """Write a failed emission's full payload to the alias's registered
    emit-payload directory.

    Filename: <TIMESTAMP>_<SERVER>_<TOOL>_<SEQ>.json — the server segment
    closes the cross-server seq-collision gap (wirelogs are per
    (alias, server), so seq restarts at 1 for each), and SEQ links the
    file straight back to the wirelog row that recorded it.

    Returns the written path, or None if emission is not registered.
    Emit FAILURE is an anomaly, never a fatal error: the wirelog already
    holds the payload (Reading B), so a failed file write must not turn a
    halted run into a crash. Same posture as prune failure.
    """
    from mcp_bridge.central_db import client_emit_payload_dir

    try:
        emit_dir = client_emit_payload_dir(alias)
    except ValueError:
        # Not registered (or invalid): emission is simply not active. The
        # registration is the policy; absence means no file, no error.
        return None

    stamp = _emit_timestamp()
    seq_part = str(seq) if seq is not None else "noseq"
    name = f"{stamp}_{server}_{tool}_{seq_part}.json"
    path = emit_dir / name

    try:
        path.write_text(canonical_bytes(payload).decode("utf-8"),
                        encoding="utf-8")
        return path
    except OSError as e:
        print(f"mcp-bridge: WARNING — could not write emit-payload file "
              f"{path}: {e}", file=sys.stderr)
        return None


# ---------------------------------------------------------------- pruning

def prune_args_file(wire: Wirelog, path_str: str, tool: str) -> None:
    """Delete an args file after a fully-successful call. Deletion failure
    is an anomaly, never a failed call: the evidence survives, only the
    cleanup didn't. Each deletion is its own wirelog event."""
    p = Path(path_str)
    try:
        p.unlink()
        wire.event("args_pruned", tool=tool, outcome="ok", success=True,
                   detail={"path": path_str})
    except OSError as e:
        wire.event("anomaly", outcome="prune_failed", tool=tool,
                   detail={"path": path_str, "error": str(e)})


# ---------------------------------------------------------------- commands

def cmd_ping(client: McpClient, wire: Wirelog) -> None:
    """Generic ping: the server spawned, the handshake completed, and we
    can report its version. No tool name is involved — ping must be
    harness-portable and server-agnostic."""
    version = client.server_version
    wire.event("ping", outcome="ok", success=True,
               detail={"version": version})
    print(f"ping: ok (server version {version or 'unknown'})")


def cmd_list(client: McpClient, wire: Wirelog, server: str) -> None:
    tools = client.list_tools()
    # Record the FULL tool records (name + inputSchema verbatim) in the
    # evidence event, so import_allowlist can derive the allowlist AND the
    # schemas from the bridge's own logged evidence — no re-implementation,
    # no second MCP client, and the allowlist is demonstrably evidence-derived.
    #
    # The server version is pinned here: the schema registry is keyed
    # (server, tool, version), so import MUST know which version these
    # schemas came from. Without it, calls would look up a version the
    # registry has never seen and halt.
    #
    # tools_listed is ALWAYS recorded (user ruling): it is import evidence,
    # not success logging, so the success_logging toggle does not gate it.
    wire.event("tools_listed", outcome="ok",
               count=len(tools),
               version=client.server_version,
               names=[t.get("name") for t in tools],
               tools=tools)
    for t in tools:
        desc = (t.get("description") or "").strip().splitlines()
        print(f"{t.get('name')}: {desc[0][:100] if desc else ''}")


# ---------------------------------------------------------------- log

# Failure-related kinds, for `log --failures`.
_FAILURE_KINDS = ("halt", "schema_validation_failed", "failure_payload",
                  "batch_abort", "batch_preflight_failed")

# Failure-related outcome values.
_FAILURE_OUTCOMES = ("fail", "error", "rpc_error")


def cmd_log(wire_path: Path, args: list[str]) -> None:
    """Render wirelog events as a readable table — no SQL, no server spawn.

    The wirelog exists to be inspected AFTER runs, including failed ones
    where the server may be gone, so `log` reads the database directly and
    never spawns. Issue #8.

    Flags:
      --last N        limit to the N most recent matching events (default 20)
      --failures      only failure-related events
      --tool NAME     only events for this tool (literal strict ==)
      --forensics     read the forensics_failures view (failure+halt pairs)

    No --json flag: issue #6 was closed as not planned (the audience reads
    text; the bridge adds no structured envelope).
    """
    import sqlite3

    last: Optional[int] = None
    failures_only = False
    tool_filter: Optional[str] = None
    forensics = False

    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--last":
            if i + 1 >= len(args):
                halt(None, "usage", "--last requires a number")
            try:
                last = int(args[i + 1])
            except ValueError:
                halt(None, "usage", f"--last value is not a number: {args[i + 1]!r}")
            i += 2
            continue
        if tok == "--failures":
            failures_only = True
            i += 1
            continue
        if tok == "--tool":
            if i + 1 >= len(args):
                halt(None, "usage", "--tool requires a name")
            tool_filter = args[i + 1]
            i += 2
            continue
        if tok == "--forensics":
            forensics = True
            i += 1
            continue
        halt(None, "usage", f"log: unexpected argument {tok!r}")

    if not wire_path.is_file():
        halt(None, "log_failed",
             f"no wirelog at {wire_path}. Run a command first "
             f"(e.g. `mcp-bridge --alias <alias> <server> list`).")

    conn = sqlite3.connect(f"file:{wire_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if forensics:
            _render_forensics(conn, last, tool_filter)
        else:
            _render_events(conn, last, failures_only, tool_filter)
    finally:
        conn.close()


def _render_events(conn, last: Optional[int], failures_only: bool,
                   tool_filter: Optional[str]) -> None:
    """Render rows from the events table."""
    where: list[str] = []
    params: list = []
    if failures_only:
        where.append("(outcome IN (%s) OR kind IN (%s))"
                     % (",".join("?" * len(_FAILURE_OUTCOMES)),
                        ",".join("?" * len(_FAILURE_KINDS))))
        params.extend(_FAILURE_OUTCOMES)
        params.extend(_FAILURE_KINDS)
    if tool_filter is not None:
        # Literal strict ==: no normalization, no case folding.
        where.append("tool = ?")
        params.append(tool_filter)

    sql = "SELECT seq, ts, kind, tool, outcome, detail FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY seq DESC"
    limit = last if last is not None else 20
    sql += f" LIMIT {int(limit)}"

    rows = conn.execute(sql, params).fetchall()
    if not rows:
        print("(no matching events)")
        return

    # Oldest-first for readability.
    rows = list(reversed(rows))
    print(f"{'SEQ':>6}  {'TIME':<19} {'KIND':<26} {'TOOL':<20} OUTCOME")
    for r in rows:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        detail = _summarize_detail(r["detail"])
        line = (f"{r['seq']:>6}  {ts:<19} {r['kind']:<26} "
                f"{r['tool'] or '-':<20} {r['outcome'] or '-'}")
        if detail:
            line += f"  {detail}"
        _print_text(line)


def _render_forensics(conn, last: Optional[int],
                      tool_filter: Optional[str]) -> None:
    """Render rows from the forensics_failures view: failure+halt pairs."""
    where: list[str] = []
    params: list = []
    if tool_filter is not None:
        where.append("tool = ?")
        params.append(tool_filter)

    sql = ("SELECT failure_seq, failure_ts, tool, delivered_payload, "
           "payload_sha512, failure_detail, halt_code, halt_message, "
           "halt_points_at FROM forensics_failures")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY failure_seq DESC"
    limit = last if last is not None else 20
    sql += f" LIMIT {int(limit)}"

    rows = conn.execute(sql, params).fetchall()
    if not rows:
        print("(no failure records)")
        return

    rows = list(reversed(rows))
    for r in rows:
        ts = time.strftime("%Y-%m-%d %H:%M:%S",
                           time.localtime(r["failure_ts"]))
        _print_text(f"--- failure seq {r['failure_seq']} @ {ts} "
                    f"tool={r['tool'] or '-'} ---")
        if r["delivered_payload"]:
            _print_text(f"  delivered: {r['delivered_payload'][:300]}")
        if r["halt_code"]:
            _print_text(f"  halt:      {r['halt_code']}")
        if r["halt_message"]:
            _print_text(f"  message:   {r['halt_message'][:300]}")
        if r["failure_detail"]:
            _print_text(f"  detail:    {r['failure_detail'][:300]}")


def _summarize_detail(detail_json: Optional[str]) -> str:
    """A short one-line summary of an event's detail, for the table."""
    if not detail_json:
        return ""
    try:
        d = json.loads(detail_json)
    except (json.JSONDecodeError, TypeError):
        return ""
    if not isinstance(d, dict):
        return ""
    # Prefer the most informative keys, in order.
    for key in ("message", "error", "code", "reason", "step", "count",
                "version", "path", "failure_seq"):
        if key in d:
            val = d[key]
            text = str(val)
            return f"{key}={text[:80]}"
    return ""


def cmd_call(client: McpClient, wire: Wirelog, server: str,
             allowlist: list[str], registry: SchemaRegistry,
             auto_delete: dict, tool: str, args_path: str,
             result_file: Optional[str] = None,
             alias: str = "") -> None:
    # Gate: literal strict ==.
    try:
        check_name(allowlist, tool)
    except GateError as e:
        halt(wire, "tool_not_allowed", str(e))

    # Read args from disk — the only channel.
    args = read_args_file(wire, args_path, expect="object")

    # Validate against the published schema. Validate, never repair.
    # Fingerprint takes priority over version in all lookup paths.
    validate_arguments(wire, registry, tool, client.server_version, args,
                       alias=alias, server=server,
                       fingerprint=client.schema_fingerprint)

    # Call.
    try:
        (is_error, content, failure_seq,
         structured, result_type) = client.call_tool(tool, args)
    except HaltWithFailure as hwf:
        # Timeout/write failure: payload row already recorded; point halt at it.
        halt(wire, "call_failed",
             f"call to {tool!r} failed before a response (timeout or write error)",
             failure_seq=hwf.failure_seq)

    # Judge success: bridge validation clean AND endpoint clean.
    bridge_clean = True  # we got here, so validation passed
    endpoint_clean = not is_error
    success = bridge_clean and endpoint_clean

    if not success:
        # Failed emission: full payload already recorded by call_tool.
        # FAITHFULNESS: name the server's structured error code when it sent
        # one, so the caller can branch on data instead of parsing prose.
        code_part = ""
        if isinstance(structured, dict) and structured.get("code"):
            code_part = f" [{structured['code']}]"
        # FAITHFULNESS (issue #2): when the server RESPONDED (we have its
        # raw frame), write that frame verbatim to the result file — the
        # caller's corruption-free readback channel carries the server's
        # words, not a bridge-invented envelope. No-response failures
        # (timeout, write error) have no frame to pass through; the wirelog
        # and emit-payload file carry those records instead.
        if result_file is not None and client._last_result_frame is not None:
            _write_result_file_json(result_file, client._last_result_frame,
                                    tool)
        halt(wire, "call_failed",
             f"call to {tool!r} returned error{code_part}: {content}",
             failure_seq=failure_seq)

    # Success. Prune the args file if auto-delete is on for this tool.
    if _auto_delete_enabled(auto_delete, tool):
        prune_args_file(wire, args_path, tool)

    # Surface the tool's output. The wirelog records it; the caller needs
    # it too — a read operation's result IS the point of the call. When a
    # result file was requested, the server's RAW frame is written there
    # verbatim (UTF-8, corruption-free readback; faithfulness: the bridge
    # does not curate what the server said).
    _print_result(tool, content, result_file,
                  result_frame=client._last_result_frame)


def _emit_batch_summary(total: int, completed_ok: list[int],
                        failed_step: Optional[int],
                        failed_tool: Optional[str],
                        halt_code: Optional[str] = None,
                        failure_seq: Optional[int] = None) -> None:
    """Emit the BATCH_SUMMARY line to stdout (issue #3).

    One machine-parseable line at the end of every batch, clean or failed,
    on STDOUT — the stable channel. stderr stays the error signal only.
    Structural fields only: counts, the failed step index, the failed tool
    name, and the halt linkage. No tool-result semantics (no uuid
    extraction) — that is the caller's domain, and the bridge adds no tool
    logic.
    """
    summary: dict = {
        "total": total,
        "ok": len(completed_ok),
        "failed": 1 if failed_step is not None else 0,
        "failed_ops": [failed_step] if failed_step is not None else [],
        "failed_tools": [failed_tool] if failed_tool else [],
    }
    if halt_code is not None:
        summary["halt_code"] = halt_code
    if failure_seq is not None:
        summary["failure_seq"] = failure_seq
    _print_text(f"BATCH_SUMMARY: {json.dumps(summary, ensure_ascii=False)}")


def _print_result(tool: str, content: Any,
                  result_file: Optional[str] = None,
                  result_frame: Optional[dict] = None) -> None:
    """Print a tool's response content to stdout, and optionally write it
    to a result file. Content is a list of {type, text} blocks per the MCP
    tools/call result shape.

    stdout is forced to UTF-8: the Windows console default (cp1252) would
    mangle non-ASCII server output, and this bridge's job is to show what
    the server actually said. The wirelog is the byte-faithful witness;
    this is the human-facing rendering, and it must not corrupt it.

    `result_file`: when given, the result is ALSO written to that path as
    UTF-8. This is the corruption-free readback path for callers whose
    harness decodes subprocess stdout with a non-UTF-8 codepage (the
    "arguments travel as files" rule, mirrored for results).

    FAITHFULNESS (issue #11): when `result_frame` is given (the server's
    raw tools/call result object), the result file carries THAT VERBATIM —
    content, structuredContent, resultType, everything the server sent —
    as JSON. The bridge does not curate or re-wrap it: a caller branching
    on the structured error code reads the server's own words via
    json.loads, not prose. Stdout keeps the human-readable text.
    """
    text = _extract_text(content)
    if result_file is not None:
        if result_frame is not None:
            _write_result_file_json(result_file, result_frame, tool)
        else:
            _write_result_file(result_file, text, tool)
    if text:
        _print_text(text)


def _write_result_file_json(path_str: str, frame: dict, tool: str) -> None:
    """Write the server's raw result frame to a file as UTF-8 JSON,
    verbatim. Failures are anomalies, never fatal (the wirelog holds the
    record)."""
    try:
        p = Path(path_str)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(frame, ensure_ascii=False, indent=2) + "\n",
                     encoding="utf-8")
    except OSError as e:
        print(f"mcp-bridge: WARNING — could not write result file "
              f"{path_str!r}: {e}", file=sys.stderr)


def _extract_text(content: Any) -> str:
    """Pull the text out of a tools/call result content list."""
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(block.get("text", ""))
        return "\n".join(parts)
    if isinstance(content, str):
        return content
    return ""


def _write_result_file(path_str: str, text: str, tool: str) -> None:
    """Write result text to a file as UTF-8. Failures are anomalies, never
    fatal: the wirelog already holds the byte-faithful record, so a failed
    result-file write must not turn a successful call into a failed run."""
    try:
        p = Path(path_str)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    except OSError as e:
        # Record but do not halt — the call succeeded; only the result-file
        # write failed. The wirelog is the witness.
        print(f"mcp-bridge: WARNING — could not write result file "
              f"{path_str!r}: {e}", file=sys.stderr)


def _print_text(text: str) -> None:
    """Write text to stdout as UTF-8, bypassing the console codepage."""
    try:
        sys.stdout.buffer.write(text.encode("utf-8") + b"\n")
        sys.stdout.buffer.flush()
    except (AttributeError, OSError):
        # Fallback: stdout has no buffer (e.g. redirected in some harnesses).
        print(text)


def preflight_validate_batch(wire: Wirelog, ops_path: str,
                             allowlist: list[str]) -> None:
    """Pre-flight structural validation for a batch ops file.

    Runs BEFORE the server is spawned. Catches obvious structural mistakes
    in the ops file and reports ALL of them at once, rather than discovering
    them one-at-a-time at execution. This is structural sanity only — no
    schema checking (that remains the server's job, validated per-step at
    execution time). No tool-name allowlist checking here either: that is a
    routing decision that belongs at execution time, where the wirelog can
    record it accurately with not_run tracking.

    Checks performed per op:
      - Is it a dict?
      - Does it have a 'tool' key?
      - Is 'tool' a non-empty string?
      - Does it have 'args' or 'args_file'? (exactly one preferred; both is
        allowed but args_file wins at execution)
      - Is 'args_file' a non-empty string (if present)?
      - Is 'args' a dict (if present)?

    If any problems are found, they are ALL collected, recorded in the
    wirelog, printed together, and the bridge halts WITHOUT spawning the
    server. If clean, execution proceeds normally.
    """
    ops = read_args_file(wire, ops_path, expect="list")
    problems: list[str] = []

    for i, op in enumerate(ops):
        if not isinstance(op, dict):
            problems.append(
                f"Step {i}: not a JSON object (got {type(op).__name__}: "
                f"{repr(op)[:80]})")
            continue

        if "tool" not in op:
            problems.append(f"Step {i}: missing required key 'tool'")
        else:
            tool = op["tool"]
            if not isinstance(tool, str):
                problems.append(
                    f"Step {i}: 'tool' is not a string "
                    f"(got {type(tool).__name__}: {repr(tool)[:80]})")
            elif not tool:
                problems.append(f"Step {i}: 'tool' is an empty string")

        has_args = "args" in op
        has_args_file = "args_file" in op

        if not has_args and not has_args_file:
            problems.append(
                f"Step {i}: has neither 'args' nor 'args_file'")
        if has_args_file:
            af = op["args_file"]
            if not isinstance(af, str) or not af:
                problems.append(
                    f"Step {i}: 'args_file' is not a non-empty string "
                    f"(got {repr(af)[:80]})")
        if has_args:
            a = op["args"]
            if not isinstance(a, dict):
                problems.append(
                    f"Step {i}: 'args' is not a JSON object "
                    f"(got {type(a).__name__})")

    if problems:
        # Record ALL problems in the wirelog, then halt. No server spawned.
        wire.event("batch_preflight_failed", outcome="fail",
                   detail={"ops_path": ops_path,
                           "problem_count": len(problems),
                           "problems": problems})
        msg = (f"PRE-FLIGHT ERROR: {len(problems)} problem(s) found in "
               f"{ops_path}:\n" + "\n".join(f"  - {p}" for p in problems)
               + "\nFix these and retry. No server was spawned.")
        print(f"mcp-bridge: HALT — batch_preflight_failed: {msg}",
              file=sys.stderr)
        raise SystemExit(2)


def cmd_batch(client: McpClient, wire: Wirelog, server: str,
              allowlist: list[str], registry: SchemaRegistry,
              auto_delete: dict, ops_path: str,
              result_file: Optional[str] = None,
              alias: str = "") -> None:
    ops = read_args_file(wire, ops_path, expect="list")
    total = len(ops)
    all_clean = True
    pruned_paths: list[str] = []
    # Per-step outcome tracking for the BATCH_SUMMARY line (issue #3).
    # Structural only: step index, tool name, ok/fail. No tool-result
    # semantics (uuid extraction etc.) — that is the caller's domain.
    completed_ok: list[int] = []
    failed_step: Optional[int] = None
    failed_tool: Optional[str] = None

    for i, op in enumerate(ops):
        if not isinstance(op, dict) or "tool" not in op:
            failed_step, failed_tool = i, None
            _emit_batch_summary(total, completed_ok, failed_step, failed_tool,
                                halt_code="batch_malformed_step")
            wire.event("batch_abort", outcome="malformed_step",
                       detail={"step": i, "op": repr(op),
                               "not_run": [j for j in range(i, total)]})
            halt(wire, "batch_malformed_step",
                 f"batch step {i} is not an object with a 'tool' key: {op!r}")

        tool = op["tool"]
        try:
            check_name(allowlist, tool)
        except GateError as e:
            failed_step, failed_tool = i, tool
            _emit_batch_summary(total, completed_ok, failed_step, failed_tool,
                                halt_code="tool_not_allowed")
            wire.event("batch_abort", outcome="tool_not_allowed", tool=tool,
                       detail={"step": i, "error": str(e),
                               "not_run": [j for j in range(i, total)]})
            halt(wire, "tool_not_allowed", str(e))

        wire.event("batch_step_start", tool=tool, outcome="start",
                   success=True,
                   detail={"step": i, "total": total})

        if "args_file" in op:
            args = read_args_file(wire, op["args_file"], expect="object")
            args_path = op["args_file"]
        elif "args" in op:
            args = op["args"]
            args_path = None
        else:
            failed_step, failed_tool = i, tool
            _emit_batch_summary(total, completed_ok, failed_step, failed_tool,
                                halt_code="batch_step_no_args")
            wire.event("batch_abort", outcome="no_args", tool=tool,
                       detail={"step": i,
                               "not_run": [j for j in range(i, total)]})
            halt(wire, "batch_step_no_args",
                 f"batch step {i} ({tool}) has neither 'args' nor 'args_file'")

        try:
            validate_arguments(wire, registry, tool, client.server_version,
                               args, alias=alias, server=server,
                               fingerprint=client.schema_fingerprint)
        except SystemExit:
            # The step was ATTEMPTED (args read, validation attempted) but
            # the call never happened. not_run = steps never attempted.
            # validate_arguments already recorded the failure row AND pointed
            # its halt at it; this abort records the batch-level context.
            failed_step, failed_tool = i, tool
            _emit_batch_summary(total, completed_ok, failed_step, failed_tool,
                                halt_code="schema_validation_failed")
            wire.event("batch_abort", outcome="schema_failed", tool=tool,
                       detail={"step": i,
                               "not_run": [j for j in range(i + 1, total)]})
            raise

        try:
            (is_error, content, failure_seq,
             structured, result_type) = client.call_tool(tool, args)
        except HaltWithFailure as hwf:
            all_clean = False
            failed_step, failed_tool = i, tool
            _emit_batch_summary(total, completed_ok, failed_step, failed_tool,
                                halt_code="batch_call_failed",
                                failure_seq=hwf.failure_seq)
            wire.event("batch_abort", outcome="call_failed", tool=tool,
                       detail={"step": i, "failure_seq": hwf.failure_seq,
                               "not_run": [j for j in range(i + 1, total)]})
            halt(wire, "batch_call_failed",
                 f"batch step {i} ({tool}) failed before a response",
                 failure_seq=hwf.failure_seq)
        if is_error:
            all_clean = False
            # The call WAS made and failed. not_run = steps never attempted.
            # FAITHFULNESS: carry the server's structured error code into
            # the abort detail and the halt message.
            code = (structured.get("code")
                    if isinstance(structured, dict) else None)
            failed_step, failed_tool = i, tool
            _emit_batch_summary(total, completed_ok, failed_step, failed_tool,
                                halt_code="batch_call_failed",
                                failure_seq=failure_seq)
            wire.event("batch_abort", outcome="call_failed", tool=tool,
                       detail={"step": i, "error": str(content),
                               "structured_code": code,
                               "failure_seq": failure_seq,
                               "not_run": [j for j in range(i + 1, total)]})
            # FAITHFULNESS (issue #2): the server responded, so write its
            # raw frame verbatim to this step's result file (if any) — the
            # caller's readback channel carries the server's words.
            step_result_file = op.get("result_file")
            if step_result_file is None and result_file is not None:
                step_result_file = f"{result_file}.{i}"
            if step_result_file is not None \
                    and client._last_result_frame is not None:
                _write_result_file_json(step_result_file,
                                        client._last_result_frame, tool)
            code_part = f" [{code}]" if code else ""
            halt(wire, "batch_call_failed",
                 f"batch step {i} ({tool}) returned isError{code_part}: "
                 f"{content}",
                 failure_seq=failure_seq)

        completed_ok.append(i)
        wire.event("batch_step_ok", tool=tool, outcome="ok",
                   success=True,
                   detail={"step": i, "total": total})
        # Per-step result file: an op-level "result_file" wins; otherwise the
        # batch-level --result-file is used, suffixed with the step index so
        # steps don't overwrite each other.
        step_result_file = op.get("result_file")
        if step_result_file is None and result_file is not None:
            step_result_file = f"{result_file}.{i}"
        _print_result(tool, content, step_result_file,
                      result_frame=client._last_result_frame)
        if args_path is not None:
            pruned_paths.append((tool, args_path))

    # Whole batch completed clean: prune step files — all-or-nothing at the
    # BATCH level (a failed batch keeps ALL files), but the per-tool toggle
    # decides WHICH files within a clean batch.
    if all_clean:
        for tool, path_str in pruned_paths:
            if _auto_delete_enabled(auto_delete, tool):
                prune_args_file(wire, path_str, tool)

    # BATCH_SUMMARY (issue #3): one machine-parseable line on stdout, clean
    # or failed. Replaces the old "batch: ok (N steps)" line.
    _emit_batch_summary(total, completed_ok, failed_step, failed_tool)


def _auto_delete_enabled(auto_delete: dict, tool: str) -> bool:
    """Per-tool auto-delete toggle. Fixed schema: {"default": bool,
    "tools": [exact names]}. Unknown keys halt. The tools list is matched
    by the same literal strict == as the allowlist — --prune is not a
    whitelist bypass."""
    if not isinstance(auto_delete, dict):
        halt(None, "auto_delete_malformed",
             f"auto_delete must be an object, got {type(auto_delete).__name__}")
    unknown = set(auto_delete) - {"default", "tools"}
    if unknown:
        halt(None, "auto_delete_unknown_key",
             f"auto_delete has unknown key(s): {sorted(unknown)}")
    default = auto_delete.get("default", True)
    if not isinstance(default, bool):
        halt(None, "auto_delete_malformed",
             f"auto_delete.default must be a boolean, got {type(default).__name__}")
    tools = auto_delete.get("tools", [])
    if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
        halt(None, "auto_delete_malformed",
             "auto_delete.tools must be a list of strings")
    # Literal strict == against the tools list.
    if tool in tools:
        return True
    if tool == "*":
        return default
    return default


# ---------------------------------------------------------------- management

def cmd_register(args: list[str]) -> None:
    """mcp-bridge register --alias <name> --workspace <path> [--note <text>]
                           [--emit-payload <relpath>]

    One-time client registration. The workspace path is INFORMATIONAL: it
    records where the project source lives, for human reference and for the
    generator to place shims. The bridge reads nothing from it at runtime —
    all bridge state lives in its own central domain.

    --emit-payload registers a workspace-relative directory where failed
    emissions' full payloads are written. The directory is NOT created by
    the bridge: it must already exist inside the workspace.
    """
    from mcp_bridge.central_db import CentralDB, ClientExistsError

    alias: Optional[str] = None
    workspace: Optional[str] = None
    note: Optional[str] = None
    emit_payload: Optional[str] = None

    i = 0
    while i < len(args):
        if args[i] == "--alias" and i + 1 < len(args):
            alias = args[i + 1]; i += 2
        elif args[i] == "--workspace" and i + 1 < len(args):
            workspace = args[i + 1]; i += 2
        elif args[i] == "--note" and i + 1 < len(args):
            note = args[i + 1]; i += 2
        elif args[i] == "--emit-payload" and i + 1 < len(args):
            emit_payload = args[i + 1]; i += 2
        else:
            halt(None, "usage",
                 f"register: unexpected argument {args[i]!r}")

    if not alias:
        halt(None, "usage",
             "register requires --alias <name>")
    if not workspace:
        halt(None, "usage",
             "register requires --workspace <path> (informational: where the"
             " project source lives)")

    ws = Path(workspace).resolve()
    if not ws.is_dir():
        halt(None, "register_failed",
             f"workspace {workspace!r} is not an existing directory")

    # Validate the emit-payload path: relative, inside the workspace, and
    # already existing. The bridge never creates it.
    if emit_payload is not None:
        rel = Path(emit_payload)
        if rel.is_absolute():
            halt(None, "register_failed",
                 f"--emit-payload must be a workspace-RELATIVE path, got "
                 f"absolute {emit_payload!r}")
        resolved = (ws / rel).resolve()
        try:
            resolved.relative_to(ws)
        except ValueError:
            halt(None, "register_failed",
                 f"--emit-payload {emit_payload!r} resolves to {resolved},"
                 f" which is OUTSIDE the workspace {ws}")
        if not resolved.is_dir():
            halt(None, "register_failed",
                 f"--emit-payload directory {resolved} does not exist. The"
                 f" bridge never creates it — create the directory yourself"
                 f" (inside the workspace), then register it.")

    db = CentralDB()
    try:
        try:
            db.register_client(alias, str(ws), note, emit_payload)
        except ClientExistsError as e:
            halt(None, "register_failed", str(e))
        print(f"register: client {alias!r} -> {ws}")
        if emit_payload:
            print(f"  emit-payload: {(ws / emit_payload).resolve()}")
        print(f"  next: mcp-bridge register-server --alias {alias} "
              f"--server <name> --command <cmd>")
    finally:
        db.close()


def cmd_register_server(args: list[str]) -> None:
    """mcp-bridge register-server --alias <name> --server <server>
        --command <cmd> [--expected-version <ver>]

    Registers a server for a client. Caller-specific by design: a complex
    server's spawn command can carry project state, so the bridge cannot
    know which parts are portable.
    """
    from mcp_bridge.central_db import (CentralDB, ClientNotFoundError,
                                       ServerExistsError, ServersDB)

    alias: Optional[str] = None
    name: Optional[str] = None
    command: Optional[list[str]] = None
    expected_version: Optional[str] = None

    i = 0
    while i < len(args):
        if args[i] == "--alias" and i + 1 < len(args):
            alias = args[i + 1]; i += 2
        elif args[i] == "--server" and i + 1 < len(args):
            name = args[i + 1]; i += 2
        elif args[i] == "--command" and i + 1 < len(args):
            # Accept a JSON array, or a bare command string split on spaces.
            raw = args[i + 1]
            try:
                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    raise ValueError
                command = parsed
            except (json.JSONDecodeError, ValueError):
                command = [raw]
            i += 2
        elif args[i] == "--expected-version" and i + 1 < len(args):
            expected_version = args[i + 1]; i += 2
        else:
            halt(None, "usage",
                 f"register-server: unexpected argument {args[i]!r}")

    if not alias:
        halt(None, "usage", "register-server requires --alias <name>")
    if not name:
        halt(None, "usage", "register-server requires --server <name>")
    if not command:
        halt(None, "usage",
             "register-server requires --command <cmd> (JSON array or a"
             " bare command string)")

    db = CentralDB()
    srv_db: Optional[ServersDB] = None
    try:
        try:
            db.require_client(alias)
        except ClientNotFoundError as e:
            halt(None, "register_server_failed", str(e))
        srv_db = ServersDB(alias)
        try:
            srv_db.register_server(name, command, expected_version)
        except ServerExistsError as e:
            halt(None, "register_server_failed", str(e))
        finally:
            srv_db.close()
        print(f"register-server: {name!r} registered for alias {alias!r}")
        print(f"  command: {command}")
        if expected_version:
            print(f"  expected_version: {expected_version}")
        print(f"  next: mcp-bridge --alias {alias} {name} list")
    finally:
        db.close()


def cmd_clients_list(_args: list[str]) -> None:
    """mcp-bridge clients list — read-only view of registered clients."""
    from mcp_bridge.central_db import CentralDB

    db = CentralDB()
    try:
        clients = db.list_clients()
        if not clients:
            print("no clients registered.")
            print("  register one: mcp-bridge register --alias <name>"
                  " --workspace <path>")
            return
        print(f"{'ALIAS':20} {'WORKSPACE':50} NOTE")
        for c in clients:
            print(f"{c['alias']:20} {c['workspace']:50} {c['note'] or ''}")
    finally:
        db.close()


def cmd_servers_list(args: list[str]) -> None:
    """mcp-bridge servers list --alias <name> — read-only view of a
    client's servers."""
    from mcp_bridge.central_db import (CentralDB, ClientNotFoundError,
                                       ServersDB)

    alias: Optional[str] = None
    i = 0
    while i < len(args):
        if args[i] == "--alias" and i + 1 < len(args):
            alias = args[i + 1]; i += 2
        else:
            halt(None, "usage",
                 f"servers list: unexpected argument {args[i]!r}")

    if not alias:
        halt(None, "usage", "servers list requires --alias <name>")

    db = CentralDB()
    srv_db: Optional[ServersDB] = None
    try:
        try:
            db.require_client(alias)
        except ClientNotFoundError as e:
            halt(None, "servers_list_failed", str(e))
        srv_db = ServersDB(alias)
        servers = srv_db.list_servers()
        if not servers:
            print(f"no servers registered for alias {alias!r}.")
            print(f"  register one: mcp-bridge register-server --alias {alias}"
                  " --server <name> --command <cmd>")
            return
        print(f"{'SERVER':20} {'EXPECTED':12} {'SUCCESS_LOG':12} COMMAND")
        for s in servers:
            print(f"{s['name']:20} {s['expected_version'] or '-':12}"
                  f" {str(s['success_logging']):12} {s['command']}")
    finally:
        db.close()
        if srv_db is not None:
            srv_db.close()


def cmd_deregister(args: list[str]) -> None:
    """mcp-bridge deregister --alias <name> [--server <server>]

    Removes a server registration (--server), or the whole client
    registration if --server is omitted. Literal strict == on both. Halts
    loudly if the target is not registered — no silent no-op.

    NOTE: this removes the REGISTRATION only. The per-caller runtime
    artifacts (wirelogs, allowlists) under ~/.mcp-bridge/clients/<alias>/
    are evidence and are NOT deleted by this command — evidence is not
    something the bridge deletes on request. Remove those deliberately, if
    at all.
    """
    from mcp_bridge.central_db import (CentralDB, ClientNotFoundError,
                                       ServersDB, ServerNotFoundError)

    alias: Optional[str] = None
    server: Optional[str] = None

    i = 0
    while i < len(args):
        if args[i] == "--alias" and i + 1 < len(args):
            alias = args[i + 1]; i += 2
        elif args[i] == "--server" and i + 1 < len(args):
            server = args[i + 1]; i += 2
        else:
            halt(None, "usage",
                 f"deregister: unexpected argument {args[i]!r}")

    if not alias:
        halt(None, "usage", "deregister requires --alias <name>")

    db = CentralDB()
    srv_db: Optional[ServersDB] = None
    try:
        try:
            db.require_client(alias)
        except ClientNotFoundError as e:
            halt(None, "deregister_failed", str(e))

        if server is None:
            db.remove_client(alias)
            print(f"deregister: client {alias!r} removed")
            print(f"  NOTE: runtime artifacts under"
                  f" ~/.mcp-bridge/clients/{alias}/ were NOT deleted"
                  f" (evidence is not deleted on request).")
        else:
            srv_db = ServersDB(alias)
            try:
                srv_db.remove_server(server)
            except ServerNotFoundError as e:
                halt(None, "deregister_failed", str(e))
            finally:
                srv_db.close()
                srv_db = None
            print(f"deregister: server {server!r} removed from alias"
                  f" {alias!r}")
            print(f"  NOTE: its wirelog and allowlist under"
                  f" ~/.mcp-bridge/clients/{alias}/ were NOT deleted.")
    finally:
        db.close()
        if srv_db is not None:
            srv_db.close()


# ---------------------------------------------------------------- main

USAGE = """usage:
  mcp-bridge register --alias <name> --workspace <path> [--note <text>]
  mcp-bridge register-server --alias <name> --server <name> --command <cmd>
                             [--expected-version <ver>]
  mcp-bridge deregister --alias <name> [--server <server>]
  mcp-bridge clients list
  mcp-bridge servers list --alias <name>
  mcp-bridge --alias <name> <server> <ping|list|call|batch|generate> [args]

  --alias is REQUIRED on every server invocation. There is no CWD fallback:
  register a client, or the bridge halts.

  (optional) --timeout SECONDS   per-call timeout, default 120
  (optional) --result-file PATH  write each call's result text to PATH as
                                 UTF-8 (corruption-free readback)
"""

# Management verbs: they do not take --alias (except `servers list`).
MANAGEMENT_VERBS = {"register", "register-server", "deregister",
                    "clients", "servers"}

_MANAGEMENT_HANDLERS = {
    "register": cmd_register,
    "register-server": cmd_register_server,
    "deregister": cmd_deregister,
    "clients": cmd_clients_list,
    "servers": cmd_servers_list,
}


def main(argv: list[str]) -> None:
    args = argv[1:]
    if not args:
        halt(None, "usage", USAGE)

    # -- Management verbs: no --alias, no server, no wirelog. -------------
    if args[0] in MANAGEMENT_VERBS:
        mgmt = args[0]
        sub = args[1:]
        if mgmt == "clients":
            if not sub or sub[0] != "list":
                halt(None, "usage", "usage: mcp-bridge clients list")
            cmd_clients_list(sub[1:])
            return
        if mgmt == "servers":
            if not sub or sub[0] != "list":
                halt(None, "usage",
                     "usage: mcp-bridge servers list --alias <name>")
            cmd_servers_list(sub[1:])
            return
        _MANAGEMENT_HANDLERS[mgmt](sub)
        return

    # -- Server invocation: --alias is mandatory. -------------------------
    if "--alias" not in args:
        halt(None, "usage",
             "--alias is required on every server invocation (no CWD"
             " fallback). Register a client first:\n"
             "  mcp-bridge register --alias <name> --workspace <path>\n\n"
             + USAGE)

    idx = args.index("--alias")
    if idx + 1 >= len(args):
        halt(None, "usage", "--alias requires a value")
    alias = args[idx + 1]
    # Drop both the flag and its value; keep everything else in order.
    rest_args = args[:idx] + args[idx + 2:]

    # -- Shim version check: FIRST, before anything else. ------------------
    # A generated shim declares the bridge version it was built with via
    # --shim-version. If that does not match the installed bridge, the shim's
    # behavior is UNDEFINED — it assumes flag names, output shapes, prune
    # rules, and packet semantics from a bridge that may have changed. So the
    # check runs before alias resolution, server resolution, wirelog open, or
    # any other validation: a version-mismatched shim is not a valid channel
    # for anything, and checking through it would be meaningless.
    #
    # Strict equality, both directions: a shim built against a NEWER bridge
    # than the one running is equally invalid.
    shim_version: Optional[str] = None
    if "--shim-version" in rest_args:
        sv_idx = rest_args.index("--shim-version")
        if sv_idx + 1 >= len(rest_args):
            halt(None, "usage", "--shim-version requires a value")
        shim_version = rest_args[sv_idx + 1]
        # Remove the flag and its value from the argument list.
        rest_args = rest_args[:sv_idx] + rest_args[sv_idx + 2:]

        current = bridge_version()
        if shim_version != current:
            halt(None, "shim_version_mismatch",
                 f"This shim was built against mcp-bridge {shim_version!r}, "
                 f"but the installed bridge is {current!r}.\n"
                 f"\n"
                 f"  The shim MUST be regenerated from scratch due to the "
                 f"version upgrade:\n"
                 f"    mcp-bridge --alias <alias> <server> generate "
                 f"--out <shim-dir>\n"
                 f"\n"
                 f"  Any content packet (--content-file) does NOT need to be "
                 f"deleted: the packet is caller data, orthogonal to the shim "
                 f"version. Regenerate the shims, then reuse the packet.")

    from mcp_bridge.central_db import (CentralDB, ClientNotFoundError,
                                       ServersDB)

    db = CentralDB()
    srv_db: Optional[ServersDB] = None
    try:
        try:
            client_rec = db.require_client(alias)
        except ClientNotFoundError as e:
            halt(None, "unknown_alias", str(e))

        if not rest_args:
            halt(None, "usage",
                 f"usage: mcp-bridge --alias {alias} <server> "
                 "<ping|list|call|batch|generate> [args]")

        timeout = DEFAULT_TIMEOUT
        result_file: Optional[str] = None
        require_emit = False
        strict_version = False
        schema_fingerprint: Optional[str] = None

        # Operational flags (exact strings, not arguments). They may appear
        # anywhere in the argument list — generated shims group them between
        # the server name and the verb, humans may put them elsewhere — so
        # they are extracted from the whole list first, and the remainder is
        # <server> <verb> [args].
        rest: list[str] = []
        i = 0
        while i < len(rest_args):
            tok = rest_args[i]
            if tok == "--timeout":
                if i + 1 >= len(rest_args):
                    halt(None, "usage", "--timeout requires a value")
                try:
                    timeout = float(rest_args[i + 1])
                except ValueError:
                    halt(None, "usage",
                         f"--timeout value is not a number: "
                         f"{rest_args[i + 1]!r}")
                i += 2
                continue
            if tok == "--result-file":
                if i + 1 >= len(rest_args):
                    halt(None, "usage", "--result-file requires a value")
                result_file = rest_args[i + 1]
                i += 2
                continue
            if tok == "--require-emit-payload":
                # Declaration/assertion flag (used by generated shims): the
                # registration is the policy; this asserts it is SATISFIABLE.
                # Resolved NOW, at startup — fail fast before any work,
                # rather than at failure time when the artifact matters.
                require_emit = True
                i += 1
                continue
            if tok == "--strict-version":
                # Opt-in strict version-pin enforcement (issue #5): a version
                # mismatch HALTS instead of warning. Default remains
                # warning-only; this is for forensic/reproducibility contexts
                # where evidence must not span versions.
                strict_version = True
                i += 1
                continue
            if tok == "--schema-fingerprint":
                # The shim's schema-contract identity (issue #16): SHA-512
                # over the server's entire schema set at generation time.
                # Checked after server resolution, before schema validation.
                # Fingerprint takes priority over version in all lookups.
                if i + 1 >= len(rest_args):
                    halt(None, "usage",
                         "--schema-fingerprint requires a value")
                schema_fingerprint = rest_args[i + 1]
                i += 2
                continue
            rest.append(tok)
            i += 1

        if not rest:
            halt(None, "usage",
                 f"usage: mcp-bridge --alias {alias} <server> "
                 "<ping|list|call|batch|generate> [args]")

        server_name = rest[0]
        srv_db = ServersDB(alias)
        try:
            entry = srv_db.require_server(server_name)
        except Exception as e:
            halt(None, "unknown_server", str(e))

        # Fail-fast assertion: if the caller requires emit-payload, verify
        # the registration resolves before doing anything else.
        if require_emit:
            from mcp_bridge.central_db import client_emit_payload_dir
            try:
                client_emit_payload_dir(alias)
            except ValueError as e:
                halt(None, "require_emit_payload_failed",
                     f"--require-emit-payload was passed but the emit-payload"
                     f" registration for alias {alias!r} is not satisfiable:"
                     f"\n  {e}")

        # Schema fingerprint check (issue #16): if the shim declares the
        # schema contract it was generated against, verify it matches the
        # stored fingerprint. Fingerprint takes priority over version in all
        # lookup paths. On mismatch: the shim was generated against a
        # different schema contract — regenerate.
        if schema_fingerprint is not None:
            stored_fp = srv_db.get_schema_fingerprint(server_name)
            if stored_fp is None:
                halt(None, "schema_fingerprint_missing",
                     f"--schema-fingerprint was passed but server "
                     f"{server_name!r} has no stored schema fingerprint. "
                     f"Run `mcp-bridge-import --alias {alias} {server_name}` "
                     f"to compute and store it.")
            if schema_fingerprint != stored_fp:
                halt(None, "schema_fingerprint_mismatch",
                     f"This shim was generated against schema fingerprint "
                     f"{schema_fingerprint[:32]}..., but server "
                     f"{server_name!r} currently has "
                     f"{stored_fp[:32]}...\n"
                     f"\n"
                     f"  The schema contract has changed. The shim MUST be "
                     f"regenerated from scratch:\n"
                     f"    mcp-bridge --alias {alias} {server_name} "
                     f"generate --out <shim-dir>\n"
                     f"\n"
                     f"  Any content packet (--content-file) does NOT need to "
                     f"be deleted: the packet is caller data, orthogonal to "
                     f"the schema contract. Regenerate, then reuse the packet.")

        cmd = entry["command"]
        expected_version = entry["expected_version"]
        auto_delete = entry["auto_delete"] or {"default": True, "tools": []}
        # Success logging: default OFF. Healthy-path events are not recorded
        # unless explicitly toggled on. The mechanism exists; the default
        # keeps the everyday log small.
        verbose = entry["success_logging"]

        # Paths: all bridge-central, keyed by (alias, server). Never in the
        # project repo.
        from mcp_bridge.central_db import (client_allowlist_path,
                                           client_wirelog_path)
        wire_path = client_wirelog_path(alias, server_name)
        allowlist_file = client_allowlist_path(alias, server_name)

        # `log` is a READ-ONLY inspection of the wirelog. It must not open a
        # writing Wirelog (which would commit session_start + command rows
        # and pollute the very log it is reading), and it needs no server.
        # Evidence-before-action applies to actions; reading is not one.
        # Issue #8.
        if len(rest) >= 2 and rest[1] == "log":
            cmd_log(wire_path, rest[2:])
            return

        # Wirelog opens BEFORE anything else — evidence before action.
        session_id = f"{int(time.time())}-{os.getpid()}"
        try:
            wire = Wirelog(wire_path, server_name, session_id,
                           verbose=verbose)
        except Exception as e:
            halt(None, "wirelog_open_failed",
                 f"cannot open wirelog {wire_path}: {e} — refusing to run")

        wire.event("command", detail={"argv": argv[1:], "alias": alias,
                                      "server": server_name,
                                      "timeout": timeout})

        if len(rest) < 2:
            halt(wire, "usage",
                 f"usage: mcp-bridge --alias {alias} {server_name} "
                 "<ping|list|call|batch|generate> [args]")
        verb = rest[1]

        # Verb whitelist: exact strings. Report-only near-miss hint.
        if verb not in VERBS:
            hint = ""
            stripped = verb.strip()
            if stripped in VERBS:
                hint = (f"; note: trailing/leading whitespace — {stripped!r}"
                        f" would match")
            halt(wire, "unknown_verb",
                 f"verb {verb!r} is not one of {sorted(VERBS)}{hint}")

        # Lazy-load the gates. `list` generates the evidence that import
        # reads; `ping` is a connection check. Only `call`/`batch` gate on
        # the allowlist and schema registry.
        allowlist: Optional[list[str]] = None
        schema_registry: Optional[SchemaRegistry] = None
        if verb in ("call", "batch"):
            try:
                allowlist = load_allowlist(allowlist_file)
            except GateError as e:
                halt(wire, "allowlist_missing", str(e)
                     + f"\n  Seed it: mcp-bridge-import --alias {alias}"
                       f" {server_name}")
            from mcp_bridge.central_db import shape_registry_db_path
            schema_registry = SchemaRegistry(shape_registry_db_path(),
                                             server_name)

        # Pre-flight structural validation for batch.
        if verb == "batch":
            if len(rest) < 3:
                halt(wire, "usage", "batch <ops_file.json>")
            assert allowlist is not None
            preflight_validate_batch(wire, rest[2], allowlist)

        # `generate` dispatches to the sibling generator module. It reads the
        # wirelog's tools_listed evidence — no server connection needed.
        if verb == "generate":
            from mcp_bridge.generate_shims import generate as _generate
            if len(rest) < 2:
                halt(wire, "usage",
                     "generate --out DIR  (--out is required; no default)")
            out_dir: Optional[Path] = None
            gen_args = rest[2:]
            if "--out" in gen_args:
                gidx = gen_args.index("--out")
                if gidx + 1 >= len(gen_args):
                    halt(wire, "usage", "--out requires a value")
                out_dir = Path(gen_args[gidx + 1])
            else:
                halt(wire, "usage",
                     "generate requires --out DIR (no default; shims are"
                     " written only where you point them)")
            written = _generate(alias, server_name, out_dir)
            print(f"generate: wrote {len(written)} file(s) to {out_dir}")
            for w in written:
                print(f"  {w}")
            wire.close()
            return

        # Spawn + handshake.
        client = McpClient(wire, cmd, timeout, alias=alias,
                           server=server_name,
                           schema_fingerprint=srv_db.get_schema_fingerprint(
                               server_name))
        version = client.initialize()

        # Version pinning: a mismatch is a warning by default, never silently
        # ignored. With --strict-version (issue #5) it HALTS: forensic and
        # reproducibility contexts require that evidence not span versions.
        if expected_version and version != expected_version:
            outcome = "halt" if strict_version else "warn"
            wire.event("version_mismatch", outcome=outcome,
                       detail={"expected": expected_version,
                               "actual": version,
                               "strict": strict_version})
            if strict_version:
                halt(wire, "version_mismatch",
                     f"server version {version!r} != expected "
                     f"{expected_version!r} (--strict-version: evidence must "
                     f"not span versions)")
            print(f"mcp-bridge: WARNING — server version {version!r} != "
                  f"expected {expected_version!r} (evidence may span versions)",
                  file=sys.stderr)

        try:
            if verb == "ping":
                cmd_ping(client, wire)
            elif verb == "list":
                cmd_list(client, wire, server_name)
            elif verb == "call":
                if len(rest) < 4:
                    halt(wire, "usage", "call <tool_name> <args_file.json>")
                assert allowlist is not None and schema_registry is not None
                cmd_call(client, wire, server_name, allowlist, schema_registry,
                         auto_delete, rest[2], rest[3], result_file,
                         alias=alias)
            elif verb == "batch":
                if len(rest) < 3:
                    halt(wire, "usage", "batch <ops_file.json>")
                assert allowlist is not None and schema_registry is not None
                cmd_batch(client, wire, server_name, allowlist, schema_registry,
                          auto_delete, rest[2], result_file, alias=alias)
        finally:
            client.close()
            if schema_registry is not None:
                schema_registry.close()
            wire.close()
    finally:
        db.close()
        if srv_db is not None:
            srv_db.close()


if __name__ == "__main__":
    main(sys.argv)