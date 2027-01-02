"""generate_shims.py — emit best-effort CLI shim templates for a server's tools.

The bridge talks, records, and halts — it never creates. This generator is a
separate script, consistent with that posture: it writes code, so it lives
outside the bridge. It is invoked by the `mcp-bridge-generate-shims` console
command.

Derivation (same evidence-derived pattern as import_allowlist.py): tool names
and inputSchemas come from the bridge's OWN logged `tools_listed` evidence —
not a re-implemented MCP client. The generated shims are therefore derived
from what the server actually said, and each shim's authoritative contract is
shipped alongside it as a verbatim `.schema.json`.

Output (written ONLY to the explicit --out directory; there is no default):
  <out>/bridge_call.py        shared wrapper that invokes the bridge
  <out>/<tool>.py             best-effort CLI shim template per tool
  <out>/<tool>.schema.json    the tool's inputSchema, verbatim

The generated shims are BEST-EFFORT TEMPLATES: mechanical, correct-but-minimal
starting points. They deliberately omit batching, which is a convenience
decision the schema does not state. They DO include `--content-file` packet
input (issue #13): long content travels as a file, never through shell
quoting, closing the last argv-content gap in the agent-driven editing path.
Adapt as needed; the `.schema.json` beside each is the authoritative contract.

Usage:
  mcp-bridge-generate-shims <server> --out DIR

Prerequisite: run `mcp-bridge <server> list` first, so a tools_listed event
exists in the wirelog.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

# Workspace resolution: there is NO CWD-based workspace. The bridge resolves
# its state from the central registry (~/.mcp-bridge/), keyed by --alias.
# Nothing in this module reads the current directory.


# ---------------------------------------------------------------- evidence

def latest_tools_listed(alias: str, server: str) -> dict:
    """Read the most recent tools_listed event from this caller's wirelog.

    Fail-closed: no wirelog, no event, no tools — loud halt naming what is
    missing and the command that produces it.

    Resolved LAZILY at call time (user ruling, issue #10): the wirelog path
    comes from the central registry keyed by alias, never from a module-level
    CWD capture.
    """
    from mcp_bridge.central_db import client_wirelog_path

    db = client_wirelog_path(alias, server)
    if not db.is_file():
        raise SystemExit(
            f"generate_shims: HALT — no wirelog for alias {alias!r} / server"
            f" {server!r} at {db}; run"
            f" `mcp-bridge --alias {alias} {server} list` first")
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT detail FROM events WHERE kind='tools_listed'"
        " ORDER BY seq DESC LIMIT 1", ).fetchone()
    conn.close()
    if row is None:
        raise SystemExit(
            f"generate_shims: HALT — no tools_listed event in {db} for"
            f" alias {alias!r} / server {server!r}."
            f"\n  Success logging is OFF by default, so tools_listed is not"
            f" recorded unless enabled."
            f"\n  Enable it in the server config, re-run"
            f" `mcp-bridge --alias {alias} {server} list`, then generate again.")
    return json.loads(row["detail"])


# ---------------------------------------------------------------- rendering

def _kebab(name: str) -> str:
    """md_list_sections -> md-list-sections; batch_key -> batch-key."""
    return name.replace("_", "-")


def _coerce(prop: dict) -> str:
    """A Python coercion expression for a schema property's value."""
    ptype = prop.get("type")
    if ptype is None and "anyOf" in prop:
        # anyOf / union: pick the first non-null member's type.
        members = prop["anyOf"]
        ptype = next((m.get("type") for m in members
                      if isinstance(m, dict) and m.get("type") != "null"), None)
    if isinstance(ptype, list):
        ptype = next((t for t in ptype if t != "null"), "string")
    if ptype == "integer":
        return "int"
    if ptype == "number":
        return "float"
    if ptype == "boolean":
        return "bool"
    return "str"


def _is_string(prop: dict) -> bool:
    ptype = prop.get("type")
    if ptype is None and "anyOf" in prop:
        members = prop["anyOf"]
        ptype = next((m.get("type") for m in members
                      if isinstance(m, dict) and m.get("type") != "null"), None)
    if isinstance(ptype, list):
        ptype = next((t for t in ptype if t != "null"), None)
    return ptype == "string"


def render_shim(tool_name: str, description: str, schema: dict) -> str:
    """Render a best-effort CLI shim template for one tool.

    Mechanical rules: required properties become positional argv slots in
    schema order; optional properties become --kebab-case flags with type
    coercion. No batching — that is a convenience decision the schema does
    not state.

    CONTENT-FILE (issue #13): every template also accepts `--content-file
    <path>`, a PACKET input. The named file IS the complete args payload
    (JSON); the shim reads it verbatim and passes its path to the bridge,
    so long content never rides the shell command line. This closes the
    argv-content gap: the standing rule is that arguments travel as files
    on disk, never through shell quoting, and the shim layer was the one
    place that rule was not applied. `--content-file` is mutually exclusive
    with the positional/flag inputs.
    """
    props: dict = schema.get("properties", {})
    required: list = schema.get("required", [])

    # Positional slots: required properties, in schema order.
    positionals = [p for p in props if p in required]
    # Optional flags: everything else.
    optionals = [p for p in props if p not in required]

    # Build the usage line and argv parsing.
    usage_parts = [f"<{p}>" for p in positionals]
    for p in optionals:
        usage_parts.append(f"[--{_kebab(p)} <{p}>]")
    usage = " ".join(usage_parts)

    lines: list[str] = []
    lines.append(f'"""{tool_name}.py — BEST-EFFORT TEMPLATE (generated).')
    lines.append("")
    if description:
        first = description.strip().splitlines()[0]
        lines.append(first)
    lines.append("")
    lines.append(f"Usage: python {tool_name}.py {usage}")
    lines.append(f"   or: python {tool_name}.py --content-file <packet.json>")
    lines.append("")
    lines.append("Generated by mcp-bridge-generate-shims. This is a best-effort")
    lines.append("template: mechanical, correct-but-minimal. It omits batching on")
    lines.append("purpose. Adapt as needed — the authoritative contract is")
    lines.append(f"{tool_name}.schema.json beside this file.")
    lines.append("")
    lines.append("LONG CONTENT: never pass long text through the command line —")
    lines.append("the shell mangles em-dashes, quotes, and non-ASCII, and dropped")
    lines.append("fragments are a known failure class. Use --content-file <path>")
    lines.append("instead: the named file IS the complete args payload (JSON),")
    lines.append("read verbatim and passed to the bridge as a file. The shell")
    lines.append("carries only the (short, ASCII) path. --content-file is mutually")
    lines.append("exclusive with the positional/flag inputs above.")
    lines.append("")
    lines.append("PACKET DELETION IS NORMAL: on a SUCCESSFUL call, the args file")
    lines.append("(or content packet) is deleted by the bridge per the auto-delete")
    lines.append("toggle. This is BY DESIGN, not data loss — a successful emission")
    lines.append("leaves no transient artifact behind. Failed calls KEEP their")
    lines.append("payload (wirelog + emit-payload file). If a file is missing after")
    lines.append("a call, check the outcome: success means it was pruned correctly.")
    lines.append('"""')
    lines.append("import json")
    lines.append("import sys")
    lines.append("from pathlib import Path")
    lines.append("sys.path.insert(0, str(Path(__file__).parent))")
    lines.append("from bridge_call import call")
    lines.append("")

    # UNVERIFIED SHIM GUARD: freshly generated shims are disabled until an
    # agent reconciles them against the live schema. The guard is plain code
    # in the generated file — no marker files, no DB state. Regenerating
    # shims re-installs it (regeneration IS the reset). It halts BEFORE any
    # argument processing, including --content-file packet reading: a
    # disabled shim does nothing, full stop.
    lines.append("# --- UNVERIFIED SHIM GUARD ---")
    lines.append(f"# This shim ({tool_name}) has not been reconciled against its")
    lines.append("# schema by any agent. It will remain disabled until done, at")
    lines.append("# which time this check can be removed from the shim.")
    lines.append(f"# To reconcile: read {tool_name}.schema.json, confirm the")
    lines.append("# argument shapes match the live server, then delete this")
    lines.append("# guard block.")
    lines.append("# The agent who receives this halt is authorized to rebuild")
    lines.append("# the shim without requesting permission.")
    lines.append(f'print("UNVERIFIED SHIM: {tool_name} has not been reconciled "')
    lines.append(f'      "against its schema. Read {tool_name}.schema.json, "')
    lines.append(f'      "confirm the argument shapes, then remove this guard "')
    lines.append(f'      "from the shim. You are authorized to rebuild it "')
    lines.append(f'      "without requesting permission.", file=sys.stderr)')
    lines.append("sys.exit(1)")
    lines.append("# --- END UNVERIFIED SHIM GUARD ---")
    lines.append("")

    # --content-file packet mode. Mutually exclusive with the
    # positional/flag inputs: a packet IS the whole payload, so mixing it
    # with adhoc argv values is a contradiction, not a merge.
    lines.append('if "--content-file" in sys.argv:')
    lines.append("    idx = sys.argv.index(\"--content-file\")")
    lines.append("    if idx + 1 >= len(sys.argv):")
    lines.append('        print("--content-file requires a path", file=sys.stderr)')
    lines.append("        sys.exit(1)")
    lines.append("    packet_path = Path(sys.argv[idx + 1])")
    lines.append("    if not packet_path.is_file():")
    lines.append('        print(f"content-file not found: {packet_path}",')
    lines.append("              file=sys.stderr)")
    lines.append("        sys.exit(1)")
    lines.append("    # The packet must be the ONLY input: it is the whole payload.")
    lines.append("    extra = [a for a in sys.argv[1:]")
    lines.append("             if a != \"--content-file\" and a != str(packet_path)]")
    lines.append("    if extra:")
    lines.append('        print("--content-file is mutually exclusive with other"')
    lines.append('              " inputs; the packet IS the complete payload.",')
    lines.append("              file=sys.stderr)")
    lines.append("        sys.exit(1)")
    lines.append("    # Pass the packet path straight through: the bridge reads it")
    lines.append("    # as the args file, validates, logs, and prunes per its rules.")
    lines.append("    # The content never touches the command line.")
    lines.append(f'    is_error, result = call("{tool_name}", None,')
    lines.append("                            packet_path=str(packet_path))")
    lines.append("    if is_error:")
    lines.append("        print(result, file=sys.stderr)")
    lines.append("        sys.exit(1)")
    lines.append("    print(result)")
    lines.append("    sys.exit(0)")
    lines.append("")

    # Argument parsing (adhoc mode — short content only).
    n_pos = len(positionals)
    lines.append(f"if len(sys.argv) < {n_pos + 1}:")
    lines.append('    print(__doc__.strip(), file=sys.stderr)')
    lines.append("    sys.exit(1)")
    lines.append("")
    lines.append("args = {}")
    for i, p in enumerate(positionals):
        lines.append(f'args["{p}"] = sys.argv[{i + 1}]')
    lines.append("")

    for p in optionals:
        flag = _kebab(p)
        coerce = _coerce(props[p])
        lines.append(f'if "--{flag}" in sys.argv:')
        lines.append(f'    idx = sys.argv.index("--{flag}")')
        if coerce == "bool":
            lines.append(f'    args["{p}"] = True')
        else:
            lines.append(f'    args["{p}"] = {coerce}(sys.argv[idx + 1])')
    lines.append("")

    lines.append(f'is_error, result = call("{tool_name}", args)')
    lines.append("if is_error:")
    lines.append("    print(result, file=sys.stderr)")
    lines.append("    sys.exit(1)")
    lines.append("print(result)")
    lines.append("")
    return "\n".join(lines)


BRIDGE_CALL_TEMPLATE = '''"""bridge_call.py — shared wrapper for invoking tools via mcp-bridge.

Generated by mcp-bridge-generate-shims. Writes args to a temp file, invokes
the bridge with --result-file, reads the result back as UTF-8.

PORTABLE BY DESIGN: this shim carries an IDENTITY (the caller's alias), not a
location. It invokes `mcp-bridge --alias {alias} ...` with NO cwd override, so
the bridge resolves its own state from the central registry. Generating these
shims in one project and consuming them from another works correctly — the
alias, not a baked path, determines which client's state is used.

It also passes --require-emit-payload: a fail-fast ASSERTION, not a path. The
emit-payload policy lives in the alias's central registration; the flag makes
the bridge verify that registration is satisfiable AT STARTUP, before any work
happens — so a broken evidence channel is discovered immediately, not at the
moment a failure artifact was needed.

All generated shims in this folder use this module internally.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

# UTF-8 output discipline (issue #17): on Windows the console code page
# (cp1252 in most Western locales) cannot encode most non-ASCII, so
# print(result) crashes with UnicodeEncodeError on valid UTF-8 data from
# the server — a silent data-loss failure. Reconfigure stdout/stderr to
# UTF-8 at import so generated shims never crash on non-ASCII output
# regardless of the host console code page. backslashreplace ensures
# genuinely undecodable bytes degrade to escapes rather than killing the
# print. Caller overrides (PYTHONIOENCODING, explicit reconfigure) are
# respected: reconfigure is a no-op if the stream is already UTF-8.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    except (AttributeError, OSError):
        pass

ALIAS = "{alias}"
SERVER = "{server}"
# The bridge version these shims were built against. Every invocation passes
# it via --shim-version; the bridge rejects any mismatch BEFORE any other
# validation, because a version-mismatched shim's behavior is undefined.
SHIM_VERSION = "{version}"
# The schema fingerprint (SHA-512 over the server's entire schema set) these
# shims were generated against. Every invocation passes it via
# --schema-fingerprint; the bridge rejects any mismatch, because the schema
# contract has changed and the shim's argument shapes are no longer verified.
# Fingerprint takes priority over version in all lookup paths.
SCHEMA_FINGERPRINT = "{fingerprint}"


def call(tool: str, args: dict | None, timeout: int = 120,
         packet_path: str | None = None) -> tuple[bool, str]:
    """Invoke a tool via the bridge. Returns (is_error, result_text).

    Two input modes, mutually exclusive:
      - args: a dict, serialized to a temp args file (adhoc mode, short
        content only).
      - packet_path: a path to a caller-supplied file that IS the complete
        args payload (JSON). It is passed to the bridge VERBATIM — the
        content never touches the command line. This is the content-file
        mode (issue #13): long text travels as a file, never through shell
        quoting. The bridge reads it, validates, logs, and prunes per its
        own rules, so the packet is deleted per the normal toggle on
        success, exactly like any args file.
    """
    # Temp files go in the system temp dir, NOT in any project or bridge
    # folder — the shim writes nothing into a workspace.
    tmp = Path(tempfile.gettempdir()) / "mcp_bridge_shims"
    tmp.mkdir(parents=True, exist_ok=True)

    if packet_path is not None:
        # Packet mode: pass the caller's file straight through. No temp
        # copy — the packet IS the args file, and the bridge prunes it.
        args_path = Path(packet_path)
    else:
        args_path = tmp / f"_shim_args_{{tool}}.json"
        args_path.write_text(json.dumps(args, ensure_ascii=False),
                             encoding="utf-8")

    result_path = tmp / f"_shim_result_{{tool}}.txt"
    if result_path.exists():
        result_path.unlink()

    cmd = [
        sys.executable, "-m", "mcp_bridge",
        "--alias", ALIAS,
        SERVER,
        "--shim-version", SHIM_VERSION,
        "--schema-fingerprint", SCHEMA_FINGERPRINT,
        "--require-emit-payload",
        "--result-file", str(result_path),
        "call", tool, str(args_path),
    ]

    # NO cwd override: the bridge resolves its workspace from the central
    # registry via --alias, not from the current directory.
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
    )

    stdout_text = proc.stdout.decode("utf-8", errors="replace") if proc.stdout else ""
    stderr_text = proc.stderr.decode("utf-8", errors="replace") if proc.stderr else ""

    if proc.returncode != 0:
        return True, f"bridge halted (exit {{proc.returncode}}): {{stderr_text.strip()}}"

    result_text = ""
    if result_path.exists():
        result_text = result_path.read_text(encoding="utf-8")

    return False, result_text


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        sys.exit(1)

    tool = sys.argv[1]
    args_path = Path(sys.argv[2])
    if not args_path.exists():
        print(f"error: args file not found: {{args_path}}", file=sys.stderr)
        sys.exit(1)
    args = json.loads(args_path.read_text(encoding="utf-8"))

    is_error, result = call(tool, args)

    if is_error:
        print(result, file=sys.stderr)
        sys.exit(1)
    else:
        print(result)


if __name__ == "__main__":
    main()
'''


# ---------------------------------------------------------------- generation

def generate(alias: str, server: str, out_dir: Path) -> list[str]:
    """Generate shim templates + schema files for every tool the server
    publishes. Returns the list of written file paths.

    The generated shims carry the ALIAS (identity), not a path (location), so
    they are portable across workspaces. --out is where the caller points them;
    there is no default.

    HARD-REJECT if the alias has no valid emit-payload registration: every
    generated shim passes --require-emit-payload, which fails fast at startup
    if the registration is broken. Generating shims whose evidence channel is
    known-broken would be shipping a tool that cannot provide forensics.
    """
    from mcp_bridge.central_db import client_emit_payload_dir

    # Fail-fast: the emit-payload registration must be satisfiable BEFORE
    # any shims are generated, because every shim asserts it at startup.
    try:
        emit_dir = client_emit_payload_dir(alias)
    except ValueError as e:
        raise SystemExit(
            f"generate_shims: HALT — cannot generate shims for alias "
            f"{alias!r}:\n  {e}\n"
            f"\n  WHY: this is a forensics tool. Every generated shim passes"
            f" --require-emit-payload, which the bridge verifies at STARTUP."
            f" Generating shims without a satisfiable emit-payload"
            f" registration would ship a tool whose evidence channel is"
            f" known-broken — it would halt on every call.\n"
            f"\n  FIX: register an emit-payload directory (it must already"
            f" exist inside the workspace), then generate again:")

    evidence = latest_tools_listed(alias, server)
    tools = evidence.get("tools", [])
    if not tools:
        raise SystemExit(
            "generate_shims: HALT — tools_listed event has no 'tools' records;"
            " re-run `mcp-bridge --alias <alias> <server> list` with the"
            " current bridge")

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    # The bridge version stamped into these shims. Every generated shim
    # declares it via --shim-version; the bridge rejects any mismatch before
    # any other validation. Recorded in the central DB so the emission is
    # auditable per (alias, server).
    from mcp_bridge.bridge import bridge_version
    version = bridge_version()

    # The schema fingerprint these shims are generated against. Read from
    # the central DB (computed at import time). Every generated shim passes
    # it via --schema-fingerprint; the bridge rejects any mismatch because
    # the schema contract has changed. Fingerprint takes priority over
    # version in all lookup paths.
    from mcp_bridge.central_db import ServersDB
    _srv_db = ServersDB(alias)
    try:
        fingerprint = _srv_db.get_schema_fingerprint(server)
    finally:
        _srv_db.close()
    if fingerprint is None:
        raise SystemExit(
            f"generate_shims: HALT — server {server!r} has no stored schema"
            f" fingerprint for alias {alias!r}."
            f"\n  Run `mcp-bridge-import --alias {alias} {server}` first:"
            f" the fingerprint is computed at import time.")

    # Shared wrapper: carries the alias, no baked path.
    bridge_call_path = out_dir / "bridge_call.py"
    bridge_call_path.write_text(
        BRIDGE_CALL_TEMPLATE.format(alias=alias, server=server,
                                    version=version,
                                    fingerprint=fingerprint),
        encoding="utf-8")
    written.append(str(bridge_call_path))

    for t in tools:
        name = t.get("name")
        schema = t.get("inputSchema")
        if not isinstance(name, str) or not name:
            raise SystemExit(
                f"generate_shims: HALT — tool record missing name: {t!r}")
        if schema is None:
            raise SystemExit(
                f"generate_shims: HALT — tool {name!r} has no inputSchema")

        description = t.get("description", "") or ""
        shim_path = out_dir / f"{name}.py"
        shim_path.write_text(
            render_shim(name, description, schema), encoding="utf-8")
        written.append(str(shim_path))

        schema_path = out_dir / f"{name}.schema.json"
        schema_path.write_text(
            json.dumps(schema, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        written.append(str(schema_path))

    # Record the emission: the bridge version stamped into these shims, per
    # (alias, server). One generate run stamps every shim from it.
    from mcp_bridge.central_db import CentralDB
    db = CentralDB()
    try:
        db.record_shim_emission(alias, server, version)
    finally:
        db.close()

    return written


def cli() -> None:
    """Zero-arg console-script entry: reads sys.argv.

    Usage: mcp-bridge-generate-shims --alias <alias> <server> --out DIR

    --alias and --out are both REQUIRED. No defaults: shims are written only
    where the caller points them, and they carry the caller's identity (alias)
    rather than a baked path.
    """
    argv = sys.argv[1:]

    if "--alias" not in argv:
        raise SystemExit(
            "usage: mcp-bridge-generate-shims --alias <alias> <server>"
            " --out DIR\n"
            "  --alias is required (no CWD fallback).")
    idx = argv.index("--alias")
    if idx + 1 >= len(argv):
        raise SystemExit("generate_shims: HALT — --alias requires a value")
    alias = argv[idx + 1]
    rest = argv[:idx] + argv[idx + 2:]

    # --out is REQUIRED. No default: shims are written only where the caller
    # points them. Multiple projects drive to their own locations.
    out_dir: Path | None = None
    if "--out" in rest:
        oidx = rest.index("--out")
        if oidx + 1 >= len(rest):
            raise SystemExit("generate_shims: HALT — --out requires a value")
        out_dir = Path(rest[oidx + 1])
        rest = rest[:oidx] + rest[oidx + 2:]
    else:
        raise SystemExit(
            "generate_shims: HALT — --out is required; shims are written only"
            " where you point them (no default). Example: --out shims/")

    if not rest:
        raise SystemExit(
            f"usage: mcp-bridge-generate-shims --alias {alias} <server>"
            " --out DIR")
    server = rest[0]

    # Verify the emit-payload registration BEFORE generating, so the failure
    # (if any) names the reason and the fix before any files are written.
    from mcp_bridge.central_db import client_emit_payload_dir
    try:
        emit_dir = client_emit_payload_dir(alias)
    except ValueError as e:
        raise SystemExit(
            f"generate_shims: HALT — cannot generate shims for alias "
            f"{alias!r}:\n  {e}\n"
            f"\n  WHY: this is a forensics tool. Every generated shim passes"
            f" --require-emit-payload, which the bridge verifies at STARTUP."
            f" Generating shims without a satisfiable emit-payload"
            f" registration would ship a tool whose evidence channel is"
            f" known-broken — it would halt on every call.\n"
            f"\n  FIX: register an emit-payload directory (it must already"
            f" exist inside the workspace), then generate again:")

    written = generate(alias, server, out_dir)
    print(f"generate_shims: wrote {len(written)} file(s) to {out_dir}")
    print(f"  emit-payload verified: {emit_dir}")
    for w in written:
        print(f"  {w}")


if __name__ == "__main__":
    cli()