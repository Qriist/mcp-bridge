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
starting points. They deliberately omit batching and content-file ergonomics,
which are convenience decisions the schema does not state. Adapt them as
needed; the `.schema.json` beside each is the authoritative contract.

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

# Workspace resolution: same rule as the bridge — the wirelog and servers.json
# live relative to the CURRENT WORKING DIRECTORY, so each project gets its own
# evidence. --out is required and has NO default: shims are written only where
# the caller points them.
WORKSPACE = Path.cwd()


# ---------------------------------------------------------------- evidence

def load_registry() -> dict:
    p = WORKSPACE / "servers.json"
    if not p.is_file():
        raise SystemExit(f"generate_shims: HALT — registry not found: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def latest_tools_listed(server: str) -> dict:
    """Read the most recent tools_listed event from the server's wirelog.

    Fail-closed: no wirelog, no event, no tools — loud halt naming what is
    missing and the command that produces it.
    """
    db = WORKSPACE / "wirelogs" / f"{server}.db"
    if not db.is_file():
        raise SystemExit(
            f"generate_shims: HALT — no wirelog for {server!r} at {db};"
            f" run `mcp-bridge {server} list` first")
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT detail FROM events WHERE server=? AND kind='tools_listed'"
        " ORDER BY seq DESC LIMIT 1", (server,)).fetchone()
    conn.close()
    if row is None:
        raise SystemExit(
            f"generate_shims: HALT — no tools_listed event in {db} for"
            f" {server!r}; run `mcp-bridge {server} list` first")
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
    coercion. No batching, no content-file ergonomics — those are convenience
    decisions the schema does not state.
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
    lines.append("")
    lines.append("Generated by mcp-bridge-generate-shims. This is a best-effort")
    lines.append("template: mechanical, correct-but-minimal. It omits batching and")
    lines.append("content-file ergonomics on purpose. Adapt as needed — the")
    lines.append(f"authoritative contract is {tool_name}.schema.json beside this file.")
    lines.append('"""')
    lines.append("import json")
    lines.append("import sys")
    lines.append("from pathlib import Path")
    lines.append("sys.path.insert(0, str(Path(__file__).parent))")
    lines.append("from bridge_call import call")
    lines.append("")

    # Argument parsing.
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

All generated shims in this folder use this module internally.
"""

import json
import subprocess
import sys
from pathlib import Path

BRIDGE_DIR = Path(r"{bridge_dir}")
SERVER = "{server}"


def call(tool: str, args: dict, timeout: int = 120) -> tuple[bool, str]:
    """Invoke a tool via the bridge. Returns (is_error, result_text)."""
    args_path = BRIDGE_DIR / "scratch" / "_shim_args.json"
    args_path.parent.mkdir(parents=True, exist_ok=True)
    args_path.write_text(json.dumps(args, ensure_ascii=False), encoding="utf-8")

    result_path = BRIDGE_DIR / "scratch" / "_shim_result.txt"

    cmd = [
        sys.executable, "-m", "mcp_bridge",
        SERVER,
        "--result-file", str(result_path),
        "call", tool, str(args_path),
    ]

    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        cwd=str(BRIDGE_DIR),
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

def generate(server: str, out_dir: Path) -> list[str]:
    """Generate shim templates + schema files for every tool the server
    publishes. Returns the list of written file paths."""
    evidence = latest_tools_listed(server)
    tools = evidence.get("tools", [])
    if not tools:
        raise SystemExit(
            "generate_shims: HALT — tools_listed event has no 'tools' records;"
            " re-run `mcp-bridge <server> list` with the current bridge")

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    # Shared wrapper.
    bridge_call_path = out_dir / "bridge_call.py"
    bridge_call_path.write_text(
        BRIDGE_CALL_TEMPLATE.format(bridge_dir=str(WORKSPACE), server=server),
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

    return written


def cli() -> None:
    """Zero-arg console-script entry: reads sys.argv."""
    argv = sys.argv[1:]
    if len(argv) < 1:
        raise SystemExit(
            "usage: mcp-bridge-generate-shims <server> --out DIR")

    server = argv[0]

    # --out is REQUIRED. No default: shims are written only where the caller
    # points them. Multiple projects drive to their own locations.
    out_dir: Path | None = None
    if "--out" in argv:
        idx = argv.index("--out")
        if idx + 1 >= len(argv):
            raise SystemExit("generate_shims: HALT — --out requires a value")
        out_dir = Path(argv[idx + 1])
    else:
        raise SystemExit(
            "generate_shims: HALT — --out is required; shims are written only"
            " where you point them (no default). Example:"
            " --out shims/")

    written = generate(server, out_dir)
    print(f"generate_shims: wrote {len(written)} file(s) to {out_dir}")
    for w in written:
        print(f"  {w}")


if __name__ == "__main__":
    cli()