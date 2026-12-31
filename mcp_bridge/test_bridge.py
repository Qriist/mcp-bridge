"""Tests for the mcp-bridge, asserting against the wirelog (the witness),
not stdout. Each test covers a settled rule from the 2026-12-31 rulings.

Run: python -m unittest mcp_bridge.test_bridge
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_bridge import bridge
from mcp_bridge.gate import GateError, check_name, load_allowlist
from mcp_bridge.wirelog import Wirelog, sha512_of, canonical_bytes
from mcp_bridge.schema_registry import SchemaRegistry, SchemaRegistryError


# ---------------------------------------------------------------- gate

class TestGate(unittest.TestCase):
    """Literal strict == at every lookup site. Zero normalizing for
    acceptance. Near-miss hint is report-only."""

    def test_exact_match_passes(self):
        check_name(["md_write"], "md_write")  # no raise

    def test_trailing_space_halted(self):
        with self.assertRaises(GateError) as ctx:
            check_name(["md_write"], "md_write ")
        self.assertIn("md_write ", str(ctx.exception))

    def test_leading_space_halted(self):
        with self.assertRaises(GateError):
            check_name(["md_write"], " md_write")

    def test_case_halted(self):
        with self.assertRaises(GateError):
            check_name(["md_write"], "MD_WRITE")

    def test_invisible_char_halted(self):
        with self.assertRaises(GateError):
            check_name(["md_write"], "md_w\u200brite")

    def test_near_miss_hint_is_report_only(self):
        # The hint must not change the outcome: still raises.
        with self.assertRaises(GateError) as ctx:
            check_name(["md_write"], "md_write ")
        self.assertIn("would match", str(ctx.exception))

    def test_non_string_halted(self):
        with self.assertRaises(GateError):
            check_name(["md_write"], 42)

    def test_allowlist_must_be_json_array(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"not": "a list"}, f)
            p = f.name
        try:
            with self.assertRaises(GateError):
                load_allowlist(Path(p))
        finally:
            os.unlink(p)


# ---------------------------------------------------------------- wirelog

class TestWirelog(unittest.TestCase):
    """SHA-512 hash chain; evidence before action; Reading B recording."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = Path(self.tmp) / "w.db"

    def test_session_start_committed_on_open(self):
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            conn = sqlite3.connect(str(self.db))
            n = conn.execute("SELECT COUNT(*) FROM events WHERE kind='session_start'").fetchone()[0]
            self.assertEqual(n, 1)
        finally:
            w.close()

    def test_chain_verifies(self):
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            w.event("command", detail={"a": 1})
            w.event("request", tool="t", outcome="ok")
            w.event("response", tool="t", outcome="ok")
            ok, bad = w.verify_chain()
            self.assertTrue(ok, f"chain broken at {bad}")
        finally:
            w.close()

    def test_chain_detects_tampering(self):
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            w.event("command")
            w.event("request", tool="t")
            w.close()
            # Tamper: mutate a stored detail field.
            conn = sqlite3.connect(str(self.db))
            conn.execute("UPDATE events SET detail='{\"a\":2}' WHERE seq=2")
            conn.commit()
            conn.close()
            w2 = Wirelog.__new__(Wirelog)
            w2._conn = sqlite3.connect(str(self.db))
            ok, bad = w2.verify_chain()
            self.assertFalse(ok)
            self.assertIsNotNone(bad)
        finally:
            if w._conn:
                w.close()

    def test_reading_b_healthy_is_pin_only(self):
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            args = {"path": "x", "content": "y"}
            # Healthy emission: pin-only, no payload.
            w.event("request", tool="t", payload=None,
                    payload_sha512=sha512_of(args))
            row = w._conn.execute(
                "SELECT payload, payload_sha512 FROM events WHERE kind='request'").fetchone()
            self.assertIsNone(row[0])
            self.assertEqual(row[1], sha512_of(args))
        finally:
            w.close()

    def test_reading_b_failed_records_payload(self):
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            args = {"path": "x"}
            w.event("failure_payload", tool="t", outcome="fail",
                    payload=args, payload_sha512=sha512_of(args))
            row = w._conn.execute(
                "SELECT payload FROM events WHERE kind='failure_payload'").fetchone()
            self.assertEqual(json.loads(row[0]), args)
        finally:
            w.close()

    def test_canonical_bytes_stable(self):
        a = {"b": 1, "a": 2}
        b = {"a": 2, "b": 1}
        self.assertEqual(canonical_bytes(a), canonical_bytes(b))
        self.assertEqual(sha512_of(a), sha512_of(b))


# ---------------------------------------------------------------- schema registry

class TestSchemaRegistry(unittest.TestCase):
    """Version-keyed, content-deduplicated, fail-closed on unregistered."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.reg = SchemaRegistry(Path(self.tmp) / "r.db")

    def tearDown(self):
        self.reg.close()

    def test_register_and_get(self):
        schema = {"type": "object", "required": ["a"]}
        sha = self.reg.import_tool("t", "1.0", schema)
        self.assertEqual(self.reg.get_shape("t", "1.0"), schema)

    def test_dedup_identical_shapes(self):
        schema = {"type": "object", "required": ["a"]}
        sha1 = self.reg.import_tool("t1", "1.0", schema)
        sha2 = self.reg.import_tool("t2", "1.0", schema)
        self.assertEqual(sha1, sha2)
        # One body, two pointers.
        n = self.reg._conn.execute("SELECT COUNT(*) FROM shapes").fetchone()[0]
        self.assertEqual(n, 1)

    def test_different_shapes_different_bodies(self):
        self.reg.import_tool("t", "1.0", {"type": "object"})
        self.reg.import_tool("t", "2.0", {"type": "array"})
        n = self.reg._conn.execute("SELECT COUNT(*) FROM shapes").fetchone()[0]
        self.assertEqual(n, 2)

    def test_unregistered_version_halts(self):
        self.reg.import_tool("t", "1.0", {"type": "object"})
        with self.assertRaises(SchemaRegistryError):
            self.reg.get_shape("t", "9.9")

    def test_unregistered_tool_halts(self):
        with self.assertRaises(SchemaRegistryError):
            self.reg.get_shape("nope", "1.0")

    def test_accumulate_never_replaces(self):
        self.reg.import_tool("t", "1.0", {"type": "object"})
        self.reg.import_tool("t", "2.0", {"type": "array"})
        self.assertEqual(self.reg.registered_versions("t"), ["1.0", "2.0"])
        # Both shapes still resolve.
        self.assertEqual(self.reg.get_shape("t", "1.0"), {"type": "object"})
        self.assertEqual(self.reg.get_shape("t", "2.0"), {"type": "array"})


# ---------------------------------------------------------------- validation

class TestValidation(unittest.TestCase):
    """Validate, NEVER coerce or repair. additionalProperties:false catches
    phantom keys (the Bug 1 family); required catches dropped fragments
    (the Bug 2 family)."""

    def test_phantom_key_rejected(self):
        import jsonschema
        schema = {"type": "object", "additionalProperties": False,
                  "properties": {"a": {"type": "string"}}, "required": ["a"]}
        v = jsonschema.validators.validator_for(schema)(schema)
        errors = list(v.iter_errors({"a": "x", "paarent": "y"}))
        self.assertTrue(errors)

    def test_missing_required_rejected(self):
        import jsonschema
        schema = {"type": "object", "required": ["a", "b"]}
        v = jsonschema.validators.validator_for(schema)(schema)
        errors = list(v.iter_errors({"a": "x"}))
        self.assertTrue(errors)

    def test_no_coercion(self):
        # The validator must not mutate the arguments.
        import jsonschema
        schema = {"type": "object", "properties": {"n": {"type": "integer"}}}
        args = {"n": "5"}  # string, not integer
        v = jsonschema.validators.validator_for(schema)(schema)
        before = json.dumps(args, sort_keys=True)
        list(v.iter_errors(args))
        self.assertEqual(json.dumps(args, sort_keys=True), before)


# ---------------------------------------------------------------- registry file

class TestRegistryFile(unittest.TestCase):
    """Duplicate keys halt; tight charset; no default branch."""

    def test_duplicate_key_halts(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"a": {"command": ["x"]}, "a": {"command": ["y"]}}')
            p = f.name
        try:
            with self.assertRaises(SystemExit):
                bridge.load_registry(Path(p))
        finally:
            os.unlink(p)

    def test_bad_charset_key_halts(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"bad key!": {"command": ["x"]}}')
            p = f.name
        try:
            with self.assertRaises(SystemExit):
                bridge.load_registry(Path(p))
        finally:
            os.unlink(p)

    def test_valid_registry_loads(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"srv": {"command": ["x"], "expected_version": "1.0"}}')
            p = f.name
        try:
            d = bridge.load_registry(Path(p))
            self.assertIn("srv", d)
        finally:
            os.unlink(p)


# ---------------------------------------------------------------- auto-delete

class TestAutoDelete(unittest.TestCase):
    """Per-tool toggle, fixed schema, literal strict == on the tools list."""

    def test_default_on(self):
        self.assertTrue(bridge._auto_delete_enabled({"default": True, "tools": []}, "t"))

    def test_explicit_tool_on(self):
        self.assertTrue(bridge._auto_delete_enabled(
            {"default": False, "tools": ["md_write"]}, "md_write"))

    def test_explicit_tool_off_by_default(self):
        self.assertFalse(bridge._auto_delete_enabled(
            {"default": False, "tools": ["md_write"]}, "other"))

    def test_unknown_key_halts(self):
        with self.assertRaises(SystemExit):
            bridge._auto_delete_enabled({"default": True, "bogus": 1}, "t")

    def test_whitespace_tool_name_does_not_match_toggle(self):
        # Literal strict ==: "md_write " must NOT match the toggle entry.
        self.assertFalse(bridge._auto_delete_enabled(
            {"default": False, "tools": ["md_write"]}, "md_write "))


# ---------------------------------------------------------------- failure linkage

class TestFailureLinkage(unittest.TestCase):
    """A failed emission's halt row points at the row holding the full
    payload, and the forensics view denormalizes both into one query."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = Path(self.tmp) / "w.db"

    def test_halt_carries_failure_seq(self):
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            # Record a failure row, then a halt pointing at it.
            failure_seq = w.event("schema_validation_failed", tool="t",
                                  outcome="fail", payload={"bad": 1})
            w.event("halt", outcome="schema_validation_failed",
                    detail={"message": "boom", "failure_seq": failure_seq})
            halt_row = w._conn.execute(
                "SELECT detail FROM events WHERE kind='halt'").fetchone()
            import json as _json
            self.assertEqual(_json.loads(halt_row[0])["failure_seq"], failure_seq)
        finally:
            w.close()

    def test_forensics_view_joins_failure_and_halt(self):
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            failure_seq = w.event("failure_payload", tool="t", outcome="fail",
                                  payload={"x": 1})
            w.event("halt", outcome="call_failed",
                    detail={"message": "bad", "failure_seq": failure_seq})
            row = w._conn.execute(
                "SELECT delivered_payload, halt_code, halt_points_at "
                "FROM forensics_failures WHERE failure_seq=?",
                (failure_seq,)).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], '{"x":1}')
            self.assertEqual(row[1], "call_failed")
            self.assertEqual(row[2], failure_seq)
        finally:
            w.close()

    def test_forensics_view_excludes_healthy_emissions(self):
        # Healthy emissions are pin-only (Reading B) — no payload row, so
        # they must not appear in the forensics view.
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            w.event("request", tool="t", payload=None,
                    payload_sha512=sha512_of({"ok": 1}))
            w.event("response", tool="t", outcome="ok")
            n = w._conn.execute(
                "SELECT COUNT(*) FROM forensics_failures").fetchone()[0]
            self.assertEqual(n, 0)
        finally:
            w.close()

    def test_unlinked_failure_still_appears(self):
        # A failure with no linked halt still appears (LEFT JOIN), with
        # null halt columns — the failure is not hidden by a missing link.
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            failure_seq = w.event("schema_validation_failed", tool="t",
                                  outcome="fail", payload={"bad": 1})
            row = w._conn.execute(
                "SELECT halt_code FROM forensics_failures WHERE failure_seq=?",
                (failure_seq,)).fetchone()
            self.assertIsNotNone(row)
            self.assertIsNone(row[0])
        finally:
            w.close()


# ---------------------------------------------------------------- shim generation

class TestGenerateShims(unittest.TestCase):
    """The generator emits best-effort shim templates + verbatim schemas,
    only to an explicit --out directory. No default location."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = Path(self.tmp) / "shims"

    def _write_evidence(self, server: str, tools: list) -> None:
        """Write a tools_listed event into a wirelog the generator reads."""
        from mcp_bridge import generate_shims as gs
        # The generator reads WORKSPACE/wirelogs/<server>.db; monkeypatch
        # WORKSPACE to a temp dir and seed the evidence there.
        self._orig_workspace = gs.WORKSPACE
        gs.WORKSPACE = Path(self.tmp)
        (Path(self.tmp) / "wirelogs").mkdir(parents=True, exist_ok=True)
        import sqlite3 as _sqlite3
        conn = _sqlite3.connect(str(Path(self.tmp) / "wirelogs" / f"{server}.db"))
        conn.execute(
            "CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ts REAL, session_id TEXT, server TEXT, kind TEXT, tool TEXT,"
            " outcome TEXT, payload TEXT, payload_sha512 TEXT, prev_hash TEXT,"
            " detail TEXT)")
        conn.execute(
            "INSERT INTO events (ts, session_id, server, kind, detail)"
            " VALUES (1, 's', ?, 'tools_listed', ?)",
            (server, json.dumps({"tools": tools,
                                 "names": [t["name"] for t in tools]})))
        conn.commit()
        conn.close()

    def tearDown(self):
        from mcp_bridge import generate_shims as gs
        if hasattr(self, "_orig_workspace"):
            gs.WORKSPACE = self._orig_workspace

    def test_missing_out_halts(self):
        from mcp_bridge import generate_shims as gs
        with self.assertRaises(SystemExit) as ctx:
            # cli() with no --out must halt loud.
            old_argv = sys.argv
            sys.argv = ["generate_shims", "srv"]
            try:
                gs.cli()
            finally:
                sys.argv = old_argv
        self.assertIn("--out is required", str(ctx.exception))

    def test_generates_shim_and_schema_per_tool(self):
        from mcp_bridge import generate_shims as gs
        tools = [{"name": "md_test", "description": "A test tool.",
                  "inputSchema": {"type": "object",
                                  "properties": {"path": {"type": "string"},
                                                 "level": {"type": "integer"}},
                                  "required": ["path"]}}]
        self._write_evidence("srv", tools)
        written = gs.generate("srv", self.out)
        # bridge_call.py + md_test.py + md_test.schema.json = 3 files
        self.assertEqual(len(written), 3)
        self.assertTrue((self.out / "bridge_call.py").is_file())
        self.assertTrue((self.out / "md_test.py").is_file())
        self.assertTrue((self.out / "md_test.schema.json").is_file())

    def test_schema_is_verbatim(self):
        from mcp_bridge import generate_shims as gs
        schema = {"type": "object", "properties": {"path": {"type": "string"}},
                  "required": ["path"]}
        tools = [{"name": "md_test", "description": "", "inputSchema": schema}]
        self._write_evidence("srv", tools)
        gs.generate("srv", self.out)
        written_schema = json.loads(
            (self.out / "md_test.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(written_schema, schema)

    def test_generated_shim_is_valid_python(self):
        import ast
        from mcp_bridge import generate_shims as gs
        tools = [{"name": "md_test", "description": "Doc.",
                  "inputSchema": {"type": "object",
                                  "properties": {"path": {"type": "string"},
                                                 "n": {"type": "integer"}},
                                  "required": ["path"]}}]
        self._write_evidence("srv", tools)
        gs.generate("srv", self.out)
        src = (self.out / "md_test.py").read_text(encoding="utf-8")
        ast.parse(src)  # raises if invalid

    def test_required_become_positional_optional_become_flags(self):
        from mcp_bridge import generate_shims as gs
        tools = [{"name": "md_test", "description": "",
                  "inputSchema": {"type": "object",
                                  "properties": {"path": {"type": "string"},
                                                 "level": {"type": "integer"}},
                                  "required": ["path"]}}]
        self._write_evidence("srv", tools)
        gs.generate("srv", self.out)
        src = (self.out / "md_test.py").read_text(encoding="utf-8")
        # path is required -> positional argv[1]
        self.assertIn('args["path"] = sys.argv[1]', src)
        # level is optional -> --level flag with int coercion
        self.assertIn('"--level" in sys.argv', src)
        self.assertIn("int(sys.argv[idx + 1])", src)

    def test_missing_evidence_halts(self):
        from mcp_bridge import generate_shims as gs
        gs.WORKSPACE = Path(self.tmp)  # no wirelog there
        with self.assertRaises(SystemExit):
            gs.generate("srv", self.out)


# ---------------------------------------------------------------- batch pre-flight

class TestBatchPreflight(unittest.TestCase):
    """Pre-flight structural validation catches obvious batch mistakes
    before the server is spawned, reporting ALL problems at once."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = Path(self.tmp) / "w.db"

    def _write_ops(self, ops: list) -> str:
        p = Path(self.tmp) / "ops.json"
        p.write_text(json.dumps(ops), encoding="utf-8")
        return str(p)

    def test_valid_ops_pass(self):
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops([
                {"tool": "md_test", "args": {"path": "x"}},
                {"tool": "md_other", "args_file": "other.json"},
            ])
            # Should not raise.
            bridge.preflight_validate_batch(w, ops_path, ["md_test", "md_other"])
        finally:
            w.close()

    def test_missing_tool_key_caught(self):
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops([{"args": {}}])
            with self.assertRaises(SystemExit):
                bridge.preflight_validate_batch(w, ops_path, [])
        finally:
            w.close()

    def test_non_dict_op_caught(self):
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops(["not_a_dict"])
            with self.assertRaises(SystemExit):
                bridge.preflight_validate_batch(w, ops_path, [])
        finally:
            w.close()

    def test_empty_tool_string_caught(self):
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops([{"tool": "", "args": {}}])
            with self.assertRaises(SystemExit):
                bridge.preflight_validate_batch(w, ops_path, [])
        finally:
            w.close()

    def test_no_args_nor_args_file_caught(self):
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops([{"tool": "md_test"}])
            with self.assertRaises(SystemExit):
                bridge.preflight_validate_batch(w, ops_path, [])
        finally:
            w.close()

    def test_args_wrong_type_caught(self):
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops([{"tool": "md_test", "args": "notdict"}])
            with self.assertRaises(SystemExit):
                bridge.preflight_validate_batch(w, ops_path, [])
        finally:
            w.close()

    def test_all_problems_reported_at_once(self):
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops([
                {"missing": "tool"},
                "not_a_dict",
                {"tool": "", "args": {}},
            ])
            with self.assertRaises(SystemExit):
                bridge.preflight_validate_batch(w, ops_path, [])
            # Verify the wirelog recorded all problems.
            row = w._conn.execute(
                "SELECT detail FROM events WHERE kind='batch_preflight_failed'"
            ).fetchone()
            import json as _json
            d = _json.loads(row[0])
            self.assertEqual(d["problem_count"], 4)  # 3 ops, but non-dict counts once + missing-tool + empty-tool + no-args
        finally:
            w.close()

    def test_preflight_does_not_check_allowlist(self):
        # Pre-flight is structural only; allowlist gating stays per-step.
        from mcp_bridge import bridge
        w = Wirelog(self.db, "srv", "sess-1")
        try:
            ops_path = self._write_ops([
                {"tool": "not_in_allowlist", "args": {}},
            ])
            # Empty allowlist — pre-flight should NOT halt on this.
            bridge.preflight_validate_batch(w, ops_path, [])
        finally:
            w.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)