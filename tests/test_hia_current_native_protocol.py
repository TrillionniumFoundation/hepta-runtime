"""Controls for distinct real endpoint inputs at the frozen protocol boundary."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


PATH = Path(__file__).with_name("hia_current_native_protocol.py")
SPEC = importlib.util.spec_from_file_location("current_native_protocol", PATH)
protocol = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(protocol)


class DualManifestControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-dual-manifest-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.paths = {name: self.root / name for name in (
            "reference", "native", "reference_manifest", "native_manifest")}
        self.pins = {"reference": "a" * 64, "native": "b" * 64,
                     "reference_manifest": "c" * 64, "native_manifest": "d" * 64}
        self.baselines = {"native": {"endpoint": "native", "state_dir": "/unused-native"},
                          "reference": {"endpoint": "reference", "state_dir": "/unused-reference"}}
        self.cases = [("envelope", b'{"jsonrpc":"2.0"}\n', None),
                      ("stream/retained", b"stream-input\n", None)]

    def invocation(self, side="reference", index=0):
        case = self.evidence / f"{index:04d}"
        case.mkdir(exist_ok=True)
        config = case / (side + "-config.json")
        raw = json.dumps(protocol.selected_config(self.baselines["native"], case, side, self.evidence)).encode()
        config.write_bytes(raw)
        if side == "reference":
            command = [str(self.paths[side]), "mcp", "--path", str(self.evidence), "--runtime-config", str(config),
                "--hia-controller-manifest", str(self.paths["native_manifest"]),
                "--hia-controller-sha256", self.pins["native_manifest"]]
        else:
            command = [str(self.paths[side]), str(config), protocol.digest(raw),
                       str(self.paths["native_manifest"]), self.pins["native_manifest"]]
        kwargs = {"input": self.cases[index][1], "capture_output": True,
            "timeout": 90 if index else 15, "cwd": case,
            "env": {"PATH": "/usr/bin" if side == "reference" else "", "RUST_LOG": "warn"}}
        return command, kwargs

    def bind(self, command, kwargs):
        return protocol.bind_launch(command, kwargs, evidence=self.evidence, cases=self.cases,
            paths=self.paths, pins=self.pins, baselines=self.baselines, parse=json.loads)

    def test_reference_uses_its_own_config_and_manifest_and_keeps_original_input(self):
        command, kwargs = self.invocation()
        before_command, before_kwargs = copy.deepcopy(command), copy.deepcopy(kwargs)
        original_config = Path(command[5]).read_bytes()
        actual, row = self.bind(command, kwargs)
        self.assertEqual(command, before_command)
        self.assertEqual(kwargs, before_kwargs)
        self.assertEqual(Path(command[5]).read_bytes(), original_config)
        self.assertEqual(actual[7:10:2], [str(self.paths["reference_manifest"]), self.pins["reference_manifest"]])
        selected = json.loads(Path(actual[5]).read_bytes())
        self.assertEqual(selected["endpoint"], "reference")
        self.assertEqual(selected["state_dir"], str(kwargs["cwd"] / "reference-state"))
        self.assertEqual(row["timeout_seconds"], 15)
        self.assertEqual(row["input"], protocol.pin(kwargs["input"]))
        self.assertFalse(row["completed"])
        self.assertFalse(row["automatic_retry"])

    def test_native_launch_remains_exactly_the_original_real_inputs(self):
        command, kwargs = self.invocation("native")
        config = Path(command[1])
        raw = config.read_bytes()
        actual, row = self.bind(command, kwargs)
        self.assertEqual(actual, command)
        self.assertEqual(config.read_bytes(), raw)
        self.assertEqual(row["config"], {"path": str(config), **protocol.pin(raw)})
        self.assertFalse((kwargs["cwd"] / "reference-bound-config.json").exists())

    def test_stream_keeps_original_ninety_second_deadline(self):
        command, kwargs = self.invocation(index=1)
        _, row = self.bind(command, kwargs)
        self.assertEqual(row["timeout_seconds"], 90)
        self.assertEqual(row["case"], "stream/retained")

    def test_changed_input_deadline_or_environment_is_refused(self):
        command, kwargs = self.invocation()
        for field, value in (("input", b"replacement"), ("timeout", 16),
                             ("env", {"PATH": "/unadmitted/bin"}), ("capture_output", False),
                             ("cwd", self.root)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.bind(command, {**kwargs, field: value})

    def test_changed_executable_manifest_or_original_config_is_refused(self):
        command, kwargs = self.invocation()
        for index, value in ((0, "/other/binary"), (7, "/other/manifest"), (9, "0" * 64)):
            changed = list(command)
            changed[index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.bind(changed, kwargs)
        Path(command[5]).write_text(json.dumps({"endpoint": "replacement"}))
        with self.assertRaises(ValueError):
            self.bind(command, kwargs)

    def test_reference_replay_does_not_overwrite_the_original_bound_config(self):
        command, kwargs = self.invocation()
        actual, _ = self.bind(command, kwargs)
        before = Path(actual[5]).read_bytes()
        with self.assertRaises(FileExistsError):
            self.bind(command, kwargs)
        self.assertEqual(Path(actual[5]).read_bytes(), before)

    def test_catalog_transport_difference_does_not_admit_schema_drift(self):
        # The historical protocol profile keeps its exact reference catalog.
        # Current production catalog changes must not silently rewrite it.
        old = PATH.with_name("fixtures").joinpath(
            "hia_protocol_reference_catalog_d022649.json").read_bytes()
        native = PATH.parents[1].joinpath("src/mcp/hia_tool_catalog.json").read_bytes()
        result = protocol.bind_catalogs(old, native, json.loads)
        self.assertEqual(result["only_catalog_difference"], "/transport/protocol")
        self.assertEqual(result["tool_count"], 11)
        changed = json.loads(native)
        changed["tools"][0]["name"] = "another-tool"
        with self.assertRaises(ValueError):
            protocol.bind_catalogs(old, json.dumps(changed).encode(), json.loads)


class CurrentCatalogRelation(unittest.TestCase):
    def current_bytes(self):
        reference = PATH.with_name("fixtures").joinpath("hia_protocol_reference_catalog_d022649.json").read_bytes()
        before = b"MCP, negotiated by existing hepta-runtime rmcp transport"
        after = protocol.NATIVE_TRANSPORTS[protocol.CURRENT_NATIVE_CATALOG].encode()
        self.assertEqual(reference.count(before), 1)
        return reference, reference.replace(before, after)

    def test_authored_current_catalog_preserves_the_complete_reference_contract(self):
        reference, current = self.current_bytes()
        self.assertEqual(protocol.digest(current), protocol.CURRENT_NATIVE_CATALOG)
        relation = protocol.bind_catalogs(reference, current, json.loads)
        self.assertEqual(relation["tool_count"], 11)
        self.assertEqual(relation["only_catalog_difference"], "/transport/protocol")
        self.assertEqual(protocol.NATIVE_CATALOG,
                         "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26")

    def test_unknown_transport_and_transplanted_whole_catalog_changes_are_refused(self):
        from unittest.mock import patch
        reference, current = self.current_bytes()
        changed = json.loads(current)
        changed["transport"]["protocol"] += " altered"
        with self.assertRaises(ValueError):
            protocol.bind_catalogs(reference, json.dumps(changed).encode(), json.loads)
        changed = json.loads(current)
        changed["tools"][0]["inputSchema"]["unauthorized-field"] = True
        raw = json.dumps(changed).encode()
        digest = protocol.digest
        with patch.object(protocol, "digest", side_effect=lambda b: protocol.CURRENT_NATIVE_CATALOG if b == raw else digest(b)):
            with self.assertRaises(ValueError):
                protocol.bind_catalogs(reference, raw, json.loads)


if __name__ == "__main__":
    unittest.main()
