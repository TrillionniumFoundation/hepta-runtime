#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Deterministic handoff misbinding controls; authored records are not execution evidence."""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parent


def module(name):
    path = ROOT / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), value.__dict__)
    return value


route = module("hia_assembly_pipeline_handoff")
consumer = module("hia_complete_pipeline_object_consumer")


class Fixture:
    """An explicitly authored data-consistency fixture with a two-page map."""
    def __init__(self):
        self.counter = 0
        self.core = consumer.encoded(consumer.fixture())
        self.members = {"source.hia": route.REVIEWED_SOURCE.encode(), "core.json": self.core}
        self.refs = {"source": self.ref(self.members["source.hia"]), "core": self.ref(self.core)}
        self.origins = {"sources": {name: {"commit": value * 40, "tree": value * 40}
                                   for name, value in (("runtime", "a"), ("hepta", "b"))},
            "runtime_binary_sha256": "c" * 64, "cold_report_sha256": "d" * 64,
            "catalog_sha256": "e" * 64,
            "cold_source_binding": {"compiler_sha256": "f" * 64, "nested_report_sha256": "a" * 64,
                "profile": "authored-cold-fixture", "source_manifest_sha256": "b" * 64,
                "support_contract_sha256": "c" * 64},
            "native_sources": {name: route.digest(("authored source " + name).encode())
                               for name in route.NATIVE_SOURCES.values()}}
        components = {}
        for selector, kind, name in ((route.PARSER, "assembly-core", "parser"),
                                    (route.RENDERER, "assembly-renderer", "renderer")):
            manifest = {"schema": "hepta.hia." + kind + "-native.v1",
                "source_sha256": self.origins["native_sources"][route.NATIVE_SOURCES[selector]],
                "image_path": name + ".bin", "image_sha256": route.digest(("authored image " + name).encode()),
                "compiler_sha256": self.origins["cold_source_binding"]["compiler_sha256"]}
            raw = route.encoded(manifest)
            self.members[name + "-manifest.json"] = raw
            components[selector] = {**manifest, "selector": selector,
                "manifest_path": "/authored-fixture/" + name + ".json", "manifest_sha256": route.digest(raw)}
        helpers = [{"selector": route.IDENTITY, "manifest_path": "/authored-fixture/identity.json",
                    "manifest_sha256": "a" * 64}]
        helpers += [{k: row[k] for k in ("selector", "manifest_path", "manifest_sha256")}
                    for row in components.values()]
        self.members["bundle.json"] = route.encoded({"schema": "hepta.hia.native-helpers.v1",
            "target": "linux-x86_64-lp64", "abi": "hia-byte-six-argument-v1", "helpers": helpers})
        pins = {"worker_sha256": "1" * 64, "backend_sha256": "2" * 64,
                "catalog_sha256": self.origins["catalog_sha256"],
                "native_helpers_sha256": route.digest(self.members["bundle.json"])}
        frontend = {"assembly_parser_owner": "hia-native", "assembly_source_positions_owner": "hia-native",
            "assembly_position_presentation_owner": "hosted-python", "assembly_renderer_owner": "hia-native",
            "native_assembly_core_selected": True, "native_assembly_renderer_selected": True,
            "native_stdio_frontend_selected": False,
            "native_assembly_binding": {k: components[route.PARSER][k] for k in (
                "source_sha256", "image_sha256", "manifest_sha256")},
            "native_assembly_renderer_binding": {k: components[route.RENDERER][k] for k in (
                "source_sha256", "image_sha256", "manifest_sha256")}}
        self.members["discovery.json"] = route.encoded({"installation": pins,
            "selected_capabilities": {"frontend": frontend}})
        self.refs["manifest"] = self.ref(self.members["discovery.json"])
        self.mapping = {"schema": "hepta.hia.assembly-source-map.v1", "mapping_grants_admission": False,
            "source_name": self.refs["source"]["uri"], "source_bytes": len(self.members["source.hia"]),
            "source_sha256": self.refs["source"]["sha256"], "core_sha256": self.refs["core"]["sha256"],
            "nodes": [{"kind": "module", "byte_start": 0, "byte_end": 3},
                      {"kind": "expanded_value_definition", "byte_start": 3, "byte_end": 6}]}
        self.refs["map_pages"] = []
        for i, node in enumerate(self.mapping["nodes"]):
            raw = route.encoded({"source_sha256": self.refs["source"]["sha256"],
                "core_sha256": self.refs["core"]["sha256"], "nodes": [node]})
            self.members[f"map-page-{i:04}.json"] = raw
            self.refs["map_pages"].append(self.ref(raw))
        index = {k: v for k, v in self.mapping.items() if k != "nodes"}
        index.update(schema="hepta.hia.assembly-source-map-index.v1", complete=True,
                     pages=self.refs["map_pages"], node_count=2)
        self.members["map-index.json"] = route.encoded(index)
        self.refs["map_index"] = self.ref(self.members["map-index.json"])
        self.members["diagnostics.json"] = route.encoded({"source_map": self.refs["map_index"]})
        self.refs["diagnostics"] = self.ref(self.members["diagnostics.json"])
        profile = {"host": "loopback", "python_executable": "/authored-fixture/python",
            "working_directory": "/authored-fixture/hepta", "state_root": "/authored-fixture/state",
            "artifact_roots": ["/authored-fixture/inputs"], **pins,
            "native_helpers_manifest": "/authored-fixture/bundle.json",
            "timeout_seconds": 120, "memory_max_bytes": 1073741824}
        context = {"id": "ctx-authored-fixture", "sha256": "3" * 64}
        args = {"request_key": "authored-fixture/request/1", "catalog_sha256": pins["catalog_sha256"],
            "context": context, "change": {"kind": "import", "format": "hia-asm.v2", "source": self.refs["source"]}}
        response = {"status": "completed", "result": {"candidate": self.refs["core"],
            "diagnostics": self.refs["diagnostics"], "core_admitted": True, "adopted": False,
            "behavior_equivalence_proved": False, "base_program": None}}
        call = {"tool": "hia_candidate", "arguments": args, "response": response}
        request = {"schema": "hia-agent-worker-request-v1", "tool": "hia_candidate", "arguments": args,
            "profile_sha256": route.digest(route.encoded(profile)), "catalog_sha256": pins["catalog_sha256"]}
        worker = {"schema": "hia-agent-worker-report-v1", "complete": True, "tool": "hia_candidate",
            "profile_sha256": request["profile_sha256"], "request_sha256": route.digest(route.encoded(request)),
            "response": response, **pins}
        self.members["worker.stdout"], self.members["worker.stderr"] = route.encoded(worker) + b"\n", b""
        owner = {"id": "authored-fixture-original-job",
                 "idempotency_key": "hia-agent-" + route.digest(route.encoded({
                     "tool": "hia_candidate", "key": args["request_key"]}))}
        terminal = {"job_id": owner["id"], "state": "succeeded", "exit_code": 0,
            "launch_nonce": "4" * 32, "terminal_publication_confirmed": True,
            "output_complete": True, "output_durable": True, "timed_out": False, "cancelled": False,
            "log_bytes": {name: {"seen": len(self.members["worker." + name]),
                                 "stored": len(self.members["worker." + name])} for name in ("stdout", "stderr")},
            "log_synced": {"stdout": True, "stderr": True}, "log_truncated": {"stdout": False, "stderr": False},
            "log_errors": {"stdout": None, "stderr": None}}
        capture = {"job_id": owner["id"], "host": "loopback", "status": "COMPLETE", "streams": {
            name: {"path": "authored-fixture." + name, "retained_bytes": len(self.members["worker." + name]),
                   "sha256": route.digest(self.members["worker." + name]),
                   "observation": {"eof": True, "next_offset": len(self.members["worker." + name]),
                                   "size": len(self.members["worker." + name])}} for name in ("stdout", "stderr")}}
        self.calls = [{"tool": "hia_artifact", "arguments": {"source": {"kind": "utf8", "text": route.REVIEWED_SOURCE}},
                       "response": {"status": "completed", "result": {"artifact": self.refs["source"]}}},
            {"tool": "hia_context", "arguments": {"baseline_program": None, "budget": {
                "max_candidates": 128, "max_model_tokens": 0, "max_total_wall_ms": 600000,
                "max_native_wall_ms": 10000, "max_memory_bytes": "536870912", "cost_policy": self.ref(b"authored cost")}},
             "response": {"status": "completed", "result": {"context": context}}}, call]
        self.ref_paths = {"source.hia": self.refs["source"], "core.json": self.refs["core"],
            "discovery.json": self.refs["manifest"], "diagnostics.json": self.refs["diagnostics"],
            "map-index.json": self.refs["map_index"],
            **{f"map-page-{i:04}.json": ref for i, ref in enumerate(self.refs["map_pages"])}}
        self.rebuild_reads()
        self.header = {"schema": route.SCHEMA, "scope": copy.deepcopy(route.SCOPE),
            "origins": copy.deepcopy(self.origins), "artifacts": copy.deepcopy(self.refs),
            "first": {"profile": profile, "installation": pins, "components": components,
                "call": {key: copy.deepcopy(call[key]) for key in ("tool", "arguments", "response")},
                "owner": owner, "terminal": terminal,
                "restart_terminal": copy.deepcopy(terminal), "capture": capture,
                "replay": {"same_process": copy.deepcopy(response), "after_restart": copy.deepcopy(response)},
                "inventory_before": [owner["id"]], "inventory_after": [owner["id"]]}}
        self.refresh()

    def ref(self, raw):
        self.counter += 1
        suffix = f"{self.counter:032x}"
        return {"id": "a-" + suffix, "uri": "hia://artifacts/" + suffix, "sha256": route.digest(raw)}

    def rebuild_reads(self):
        self.calls = [row for row in self.calls if row["tool"] != "hia_read"]
        for name, reference in self.ref_paths.items():
            self.calls.append({"tool": "hia_read", "arguments": {"artifact": copy.deepcopy(reference), "max_bytes": 65536},
                "response": {"status": "completed", "result": {"artifact": copy.deepcopy(reference),
                    "encoding": "base64", "content": base64.b64encode(self.members[name]).decode(), "next_cursor": None}}})
        for row in self.calls:
            row["elapsed_ns"] = "7"
        self.members["request-chain.json"] = route.encoded(self.calls)

    def refresh(self):
        self.header["members"] = {name: {"bytes": len(raw), "sha256": route.digest(raw)}
                                  for name, raw in self.members.items()}

    def oracle(self, source, *, source_name):
        assert source == route.REVIEWED_SOURCE and source_name == self.refs["source"]["uri"]
        return SimpleNamespace(canonical_bytes=self.core), copy.deepcopy(self.mapping)

    def validate(self):
        return route.validate(self.header, self.members, expected_origins=self.origins,
                              expected_core=self.core, assemble_with_map=self.oracle)


class BindingControls(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def test_complete_authored_consistency_fixture_preserves_original_consumer_Core(self):
        value = self.f.validate()
        self.assertEqual(self.f.core, consumer.encoded(consumer.fixture()))
        self.assertEqual(value["positions"], 2)
        self.assertEqual(value["map_pages"], 2)
        self.assertIs(value["scope"]["handoff_grants_execution"], False)
        self.assertTrue(route.REVIEWED_SOURCE.startswith("hia-asm.v2 hepta.hia.program.v8 "))

    def test_source_pair_binary_catalog_and_cold_cannot_be_rebound(self):
        for path in (("sources", "runtime", "commit"), ("sources", "hepta", "tree"),
                     ("runtime_binary_sha256",), ("catalog_sha256",), ("cold_report_sha256",),
                     ("cold_source_binding", "compiler_sha256"), ("cold_source_binding", "profile"),
                     ("native_sources", route.NATIVE_SOURCES[route.PARSER])):
            f = Fixture()
            node = f.header["origins"]
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = "0" * len(node[path[-1]])
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, "origin changed"):
                f.validate()

    def test_missing_extra_duplicate_or_fractional_member_metadata_is_rejected(self):
        for edit in (lambda f: f.members.pop("map-page-0001.json"),
                     lambda f: f.members.update({"unreviewed.json": b"extra"}),
                     lambda f: f.header["members"]["core.json"].update(bytes=float(len(f.core))),
                     lambda f: f.header["artifacts"]["map_pages"].__setitem__(1, f.header["artifacts"]["map_pages"][0])):
            f = Fixture(); edit(f)
            with self.assertRaises(RuntimeError):
                f.validate()

    def test_rehashed_source_or_Core_cannot_replace_the_original_reviewed_fixture(self):
        for path, key in (("source.hia", "source"), ("core.json", "core")):
            f = Fixture()
            f.members[path] += b" "
            f.header["artifacts"][key]["sha256"] = route.digest(f.members[path])
            f.refresh()
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, "reviewed v2/Core-v8 fixture"):
                f.validate()

    def test_rehashed_map_still_requires_every_original_expansion_and_span(self):
        for key, value in (("byte_end", 7), ("kind", "silently_removed_expansion")):
            f = Fixture()
            page = route.decoded(f.members["map-page-0001.json"])
            page["nodes"][0][key] = value
            f.members["map-page-0001.json"] = route.encoded(page)
            f.header["artifacts"]["map_pages"][1]["sha256"] = route.digest(f.members["map-page-0001.json"])
            index = route.decoded(f.members["map-index.json"])
            index["pages"] = copy.deepcopy(f.header["artifacts"]["map_pages"])
            f.members["map-index.json"] = route.encoded(index)
            f.header["artifacts"]["map_index"]["sha256"] = route.digest(f.members["map-index.json"])
            f.members["diagnostics.json"] = route.encoded({"source_map": f.header["artifacts"]["map_index"]})
            f.header["artifacts"]["diagnostics"]["sha256"] = route.digest(f.members["diagnostics.json"])
            f.refresh()
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "positions or expanded origins changed"):
                f.validate()

    def test_scope_booleans_and_model_count_keep_their_exact_types(self):
        for key, value in (("models_called", 0.0), ("models_called", False),
                           ("handoff_grants_execution", 0), ("same_worker_composition", True),
                           ("whole_worker_native", True), ("all_input_refinement_proved", True)):
            f = Fixture(); f.header["scope"][key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(RuntimeError, "permission scope"):
                f.validate()

    def test_discovery_cannot_fall_back_to_hosted_or_claim_native_JSON_presentation(self):
        for key, value in (("assembly_parser_owner", "hosted-python"),
                           ("assembly_renderer_owner", "hosted-python"),
                           ("native_assembly_core_selected", 1), ("native_assembly_renderer_selected", False),
                           ("assembly_position_presentation_owner", "hia-native")):
            f = Fixture(); doc = route.decoded(f.members["discovery.json"])
            doc["selected_capabilities"]["frontend"][key] = value
            f.members["discovery.json"] = route.encoded(doc)
            f.header["artifacts"]["manifest"]["sha256"] = route.digest(f.members["discovery.json"])
            f.refresh()
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "native presentation owners"):
                f.validate()

    def test_component_source_image_compiler_and_bundle_are_bound(self):
        for selector in (route.PARSER, route.RENDERER):
            for key in ("source_sha256", "image_sha256", "compiler_sha256", "manifest_sha256", "manifest_path"):
                f = Fixture(); f.header["first"]["components"][selector][key] = "0" * 64
                with self.subTest(selector=selector, key=key), self.assertRaisesRegex(RuntimeError, "binding changed"):
                    f.validate()

    def test_first_profile_cannot_select_complete_pipeline_or_change_worker_limits(self):
        for key, value in (("complete_pipeline_source_profile", route.PIPELINE_PROFILE),
                           ("timeout_seconds", 121), ("timeout_seconds", 120.0),
                           ("memory_max_bytes", 1073741825), ("worker_sha256", "0" * 64),
                           ("native_helpers_sha256", "0" * 64)):
            f = Fixture(); f.header["first"]["profile"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "profile.*installation changed"):
                f.validate()

    def test_worker_request_profile_catalog_and_response_are_preserved(self):
        for key, value in (("complete", 1), ("request_sha256", "0" * 64),
                           ("profile_sha256", "0" * 64), ("catalog_sha256", "0" * 64),
                           ("backend_sha256", "0" * 64), ("tool", "hia_emit"), ("response", {})):
            f = Fixture(); worker = route.decoded(f.members["worker.stdout"]); worker[key] = value
            f.members["worker.stdout"] = route.encoded(worker); f.refresh()
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "worker request/profile/report"):
                f.validate()

    def test_first_request_and_context_cannot_be_swapped(self):
        for key, value in (("request_key", "different"), ("catalog_sha256", "0" * 64),
                           ("context", {"id": "other", "sha256": "0" * 64}),
                           ("change", {"kind": "import", "format": "core-json", "source": self.f.refs["source"]})):
            f = Fixture(); f.header["first"]["call"]["arguments"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                f.validate()

    def test_terminal_is_original_success_with_exact_stream_counts(self):
        for key, value in (("exit_code", False), ("exit_code", 1), ("state", "failed"),
                           ("job_id", "replacement"), ("output_durable", False), ("timed_out", True),
                           ("log_bytes", {"stdout": {"seen": 1, "stored": 1}})):
            f = Fixture(); f.header["first"]["terminal"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                f.validate()

    def test_restart_replay_keeps_job_launch_nonce_inventory_and_response(self):
        for edit in (lambda f: f.header["first"]["restart_terminal"].update(launch_nonce="0" * 32),
                     lambda f: f.header["first"]["inventory_after"].append("replacement"),
                     lambda f: f.header["first"]["replay"].update(after_restart={}),
                     lambda f: f.header["first"]["owner"].update(idempotency_key="different")):
            f = Fixture(); edit(f)
            with self.assertRaises(RuntimeError):
                f.validate()

    def test_original_stdout_and_stderr_capture_must_be_complete(self):
        for key, value in (("retained_bytes", 0), ("sha256", "0" * 64),
                           ("observation", {"eof": False, "next_offset": 0, "size": 0})):
            f = Fixture(); f.header["first"]["capture"]["streams"]["stdout"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "stdout/stderr capture"):
                f.validate()

    def test_request_chain_never_authorizes_evaluate_adopt_or_slot_operations(self):
        for tool in ("hia_evaluate", "hia_adopt", "hia_slot_status", "hia_rollback", "hia_emit"):
            f = Fixture(); rows = route.decoded(f.members["request-chain.json"])
            rows.append({"tool": tool, "arguments": {}, "response": {"status": "completed"}, "elapsed_ns": "9"})
            f.members["request-chain.json"] = route.encoded(rows); f.refresh()
            with self.subTest(tool=tool), self.assertRaisesRegex(RuntimeError, "execution/activation"):
                f.validate()

    def test_complete_original_call_timings_are_preserved_with_the_original_type(self):
        for value in (None, 7, True, "-1", "unknown"):
            f = Fixture(); rows = route.decoded(f.members["request-chain.json"])
            if value is None:
                del rows[-1]["elapsed_ns"]
            else:
                rows[-1]["elapsed_ns"] = value
            f.members["request-chain.json"] = route.encoded(rows); f.refresh()
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                f.validate()

    def test_missing_or_fabricated_public_read_bytes_are_rejected_after_rehashing(self):
        for edit in (lambda rows: rows.pop(),
                     lambda rows: rows[-1]["response"]["result"].update(content=""),
                     lambda rows: rows[-1]["response"]["result"].update(next_cursor="unterminated"),
                     lambda rows: rows[-1]["arguments"].update(max_bytes=True)):
            f = Fixture(); rows = route.decoded(f.members["request-chain.json"]); edit(rows)
            f.members["request-chain.json"] = route.encoded(rows); f.refresh()
            with self.assertRaises(RuntimeError):
                f.validate()

    def test_first_context_keeps_original_budget_and_exact_scalar_types(self):
        for key, value in (("max_total_wall_ms", 600001), ("max_native_wall_ms", 10001),
                           ("max_model_tokens", False), ("max_candidates", 128.0)):
            f = Fixture(); rows = route.decoded(f.members["request-chain.json"])
            next(row for row in rows if row["tool"] == "hia_context")["arguments"]["budget"][key] = value
            f.members["request-chain.json"] = route.encoded(rows); f.refresh()
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "original qualifier budgets"):
                f.validate()

    def test_duplicate_JSON_keys_and_nonfinite_values_are_refused(self):
        for raw in (b'{"complete":true,"complete":false}', b'{"value":NaN}', b'{"value":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                route.decoded(raw)


class StorageControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="authored-handoff-control-")
        self.root = Path(self.temp.name).resolve() / "original"
        self.f = Fixture()
        self.loaded = route.seal(self.root, self.f.header, self.f.members,
            expected_origins=self.f.origins, expected_core=self.f.core, assemble_with_map=self.f.oracle)

    def tearDown(self):
        self.root.chmod(0o700)
        self.temp.cleanup()

    def reopen(self, pin=None):
        return route.ReviewedHandoff(self.root / "manifest.json", pin or self.loaded.sha256,
            expected_origins=self.f.origins, expected_core=self.f.core, assemble_with_map=self.f.oracle)

    def test_sealed_originals_remain_read_only_and_Core_is_the_original_bytes(self):
        self.loaded.check_preserved()
        self.assertEqual(self.loaded.core, self.f.core)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o500)
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o400 for path in self.root.iterdir()))
        self.assertEqual(self.reopen().summary(), self.loaded.summary())

    def test_wrong_manifest_digest_is_rejected_before_member_consumption(self):
        with self.assertRaisesRegex(RuntimeError, "manifest digest changed"):
            self.reopen("0" * 64)

    def test_writable_or_hardlinked_original_is_not_accepted(self):
        path = self.root / "core.json"
        path.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "read-only single-link"):
            self.reopen()
        path.chmod(0o400)
        os.link(path, Path(self.temp.name) / "alias")
        with self.assertRaisesRegex(RuntimeError, "read-only single-link"):
            self.reopen()

    def test_symlink_member_and_extra_file_are_refused(self):
        self.root.chmod(0o700)
        path = self.root / "core.json"
        copy_path = Path(self.temp.name) / "foreign-core.json"
        copy_path.write_bytes(path.read_bytes()); copy_path.chmod(0o400)
        path.unlink(); path.symlink_to(copy_path)
        self.root.chmod(0o500)
        with self.assertRaises(RuntimeError):
            self.reopen()

    def test_foreign_member_is_not_silently_omitted(self):
        self.root.chmod(0o700)
        (self.root / "extra.json").write_bytes(b"not admitted")
        self.root.chmod(0o500)
        with self.assertRaisesRegex(RuntimeError, "omitted or foreign"):
            self.reopen()

    def test_same_bytes_rewritten_after_admission_still_invalidate_snapshot(self):
        path = self.root / "core.json"
        path.chmod(0o600); path.write_bytes(self.f.core); path.chmod(0o400)
        with self.assertRaisesRegex(RuntimeError, "changed after admission"):
            self.loaded.check_preserved()


class QualifierReportControls(unittest.TestCase):
    """Authored report consistency only; no process or native result is claimed."""
    def setUp(self):
        f = Fixture()
        self.handoff = {"manifest": "/authored-fixture/handoff/manifest.json", "sha256": "5" * 64,
                        "origins": f.origins, **f.validate()}
        common = {"status": "PASS", "cleanup_errors": [], "sources": f.origins["sources"],
            "runtime_binary_sha256": f.origins["runtime_binary_sha256"],
            "cold_source_binding": f.origins["cold_source_binding"],
            "installation": {"catalog_sha256": f.origins["catalog_sha256"]}}
        self.first = {**copy.deepcopy(common), "schema": "hepta.runtime.hia-native-helper-integration.v1",
            "cold_report_sha256": f.origins["cold_report_sha256"],
            "reviewed_assembly_handoff": copy.deepcopy(self.handoff),
            "checks": dict.fromkeys(("ordinary_mcp_native_v1_v2_core_positions_and_refusals",
                "ordinary_mcp_native_assembly_renderer_discovery_roundtrip",
                "separate_reviewed_v2_Core_v8_source_map_and_original_worker_handoff",
                "read_only_reviewed_handoff_preserved"), True)}
        actual = {"schema": consumer.PROFILE, "status": "PASS", "candidate": f.refs["core"],
            "generated_object_executed": True, "MCP_emit_remains_object_only": True,
            "cases_passed": len(consumer.CASES), "cases": [{"entry": entry, "execution_attempted": True,
                "execution": {"status": "PASS", "executable_process_observed": True,
                              "expected_exit": expected, "returncode": expected}}
                for entry, _count, expected in consumer.CASES],
            **dict.fromkeys(("source_receipt_rewritten", "external_host_linker_used", "external_host_assembler_used",
                "machine_refinement_proved", "arbitrary_program_execution_authorized", "production_deployed"), False)}
        self.second = {**copy.deepcopy(common), "schema": "hepta.runtime.complete-pipeline-source-mcp.v1",
            "assembly_handoff": copy.deepcopy(self.handoff),
            "selection": {"complete_pipeline_source_cold_report_sha256": f.origins["cold_report_sha256"]},
            "checks": dict.fromkeys(("original_assembly_Core_positions_request_worker_and_source_pair",
                "two_distinct_original_MCP_profiles_and_unchanged_Core_handoff",
                "actual_MCP_object_HIA_linked_and_three_native_results",
                "complete_original_worker_reports_and_confirmed_terminals",
                "same_key_and_restart_keep_original_jobs_results_and_terminals",
                "original_assembly_handoff_preserved_after_second_worker_restart"), True),
            "original_workers": {tool: {"owner": {"id": "authored-second-" + tool},
                "worker": {"profile_sha256": "6" * 64}} for tool in ("hia_candidate", "hia_verify", "hia_emit")},
            "external_object_consumer": actual,
            "scene": {"external_object_consumer": actual,
                "assembly_handoff": {**copy.deepcopy(self.handoff), "second_profile": route.PIPELINE_PROFILE,
                    "canonical_Core_transferred_unchanged": True,
                    "second_input": f.refs["core"], "second_candidate": f.refs["core"]}}}

    def observe(self):
        return route.observe_completed_qualifiers(self.first, self.second,
            runtime_source="a" * 40, hepta_source="b" * 40, reviewed_cases=consumer.CASES)

    def test_complete_authored_reports_keep_two_chains_and_separate_execution_authority(self):
        observed = self.observe()
        self.assertEqual(observed["target_cases"], len(consumer.CASES))
        self.assertEqual(len(observed["second_job_ids"]), 3)
        self.assertIs(observed["scope"]["handoff_grants_execution"], False)
        self.assertIs(observed["scope"]["same_worker_composition"], False)

    def test_failed_incomplete_or_misbound_reports_cannot_qualify(self):
        edits = [lambda: self.first.update(status="HOLD"),
                 lambda: self.second.update(cleanup_errors=["original cleanup unconfirmed"]),
                 lambda: self.first["checks"].pop("read_only_reviewed_handoff_preserved"),
                 lambda: self.second["checks"].update(two_distinct_original_MCP_profiles_and_unchanged_Core_handoff=1),
                 lambda: self.second["assembly_handoff"].update(sha256="7" * 64),
                 lambda: self.second["sources"]["hepta"].update(commit="8" * 40),
                 lambda: self.second.update(runtime_binary_sha256="9" * 64),
                 lambda: self.second["selection"].update(complete_pipeline_source_cold_report_sha256="0" * 64)]
        for edit in edits:
            self.setUp(); edit()
            with self.subTest(edit=edit), self.assertRaises(RuntimeError):
                self.observe()

    def test_different_Core_or_same_original_owner_is_rejected(self):
        self.second["scene"]["assembly_handoff"]["second_input"] = {
            **self.second["scene"]["assembly_handoff"]["second_input"], "sha256": "0" * 64}
        with self.assertRaisesRegex(RuntimeError, "exact first canonical Core"):
            self.observe()
        self.setUp()
        self.second["original_workers"]["hia_candidate"]["owner"]["id"] = self.handoff["first_job_id"]
        with self.assertRaisesRegex(RuntimeError, "separate original profile/owner"):
            self.observe()

    def test_every_actual_consumer_case_and_original_scope_is_required(self):
        edits = [lambda c: c.update(generated_object_executed=False),
                 lambda c: c.update(cases_passed=3.0), lambda c: c["cases"].pop(),
                 lambda c: c.update(arbitrary_program_execution_authorized=True),
                 lambda c: c["cases"][0]["execution"].update(returncode=0),
                 lambda c: c["cases"][0]["execution"].update(expected_exit=37.0),
                 lambda c: c["cases"][0]["execution"].update(executable_process_observed=False)]
        for edit in edits:
            self.setUp(); edit(self.second["external_object_consumer"])
            with self.subTest(edit=edit), self.assertRaises(RuntimeError):
                self.observe()


class WorkflowBoundaryControls(unittest.TestCase):
    """Exercise the workflow's actual aggregation program with authored outcomes."""
    def aggregate(self, selected, *, handoff_outcome="success", observation=True):
        workflow = (ROOT.parent / ".github/workflows/hia-audited-candidate-integration.yml").read_text()
        stage = workflow.split("      - name: Preserve original stage outcomes\n", 1)[1]
        body = stage.split("          python -B - <<'PY'\n", 1)[1].split("          PY\n", 1)[0]
        env = {name + "_OUTCOME": "success" for name in (
            "BUILD", "COLD", "LANGUAGE", "INTEGRATION", "SOURCE_CONTROLS", "ASSEMBLY_HANDOFF",
            "TYPED_INSTALLED", "TYPED_AGENT", "TYPED_SELECTION", "COMPLETE_PIPELINE_CONTROLS",
            "COMPLETE_PIPELINE_API", "COMPLETE_PIPELINE_AGENT", "COMPLETE_PIPELINE_MCP",
            "COMPLETE_PIPELINE_OBJECT_CONSUMER")}
        for name in (("COMPLETE_PIPELINE_MCP", "COMPLETE_PIPELINE_OBJECT_CONSUMER") if selected == "native"
                     else ("INTEGRATION", "ASSEMBLY_HANDOFF")):
            env[name + "_OUTCOME"] = "skipped"
        if selected == "native":
            env["ASSEMBLY_HANDOFF_OUTCOME"] = handoff_outcome
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stage_root = root / "hia-common-stage"; stage_root.mkdir()
            if observation:
                (stage_root / "assembly-pipeline-handoff-observation.json").write_bytes(route.encoded({
                    "status": "PASS", "schema": route.SCHEMA + ".qualification-observation"}))
            env.update(RUNNER_TEMP=directory, QUALIFICATION_ROUTE=selected,
                       RUNTIME_SOURCE_SHA="a" * 40, HEPTA_SOURCE_SHA="b" * 40)
            with patch.dict(os.environ, env, clear=True), self.assertRaises(SystemExit) as exit_observed:
                exec(compile(textwrap.dedent(body), "original-workflow-stage-outcomes", "exec"), {})
            return exit_observed.exception.code, route.decoded((stage_root / "stage-outcomes.json").read_bytes())

    def test_native_route_requires_second_scene_and_its_complete_observation(self):
        code, report = self.aggregate("native")
        self.assertEqual((code, report["status"]), (0, "PASS"))
        self.assertEqual(report["original_job_timeout_minutes"], 60)
        for outcome, observation in (("skipped", True), ("failure", True), ("success", False)):
            code, report = self.aggregate("native", handoff_outcome=outcome, observation=observation)
            self.assertEqual((code, report["status"]), (1, "HOLD"))

    def test_existing_complete_pipeline_route_keeps_its_separate_original_stages(self):
        code, report = self.aggregate("complete-pipeline", observation=False)
        self.assertEqual((code, report["status"]), (0, "PASS"))
        self.assertEqual(report["selected_original_stages"],
                         ["complete_pipeline_mcp", "complete_pipeline_object_consumer"])
        self.assertEqual(report["other_runner_stages"], ["integration", "assembly_handoff"])
        self.assertEqual(report["cold_wall_seconds"], 180)
        self.assertEqual(report["cold_cleanup_seconds"], 3)
        self.assertIs(report["full_original_workflow_qualified"], False)


class IntegrationBoundaryControls(unittest.TestCase):
    def arguments(self, root):
        result = []
        for name in ("runtime", "runtime-source", "hepta", "cold-report", "output"):
            result.extend(["--" + name, str(root / name)])
        return result + ["--expected-runtime-source", "a" * 40,
                         "--expected-hepta-source", "b" * 40]

    def test_first_qualifier_requires_both_native_selections_before_any_process(self):
        helper = module("hia_native_helper_mcp_integration")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self.arguments(root) + ["--write-reviewed-core-handoff"]
            for selections in ([], ["--native-assembly-core"]):
                with self.subTest(selections=selections), patch.object(
                        helper.subprocess, "run", side_effect=AssertionError("unexpected process")):
                    with self.assertRaisesRegex(RuntimeError, "both original native assembly selections"):
                        helper.main(base + selections)
                self.assertFalse((root / "output").exists())

    def test_second_qualifier_requires_explicit_digest_and_separate_consumer_scene(self):
        pipeline = module("hia_complete_pipeline_mcp_integration")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            handoff = ["--assembly-core-handoff", str(root / "handoff.json")]
            digest = ["--expected-assembly-core-handoff-sha256", "c" * 64]
            combinations = [handoff, digest, handoff + digest,
                handoff + digest + ["--execute-reviewed-object", "--prepared-context",
                    str(root / "prepared.json"), "--expected-prepared-context-sha256", "d" * 64]]
            for extra in combinations:
                with self.subTest(extra=extra), patch.object(
                        pipeline.subprocess, "run", side_effect=AssertionError("unexpected process")):
                    with self.assertRaisesRegex(RuntimeError, "separate reviewed consumer scene"):
                        pipeline.main(self.arguments(root) + extra)
                self.assertFalse((root / "output").exists())

    def test_second_input_is_actual_handoff_bytes_with_no_new_execution_route(self):
        pipeline = module("hia_complete_pipeline_mcp_integration")
        original = consumer.encoded(consumer.fixture())
        handoff = SimpleNamespace(core=original, check_preserved=Mock())
        examples = {"core": {"schema": "authored-original-default"},
                    "workload": {"entry": "original_default", "bound": 1}}
        raw, workload = pipeline.scene_inputs(examples, consumer, handoff)
        self.assertIs(raw, original)
        self.assertEqual(workload["entry"], consumer.fixture()["exports"][0])
        handoff.check_preserved.assert_called_once_with()
        self.assertEqual(pipeline.scene_inputs(examples),
                         (pipeline.encoded(examples["core"]), examples["workload"]))
        self.assertEqual(pipeline.scene_inputs(examples, consumer), (raw, workload))
        with self.assertRaisesRegex(RuntimeError, "original reviewed object consumer"):
            pipeline.scene_inputs(examples, None, handoff)
        handoff.core += b" "
        with self.assertRaisesRegex(RuntimeError, "changed the original reviewed fixture"):
            pipeline.scene_inputs(examples, consumer, handoff)


if __name__ == "__main__":
    unittest.main()
