#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-pair refusal controls; synthetic observations grant no qualification."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_hia_source_pair import (ROOT, PAIR, _discovery_call, _observe_discovery, _read_discovery_json,
                                   _wire, read_pair, validate_worker_identity)


class SourcePairControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-source-pair-")
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "pair.json"
        self.pair = json.loads((ROOT / PAIR).read_bytes())

    def write(self, value):
        self.path.write_text(json.dumps(value))
        return self.path

    def test_current_manifest_keeps_exact_source_and_default_owner_scope(self):
        selected = read_pair(ROOT / PAIR)
        self.assertEqual(selected, self.pair)
        self.assertEqual(validate_worker_identity(json.dumps(selected["default_worker_installation"]),
                                                 selected), selected["default_worker_installation"])

    def test_missing_or_cross_catalog_worker_identity_is_refused(self):
        for field in ("worker_sha256", "backend_sha256", "catalog_sha256"):
            value = deepcopy(self.pair["default_worker_installation"])
            value.pop(field)
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
            value[field] = "0" * 64
            with self.subTest(changed=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
        optional = {**self.pair["default_worker_installation"], "native_helpers_sha256": "f" * 64}
        with self.assertRaises(ValueError):
            validate_worker_identity(json.dumps(optional), self.pair)

    def test_ambiguous_or_relaxed_source_and_scope_are_refused(self):
        mutations = (("hepta_source_sha", "main"), ("hepta_source_sha", "A" * 40),
                     ("hepta_repository", "another/repository"), ("tool_count", True),
                     ("catalog_bytes", True), ("catalog_bytes", 0),
                     ("production_activated", True), ("production_activated", 0),
                     ("selfhost_support_sha256", None), ("language_registry_sha256", "f" * 63))
        for field, wrong in mutations:
            value = deepcopy(self.pair)
            value[field] = wrong
            with self.subTest(field=field, wrong=wrong), self.assertRaises(ValueError):
                read_pair(self.write(value))
        value = deepcopy(self.pair)
        value["default_worker_installation"]["catalog_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            read_pair(self.write(value))

    def test_duplicate_members_and_non_json_constants_are_refused(self):
        self.path.write_text('{"schema":"one","schema":"two"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_pair(self.path)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_worker_identity('{"worker_sha256":"a","worker_sha256":"b"}', self.pair)
        with self.assertRaisesRegex(ValueError, "non-JSON"):
            validate_worker_identity('{"worker_sha256":NaN}', self.pair)


class DiscoveryControls(unittest.TestCase):
    def setUp(self):
        self.pins = read_pair(ROOT / PAIR)["default_worker_installation"]
        self.catalog = self.pins["catalog_sha256"]
        self.ref = {"id": "a-1", "uri": "hia://artifacts/1",
                    "sha256": hashlib.sha256('{"variable":"λ"}'.encode()).hexdigest()}

    def test_default_worker_probe_only_sends_readonly_requests(self):
        def worker(command, *, input, **kwargs):
            self.assertIn("--request-json-stdin", command)
            for key in ("worker", "backend", "catalog"):
                self.assertEqual(command[command.index("--expected-" + key + "-sha256") + 1],
                                 self.pins[key + "_sha256"])
            request = json.loads(input)
            digest = request.pop("request_sha256")
            self.assertEqual(digest, hashlib.sha256(_wire(request)).hexdigest())
            report = {"schema": "hia-agent-worker-report-v1", "request_sha256": digest,
                      "profile_sha256": request["profile_sha256"], "tool": request["tool"],
                      **self.pins, "complete": True,
                      "response": {"contract_version": "hepta.hia.agent-native.v1",
                                   "status": "completed", "result": {"data": "ok"}}}
            return CompletedProcess(command, 0, stdout=_wire({**report, **mutation}))

        with patch("check_hia_source_pair.subprocess.run", side_effect=worker) as run:
            with self.assertRaisesRegex(ValueError, "only"):
                _discovery_call(ROOT, "state", self.pins, "hia_emit", {})
            run.assert_not_called()
            mutation = {}
            self.assertEqual(_discovery_call(ROOT, "state", self.pins, "hia_describe", {"section": "manifest"}),
                             {"data": "ok"})
            for mutation in ({"complete": 1}, {"worker_sha256": "0" * 64}, {"request_sha256": "0" * 64},
                             {"tool": "hia_adopt"}, {"native_helpers_sha256": "a" * 64},
                             {"response": {"contract_version": "hepta.hia.agent-native.v1",
                                           "status": "accepted", "result": {}}}):
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    _discovery_call(ROOT, "state", self.pins, "hia_read", {})

    def test_issued_utf8_pages_keep_the_original_reference_and_hash(self):
        first = {"artifact": self.ref, "encoding": "utf8", "content": '{"variable":"', "next_cursor": "p2"}
        last = {**first, "content": 'λ"}', "next_cursor": None}
        call = Mock(side_effect=[first, last])
        self.assertEqual(_read_discovery_json(call, self.catalog, self.ref), {"variable": "λ"})
        args = {"catalog_sha256": self.catalog, "artifact": self.ref, "max_bytes": 65536}
        self.assertEqual(call.call_args_list, [(("hia_read", args), {}),
                                               (("hia_read", {**args, "cursor": "p2"}), {})])
        for mutation in ({"artifact": {**self.ref, "id": "a-2"}}, {"encoding": "binary"},
                         {"content": 'x"}'}, {"next_cursor": "p2"}, {"next_cursor": ""}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                _read_discovery_json(Mock(side_effect=[first, {**last, **mutation}]), self.catalog, self.ref)

    def test_agent_summary_binds_advertised_layers_to_issued_documents(self):
        documents = {
            "target": {"triple": "local"},
            "compiler": {"backend": "direct", "implicit_profitability_optimizer": False,
                         "llvm_codegen": False, "external_assembler": False},
            "backend": {"target": "local", "core_schemas": ["v8"], "shared_linker": "ld",
                        "universal_backend_refinement_proved": False},
            "plan": {"supported_schemas": ["p1"], "automatic_layout_search": False},
            "validation": {"behavior_equivalence": ["identity"], "machine_plan_refinement": "limited",
                           "independent_native_refinement": {"entry_abi": "scalar"},
                           "canonical_core_to_machine_refinement": "unsupported"},
        }
        profiles, refs = {}, {}
        for key, body in documents.items():
            body["schema"] = "hepta.hia.agent." + key + "-profile.v1"
            if key != "target":
                body.update(catalog_sha256=self.catalog, implementation=self.pins)
            digest = hashlib.sha256(_wire(body)).hexdigest()
            profiles[key] = {"id": key, "sha256": digest}
            refs[key] = {"id": key, "sha256": digest, "uri": "hia://artifacts/" + key}
        layers = {key: {"profile": profiles[key], "manifest": refs[key]} for key in profiles}
        declaration = {k: v for k, v in documents["validation"].items() if k not in
                       {"implementation", "catalog_sha256"}}
        capabilities = {
            "schema": "hepta.hia.capability-layers.v1",
            "backend": {**layers["backend"], "target": "local", "core_schemas": ["v8"],
                        "machine_plan_schemas": ["p1"], "output_kinds": ["object"],
                        "universal_refinement_proved": False},
            "compiler": {**layers["compiler"], "backend": "direct", "whole_worker_self_hosted": False},
            "frontend": {"source_formats": ["asm"], "canonical_assembly_format": "asm",
                         "assembly_core_schemas": ["v8"], "assembly_parser_owner": "hosted"},
            "proof": {"validation": {**layers["validation"], "declaration": declaration}},
            "execution": {"execution_authority_granted": False, "discovery_executed_target": False}}
        manifest = {"schema": "hepta.hia.agent.manifest.v1", "catalog_sha256": self.catalog,
                    "installation": self.pins, "profiles": profiles, "profile_manifests": refs,
                    "selected_capabilities": capabilities, "resources": {"examples": {"id": "example"}}}
        describe = {"catalog_sha256": self.catalog, "next_cursor": None,
                    "manifest": self.ref, "backend_profiles": [profiles["backend"]]}
        documents[self.ref["id"]] = manifest
        documents["example"] = {"schema": "hepta.hia.agent.examples.v1", "assembly": "asm example"}
        with patch("check_hia_source_pair._read_discovery_json",
                   side_effect=lambda call, catalog, ref: documents[ref["id"]]):
            observed = _observe_discovery(Mock(return_value=describe), self.pins)
            self.assertEqual(observed["target"], "local")
            self.assertEqual(observed["example_assembly"], "asm example")
            self.assertIs(observed["target_executed"], False)
            self.assertIs(observed["execution_authority_granted"], False)
            self.assertEqual(observed["independent_native_refinement"], {"entry_abi": "scalar"})
            for key, new in (("target", "other"), ("universal_refinement_proved", 0),
                             ("machine_plan_schemas", ["unsupported"])):
                with self.subTest(field=key), patch.dict(capabilities["backend"], {key: new}):
                    with self.assertRaisesRegex(ValueError, "disagree"):
                        _observe_discovery(Mock(return_value=describe), self.pins)

    def test_scope_or_installation_drift_stops_before_profile_reads(self):
        backend = {"id": "backend", "sha256": "b" * 64}
        describe = {"catalog_sha256": self.catalog, "next_cursor": None,
                    "manifest": self.ref, "backend_profiles": [backend]}
        capabilities = {"schema": "hepta.hia.capability-layers.v1",
                        "execution": {"execution_authority_granted": False, "discovery_executed_target": False}}
        manifest = {"schema": "hepta.hia.agent.manifest.v1", "catalog_sha256": self.catalog,
                    "installation": self.pins, "profiles": {"backend": backend},
                    "selected_capabilities": capabilities}
        for mutation in ({"installation": {}}, {"selected_capabilities": {
                **capabilities, "execution": {**capabilities["execution"], "execution_authority_granted": 0}}}):
            with self.subTest(mutation=mutation), patch("check_hia_source_pair._read_discovery_json",
                    return_value={**manifest, **mutation}) as read, self.assertRaises(ValueError):
                _observe_discovery(Mock(return_value=describe), self.pins)
            read.assert_called_once()


if __name__ == "__main__":
    unittest.main()
