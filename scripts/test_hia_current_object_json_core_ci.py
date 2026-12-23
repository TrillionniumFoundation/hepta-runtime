#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-only refusal controls; these fixtures do not qualify native execution."""
from __future__ import annotations

import base64
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location("seventh_ci", Path(__file__).with_name("hia_current_object_json_core_ci.py"))
ci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci)


def save(path, value):
    raw = value if type(value) is bytes else ci.wire(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return {"path": str(path), "bytes": len(raw), "sha256": ci.digest(raw)}


def reference(raw):
    return {"id": "sha256:" + ci.digest(raw), "sha256": ci.digest(raw), "uri": "hia-artifact:test/" + ci.digest(raw)}


def owners():
    return {"compiler_sha256": ci.sixth.IMAGE_SHA, **{role + "_identity":
        {"schema": schema, "host": "linux-x86_64-lp64", "manifest_path": "/test/" + prefix + ".manifest.json",
         "manifest_sha256": ci.digest(prefix.encode()), "source_sha256": ci.digest(source.encode()),
         "image_path": "/test/" + prefix + ".image.bin", "image_sha256": ci.digest((prefix + "-image").encode()),
         "compiler_sha256": ci.sixth.IMAGE_SHA}
        for role, (prefix, source, schema) in ci.ROLES.items()}}


def intake(raw=b'{ "value" : 1 }\n', canonical=b'{"value":1}\n', *, caller="agent_program"):
    binding, ref, scope = owners(), reference(raw), "1" * 32
    stages = []
    for index, (name, role) in enumerate(zip(
            ("edit_decode", "core_submitted_decode", "core_canonicalize", "core_detached_decode", "primitive_core_admission"),
            ("json_decode_identity", "json_decode_identity", "json_canonical_identity", "json_decode_identity", "core_admission_identity"),
            strict=True)):
        source = raw if index < 3 else canonical
        stages.append({"stage": name, "owner_role": role, "input_sha256": ci.digest(source),
            "input_bytes": len(source), "max_nodes": 262144 if index < 4 else None,
            "max_depth": (128 if index == 0 else 64) if index < 4 else None,
            "api_completed": True, "output_sha256": ci.digest(canonical) if index == 2 else None,
            "output_bytes": len(canonical) if index == 2 else None})
    result = {"schema": "hepta.hia.module-core-json-intake-observation.v1", "owner_profile": ci.PROFILE,
        "observation_scope": scope, "invocation": 1, "caller_kind": caller,
        "original_artifact_reference": ref, "raw_input_sha256": ci.digest(raw), "raw_input_bytes": len(raw),
        "canonical_core_sha256": ci.digest(canonical), "canonical_bytes": len(canonical), "stages": stages,
        "completed_owner_calls_by_role": {"json_decode_identity": 3, "json_canonical_identity": 1, "core_admission_identity": 1},
        "core_admission_observation": {"schema": "hepta.hia.module-core-json-admission-observation.v1",
            "observation_scope": scope, "invocation": 1, "canonical_core_sha256": ci.digest(canonical),
            "canonical_bytes": len(canonical), "native_entry_completed": True, "return_status": 0, "owner_binding": binding},
        "owner_binding": binding}
    return result, raw, canonical, ref, binding, caller


class ScopeAndControls(unittest.TestCase):
    def test_closed_scope_has_no_execution_or_unimplemented_language_claim(self):
        value = ci.scope()
        ci.require_scope(value)
        self.assertEqual(value["complete_compiler_functions"], 126)
        self.assertEqual(value["successful_raw_intake_completed_calls"],
                         {"json_decode": 3, "json_canonical": 1, "core_admission": 1})
        for key, old in value.items():
            changed = deepcopy(value)
            changed[key] = not old if type(old) is bool else "unknown"
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.require_scope(changed)
        with self.assertRaises(ValueError):
            ci.require_scope({**value, "new_execution_permission": False})

    def test_every_named_worker_and_mcp_check_is_required(self):
        for names, count in ((ci.WORKER_CHECKS, 18), (ci.MCP_CHECKS, 25)):
            self.assertEqual(len(names), count)
            good = {name: True for name in names}
            ci.checks(good, names)
            for name in names:
                for bad in ({key: value for key, value in good.items() if key != name},
                            {**good, name: 1}, {**good, name: False}):
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        ci.checks(bad, names)
            with self.assertRaises(ValueError):
                ci.checks({**good, "invented": True}, names)

    def test_native_and_outer_interruption_exit_contract_precedes_artifact_reads(self):
        for kind, expected in (("core", 0), ("json", 0), ("controller", 1), ("published", 0)):
            for wrong in (not bool(expected), float(expected), 1 - expected, 2, -15):
                with self.subTest(kind=kind, wrong=wrong), mock.patch.object(
                        ci, "record", side_effect=AssertionError("must reject before artifact read")), self.assertRaises(ValueError):
                    ci.installation_records(Path("/not-read"), {}, kind, wrong)

    def test_unknown_sixth_selection_is_rejected_before_reconsuming(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "child.json"
            for value in ({"schema": "UNKNOWN"}, {"schema": ci.MANIFEST_SCHEMA}, {"status": "PASS"}):
                save(path, value)
                with mock.patch.object(ci.sixth, "select_objects", side_effect=AssertionError("not an admitted child")), self.assertRaises(ValueError):
                    ci.read_child(path)


class RawIntakeControls(unittest.TestCase):
    def test_both_original_callers_retain_five_ordered_owner_calls(self):
        for caller in ("agent_program", "agent_candidate_import"):
            args = intake(caller=caller)
            self.assertEqual(ci.validate_intake(*args), ("1" * 32, 1))

    def test_profile_stages_roles_and_limits_cannot_be_replaced_by_true_check(self):
        original = intake()
        mutations = [
            lambda v: v.update(owner_profile=ci.sixth.PROFILE),
            lambda v: v.update(owner_profile="UNKNOWN"),
            lambda v: v["stages"].pop(),
            lambda v: v["stages"].reverse(),
            lambda v: v["stages"][0].update(owner_role="core_admission_identity"),
            lambda v: v["stages"][0].update(max_depth=64),
            lambda v: v["stages"][1].update(max_nodes=262145),
            lambda v: v["stages"][3].update(api_completed="UNKNOWN"),
            lambda v: v["completed_owner_calls_by_role"].update(json_decode_identity=2),
            lambda v: v["completed_owner_calls_by_role"].update(core_admission_identity=True),
            lambda v: v.update(extra_claim=True)]
        for index, mutate in enumerate(mutations):
            args = deepcopy(original)
            mutate(args[0])
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                ci.validate_intake(*args)

    def test_raw_canonical_artifact_and_owner_bindings_are_not_interchangeable(self):
        mutations = [
            lambda v: v.update(raw_input_sha256="0" * 64),
            lambda v: v.update(canonical_core_sha256="0" * 64),
            lambda v: v["original_artifact_reference"].update(uri="rebound"),
            lambda v: v["stages"][3].update(input_sha256=v["raw_input_sha256"]),
            lambda v: v["stages"][2].update(output_sha256=v["raw_input_sha256"]),
            lambda v: v["owner_binding"]["json_decode_identity"].update(image_sha256="0" * 64),
            lambda v: v.update(caller_kind="agent_candidate_import"),
            lambda v: v["core_admission_observation"].update(observation_scope="2" * 32)]
        for index, mutate in enumerate(mutations):
            value, raw, canonical, ref, binding, caller = intake()
            value = deepcopy(value)
            mutate(value)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                ci.validate_intake(value, raw, canonical, ref, binding, caller)

    def test_boolean_integer_aliases_unknown_completion_and_overflow_are_denied(self):
        for key, bad in (("invocation", True), ("invocation", 1.0), ("invocation", 0),
                         ("invocation", 1 << 64), ("raw_input_bytes", 16.0), ("canonical_bytes", True)):
            args = deepcopy(intake())
            args[0][key] = bad
            with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                ci.validate_intake(*args)
        for key, bad in (("invocation", True), ("native_entry_completed", 1), ("return_status", False),
                         ("return_status", "UNKNOWN"), ("canonical_bytes", 12.0)):
            args = deepcopy(intake())
            args[0]["core_admission_observation"][key] = bad
            with self.subTest(admission_key=key, bad=bad), self.assertRaises(ValueError):
                ci.validate_intake(*args)

    def test_unknown_unsupported_and_absent_proofs_never_read_success_evidence(self):
        candidate = reference(b"candidate")
        for status in ("UNKNOWN", "unknown", "unsupported", "refused", "failed"):
            row = {"tool": "hia_verify", "arguments": {"candidate": candidate, "subject": {"kind": "core"},
                "claims": ["core_admission"]}, "response": {"status": "completed",
                "result": {"checks": [{"status": status, "evidence_artifact": reference(b"unused")}]}}}
            with self.subTest(status=status), mock.patch.object(ci, "retained_artifact",
                    side_effect=AssertionError("unproved evidence cannot qualify")), self.assertRaises(ValueError):
                ci.verification_evidence([row], candidate)
        with self.assertRaises(ValueError):
            ci.verification_evidence([], candidate)


def pages(raw, *, binary=False):
    ref = reference(raw)
    chunks = (raw[:3], raw[3:])
    result = []
    for index, chunk in enumerate(chunks):
        args = {"artifact": ref, "max_bytes": 512}
        if index:
            args["cursor"] = "next-1"
        result.append({"tool": "hia_read", "arguments": args, "response": {"status": "completed",
            "result": {"artifact": ref, "content": base64.b64encode(chunk).decode() if binary else chunk.decode(),
                "encoding": "base64" if binary else "utf8", "next_cursor": "next-1" if index == 0 else None}}})
    return result, ref


class ArtifactReadControls(unittest.TestCase):
    def test_original_utf8_and_binary_pages_reconstruct_the_same_complete_reference(self):
        for raw, binary in ((b"complete original bytes\n", False), (b"\x00\xff\x01\x02data", True)):
            calls, ref = pages(raw, binary=binary)
            self.assertEqual(ci.retained_artifact(calls, ref), raw)
            self.assertEqual(ci.retained_artifact(calls + deepcopy(calls), ref), raw)

    def test_dropped_reordered_or_restarted_read_is_not_complete_bytes(self):
        good, ref = pages(b"whole-source")
        for bad in (good[:1], good[1:], list(reversed(good)), good[:1] + good, []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ci.retained_artifact(bad, ref)

    def test_hash_cursor_progress_encoding_and_original_read_bounds_are_enforced(self):
        mutations = [
            lambda c: c[-1]["response"]["result"].update(content="changed"),
            lambda c: c[-1]["response"]["result"].update(next_cursor="next-1"),
            lambda c: c[0]["response"]["result"].update(content=""),
            lambda c: c[0]["response"]["result"].update(encoding="UNKNOWN"),
            lambda c: c[0]["response"].update(status="UNKNOWN"),
            lambda c: c[0]["arguments"].update(max_bytes=True),
            lambda c: c[0]["arguments"].update(max_bytes=65537),
            lambda c: c[0]["arguments"].update(max_bytes=512.0),
            lambda c: c[0]["response"]["result"].update(extra=True)]
        for index, mutate in enumerate(mutations):
            calls, ref = pages(b"complete-original")
            mutate(calls)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                ci.retained_artifact(calls, ref)

    def test_valid_proof_retains_actual_read_evidence_and_replay_cannot_change(self):
        candidate = reference(b"candidate")
        raw = ci.wire({"core_admission_owner": "HIA", "status": "proved"})
        evidence_calls, evidence = pages(raw)
        proof = {"tool": "hia_verify", "arguments": {"candidate": candidate,
            "subject": {"kind": "core"}, "claims": ["core_admission"]},
            "response": {"status": "completed", "result": {
                "checks": [{"status": "proved", "evidence_artifact": evidence}],
                "verification_receipt": reference(b"receipt")}}}
        result, observed = ci.verification_evidence([proof] + evidence_calls, candidate)
        self.assertEqual(observed["core_admission_owner"], "HIA")
        self.assertEqual(result, proof["response"]["result"])
        rebound = deepcopy(proof)
        rebound["response"]["result"]["verification_receipt"] = reference(b"different")
        with self.assertRaises(ValueError):
            ci.verification_evidence([proof, rebound] + evidence_calls, candidate)


class NativeBackingControls(unittest.TestCase):
    """Real temporary backing files, but no mapped image or native owner execution."""
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.role = "core_admission"
        self.name = ci.CALLS[self.role]
        self.source = b"source-only-control"
        self.product = b"\x01\x02\x03"
        self.row = {"name": self.name, "core_u32": len(self.product), "C_status": 0,
            "ABI": "classic-six-C-arguments", "source_sha256": ci.digest(self.source),
            "source_unchanged": True, "slots_unchanged": True, "guards_unchanged": True,
            "actual_backings_disjoint": True, "Core_result_zero_extended_u32": True,
            "image_sha256": ci.sixth.IMAGE_SHA, "native_started_ns": 10, "native_finished_ns": 20}
        for role, content in (("output", self.product + b"\xa5" * (ci.LIMIT - len(self.product))),
                              ("workspace", bytes(ci.LIMIT))):
            name = "owned-cfg-" + self.name + "-" + role + ".bin"
            path = self.folder / name
            save(path, b"\xa7" * 16 + content + b"\x7a" * 16)
            stat = path.stat()
            self.row[role + "_storage"] = name
            self.row[role + "_sha256"] = ci.digest(content)
            self.row[role + "_identity"] = {key: getattr(stat, "st_" + key)
                for key in ("dev", "ino", "mode", "uid", "gid", "nlink", "size")}
        self.request_path = self.folder / ("invoke-" + self.name + ".request.json")
        self.request = {"name": self.name, "image_sha256": ci.sixth.IMAGE_SHA,
            "source_sha256": ci.digest(self.source), "source_bytes": len(self.source),
            "output_bytes": ci.LIMIT, "workspace_bytes": ci.LIMIT,
            "output_initial_sha256": ci.digest(b"\xa5" * ci.LIMIT),
            "workspace_initial_sha256": ci.digest(bytes(ci.LIMIT)), "slot_abi": False}
        save(self.request_path, self.request)
        save(self.folder / ("case-" + self.name + ".source.bin"), self.source)
        self.observe()

    def observe(self):
        save(self.folder / ("invoke-" + self.name + ".observation.json"), self.row)

    def consume(self):
        return ci.native_call(self.folder, self.row, self.role, {"deadline_ns": 30}, 1, self.source,
                              owner_exit_ns=25)

    def test_complete_real_backing_bytes_and_their_original_identity_are_read(self):
        self.assertEqual(self.consume(), (self.product, 20))
        self.assertEqual(set(self.row), ci.ROW_FIELDS)

    def test_call_after_original_owner_exit_but_before_deadline_is_refused(self):
        self.row["native_finished_ns"] = 26
        self.observe()
        with self.assertRaisesRegex(ValueError, "observed owner exit"):
            self.consume()

    def test_boolean_aliases_abi_order_and_unknown_fields_are_refused(self):
        original = deepcopy(self.row)
        for key, value in (("core_u32", True), ("core_u32", 3.0), ("core_u32", ci.LIMIT + 1),
                           ("C_status", False), ("ABI", "unknown"), ("image_sha256", "0" * 64),
                           ("native_started_ns", True), ("native_started_ns", 21),
                           ("native_finished_ns", 30), ("extra", False)):
            self.row = {**deepcopy(original), key: value}
            self.observe()
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.consume()
        self.row = original
        self.observe()
        self.assertEqual(self.consume()[0], self.product)

    def test_self_consistent_full_hash_cannot_hide_guard_or_output_tail_changes(self):
        path = self.folder / self.row["output_storage"]
        original_raw, original_row = path.read_bytes(), deepcopy(self.row)
        for index in (0, len(original_raw) - 1, 16 + len(self.product)):
            changed = bytearray(original_raw)
            changed[index] ^= 1
            path.write_bytes(changed)
            self.row = deepcopy(original_row)
            self.row["output_sha256"] = ci.digest(bytes(changed[16:-16]))
            self.observe()
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.consume()
            path.write_bytes(original_raw)
        self.row = original_row
        self.observe()
        self.assertEqual(self.consume()[0], self.product)

    def test_same_bytes_replacement_cannot_rebind_the_physical_storage(self):
        path = self.folder / self.row["workspace_storage"]
        replacement = self.folder / "replacement.bin"
        save(replacement, path.read_bytes())
        os.replace(replacement, path)
        with self.assertRaisesRegex(ValueError, "physical identity"):
            self.consume()

    def test_hardlink_and_original_source_mutation_are_rejected(self):
        path = self.folder / self.row["output_storage"]
        link = self.folder / "extra-link.bin"
        os.link(path, link)
        with self.assertRaises(ValueError):
            self.consume()
        link.unlink()
        save(self.folder / ("case-" + self.name + ".source.bin"), b"changed")
        with self.assertRaisesRegex(ValueError, "complete invocation source"):
            self.consume()

    def test_preentry_request_rebind_is_refused_even_when_observation_is_unchanged(self):
        for key, value in (("slot_abi", True), ("source_bytes", len(self.source) + 1),
                           ("workspace_bytes", ci.LIMIT // 2), ("output_initial_sha256", "0" * 64)):
            save(self.request_path, {**self.request, key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "pre-entry"):
                self.consume()
        save(self.request_path, self.request)
        self.assertEqual(self.consume()[0], self.product)


class PreparedRecordControls(unittest.TestCase):
    def test_actual_prepared_manifest_bytes_keep_native_serialization_separate_from_core_wire(self):
        # Literal bytes captured from the original public 29392 controller's
        # prepared member (f1cc5e6c...), not generated with the consumer helper.
        original = "{\n  \"compiler_sha256\": \"a304ac0d082760ebacf3a018bf608ceed765acf73658ad754576015cf3085f62\",\n  \"image_path\": \"core-admission.image.bin\",\n  \"image_sha256\": \"f4141e33a2d7016cbe839b712999924b01b4784e8701b716592a5ff0e6a780ea\",\n  \"schema\": \"hepta.hia.core-admission-native.v1\",\n  \"source_sha256\": \"24feca81c641dadd527b09826e89d9f906386cadfdfe24d72ea5d4ccf5b5aab3\"\n}\n".encode()
        manifest = ci.sixth.decode(original)
        self.assertEqual(ci.digest(original),
                         "f1cc5e6c442be1d08e356b68018152694c4b3101621c9ef083cf53fce52c1187")
        self.assertEqual(ci.prepared_wire(manifest), original)
        self.assertNotEqual(ci.wire(manifest), original)
        self.assertEqual(ci.sixth.decode(ci.wire(manifest)), manifest)


class PublishedDescriptorControls(unittest.TestCase):
    """Isolate publication's semantic checks; upstream admission is explicitly mocked.

    Every prepared/member/outer/result digest below is recomputed for the negative
    cases. These are consumer controls, not synthetic native qualifications.
    """
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "recovery"
        self.child_path = self.base / "sixth-selection.json"
        child_pin = save(self.child_path, {"source_control": True})
        parent = {"manifest": {"path": str(self.base / "sixth" / ci.sixth.MANIFEST_NAME),
                             "sha256": "3" * 64, "bytes": 123},
                  "identity": {"source_map_sha256": ci.digest(b"source-map")}}
        self.source = {"head": "a" * 40, "tree": "b" * 40}
        self.child = {"selection": child_pin, "installation": parent,
                      "closure": {"lineage": {"source": self.source}}}
        self.paths, self.observations = {}, {}
        for kind in ("core", "json", "controller", "published"):
            root = self.root if kind == "published" else self.base / kind
            report = save(root / "report.json", {"source_control": True, "kind": kind})
            observed = {"root": str(root), "observed_exit_code": 1 if kind == "controller" else 0,
                        "report": report, "kind": kind}
            self.observations[kind] = observed
            if kind != "published":
                path = self.base / (kind + "-selection.json")
                save(path, {"schema": "hepta.runtime.current-object-json-core-interruption.v1",
                            "child_object_selection": child_pin, "observation": observed})
                self.paths[kind] = path
        self.files = {name: b"source-only-control" for name in ci.FILES}
        self.files["source-map.json"] = b"source-map"
        for role, (prefix, source, schema) in ci.ROLES.items():
            self.files[prefix + ".input.bin"] = source.encode()
            self.files[prefix + ".image.bin"] = (prefix + "-synthetic-not-executed").encode()
            self.files[prefix + ".manifest.json"] = ci.prepared_wire({"schema": schema,
                "source_sha256": ci.digest(self.files[prefix + ".input.bin"]), "image_path": prefix + ".image.bin",
                "image_sha256": ci.digest(self.files[prefix + ".image.bin"]), "compiler_sha256": ci.sixth.IMAGE_SHA})
        self.files["private-json-owners.json"] = ci.prepared_wire(ci.descriptor_value(self.files))
        self.files["core-helpers.json"] = ci.prepared_wire(ci.helper_value(ci.digest(self.files["core-admission.manifest.json"])))
        self.outer_target = ci.TARGET

    def publish_fixture(self):
        for name, raw in self.files.items():
            save(self.root / "prepared-files" / name, raw)
            save(self.root / "installation-files" / name, raw)
        manifest = {"schema": ci.MANIFEST_SCHEMA, "profile": ci.PROFILE, "target": self.outer_target,
            "qualification": "development", "scope": ci.scope(), "checkout": self.source,
            "source_map_sha256": self.child["installation"]["identity"]["source_map_sha256"],
            "object_manifest": self.child["installation"]["manifest"]["path"],
            "object_manifest_sha256": self.child["installation"]["manifest"]["sha256"],
            "controller": {"directory": str(self.root), "owner": {"source_control_only": True},
                "report_sha256": self.observations["published"]["report"]["sha256"]},
            "files": {name: {"sha256": ci.digest(raw), "bytes": len(raw)} for name, raw in self.files.items()}}
        manifest_pin = save(self.root / "installation-files" / ci.MANIFEST_NAME, manifest)
        bindings = ci.owner_bindings(self.root / "installation-files", self.files)
        identity = {"schema": ci.MANIFEST_SCHEMA, "profile": ci.PROFILE, "manifest_sha256": manifest_pin["sha256"],
            "source_map_sha256": manifest["source_map_sha256"], "qualification": "development", "scope": ci.scope(),
            "module_installation": self.child["installation"]["identity"],
            "native_helpers_sha256": ci.digest(self.files["core-helpers.json"]),
            "private_json_owner_descriptor_sha256": ci.digest(self.files["private-json-owners.json"]),
            "core_admission": bindings["core_admission_identity"], "owner_binding": bindings}
        save(self.root / "result.json", {"owner": {"source_control_only": True},
             "installation": {"manifest": manifest_pin["path"], "manifest_sha256": manifest_pin["sha256"],
                              "bytes": manifest_pin["bytes"], "composition": identity}})

    def consume(self):
        def observed(root, child, kind, observed_exit_code):
            self.assertEqual(child, self.child)
            self.assertEqual(str(root), self.observations[kind]["root"])
            self.assertEqual(observed_exit_code, self.observations[kind]["observed_exit_code"])
            return self.observations[kind]
        with mock.patch.object(ci, "read_child", return_value=self.child), mock.patch.object(
                ci, "installation_records", side_effect=observed):
            return ci.select_manifest(self.root, self.child_path,
                self.paths["core"], self.paths["json"], self.paths["controller"])

    def test_outer_target_descriptor_target_and_internal_owner_host_remain_distinct(self):
        self.publish_fixture()
        selected = self.consume()
        self.assertTrue(selected["selection_only"])
        self.assertFalse(selected["runtime_mcp_qualified"])
        self.assertEqual(ci.sixth.decode(self.files["private-json-owners.json"])["target"], "x86_64-unknown-linux-gnu")
        self.assertEqual(selected["identity"]["core_admission"]["host"], "linux-x86_64-lp64")

    def test_wrong_target_with_all_rebound_member_outer_and_result_hashes_is_rejected(self):
        original = self.files["private-json-owners.json"]
        for bad in ("linux-x86_64-lp64", "aarch64-unknown-linux-gnu", "UNKNOWN"):
            descriptor = ci.sixth.decode(original)
            descriptor["target"] = bad
            self.files["private-json-owners.json"] = ci.prepared_wire(descriptor)
            self.publish_fixture()
            with self.subTest(target=bad), self.assertRaisesRegex(ValueError, "private target-bound"):
                self.consume()
        self.files["private-json-owners.json"] = original
        self.publish_fixture()
        self.assertTrue(self.consume()["selection_only"])

    def test_outer_target_cannot_be_substituted_even_with_a_self_consistent_manifest(self):
        for target in ("linux-x86_64-lp64", "aarch64-unknown-linux-gnu"):
            self.outer_target = target
            self.publish_fixture()
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "published manifest"):
                self.consume()

    def test_private_json_selectors_cannot_escape_through_helper_or_descriptor(self):
        original_descriptor, original_helper = self.files["private-json-owners.json"], self.files["core-helpers.json"]
        descriptor = ci.sixth.decode(original_descriptor)
        descriptor["json_environment_selectors"] = True
        self.files["private-json-owners.json"] = ci.prepared_wire(descriptor)
        self.publish_fixture()
        with self.assertRaisesRegex(ValueError, "private target-bound"):
            self.consume()
        self.files["private-json-owners.json"] = original_descriptor
        helper = ci.sixth.decode(original_helper)
        helper["helpers"].append({"selector": "HEPTA_HIA_JSON_DECODE_MANIFEST", "manifest_path": "json-decode.manifest.json",
                                 "manifest_sha256": ci.digest(self.files["json-decode.manifest.json"])})
        self.files["core-helpers.json"] = ci.prepared_wire(helper)
        self.publish_fixture()
        with self.assertRaisesRegex(ValueError, "sole-Core helper"):
            self.consume()

    def test_copied_member_or_extra_member_cannot_become_a_published_installation(self):
        self.publish_fixture()
        save(self.root / "installation-files" / "unexpected.json", b"{}")
        with self.assertRaisesRegex(ValueError, "member roster"):
            self.consume()
        (self.root / "installation-files" / "unexpected.json").unlink()
        save(self.root / "prepared-files" / "core-admission.image.bin", b"changed")
        with self.assertRaisesRegex(ValueError, "prepared bytes"):
            self.consume()

    def test_recovery_and_interruptions_cannot_share_a_directory(self):
        self.publish_fixture()
        self.observations["core"]["root"] = str(self.root)
        save(self.paths["core"], {"schema": "hepta.runtime.current-object-json-core-interruption.v1",
            "child_object_selection": self.child["selection"], "observation": self.observations["core"]})
        with self.assertRaisesRegex(ValueError, "independent fresh directories"):
            self.consume()


class StageOutcomeControls(unittest.TestCase):
    def good(self):
        return {name: {"outcome": "success", "conclusion": "success"} for name in ci.STAGES}

    def test_every_declared_stage_must_complete_with_original_binding(self):
        self.assertEqual(len(ci.STAGES), 40)
        self.assertEqual(len(set(ci.STAGES)), 40)
        with mock.patch.object(ci, "mcp_binding", return_value=({"source_control": True}, {"source_control": True})):
            self.assertEqual(ci.stage_outcomes(self.good(), "mcp", "objects", "a" * 40, "b" * 40)["status"], "PASS")
            for name in ci.STAGES:
                for key in ("outcome", "conclusion"):
                    for state in ("failure", "cancelled", "skipped", "missing", "UNKNOWN"):
                        steps = self.good()
                        steps[name][key] = state
                        value = ci.stage_outcomes(steps, "mcp", "objects", "a" * 40, "b" * 40)
                        with self.subTest(stage=name, key=key, state=state):
                            self.assertEqual(value["status"], "HOLD")
                            self.assertIs(value["runtime_mcp_qualified"], False)
                steps = self.good()
                del steps[name]
                self.assertEqual(ci.stage_outcomes(steps, "mcp", "objects", "a" * 40, "b" * 40)["status"], "HOLD")

    def test_all_green_steps_cannot_override_failed_source_or_mcp_binding(self):
        with mock.patch.object(ci, "mcp_binding", side_effect=ValueError("wrong final loaded bytes")):
            result = ci.stage_outcomes(self.good(), "mcp", "objects", "a" * 40, "b" * 40)
            self.assertEqual(result["status"], "HOLD")
            self.assertIn("wrong final loaded bytes", result["binding_error"]["message"])
        with mock.patch.object(ci, "mcp_binding", side_effect=AssertionError("source should reject first")):
            result = ci.stage_outcomes(self.good(), "mcp", "objects", "UNKNOWN", "b" * 40)
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(result["binding_error"]["message"], "exact source pair required")


def workflow_steps(text):
    blocks = re.split(r"(?m)^      - name: ", text)[1:]
    result = []
    for block in blocks:
        identifier = re.search(r"(?m)^        id: ([a-z_]+)$", block)
        run = re.search(r"(?m)^        run: (.*)$", block)
        command = None
        if run:
            if run.group(1) == "|":
                lines = block[run.end():].splitlines()[1:]
                body = []
                for line in lines:
                    if line and not line.startswith("          "):
                        break
                    body.append(line[10:] if line else "")
                command = "\n".join(body) + "\n"
            else:
                command = run.group(1) + "\n"
        result.append((identifier.group(1) if identifier else None, block, command))
    return result


class WorkflowControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.workflow = (root / ".github/workflows/hia-current-object-json-core.yml").read_text()
        cls.old_workflow = (root / ".github/workflows/hia-current-object-compiler.yml").read_text()
        cls.steps = workflow_steps(cls.workflow)
        cls.by_id = {key: (block, run) for key, block, run in cls.steps if key}

    def test_required_outcome_roster_matches_every_real_stage_once(self):
        ids = [key for key, _block, _run in self.steps if key]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), set(ci.STAGES))
        self.assertIn("timeout-minutes: 60", self.workflow)
        self.assertIn("runs-on: ubuntu-24.04", self.workflow)
        self.assertIn("permissions:\n  contents: read\n", self.workflow)
        self.assertNotIn("continue-on-error", self.workflow)
        self.assertIn("--pair config/hia-source-pair.json", self.by_id["pair"][1])
        triggers = self.workflow.split("\npermissions:", 1)[0]
        push = triggers.split("  push:\n", 1)[1].split("  pull_request:\n", 1)[0]
        pull_request = triggers.split("  pull_request:\n", 1)[1].split("  workflow_dispatch:\n", 1)[0]
        self.assertEqual(pull_request, push)
        self.assertTrue(pull_request.startswith("    branches: [main]\n    paths:\n"))
        self.assertIn("ref: ${{ github.sha }}", self.by_id["runtime_checkout"][0])
        self.assertNotIn("pull_request_target:", self.workflow)

    def test_original_sixth_native_and_ordinary_worker_commands_are_preserved(self):
        old = {key: run for key, _block, run in workflow_steps(self.old_workflow) if key}
        for key, command in old.items():
            if key in ("mcp", "ci_controls"):
                continue
            with self.subTest(stage=key):
                self.assertEqual(self.by_id[key][1],
                                 command.replace("hia-current-object-compiler", "hia-current-object-json-core") if command else None)
        self.assertLess(list(self.by_id).index("object_worker"), list(self.by_id).index("core_interrupt"))
        self.assertIn("test_hia_current_object_compiler_ci.py", self.by_id["ci_controls"][1])
        self.assertIn("test_hia_current_object_json_core_ci.py", self.by_id["ci_controls"][1])
        self.assertIn("complete zero-skip consumer controls required", self.by_id["ci_controls"][1])

    def test_all_shell_blocks_pass_real_bash_syntax_without_execution(self):
        for key, block, command in self.steps:
            if command is None:
                continue
            process = subprocess.run(["bash", "--noprofile", "--norc", "-n"],
                                     input=command, text=True, capture_output=True, check=False)
            with self.subTest(step=key or block.splitlines()[0]):
                self.assertEqual(process.returncode, 0, process.stderr)

    def test_three_interruption_exit_contracts_and_fresh_recovery_are_not_conflated(self):
        for key, flag, code in (("core_interrupt", "--interrupt-stage core", "0"),
                               ("json_interrupt", "--interrupt-stage json", "0"),
                               ("prepared_interrupt", "--interrupt-controller-after-prepare", "1")):
            body = self.by_id[key][1]
            self.assertIn(flag, body)
            self.assertIn('statuses=("\u0024{PIPESTATUS[@]}")', body)
            self.assertIn('test "\u0024{statuses[0]}" -eq ' + code, body)
            self.assertIn('test "\u0024{statuses[1]}" -eq 0', body)
        recovered = self.by_id["json_core_installation"][1]
        self.assertNotIn("--interrupt", recovered)
        self.assertIn("/json-core-installation", recovered)
        for key in ("core-interruption-selection", "json-interruption-selection", "controller-interruption-selection"):
            self.assertIn("--" + key, self.by_id["json_core_selection"][1])

    def test_final_mcp_binds_fresh_objects_source_profile_and_original_environment(self):
        body = self.by_id["json_core_mcp"][1]
        self.assertIn("--worker-profile " + ci.WORKER_PROFILE, body)
        self.assertNotIn("--profile ", body)
        for flag in ("--expected-runtime-source", "--expected-hepta-source", "--expected-manifest-sha256",
                     "--expected-word-object-sha256", "--expected-word-object-bytes",
                     "--expected-complete-object-sha256", "--expected-complete-object-bytes"):
            self.assertIn(flag + " ", body)
        self.assertIn("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd", body)
        always = [block for key, block, _run in self.steps if "        if: always()\n" in block]
        self.assertEqual(len(always), 2)
        self.assertIn('HIA_CI_STEPS_JSON: \u0024{{ toJSON(steps) }}', always[0])
        self.assertIn('"status": "HOLD"', always[0])
        self.assertIn("raise SystemExit(1)", always[0])
        self.assertIn("if-no-files-found: error", always[1])
        self.assertIn("include-hidden-files: true", always[1])



class CompleteWorkloadControls(unittest.TestCase):
    def test_extra_pages_preserve_the_original_non_read_call_sequence(self):
        rows = [{"name": name} for name in ci.sixth.OLD_WORKER_SEQUENCE]
        ci.worker_sequence(rows, [{} for _ in range(len(rows) - 2)])
        rows.insert(5, {"name": "hia_read"})
        ci.worker_sequence(rows, [{} for _ in range(len(rows) - 2)])
        for kind in ("lost_adopt", "reordered_verify", "new_call"):
            changed = deepcopy(rows)
            if kind == "lost_adopt":
                index = next(n for n, row in enumerate(changed) if row["name"] == "hia_adopt")
                changed[index]["name"] = "hia_read"
            elif kind == "reordered_verify":
                index = next(n for n, row in enumerate(changed) if row["name"] == "hia_verify")
                changed[index], changed[index + 1] = changed[index + 1], changed[index]
            else:
                changed.append({"name": "hia_unknown"})
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "non-read"):
                ci.worker_sequence(changed, [{} for _ in range(len(changed) - 2)])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        original = {"schema": "source-only-control", "functions": [{"id": "f0", "body": "complete-control"}]}
        self.original_raw, self.control_raw = ci.wire(original), ci.wire({**original, "exports": ["f0"]})
        save(self.root / "inputs/complete-current-v9.json", self.original_raw)
        self.control_path = self.root / "inputs/complete-current-v9-borrowed-export.json"
        save(self.control_path, self.control_raw)
        self.artifact = reference(self.control_raw)
        def denied(code="E_HIA_MODULE_V9_PROFILE"):
            return {"status": "rejected", "error": {"code": code, "phase": "source-only-control",
                                                   "message": "source-only-control"}}
        self.shared, self.unissued = denied(), denied("E_HIA_PROFILE")
        self.execution = {name: denied() for name in ("hia_slot_status", "hia_rollback", "hia_evaluate", "hia_adopt")}
        self.borrowed = {"status": "rejected", "error": {"code": "E_HIA_TYPE", "phase": "core_verification",
            "message": "E_HIA_TYPE: public exports cannot carry resource descriptors", "details": {"control": "retained"}}}
        self.worker = {"shared_refusal": self.shared, "unissued_profile_refusal": self.unissued,
            "execution_refusals": self.execution, "complete_compiler": {
                "borrowed_control_source_artifact": self.artifact,
                "borrowed_export_refusal_tool": "hia_candidate", "borrowed_export_refusal": self.borrowed}}
        self.calls = [
            {"tool": "hia_emit", "arguments": {"output_kind": "shared"}, "response": self.shared},
            {"tool": "hia_emit", "arguments": {"backend_profile": {"sha256": "0" * 64}}, "response": self.unissued},
            *({"tool": name, "arguments": {}, "response": response} for name, response in self.execution.items()),
            {"tool": "hia_artifact", "arguments": {"source": {"kind": "path", "path": str(self.control_path),
                "expected_sha256": ci.digest(self.control_raw), "max_bytes": 8 << 20}},
                "response": {"status": "completed", "result": {"artifact": self.artifact}}},
            {"tool": "hia_candidate", "arguments": {"change": {"kind": "import", "format": "core-json", "source": self.artifact}},
                "response": self.borrowed}]

    def test_actual_refusal_pairs_and_whole_borrowed_control_bytes_are_bound(self):
        ci.ordinary_refusals(self.root, self.worker, self.calls)
        for index in range(len(self.calls)):
            changed = deepcopy(self.calls)
            changed.pop(index)
            with self.subTest(dropped=index), self.assertRaises(ValueError):
                ci.ordinary_refusals(self.root, self.worker, changed)

    def test_report_boolean_or_rebound_response_cannot_replace_actual_refusal(self):
        for index in (0, 1, 2, 3, 4, 5, 7):
            changed = deepcopy(self.calls)
            changed[index]["response"] = {"status": "completed", "result": {"passed": True}}
            with self.subTest(rebound=index), self.assertRaises(ValueError):
                ci.ordinary_refusals(self.root, self.worker, changed)

    def test_f0_control_cannot_drop_original_function_bodies_with_self_consistent_capture(self):
        raw = ci.wire({"schema": "source-only-control", "functions": [], "exports": ["f0"]})
        save(self.control_path, raw)
        artifact = reference(raw)
        worker, calls = deepcopy(self.worker), deepcopy(self.calls)
        worker["complete_compiler"]["borrowed_control_source_artifact"] = artifact
        calls[-2]["arguments"]["source"]["expected_sha256"] = ci.digest(raw)
        calls[-2]["response"]["result"]["artifact"] = artifact
        calls[-1]["arguments"]["change"]["source"] = artifact
        with self.assertRaisesRegex(ValueError, "compiler bodies"):
            ci.ordinary_refusals(self.root, worker, calls)


class CrossStageSourceControls(unittest.TestCase):
    def fixture(self):
        runtime, hepta, tree = "a" * 40, "b" * 40, "c" * 40
        closure = {"hepta_source_sha": hepta, "hepta_root": "/original/hepta",
            "lineage": {"source": {"head": hepta, "tree": tree, "root": "/original/hepta", "status": ""}}}
        sources = {"runtime": {"commit": runtime, "tree": "d" * 40}, "hepta": {"commit": hepta, "tree": tree}}
        return {"sources": sources, "sources_after": deepcopy(sources)}, closure, runtime, hepta

    def test_original_construction_and_mcp_bind_the_same_source_pair(self):
        ci.require_source_pair(*self.fixture())

    def test_self_consistent_before_after_mcp_cannot_mix_a_different_source_tree(self):
        for field, wrong in (("commit", "e" * 40), ("tree", "f" * 40)):
            args = self.fixture()
            args[0]["sources"]["hepta"][field] = wrong
            args[0]["sources_after"] = deepcopy(args[0]["sources"])
            with self.subTest(field=field), self.assertRaises(ValueError):
                ci.require_source_pair(*args)

    def test_rebound_construction_head_root_or_dirty_source_is_refused(self):
        for field, wrong in (("head", "e" * 40), ("root", "/copied/hepta"), ("status", " M source.py"), ("tree", True)):
            args = self.fixture()
            args[1]["lineage"]["source"][field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                ci.require_source_pair(*args)
        args = self.fixture()
        args[1]["hepta_source_sha"] = "e" * 40
        with self.assertRaises(ValueError):
            ci.require_source_pair(*args)


class ProducerStreamControls(unittest.TestCase):
    """Only the serialized common producer format; no compiler image is executed."""
    def fixture(self, explicit=True):
        document = {"schema": "source-only-control", "functions": []}
        exports = ["load_le", "load_be", "store_le", "store_be"] if explicit else list(ci.sixth.EXPORTS)
        if explicit:
            document["exports"] = exports
        canonical, artifact = ci.wire(document), b"source-only-object-bytes"
        compiler_wire = ci.wire({**document, "exports": exports})
        binding = {"compiler_manifest_sha256": "1" * 64, "compiler_executable_sha256": "2" * 64}
        receipt = {"schema": "hepta.hia.program.selfhost-native.v1",
            "profile": "hepta.hia.program.selfhost-elf-linux-x86_64.v1", "kind": "object",
            "status": "native_emitted_not_executed", "ok": True, "target": ci.TARGET,
            "kernel_executable_seals": 15, **binding, "core_sha256": ci.digest(canonical),
            "input_sha256": ci.digest(canonical), "compiler_wire_sha256": ci.digest(compiler_wire),
            "exports": exports, "artifact_bytes": len(artifact), "artifact_sha256": ci.digest(artifact),
            "object_sha256": ci.digest(artifact), "compiler_provenance": {"compiler_sha256": ci.sixth.IMAGE_SHA},
            "capture": {"execution": "sealed-memfd-exec", "leader_reaped": True, "returncode": 0,
                "runtime_executable_dependencies": [], "stdin_bytes": len(compiler_wire),
                "stdin_written_bytes": len(compiler_wire), "stdin_sha256": ci.digest(compiler_wire),
                "stdout_bytes": len(artifact), "stdout_complete": True, "stdout_sha256": ci.digest(artifact),
                "stderr_bytes": 0, "stderr_complete": True, "stderr_sha256": ci.digest(b"")},
            "claims": {"compiler_executed": True, "external_linker_used": False, "fallback_used": False,
                "generated_program_executed": False, "hosted_cli_and_publication": True,
                "native_representation_and_codegen": True, "operator_pin_is_correctness_proof": False,
                "production_activated": False, "python_emitter_used": False, "whole_native_delivery_qualified": False}}
        return receipt, binding, canonical, artifact

    def test_explicit_and_implicit_scalar_exports_preserve_different_core_and_wire(self):
        for explicit in (True, False):
            args = self.fixture(explicit)
            ci.validate_producer(*args)
            self.assertEqual(args[0]["core_sha256"] == args[0]["compiler_wire_sha256"], explicit)

    def test_missing_or_rebound_seal_executable_and_manifest_are_refused(self):
        for field in ("kernel_executable_seals", "compiler_executable_sha256", "compiler_manifest_sha256"):
            for value in (None, True, 15.0, "0" * 64):
                args = self.fixture()
                if value is None:
                    del args[0][field]
                else:
                    args[0][field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    ci.validate_producer(*args)

    def test_each_original_complete_stream_fact_is_required(self):
        original = self.fixture()[0]["capture"]
        for field, value in original.items():
            for mode in ("missing", "changed"):
                args = self.fixture()
                if mode == "missing":
                    del args[0]["capture"][field]
                else:
                    args[0]["capture"][field] = not value if type(value) is bool else "UNKNOWN"
                with self.subTest(field=field, mode=mode), self.assertRaises(ValueError):
                    ci.validate_producer(*args)

    def test_self_consistent_stdout_digest_cannot_replace_the_actual_object_bytes(self):
        args = self.fixture()
        changed = b"substituted-object"
        args[0].update(artifact_bytes=len(changed), artifact_sha256=ci.digest(changed), object_sha256=ci.digest(changed))
        args[0]["capture"].update(stdout_bytes=len(changed), stdout_sha256=ci.digest(changed))
        with self.assertRaises(ValueError):
            ci.validate_producer(*args)

    def test_complete_compiler_input_cannot_conflate_raw_core_and_augmented_wire(self):
        args = self.fixture(False)
        args[0]["compiler_wire_sha256"] = ci.digest(args[2])
        args[0]["capture"].update(stdin_bytes=len(args[2]), stdin_written_bytes=len(args[2]), stdin_sha256=ci.digest(args[2]))
        with self.assertRaises(ValueError):
            ci.validate_producer(*args)

    def test_unknown_completion_or_expanded_execution_claims_are_not_proof(self):
        for field, value in (("status", "UNKNOWN"), ("ok", 1), ("kind", "shared"), ("target", "aarch64-unknown-linux-gnu")):
            args = self.fixture()
            args[0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                ci.validate_producer(*args)
        for field in ("fallback_used", "generated_program_executed", "production_activated", "whole_native_delivery_qualified"):
            args = self.fixture()
            args[0]["claims"][field] = True
            with self.subTest(claim=field), self.assertRaises(ValueError):
                ci.validate_producer(*args)

    def test_compiler_identity_reads_the_original_legacy_manifest_and_complete_executable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = b"source-only-not-executed"
            exe = save(root / "hia-core-json", executable)
            legacy = save(root / "compiler-manifest.json", {"compiler_sha256": ci.sixth.IMAGE_SHA,
                "executable_sha256": exe["sha256"], "cold_report_sha256": None})
            manifest = save(root / ci.sixth.MANIFEST_NAME,
                {"compiler_manifest_sha256": legacy["sha256"], "files": {"hia-core-json": {
                    "bytes": exe["bytes"], "sha256": exe["sha256"]}}})
            child = {"installation": {"manifest": manifest, "compiler_executable_sha256": exe["sha256"]}}
            self.assertEqual(ci.compiler_identity(child),
                {"compiler_manifest_sha256": legacy["sha256"], "compiler_executable_sha256": exe["sha256"]})
            save(root / "hia-core-json", executable + b"changed")
            with self.assertRaises(ValueError):
                ci.compiler_identity(child)


class ReusedArtifactContextControls(unittest.TestCase):
    def test_same_candidate_in_two_contexts_keeps_the_original_verification_receipt(self):
        candidate = reference(b"same-candidate")
        contexts = [{"id": "ctx-one", "sha256": "1" * 64}, {"id": "ctx-two", "sha256": "2" * 64}]
        calls, results = [], []
        for index, context in enumerate(contexts):
            raw = ci.wire({"context": context, "source_control": True})
            reads, evidence = pages(raw)
            result = {"checks": [{"status": "proved", "evidence_artifact": evidence}],
                      "verification_receipt": reference(("receipt-" + str(index)).encode())}
            calls.append({"tool": "hia_verify", "arguments": {"candidate": candidate, "context": context,
                "subject": {"kind": "core"}, "claims": ["core_admission"]},
                "response": {"status": "completed", "result": result}})
            calls.extend(reads)
            results.append(result)
        for context, expected in zip(contexts, results, strict=True):
            actual, evidence = ci.verification_evidence(calls, candidate, context)
            self.assertEqual(actual, expected)
            self.assertEqual(evidence["context"], context)
        with self.assertRaises(ValueError):
            ci.verification_evidence(calls, candidate, {"id": "unissued", "sha256": "0" * 64})

    def raw_fixture(self, *, same_scope=False, reused_admission=False):
        canonical = ci.wire({"value": 1})
        candidate, binding = reference(canonical), owners()
        contexts = [{"id": "ctx-one", "sha256": "1" * 64}, {"id": "ctx-two", "sha256": "2" * 64}]
        identity = {"owner_binding": binding, "private_json_owner_descriptor_sha256": "d" * 64}
        def observed(digit, caller):
            value = intake(canonical, canonical, caller=caller)[0]
            value["observation_scope"] = digit * 32
            value["core_admission_observation"]["observation_scope"] = digit * 32
            return value
        verify = observed("1", "agent_program")
        emission = observed("2", "agent_program")
        imported = observed("3", "agent_candidate_import")
        if same_scope:
            admissions = (1, 1 if reused_admission else 3, 8)
            for value, sequence, admission in zip((verify, emission, imported), (2, 5, 9), admissions, strict=True):
                value["observation_scope"], value["invocation"] = "a" * 32, sequence
                value["core_admission_observation"].update(observation_scope="a" * 32, invocation=admission)
        selected = {"verification_observation": verify, "emission_observation": emission,
            "retained_replay_is_new_native_execution": False, "json_environment_selectors": False,
            "private_json_owner_descriptor_sha256": identity["private_json_owner_descriptor_sha256"],
            "owner_binding": binding, "import_observation": imported}
        calls, _ = pages(canonical)
        receipts = []
        for index, context in enumerate(contexts):
            evidence = {"core_admission_owner": "HIA", "core_sha256": ci.digest(canonical),
                "input_sha256": ci.digest(canonical), "canonical_bytes": str(len(canonical)),
                "raw_core_intake_observation": verify if index == 0 else observed("4", "agent_program")}
            evidence_pages, evidence_ref = pages(ci.wire(evidence))
            for page in evidence_pages:
                page["arguments"]["max_bytes"] = 65536
            receipt = reference(("receipt-" + str(index)).encode())
            receipts.append(receipt)
            calls.append({"tool": "hia_verify", "arguments": {"candidate": candidate, "context": context,
                "subject": {"kind": "core"}, "claims": ["core_admission"]},
                "response": {"status": "completed", "result": {"verification_receipt": receipt,
                    "checks": [{"status": "proved", "evidence_artifact": evidence_ref}]}}})
            calls.extend(evidence_pages)
            diagnostics = {"raw_core_intake_observation": imported if index == 0 else observed("5", "agent_candidate_import")}
            diagnostic_pages, diagnostic_ref = pages(ci.wire(diagnostics))
            for page in diagnostic_pages:
                page["arguments"]["max_bytes"] = 65536
            calls.append({"tool": "hia_candidate", "arguments": {"context": context,
                "change": {"kind": "import", "format": "core-json", "source": candidate}},
                "response": {"status": "completed", "result": {"candidate": candidate,
                    "core_admitted": True, "adopted": False, "diagnostics": diagnostic_ref}}})
            calls.extend(diagnostic_pages)
        built = {"candidate": candidate, "context": contexts[0], "core_sha256": ci.digest(canonical),
                 "verification_receipts": [receipts[0]], "raw_core_intake_observation": emission}
        return calls, selected, built, identity, canonical

    def test_raw_import_and_verification_select_the_same_frozen_context(self):
        calls, selected, built, identity, canonical = self.raw_fixture()
        candidate = built["candidate"]
        contexts = [{"id": "ctx-one", "sha256": "1" * 64}, {"id": "ctx-two", "sha256": "2" * 64}]
        self.assertEqual(ci.ordinary_json_observations(calls, selected, built, identity,
            imported={"source_artifact": candidate}, source_raw=canonical), canonical)
        changed = {**built, "context": contexts[1]}
        with self.assertRaises(ValueError):
            ci.ordinary_json_observations(calls, selected, changed, identity,
                imported={"source_artifact": candidate}, source_raw=canonical)


    def test_independent_intake_and_admission_counters_may_have_gaps(self):
        calls, observed, build, identity, canonical = self.raw_fixture(same_scope=True)
        self.assertEqual(ci.ordinary_json_observations(calls, observed, build, identity,
            imported={"source_artifact": build["candidate"]}, source_raw=canonical), canonical)

    def test_distinct_successful_intakes_cannot_reuse_one_core_admission(self):
        calls, observed, build, identity, canonical = self.raw_fixture(same_scope=True, reused_admission=True)
        with self.assertRaisesRegex(ValueError, "reused one original Core admission"):
            ci.ordinary_json_observations(calls, observed, build, identity,
                imported={"source_artifact": build["candidate"]}, source_raw=canonical)


class OriginalOwnerTimingControls(unittest.TestCase):
    """Arithmetic over the original event/cleanup fields, not native executions."""
    def fixture(self):
        return ({"started_ns": 10, "deadline_ns": 100},
                {"qualification_pid": 7, "events": [
                    {"kind": "qualification_started", "pid": 7, "monotonic_ns": 11},
                    {"kind": "qualification_exit_observed", "pid": 7, "monotonic_ns": 50}],
                 "cleanup": {"started_ns": 51, "elapsed_ns": 4}})

    def test_original_exit_observation_and_completed_cleanup_bound_the_interval(self):
        request, owner = self.fixture()
        self.assertEqual(ci.owner_interval(request, owner),
                         {"exit_observed_ns": 50, "cleanup_settled_ns": 55})

    def test_adjacent_owners_cannot_overlap_even_if_their_native_calls_do_not(self):
        request, owner = self.fixture()
        prior = ci.owner_interval(request, owner)
        next_request = {"started_ns": 54, "deadline_ns": 150}
        next_owner = {"qualification_pid": 8, "events": [
            {"kind": "qualification_exit_observed", "pid": 8, "monotonic_ns": 80}],
            "cleanup": {"started_ns": 81, "elapsed_ns": 4}}
        with self.assertRaisesRegex(ValueError, "overlap"):
            ci.owner_interval(next_request, next_owner, earliest=prior["cleanup_settled_ns"])
        next_request["started_ns"] = prior["cleanup_settled_ns"]
        self.assertEqual(ci.owner_interval(next_request, next_owner,
            earliest=prior["cleanup_settled_ns"])["cleanup_settled_ns"], 85)

    def test_child_cleanup_must_complete_before_the_outer_exit_observation(self):
        request, owner = self.fixture()
        with self.assertRaisesRegex(ValueError, "terminal interval"):
            ci.owner_interval(request, owner, latest=54)
        self.assertEqual(ci.owner_interval(request, owner, latest=55)["cleanup_settled_ns"], 55)

    def test_missing_duplicate_boolean_and_reversed_original_clocks_are_refused(self):
        mutations = (
            lambda o: o["events"].pop(),
            lambda o: o["events"].append(deepcopy(o["events"][-1])),
            lambda o: o["events"][-1].update(monotonic_ns=True),
            lambda o: o["events"][-1].update(pid=True),
            lambda o: o["events"][-1].update(monotonic_ns=101),
            lambda o: o["cleanup"].update(elapsed_ns=False),
            lambda o: o["cleanup"].update(elapsed_ns=-1),
            lambda o: o["cleanup"].update(started_ns=49))
        for index, change in enumerate(mutations):
            request, owner = self.fixture()
            change(owner)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                ci.owner_interval(request, owner)


class SelectObjectsRoutingControls(unittest.TestCase):
    def test_issued_compiler_profile_does_not_replace_the_two_pin_sealed_binding(self):
        # Upstream native admission is isolated here. Real temporary member bytes,
        # record readers, select_objects and validate_producer remain in use.
        # Tiny source-only subjects replace corpus constants; no native claim.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binding = {"compiler_manifest_sha256": "1" * 64, "compiler_executable_sha256": "2" * 64}
            module_identity = {"complete_object_lineage": {"source_control": True}}
            identity = {"source_map_sha256": "4" * 64, "module_installation": module_identity}
            manifest = {"path": str(root / "installation" / ci.MANIFEST_NAME), "sha256": "3" * 64, "bytes": 1}
            selected = {"manifest": manifest, "identity": identity,
                "child_object_selection": {"path": str(root / "child-selection.json")}}
            child = {"installation": {"identity": module_identity, "compiler_executable_sha256": binding["compiler_executable_sha256"]},
                     "closure": {"hepta_root": str(root / "hepta")}}
            producer_profile = {"module_installation": module_identity, "native_core_installation": identity,
                                "native_json_installation": identity, "compiler_cold_report_sha256": None}
            worker = {"schema": "hepta.audit.complete-object-native-json-core-installed-worker-local.v1",
                "status": "ACTUAL_COMPLETE_OBJECT_JSON_CORE_WORKER_TOOL_PATH_PASS",
                "manifest_sha256": manifest["sha256"], "source_map_sha256": identity["source_map_sha256"],
                "checks": {name: True for name in ci.WORKER_CHECKS},
                "scope": {"actual_installed_worker": True, "rust_mcp_exercised": False, "ssh_exercised": False,
                    "generated_object_invocations": 0, "full_cold_qualification_passed": False, "default_selected": False,
                    "object_only": True, "copied_state_restores_physical_custody": False, "local_worker_owner_seconds": 45,
                    "frozen_context_total_wall_ms": 600000, "frozen_context_native_wall_ms": 10000,
                    "native_compiler_uses_remaining_context_deadline": True, "cleanup_seconds": 3},
                "complete_compiler": {"functions": 126, "blocks": 1520, "operations": 8057,
                    "all_original_function_bodies_retained": True, "explicit_exports_added_to_positive_input": False,
                    "implicit_scalar_exports": list(ci.sixth.EXPORTS), "complete_compiler_object_emitted": True,
                    "fresh_worker_request_replay_equal": True, "native_target_executions": 0,
                    "full_compiler_execution_claimed": False, "compiler_entry_f0_exported": False},
                "selected_compiler_execution": {"origin": "ordinary-worker-complete-object",
                    "selected_compiler_image_sha256": ci.sixth.IMAGE_SHA,
                    "selected_compiler_executable_sha256": binding["compiler_executable_sha256"],
                    "word_and_complete_subjects_emitted_by_selected_compiler": True,
                    "newly_emitted_target_object_executed": False, "lineage": module_identity["complete_object_lineage"]},
                "issued_profiles": {"compiler": {"backend": "hia-selfhost", "producer": producer_profile},
                    "backend": {"producer": producer_profile, "output_kinds": ["object"],
                        "core_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"]}},
                "tool_calls": []}
            canonicals, artifacts = {}, {}
            for label, object_name, build_name, encoding_name in (
                    ("word", "candidate.o", "build-receipt.json", "encoding-result.json"),
                    ("complete", "complete-compiler.o", "complete-compiler-build.json", "complete-compiler-encoding.json")):
                receipt, expected_binding, canonical, artifact = ProducerStreamControls().fixture(label == "word")
                self.assertEqual(expected_binding, binding)
                receipt.update(module_installation=module_identity, native_core_installation=identity, native_json_installation=identity)
                candidate, native_artifact = reference(canonical), reference(artifact)
                context = {"id": "context-" + label, "sha256": ci.digest(label.encode())}
                build = {"candidate": candidate, "context": context, "native_artifact": native_artifact,
                    "core_sha256": ci.digest(canonical), "output_kind": "object",
                    "native_build": {"producer_receipt": receipt}}
                encoded = {"checks": [{"status": "proved"}]}
                save(root / object_name, artifact)
                save(root / build_name, build)
                save(root / encoding_name, encoded)
                worker["tool_calls"].append({"tool": "hia_verify", "arguments": {"candidate": candidate, "context": context},
                    "response": {"status": "completed", "result": encoded}})
                canonicals[candidate["sha256"]], artifacts[native_artifact["sha256"]] = canonical, artifact
                if label == "complete":
                    complete_raw, complete_object = canonical, artifact
                    save(root / "inputs/complete-current-v9.json", canonical)
                    worker["complete_compiler"]["candidate"] = candidate
            save(root / "report.json", worker)
            def raw_observations(_calls, _observed, build, _identity, **_kwargs):
                return canonicals[build["candidate"]["sha256"]]
            with mock.patch.object(ci, "read_manifest", return_value=(selected, {"path": str(root / "selection.json")})), \
                    mock.patch.object(ci, "read_child", return_value=child), \
                    mock.patch.object(ci, "compiler_identity", return_value=binding), \
                    mock.patch.object(ci, "worker_records", return_value={"owners": 49, "tool_pairs": 47}), \
                    mock.patch.object(ci, "ordinary_refusals", return_value=None), \
                    mock.patch.object(ci, "ordinary_json_observations", side_effect=raw_observations), \
                    mock.patch.object(ci, "retained_artifact", side_effect=lambda _calls, ref: artifacts[ref["sha256"]]), \
                    mock.patch.object(ci, "COMPLETE_CORE_BYTES", len(complete_raw), create=True), \
                    mock.patch.object(ci, "COMPLETE_CORE_SHA256", ci.digest(complete_raw), create=True), \
                    mock.patch.object(ci.sixth, "OBJECT_SHA", ci.digest(complete_object)), \
                    mock.patch.object(ci, "validate_producer", wraps=ci.validate_producer) as validate:
                result = ci.select_objects(root / "selection.json", root)
            self.assertEqual(set(result["objects"]), {"word", "complete"})
            self.assertIs(result["object_pins_are_not_mcp_qualification"], True)
            self.assertEqual(validate.call_count, 2)
            for call in validate.call_args_list:
                self.assertEqual(call.args[1], binding)
                self.assertEqual(set(call.args[1]), {"compiler_manifest_sha256", "compiler_executable_sha256"})

if __name__ == "__main__":
    unittest.main()
