# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original report byte fixtures and finite, re-pinned refusal controls.

The three reports are unmodified original 01664/5f3c/e5b5 BUILD files. The
subject below is a test-only data fixture assembled from their actual component
identity and collection manifest. This suite grants no publication, filesystem,
new execution, current runtime, cold or whole-Worker qualification.
"""
import ast
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest import mock
import zlib

_spec = importlib.util.spec_from_file_location(
    "hia_native_read_evidence_under_test", Path(__file__).with_name("hia_native_read_evidence.py"))
evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evidence)

_ORIGINALS = {
    "installation": (111698, "7bd8d4e71c0ace85a64e9763acbf8331e9e341696c400602093f989870cc8fe1"),
    "capsule": (55605, "a81d3c7322d112117aec603a2a2c89ac8af2070bf36fdfe5fb5547823c07618b"),
    "ordinary_read": (114040, "3db741c005d548f0449a6d5904f26a0918e8ec8ae9f38b94cb0615c6f850da9a"),
    "native_identity": (7768, "a658851fdf7646c725677ba10fbe0c58e1f7fb768527992430258b3461370f4d"),
    "collection_manifest": (2612, "62ffe702868743cb2b5fbb33cb5eb7c98395942ba7889dc8fbb5d984c122e8fa"),
}
_PRODUCERS = {
    "installation": {"commit": "01664a6690e10ad28a38a119e84caf9c4497f211",
                     "tree": "02e86f73ddf51fdb8ca8d37c3303fc6d1591d8a8"},
    "capsule": {"commit": "5f3c0798c61cd8dc89116143db58522f08c29e06",
                "tree": "f985fa75ca564406a176d9c8013f95fc4575de45"},
    "ordinary_read": {"commit": "e5b557afacf96f1774726cdb6fce08415a4e5665",
                      "tree": "3e4982acbb796c7a80d620f4ee8bf327cfdb1bbb"},
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode() + b"\n"


def original_bytes():
    out = {}
    for name, encoded in _FIXTURES.items():
        size, digest = _ORIGINALS[name]
        decoder = zlib.decompressobj()
        raw = decoder.decompress(base64.b85decode(encoded), size + 1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or pin(raw) != {
                "bytes": size, "sha256": digest}:
            raise AssertionError("original fixture extent or complete SHA256 differs: " + name)
        out[name] = raw
    return out


def frozen_fixture(raw):
    identity = json.loads(raw["native_identity"])
    install, capsule = json.loads(raw["installation"]), json.loads(raw["capsule"])
    rows = [{"path": name, **row, "mode": int(row["mode"], 8)}
            for name, row in sorted(identity["helpers"]["physical_files"].items())]
    table = {row["path"]: row for row in rows}
    inventory = {"directories": [{"path": "", "mode": 0o500}], "files": rows}
    prefix = raw["collection_manifest"]
    if prefix[:8] != b"HIASET01" or struct.unpack_from("<7Q", prefix, 8) != (
            1, 1, 27, len(prefix), install["collection"]["bytes"], install["payload_bytes"], 0):
        raise AssertionError("actual collection header differs")
    backend = identity["backend"]
    source = {"core": backend["core"], "core_snapshot": backend["core_snapshot"],
              "retained_b3": backend["retained_B3"], "catalog": capsule["catalog"],
              "source_profiles": backend["source_profiles"]}
    return {
        "schema": "hepta.hia.worker-release-subject.v2",
        "profile": "linux-x86_64-native-read-word-operator-snapshot-v2",
        "selection_kind": "operator-pinned-native-read-v2",
        "implementation": "native-hia-read", "target": "linux-x86_64-lp64",
        "source": source,
        "collection": {"format": "HIASET01", **install["collection"], "volumes": 1,
                       "members": 27, "manifest_bytes": len(prefix),
                       "manifest_sha256": pin(prefix)["sha256"]},
        "installation": {"root": install["installed_root"], "inventory": inventory,
                         "inventory_sha256": pin(wire(inventory))["sha256"],
                         "launcher": copy.deepcopy(table["hia-agent-read-launcher"])},
        "roles": [{"ordinal": index, "name": name,
                   **{key: table[name][key] for key in ("bytes", "sha256")}}
                  for index, name in enumerate(identity["helpers"]["logical_roles"], 1)],
        "capsule": {"path": "/test-only/external/capsule.bin", "mode": 0o400,
                    **capsule["products"]["capsule.bin"]},
        "native_identity": {"path": "/test-only/external/native-identity.json", "mode": 0o400,
                            **pin(raw["native_identity"])},
        "identity": identity["bindings"], "capsule_authority": identity["helpers"]["capsule_authority"],
        "launcher_platform": identity["helpers"]["launcher_platform"],
        "evidence": {kind: {"schema": json.loads(raw[kind])["schema"],
                            "producer": copy.deepcopy(_PRODUCERS[kind]),
                            "report": {"path": "/test-only/original/" + kind + ".json", "mode": 0o400,
                                       **pin(raw[kind])}}
                     for kind in ("installation", "capsule", "ordinary_read")},
        "limits": {"native_process_seconds": 3, "wall_seconds": 20, "cleanup_seconds": 3,
                   "CPU_seconds": 10, "address_bytes": 2 << 30, "stack_bytes": 8 << 20,
                   "core_bytes": 0, "file_bytes": 67_112_960, "output_bytes": 8 << 20,
                   "stderr_bytes": 65536, "request_bytes": 512 << 10, "nofile": "inherit-and-check"},
    }


class NativeReadComponentEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.original = original_bytes()
        self.subject = frozen_fixture(self.original)
        self.captured = {key: self.original[key] for key in ("installation", "capsule", "ordinary_read")}
        self.reports = {key: json.loads(raw) for key, raw in self.captured.items()}

    def bind(self):
        """Re-pin all modified report bytes and original-component references.

Semantic negatives must get past raw SHA checks. Owner receipt/file pins and
terminal stream pins are rebound only by the explicit helpers below.
"""
        for kind in ("installation", "capsule"):
            self.captured[kind] = wire(self.reports[kind])
            self.subject["evidence"][kind]["report"].update(pin(self.captured[kind]))
            local = "read_set" if kind == "installation" else "capsule"
            self.reports["ordinary_read"]["original_components"][local]["report"] = pin(self.captured[kind])
        self.captured["ordinary_read"] = wire(self.reports["ordinary_read"])
        self.subject["evidence"]["ordinary_read"]["report"].update(pin(self.captured["ordinary_read"]))

    def refuse(self, pattern):
        self.bind()
        with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, pattern):
            evidence.check_native_read_component_evidence(self.subject, self.captured)

    def owner(self, kind, index=0):
        return self.reports[kind]["owner"] if kind == "capsule" else self.reports[kind]["native_calls"][index]["owner"]

    def bind_owner(self, kind, index=0):
        owner = self.owner(kind, index)
        digest = pin(wire({key: value for key, value in owner.items()
                           if key not in ("receipt_sha256", "supervisor_returncode")}))
        owner["receipt_sha256"] = digest["sha256"]
        if kind != "capsule":
            row = self.reports[kind]["native_calls"][index]["files"]
            row["owner.json"] = {"mode": "0600", "pin": digest} if kind == "installation" else digest

    def bind_terminal(self, index):
        call = self.reports["ordinary_read"]["native_calls"][index]
        call["stdout"] = pin(wire(call["terminal"]))
        call["files"]["native.stdout.bin"] = dict(call["stdout"])

    def test_original_three_reports_and_exact_21_original_owners(self):
        result = evidence.check_native_read_component_evidence(self.subject, self.captured)
        self.assertEqual(set(result), set(self.captured))
        for kind, row in result.items():
            self.assertEqual(row, {**pin(self.captured[kind]), "schema": self.reports[kind]["schema"],
                                   "producer": _PRODUCERS[kind]})
        self.assertNotIn("qualified", json.dumps(result))

    def test_original_false_scopes_preserved_and_inputs_not_modified(self):
        before = copy.deepcopy((self.subject, self.captured))
        result = evidence.check_native_read_component_evidence(self.subject, self.captured)
        result["capsule"]["producer"]["commit"] = "f" * 40
        self.assertEqual(before, (self.subject, self.captured))
        for report in self.reports.values():
            for key in evidence._NRE_SCOPE_FALSE:
                self.assertIs(report[key], False)

    def test_pure_function_does_not_read_paths_or_spawn(self):
        with mock.patch("builtins.open", side_effect=AssertionError("no filesystem")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("no process")):
            result = evidence.check_native_read_component_evidence(self.subject, self.captured)
        self.assertEqual(len(result), 3)

    def test_missing_extra_or_nonbytes_capture_refused(self):
        for captured in ({}, {**self.captured, "extra": b"{}"},
                         {**self.captured, "capsule": self.captured["capsule"].decode()}):
            with self.subTest(keys=list(captured)), self.assertRaises(evidence.NativeReadEvidenceRefused):
                evidence.check_native_read_component_evidence(self.subject, captured)

    def test_original_byte_change_without_repin_refused(self):
        self.captured["capsule"] += b" "
        with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, "captured report bytes"):
            evidence.check_native_read_component_evidence(self.subject, self.captured)

    def test_duplicate_nonfinite_invalid_json_and_oversize_refused(self):
        for raw in (b'{"passed":true,"passed":false}', b'{"x":NaN}', b'\xff', b'[]',
                    b'{' + b'"a":' * 70 + b'0' + b'}' * 70, b' ' * ((16 << 20) + 1)):
            with self.subTest(size=len(raw)):
                captured = {**self.captured, "capsule": raw}
                subject = copy.deepcopy(self.subject)
                subject["evidence"]["capsule"]["report"].update(pin(raw))
                with self.assertRaises(evidence.NativeReadEvidenceRefused):
                    evidence.check_native_read_component_evidence(subject, captured)

    def test_legacy_target_and_selector_refused(self):
        for field, value in (("implementation", "python"), ("target", "aarch64-linux-android"),
                             ("profile", "linux-x86_64-operator-snapshot-v1"),
                             ("selection_kind", "operator-pinned-python")):
            with self.subTest(field=field):
                candidate = copy.deepcopy(self.subject); candidate[field] = value
                with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, "frozen native subject"):
                    evidence.check_native_read_component_evidence(candidate, self.captured)

    def test_reencoded_but_fully_rebound_reports_remain_consistent(self):
        self.bind()
        result = evidence.check_native_read_component_evidence(self.subject, self.captured)
        self.assertEqual(result["installation"]["sha256"], pin(self.captured["installation"])["sha256"])
        self.assertNotEqual(self.captured["installation"], self.original["installation"])

    def test_report_schema_profile_and_original_source_after_refused(self):
        for kind in self.reports:
            for field, value, pattern in (("schema", "other.v1", "schema differs"),
                                          ("profile", "other", "profile differs"),
                                          ("source_after", False, "source_after"),
                                          ("passed", 1, "passed")):
                with self.subTest(kind=kind, field=field):
                    self.setUp(); self.reports[kind][field] = value
                    self.refuse(pattern)

    def test_all_false_scope_flags_cannot_be_promoted(self):
        for kind in tuple(self.reports):
            for field in evidence._NRE_SCOPE_FALSE:
                with self.subTest(kind=kind, field=field):
                    self.setUp(); self.reports[kind][field] = True
                    self.refuse(field)

    def test_core_catalog_snapshot_and_shared_source_drift_refused(self):
        cases = (("core", "commit", "a" * 40, "Core differs"),
                 ("catalog", "sha256", "b" * 64, "catalog differs"),
                 ("complete_core_snapshot", "sha256", "c" * 64, "Core snapshot differs"))
        for field, key, value, pattern in cases:
            with self.subTest(field=field):
                self.setUp(); self.reports["capsule"][field][key] = value
                self.refuse(pattern)
        self.setUp()
        self.reports["installation"]["loaded_repository_sources"]["hepta/hia_program.py"]["sha256"] = "d" * 64
        self.refuse("shared component source bytes")

    def test_source_inventory_missing_author_path_and_different_count_refused(self):
        for field in ("author_sources", "loaded_repository_sources"):
            with self.subTest(field=field):
                self.setUp()
                del self.reports["installation"][field][
                    "experiments/hia_native_worker_read_c245_v1/install_word_read_set.py"]
                self.refuse("malformed or missing")
        self.setUp()
        self.reports["capsule"]["loaded_sources"]["../escape"] = {"bytes": 1, "sha256": "a" * 64}
        self.refuse("noncanonical source member")
        self.setUp(); self.reports["capsule"]["complete_core_source_files"] -= 1
        self.refuse("source file counts differ")

    def test_original_component_producer_and_report_relationships_refused(self):
        for local, field in (("read_set", "commit"), ("capsule", "tree"), ("read_set", "schema")):
            with self.subTest(local=local, field=field):
                self.setUp()
                self.reports["ordinary_read"]["original_components"][local][field] = "c" * 40
                self.refuse("component producer/report")
        self.setUp(); self.bind()
        self.reports["ordinary_read"]["original_components"]["capsule"]["report"]["sha256"] = "c" * 64
        self.captured["ordinary_read"] = wire(self.reports["ordinary_read"])
        self.subject["evidence"]["ordinary_read"]["report"].update(pin(self.captured["ordinary_read"]))
        with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, "component producer/report"):
            evidence.check_native_read_component_evidence(self.subject, self.captured)

    def test_original_owner_receipt_change_without_repin_refused(self):
        self.owner("installation")["parent_pid"] += 100
        self.refuse("embedded owner differs")

    def test_original_owner_20_3_budgets_and_no_false_complete_refused(self):
        cases = (("qualification_seconds", 150), ("cleanup_seconds", 4),
                 ("returncode", 1), ("supervisor_returncode", 1),
                 ("timed_out", True), ("qualification_started", False),
                 ("exit_observed_before_deadline", False), ("subreaper_enabled", False),
                 ("historical_descendant_inventory_complete", True), ("event_overflow", True))
        for field, value in cases:
            with self.subTest(field=field):
                self.setUp(); self.owner("capsule")[field] = value
                self.bind_owner("capsule"); self.refuse(field)

    def test_original_owner_cleanup_errors_echild_and_remaining_child_refused(self):
        cases = (("complete", False, "complete"), ("observed_echild", False, "observed_echild"),
                 ("deadline_exceeded", True, "deadline_exceeded"),
                 ("errors", ["reap failed"], "cleanup errors"),
                 ("remaining_direct_children", [123], "children remain"),
                 ("elapsed_ns", 3_000_000_001, "bounded integer"))
        for field, value, pattern in cases:
            with self.subTest(field=field):
                self.setUp(); self.owner("ordinary_read")["cleanup"][field] = value
                self.bind_owner("ordinary_read"); self.refuse(pattern)

    def test_original_owner_pid_birth_and_event_order_refused(self):
        for change, pattern in (("birth", "child birth"), ("event", "event order"),
                                ("pid", "exit differs"), ("start", "start identity")):
            with self.subTest(change=change):
                self.setUp(); owner = self.owner("installation")
                if change == "birth": owner["direct_and_adopted_children"][0]["ppid"] += 1
                elif change == "event": owner["events"][1], owner["events"][2] = owner["events"][2], owner["events"][1]
                elif change == "pid": owner["events"][2]["pid"] += 1
                else: owner["events"][0]["pid"] += 1
                self.bind_owner("installation"); self.refuse(pattern)

    def test_original_owner_real_exit_deadline_and_cleanup_clock_refused(self):
        self.setUp(); owner = self.owner("capsule")
        delta = owner["events"][0]["monotonic_ns"] + 20_000_000_001 - owner["events"][2]["monotonic_ns"]
        for event in owner["events"][2:]: event["monotonic_ns"] += delta
        owner["cleanup"]["started_ns"] += delta
        self.bind_owner("capsule"); self.refuse("original 20-second deadline")
        self.setUp(); owner = self.owner("capsule")
        owner["cleanup"]["started_ns"] = owner["events"][3]["monotonic_ns"] + 1
        self.bind_owner("capsule"); self.refuse("bounded cleanup")

    def test_reused_owner_not_accepted_as_independent_operation(self):
        self.reports["installation"]["native_calls"][3]["owner"] = copy.deepcopy(self.owner("installation", 0))
        self.bind_owner("installation", 3)
        self.refuse("owner was reused")

    def test_owner_implementation_or_request_receipt_drift_refused(self):
        self.owner("capsule")["implementation_sha256"] = "a" * 64
        self.bind_owner("capsule"); self.refuse("implementation differs")
        self.setUp(); self.owner("ordinary_read")["request_sha256"] = "b" * 64
        self.bind_owner("ordinary_read"); self.refuse("owner request differs")

    def test_installation_operation_count_sequence_and_tool_change_refused(self):
        self.reports["installation"]["native_calls"].pop()
        self.refuse("four original")
        self.setUp(); self.reports["installation"]["native_calls"][0]["phase"] = "installed-pack"
        self.refuse("operation order")
        self.setUp(); call = self.reports["installation"]["native_calls"][3]
        call["program"]["sha256"] = "a" * 64; call["files"]["program"]["pin"] = dict(call["program"])
        self.refuse("repack tool changed")

    def test_installation_native_receipts_published_and_repack_bytes_refused(self):
        for name in ("install_receipt", "verify_receipt"):
            with self.subTest(name=name):
                self.setUp(); self.reports["installation"][name]["published"] = not self.reports["installation"][name]["published"]
                self.refuse("native installation receipt")
        self.setUp(); call = self.reports["installation"]["native_calls"][3]
        call["stdout"]["sha256"] = "a" * 64; call["files"]["stdout.bin"]["pin"] = dict(call["stdout"])
        self.refuse("exact collection")

    def test_installation_physical_27_mode_extent_and_owner_refused(self):
        name = "hia-agent-store"
        cases = (("count", "27-file capture"), ("mode", "regular-file mode"),
                 ("extent", "FD extent"), ("owner", "owner differs"), ("links", "single-linked"))
        for change, pattern in cases:
            with self.subTest(change=change):
                self.setUp(); rows = self.reports["installation"]["installed_members"]
                if change == "count": del rows[name]
                else:
                    leaf = rows[name]["identity"]["file"]
                    leaf[{"mode": 2, "extent": 6, "owner": 3, "links": 5}[change]] += 1
                self.refuse(pattern)

    def test_installation_subject_inventory_and_ordered_roles_refused(self):
        self.subject["installation"]["inventory"]["files"][0]["sha256"] = "a" * 64
        self.refuse("inventory digest differs")
        self.setUp(); self.subject["roles"][0], self.subject["roles"][1] = self.subject["roles"][1], self.subject["roles"][0]
        self.refuse("role byte identity differs")
        self.setUp(); self.subject["collection"]["members"] = 26
        self.refuse("closed collection shape")

    def test_installation_evidence_modes_and_owner_stream_pins_refused(self):
        call = self.reports["installation"]["native_calls"][0]
        call["files"]["program"]["mode"] = "0700"
        self.refuse("evidence mode")
        self.setUp(); self.reports["installation"]["native_calls"][0]["files"]["owner.json"]["pin"]["sha256"] = "a" * 64
        self.refuse("original owner pin")

    def test_installation_payload_count_and_scope_claims_refused(self):
        for field, value, pattern in (("payload_bytes", 1, "payload extent"),
                                     ("physical_files", 26, "installation count"),
                                     ("ordinary_worker_invoked", True, "ordinary_worker_invoked"),
                                     ("capsule_issued", True, "capsule_issued")):
            with self.subTest(field=field):
                self.setUp(); self.reports["installation"][field] = value; self.refuse(pattern)

    def test_frozen_request_and_execution_limits_not_widened(self):
        for field, value in (("native_process_seconds", 4), ("wall_seconds", 150),
                             ("request_bytes", 8 << 20), ("file_bytes", 8 << 20)):
            with self.subTest(limit=field):
                candidate = copy.deepcopy(self.subject); candidate["limits"][field] = value
                with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, "entry limits"):
                    evidence.check_native_read_component_evidence(candidate, self.captured)

    def test_capsule_positive_and_negative_counts_and_guards_refused(self):
        for field, value, pattern in (("native_positive_calls", 19, "budget/count"),
                                     ("native_refusal_calls", 10, "budget/count"),
                                     ("mappings_closed", False, "mappings_closed")):
            with self.subTest(field=field):
                self.setUp(); self.reports["capsule"][field] = value; self.refuse(pattern)
        for index in (0, 19, 20, 30):
            with self.subTest(index=index):
                self.setUp(); self.reports["capsule"]["native_calls"][index]["guards_unchanged"] = False
                self.refuse("guards_unchanged")

    def test_capsule_products_four_domains_and_release_set_refused(self):
        for field in ("backend_sha256", "catalog_sha256", "worker_sha256", "native_helpers_sha256"):
            with self.subTest(field=field):
                self.setUp(); self.reports["capsule"]["identity_bindings"][field] = "a" * 64
                self.refuse("identity domains differ")
        self.setUp(); self.reports["capsule"]["products"]["capsule.bin"]["sha256"] = "a" * 64
        self.refuse("capsule/identity product")
        self.setUp(); self.reports["capsule"]["release_set"]["bytes"] += 1
        self.refuse("capsule collection differs")

    def test_capsule_every_positive_ordinal_and_returncode_bound(self):
        for index in (0, 1, 19):
            for field, value in (("ordinal", 99), ("returncode", 0), ("extent", 1), ("digest_written", False)):
                with self.subTest(index=index, field=field):
                    self.setUp(); self.reports["capsule"]["native_calls"][index][field] = value
                    self.refuse("capsule positive " + field)

    def test_capsule_refusal_cases_must_be_real_changes_and_exact_operations(self):
        for index, field, value, pattern in (
                (20, "returncode", 1, "refusal returncode"),
                (21, "digest_written", False, "refusal digest_written"),
                (26, "operation", 2, "refusal operation"),
                (27, "ordinal", 1, "refusal ordinal"),
                (30, "extent", 499825, "refusal extent")):
            with self.subTest(index=index, field=field):
                self.setUp(); self.reports["capsule"]["native_calls"][index][field] = value
                self.refuse(pattern)
        self.setUp(); self.reports["capsule"]["native_calls"][22]["input"] = dict(self.reports["capsule"]["products"]["capsule.bin"])
        self.refuse("malformed case did not change")

    def test_capsule_preflight_cannot_claim_native_or_skip_scope(self):
        for field, value, pattern in (("native_target_entries", 1, "preflight claims execution"),
                                     ("physical_files", 26, "physical closure"),
                                     ("cold_qualified", True, "cold_qualified")):
            with self.subTest(field=field):
                self.setUp(); self.reports["capsule"]["source_import_preflight"][field] = value
                self.refuse(pattern)

    def test_ordinary_all_16_processes_and_8_controls_required(self):
        for field, pattern in (("native_calls", "sixteen original"), ("controls", "eight original")):
            with self.subTest(field=field):
                self.setUp(); self.reports["ordinary_read"][field].pop(); self.refuse(pattern)
        self.setUp(); self.reports["ordinary_read"]["completed_controls"] = 7
        self.refuse("control count differs")

    def test_ordinary_exact_call_order_program_and_original_pipe_refused(self):
        self.reports["ordinary_read"]["native_calls"][7]["case"] = "read-text-reopen"
        self.refuse("call order or tool")
        self.setUp(); self.reports["ordinary_read"]["native_calls"][7]["program"]["sha256"] = "a" * 64
        self.refuse("executed image differs")
        self.setUp(); self.reports["ordinary_read"]["native_calls"][7]["pipe_boundary_observed"] = False
        self.refuse("pipe_boundary_observed")

    def test_ordinary_complete_terminal_bytes_bound_to_stdout(self):
        self.reports["ordinary_read"]["native_calls"][7]["terminal"]["request_sha256"] = "a" * 64
        self.refuse("terminal differs from complete native stdout")

    def test_ordinary_terminal_four_domains_profile_and_shape_refused(self):
        for field in ("backend_sha256", "catalog_sha256", "native_helpers_sha256", "worker_sha256"):
            with self.subTest(field=field):
                self.setUp(); self.reports["ordinary_read"]["native_calls"][9]["terminal"][field] = "a" * 64
                self.bind_terminal(9); self.refuse("terminal identity differs")
        self.setUp(); self.reports["ordinary_read"]["native_calls"][9]["terminal"]["profile_sha256"] = "a" * 64
        self.bind_terminal(9); self.refuse("terminal profile differs")
        self.setUp(); self.reports["ordinary_read"]["native_calls"][9]["terminal"]["response"]["error"] = None
        self.bind_terminal(9); self.refuse("response fields differ")

    def test_ordinary_store_native_ready_ack_and_queries_refused(self):
        for index, field, value in ((5, "startup_ready_observed", False),
                                    (5, "commit_receipts", 0), (6, "query_completions", 1),
                                    (15, "acknowledgements", [0, 27, 27, 2])):
            with self.subTest(index=index, field=field):
                self.setUp(); self.reports["ordinary_read"]["native_calls"][index]["store"][field] = value
                self.refuse("Store initialization/commit/reopen")

    def test_ordinary_native_artifact_put_get_bytes_bound(self):
        self.reports["ordinary_read"]["native_calls"][1]["input"]["sha256"] = "a" * 64
        self.refuse("artifact put/get bytes differ")

    def test_ordinary_cursor_pages_full_bytes_and_last_cursor_refused(self):
        self.reports["ordinary_read"]["native_calls"][9]["terminal"]["response"]["result"]["content"] += "changed"
        self.bind_terminal(9); self.refuse("complete reopened cursor bytes differ")
        self.setUp(); self.reports["ordinary_read"]["native_calls"][10]["terminal"]["response"]["result"]["next_cursor"] = "page-" + "a" * 64
        self.bind_terminal(10); self.refuse("traversal did not terminate")

    def test_ordinary_fresh_same_request_cannot_reuse_different_output(self):
        self.reports["ordinary_read"]["native_calls"][8]["input"]["sha256"] = "a" * 64
        self.refuse("fresh same-request replay differs")

    def test_ordinary_binary_resource_and_missing_artifact_refusals(self):
        for index in (11, 12):
            with self.subTest(index=index):
                self.setUp(); self.reports["ordinary_read"]["native_calls"][index]["terminal"]["response"]["result"]["content"] = "AQID"
                self.bind_terminal(index); self.refuse("binary/resource bytes differ")
        self.setUp(); self.reports["ordinary_read"]["native_calls"][13]["terminal"]["response"]["error"]["retry_action"] = "retry"
        self.bind_terminal(13); self.refuse("missing-artifact refusal differs")

    def test_ordinary_capsule_mismatch_is_actual_rc4_and_no_output(self):
        self.reports["ordinary_read"]["native_calls"][14]["native_returncode"] = 0
        self.refuse("native returncode differs")
        self.setUp(); call = self.reports["ordinary_read"]["native_calls"][14]
        call["stdout"] = pin(b"accepted"); call["files"]["native.stdout.bin"] = dict(call["stdout"])
        self.refuse("capsule mismatch produced output")

    def test_ordinary_complete_source_root_and_component_scopes_refused(self):
        for field, value, pattern in (("installed_root", "/wrong/origin", "another original installation"),
                                     ("runtime_provider_integrated", True, "runtime_provider_integrated"),
                                     ("python_worker_used", True, "python_worker_used"),
                                     ("subject_issued", True, "subject_issued")):
            with self.subTest(field=field):
                self.setUp(); self.reports["ordinary_read"][field] = value; self.refuse(pattern)

    def test_original_installation_origin_does_not_authorize_deployment_path(self):
        # A relocation is subject to separate filesystem and native identity
        # capture. This pure evidence gate does not claim to inspect a path.
        self.subject["installation"]["root"] = "/test-only/not-yet-captured-deployment"
        result = evidence.check_native_read_component_evidence(self.subject, self.captured)
        self.assertEqual(len(result), 3)


# Exact original byte fixtures are inserted below by a source-only packaging
# step. They are decoded, bounded and checked against the independent pins above.
_FIXTURES = {
    'installation': (
        'c-rlKYja~qa^?5=6&?Lq)YSXo{WPo5+7mIB6g`r?4u=C#kF0KtNP+^u*0de|?|Tvt5&-W7__zc|-aFE$n<x;d$ElMi^Hyd4*YDoF'
        'd!KHXpJwyPVs<+(w0Qpy@BRy~;&uAl4b7)lbiG{s{?jx~uG4b*nI^x^=0DSXGN)80MHxH!EPwyaAAb1DPk;V)@|W*_`tZ%SlOO){'
        '-Cw@`>tc3&_hI<B{AIcNbSbTkUu|Dqd`ikXy!<{26<f2~CE<+pSy~lq2+k%)Cbwd;lSL)z8mXd1CYg-0$_AIIQgrWEANk*3J)`p<'
        'KK$w150C16(86`}y|mhDHL5n1RddlRXPh7rHM%L9$R&nisI}}dyr9UG*rab>*W@gv=lA`m4<Ek$?#IbD-+wsKb04%3wxjP-2B$+v'
        'T5A<eDk?ZvS_!r29CE`d1aD&!(kUqve#z+C@V=aK_QHo3_x(@b{R{s1{=>iFZ$JF>;}PT-rB%lWgvv<?5i$EkY3G5A*nA>ejl*{Z'
        'CtJvsGFCwXQqkyEoXmvx@L-=m`~Uduci(>a!;jzoaq`25@Bi_`AO86WaGdMzJYE%v(2)pOi)5WNCQzZ6Ln$&#gMV9)A&OQ_Xxf>U'
        'OS49(mN4$;Pye6)@Y8qS{L>?GuVU=NeRJ9Pl&VY~8$$s}*oaE%C_*S92bq;INlHhQ@!rq^a73|MqnZ#^KD+ZDzWu`=Cx7|&$5W7r'
        'QgvZIN>GO_rKMtv5jhB#ig!VWoQ!DEI!8W9ZM+DXLQzEqLB(mSl-DUfyWju%{f9qJ?q(h{{^KA1{O8I4`P2XX@uv^p_76k*(8)Ui'
        'NRTzl<XVa<3Tray?6cxdSC^Ia#WXNcvOv6S;8cO16L3{4T3$Ae$1Z}@n9r_#ORiKAK!vFUY}OieYb|9D^oK?X_y=<qO~Th?stT<+'
        '6;vn^qci#W(4S1E*VE->^7YM^ZmR5>>g=KkI;KjcU^Qy8*nRk`6DcTgd=OS(I3`(%xsM740hDQjZxpO}zIn>G(@Xr6=JP4ddwQ%K'
        'OlC)?lNLc@B3%iwkWo2{nzB-wdsw0(>_?%Cm$m{$uwPnxB}mE=t<2TDw9~iqIo^%V-z;t~si*VW$k^3+VI)kDFFH1B8=IqA9p)4)'
        '-h8w$qScfpGr*H-P6=FuS2MOi6w>=TQ0Fhx?RELoJM}VH-$gN$(SQ8M0~5M5XcrIisFF#=3uRmp4u(q!Z?i2)`=*QLc_+vO*~ANb'
        'kCu9>>q<Fqy1I@(RW&jY^i|T*nW&Nru&aPG#)}SHP)sBjYiYrk9Be2=WORZqc>ccJPWkluGya&(zw~un7}X^qLlYhvivomX#w<bs'
        '*sKjzkKITnIbTCAut(lC4^<W;Sy5XKDQ4|Ld~wHb=Cd~K2Rh){(QB_8s~1~xE#$HdB*BU%7KfpTScIaKi-AB(Mlxf@R+YqnK#!{U'
        '{On#=yb(=Xl&mo`o%QtIDknNksgTvD7GsT2$5I-psU+x^(v+=PKnq}eDMk<I8)%v8Arl~eYeTbscJHUxi)FgJT=#m_vY=&8-wi0H'
        '6EHxlGJ--dSwLH16tJY!G_*U$WmBeHA!49ppchRuq$DW?o>xI9dVc2@nDDDKDYNV4Je6fHt;a6F=;DM6s#>2zs1UP8O1K%A_E2GK'
        'iqO?H>1@VMunkL+pdtl%NP1s{sW0vI)vSWe7k!<!u~X=p>VyE$jYW54YL;azQ34Vo7J;B7H3elsnDF-u{0m!Mswq?xG561(YjkV5'
        'kCKhA+dF{nX%AIYgU*%={|@?F8=c|iX<=RU&@8PKhyn#y1YGDr>TsM=g9c0Rr>OWR4`5DZ_L=5ip6+3bP7fPiDw=da7o~$}fp2OB'
        'gkc0Ss;@;BsUdh}j+)p*b=e7>Wyu8_6-ayG0G{Aw%b>gL5)@U85Gm-hZ3*skkfjMCB_I>vyC%F-nw9x#%7AWNQ7SeA6P*&hYyqC;'
        'E(PDEXew1e1V%_lX)PRzVk&%#B3*>G@!7!4HVHZfVZ!*rghjA^t;uQWqofxN;DqRPU5GK3ps0Wir3i%5tPY?N4L3qbY*Uwv#Yh@v'
        '9}X0DP1A4`jaFLgW<zr?>hM~~ET9AWm7{W9JGHP;_tX-w3nyQAiFpi=ztA(3T7olfU{JG#evAauq;t;E!1;j6(J!3mGP}Bg24F4l'
        'ah|UFXfl{iHv<OU#)!$y4N?}f8%P-s2O9J!y&)mM?AkMCw1H{}5na~?+c`qXoAR=*Z)D6mBG@N*;UaW-bLgHhkwY2Ai4qt9F8fr#'
        'mkxd%*oN5efc=Cvu$HYZtO10LbKY8dqTs!xw4kTpyK}aq<`83R+5`YQXHyCG#*!oSPHUT-gskzHS%?6QQKe=a_5xK+T2p;#pVxM1'
        'lIqoTv6#-Td-@LT)EUJ<_ly<{<r1mbrXf#6^By`Sz(7e0Fu~2QB4ZmD6EQ-ajiF{CcH1`k^1ICl-sju;k(N6V;BS8T3FZ<arLGo!'
        'Bmdr~TIaM_OzzlD8V}dlnavcxFBs|d?aj{bZs`2|>~?u`yS)2NOtCd)D;M7X%6jhpmz22c+Qx&NV47|*?f>wurOO3vnjiybAMbm8'
        'C;H%so9##6&zke>m51yb97&NNNr7jA*v5*(w*k5n8A#c*ijhbI(yPvcertqkS<CHBr#8c+`Fu9#Z~XWFSie34Z~bzcE~jmJ*xA|T'
        'C6(oL$879uEI9G;ZW4ET3}fbF4%jfhLQ#OLitsw?XiUiHC$$U@hBRA12v{Gn10lmJRF!ir?DY8V>nAs9`H4UL_n&50^!s0aVZ>gn'
        'p?a}_>cyG|E_}O4KGKB}%1Ncv@9Fcj(siLNVO+4(;$N;8%qbU;SQl&XU(D5-$A5qS)nDVA@Q(MJ9$npB(vl#B=QLSdW1T<EmJcV#'
        '>)^H$em8hsQo<s$KMlTzMWWzcwT(dc;2x;oS|9)vj8)S<Kn1%7KMKk~N~faSotnLltT!e*b1Nw6b@=n{U3I&;XV~(IN40v}-Fs%&'
        '%mVkr=veplJFlk8Rji}JrG*5eYT%$^*OJf?3QRibt1sBDC4)@m`#T!gxSA_-$Fskg@AcdYc~R*zUCwTpjV?a#{N9{yX7lAvFZS$d'
        'bmlH1u#Z8lokYiU2tHH7o`vL9F<}eoRH4cW`X2BH-k61Ip@D96)LyfiNgM5T$CdoqD`$c~`xD(P6Qknm)kyA!a5s@(?+#!&r`4!)'
        'Guq`~ih$w{Hb^Z~5U}(Ka<(<{N;%j}wa?Lap@r^s&`j`wGI&3fl#_H-hQ!aEEUbZ+K$J1U_>=3f+6Q+7xVZb;XRV7-Qp(O{F_`b@'
        '$$;veHy%E$t~y|93`}ZL>{(fkxJO&S_)Zmx#b{(x$#B9%eB`ohw)yVZ?neYS{NwccW9K3{$wm{7M)U?&!U`;oY`Q_Z$RZm09Rgg!'
        'gFy5)BGJ7@)>l&@=WFn$6cMp5_*4g@XJm1*xmsI_f%?~IPRlgCrVU%IcxyU)*2+j}@o(qSK>t)oBG)P$^=7LUWI;m;-lGpDE4c6?'
        'g`#sL(TYr@oKIH5QB;zw6HnMN+YxN%ZFeZ0%L2__G#C+@29p^%<VXRIIBR6jp@QO_ug)GSgfhE<MVqXx_+paUa<xdy`R&%c&1skP'
        'woAsn#0IJvE^=YTVuc40JBhUvE|vfWfkJ7Up5FB{q+&pbrX(nJHgY~EvY0OHbHPEo+!9v5+|ziQUZ=}Dt#y;8^Bzn5k**=u%48cx'
        'f-Ixy&60l=cm-SUzy08CC$0C^awxxf;pR49P8Xk6AG@8eo;BT?UpAwg@4a8eA$7s#6F<)`Z?D#axSPk#_hPYkGy{)yLVrtTxx481'
        'Z@r?cO!FPH$C@I2<PDY6vV6L@L&V*-W+AbhF2C$=ugz}#_q$i#y>o8o(L4VSwgo1}h~3w;79s4uAcYV|f8PDU!SlKgU9FmZ^wCOX'
        'rSMj<A7D;2-?je74k_HE`9==>`|iv0*-Gg=Vw5`WeXWD1^^{TWjme1Ux(A`zx<l&7?q;iC`yrlp#`u7urdL?*ZmK+--MzRyDX5&L'
        'ASp}@84N)Rjyae;dnbcbIe_LHxI%>zlQ){Oimhe~PzQTQm3vm?9(;d=ngcBiiaR+R?!1sz_pFHsB1997?`xLaEaHf}KHMG7?rzAU'
        'D4l>Z;b2z;OpT5T7DWgJumw1Op%hGm4FpSB1vIY7{4~ZvWQMdoIC2tqpuNSgq^E`hpLE*A9&|}zL)0<I6U`&|`oMQMySq<u5+)FG'
        'FIh<Bs=RUu4l5N0gvFSk)FnSluud1j4;c!4oa*4v+LZ8<e=PX68u#aRIs0``6zV}y=tYm|l`;TkJK@rv<`IQQP`Ed{duMQjCu;?p'
        'QX_J8Cd;bO5%`c!Hw~TbT!ph$yo9369E6UEu-Ya>FX|~2UX>eYSa=H;cS?6S0Gi<dXz}Z@4}c0y{1Bn1S;Gda=<Nu=J^&uh?rsnp'
        'Hr4WjMq#XqLg!?3u>4SuBYFfs2DZ5tn++Qqiyu>H0HcQAT4?*g<2V54w78jFvqv>N2K|6K5CXZ+|B!}3hAHT4R@`jGh{0YRcrd%W'
        '&t*;UL07^Y!}m8()vEA=R~<{m_?0m(8&w23YLdB+qIRLx5`xlAo+QC_FmQc>Z&2`s;lPJ6O5JB-VO^ur)}Lq|!Pf`A!`a<+e%XNF'
        'du5SSOEOIcXvQjp4=Fgw52i^r;zJ~WsT1&4IPfFjx+wgveH8dOz*mO#LE>=OgUV2{kN7O)os3$ZXdbcGhrPqu-8H_-@Y%xbv&#^7'
        'iJyZSXN74#RqG%M;p!USoXQ!j*IJ>PfxAqBe4_X$>~%%+Uy43EVEDz#*y~$(5%{ivKhZpbuUGl)PwuYKwFcg<0F&_1|164&DgbcF'
        '$3RX|kjaDwU<yH@MLzV+=SYL6B&bUFDD2(rckJc38#3~ut?iY20eTL<txq(M!0YvS4`z24d9b9uC{dasiT@NhvJRS#Lw?1PaDf6S'
        'Fq%LBsIkR1*ED5oDYzumqmVbJUv6pGu%Fd~np_!8AG%_Q!fSn^c?91Ple;&&y8)K~@#a#7->V#$E-RZwbp*%O@Od~sb54ffbR<tI'
        'H4Aeb;2m4o-P-&~e|L3Wa!}OS0Vz+g3u}9D711WF=u>(yBvBYO!mgk54ySkbq!j#F)e<EQmP<<O5GkdkNjm9D$XaPxO4LmQmR_%}'
        '#MoT<CZyt<Opn6d1s}m26nt(#@EPx959KKt;72$qPc)C%>&4!|?Cw%t<fA_oE{0VSGS3>Bq%b-(V;f1ng<Wh&+7*~tVO-&(`_hrC'
        '9FQjUIOws}{W2)_1`O>P4QHXp$xzxcx}-hPJYugmx^ghPJJ`z=OjmVmMmSluY{mNAs!b$nC_&&QMbWj=gn$EVT><xj4J~9KCjN2e'
        '_Tu(>3bi*V_=XJaX{BtBn1dDpx~z&Pnn&>UgKvL!_gvhPY!E&+nW$tq7s5J~ZS_)1G9^U5`Wyu1BE5?h?k|ZLY*y6Zn4AplZH{ZF'
        '`N!L<z4OLH0C2$go{7=-#ZZ*BKo}<BMDqy1UH~4<?(Y5n=J|G$Y^$^=N=b53ND;E3>_LJ}N=YgPLjirLRde=*7+e!@hLg-k061Sx'
        'TN*Z`?8KnK6)pQP<vdTg^e37}$Q=o;?9J}pr6iR#NA=)rcwr&*G@onEE%Ec+3ON&!Xi=$B5(u$G>5Q;4ss#FTQujk{@yq3ONgL|p'
        'BUKj*j<H;qK@G2yL-L-qJpn%D@xeg6IMF;}u%Gt!CU^H_RUl=Pt1j^AEB1BS1936tsx)Bf_^ypq)hX*6C;K7qa|+n_Li?zWoUGa!'
        '+&b_nW~T-<wn6pz63~^w8{tnhkElChZ1-k&SMBliHLKuXXzPU%I_fA4^q*tilfKkYRj_<OKR9WHCa*Z<RIK=G)+b?C({j+WD^3q9'
        '@k}4;0+X5QjlFD}N7NmYc%~b5njH%xic6U|X-oyQ*t$wXF*|KMpX2kgSQm1!LYi8NC!6?OX`)OgQFnKUIb9BVg5H@kIT#Uh@4OW!'
        'nn(0K!@<Z(VocsPElX|WNi@De={T2*LL**w)`(C`1nb3Aw3J5MWK;xHeLRW2?a{qKk>`d*p6`K{781}hedn6*nn&avL!R&UGx&Cp'
        ')tpYM2vt*TiqFIGae>&HZl!W+At@T)JG3TAI331GmjvvtZc?2@-je25(}8adxdB7URtVpBYY1NsXekl<n&II(=||4%Keuu)yL)Mr'
        'QmmYyMGIXyyR5X5z;(gclA5Ndb#1{VNI`PC`eLx|xq6{ZZm#x3_0~zXF2vV)dOaxQ4g<-`yx{Sz_O|b`kd{~v8~e_XYH83M;uuLj'
        '^7!^(dUu_RR&>Frypg`yqMGn3TWFW26Pya+$%6x9<^-57N0{3rz4tNYnp%zZDCp$ipo>F-PR8D|C|XN?JYm#{<`H!LpgWk}-7^C%'
        'l8*2r2p%fX<q}m{i%N+vU4?{ytd}cjqLZrS?1`vC(|DP+4o5+!h6bINgECzZw#T2<22^GaSAVD3@qzg9IQ&tj+n?UulqRZZl?ucf'
        'rywrTmQvum>Od0oCQ74}Tr|=(?H$nOqqdEcc7|0tKz9^$dT`LGAwkFCAoZ*TxoaLlcjR=`{`BsdS5f(JF`QF?NW-`A8LUXE#F(>l'
        '+3|^Z2@|Z7*M)OU8^tL<4Ce>Zhkk5F8jaqZDfe&LEXUbWa#gySEq^~q7LlD%Y|`CzXI;6RrOG44H!r4~J?M1Vkxf3u`8MtB<g?u-'
        'ZTbBwiA!42B+sYyV_%v`V|8cpU!6E-oe$O3<bn*vQ`0)bX*AgfC2Yx(Pr<3EvUesq9h$6FK+v0H?3jLjOg}%SpC8lDkLl;%jp^sd'
        '^z&o-`7!tQn0tH7y*=jMenRf;?PDj-{dj5?V^>WCqe~6aD}z~b@L1r-R)Wccm*pF#w@?rvrR;?aFeET4m|Ig|CmS>fm9Bnl&vs5$'
        'IV;O5y>TCN=}rkJA}nlHAXaQ};f13B1TqM#F4#GoW5`<#-?iA9RB0Xr27wyk%W5ZTSFg%ty8g&oetFwVN^pl&*DOJ3`5J-r5{$)u'
        'hE{}!Crv1UOVOp&G~AB{fh4np&|GCXD)96<^r4gQ>JOuAbrx}w77Mz{mwj?k3)Sg=8iINXrW7za*UB>*&{vogt~tjU$gA@S8d-XN'
        'ED(e-e2_fY+Q2}@yS`3gic+3lPM2RMobs!;SFUU2_@be09!`RTo1+Tmty(}uIcl8!L|Zry3R<yRt4svyyfuONOnb8MHhVj@_2NOz'
        '^|ti;Gkk8Uvvx@#VJX&TK()0wOo!FQa;ZlPW`O&foO8-MuLH2;QiD~O0)h%==*VPow(mO**w98F*nQ}t0>^1$Anf6E7h4=BpH>=M'
        '(ngT0a`0rKB>*S|3SdW3Lkuzb3K@x01Rw2Mou-f1v&C{+c;=R~GP~>*nZC;&w_Gi6!NS|!q89}1h{gAC*)z0046h*=F_<+>AZWKK'
        'ycxeztB$(F-rjBO)mn{h!#I7bYE_qb&!S?7=>isoPg*%n!0GRjNi{kN0a@9GS-9Wu2^AK)I4I&(!4yTlrM|x1Pg-w>Wa!+JoJ6_+'
        '>0V~&n-Jje7-6-CFQ**q7#|^c19SlVh{#uWTjG4%nN2Mgx35PHKF%tIF23r9j>8PV?wYIs;;N9Y-~hn7LZ?DQso*gwMifrE9!>C('
        't&Pvlz#71r(-r=`av5r%uWRhc%x^bE0cPO)FUPy5)&0e|JvWlPm)MAW^*O?SY^uUU1}d>Saz$cIDZ-2!PjGZ#9wAtjG-L_xj?#VI'
        ';}ScdwCmY5EYanOuKCb4bI|?Zhon<;@L7thT=f;}XB1~hHwJGDuEJcwC@Ao8uCehh$$V7A`g*i$@PlWy*B%AaS+KUj&e19|fCa0b'
        'GApxcAZ*}w$iSJVSQtS!zye^YgDz0a6cQBxpB~YnQ%u%L{+9D<cnS`h!D5}TdV+&oz)<wCMuCiywI(cG;Gh@W6R<4QKHge$Nk{v2'
        'GpBYr{rG9wyCtpc(utgwCiBe|%SI;^_I@ljfXiidg}_<}AW@)vAR?f1GUykS+k|OVgH#^ZspIn{!HiwHyV|0;@K*w$YZMwC$dG_C'
        'M~4m+s4#36SaL}e3)UPyM0L@67gmv<*4MX9nEYs&GRYoD*CM9CJ|pMTgYzgGTwdrt%oT7g31kKPZlSHAS<@<eJ*OiO(g;@ymRR=n'
        '=_-{^(`%ai&6!@7m#&K%tg%`0eWC;@RIo&x3*W(2g{{ffS<dJjys@TP>`XW%uv9W}gbdbFs{S6WP0yXQ_#98E3;4#Jz;CKlRa3*1'
        '=%l^C&n-a0Q?1a*f+$GMk3EWZEh(vUaK;f-Gz@&JPMzrC^olD8OcrH!)BlX3Q{ICO8sCkP0V>tPEEg>VB~Asw)hKkJ1TVwKBH$TT'
        'i!QH%6~4mn1`2au$2RWKz3}OcyFqEjZVszbuyBQ7=jTN#u}p-U(<Dd)_z#d4mM|_M3cNVBo<(sa41@*)d!lEb=n@WHpZT`%VY=4Q'
        'm=ql5!DtI(sIa7gVl4Q-b7-p`L~1Hl(t+x@IG@*v>s0GZf?c=1PR(wZQ~N_sMt3b<h}l_K^UCGuvRaAu6quqiR5g?=CXFgTTq|%G'
        'p)87Xr4|r9U!3x`uQyweuK_h#EYq?NR<<*=1f$1w>P^-@WvCcpa}3H1aM2=HcB$}?c=;T5DzIi?8a4ao1s-P9@kqxw?9vBud{ft='
        '6}Y6WfqR-?&4=T9F$oBlmJ8rO0Sb=8c?%|!*-FEl5j7wVpU#w1y_qcNvVDRY>{~sIt&7_MAs5-<(U5<Vf`VjJg`fxFW1GrPhoDR|'
        'oD$(P11ob83zsov3BFZ5*{#z`P>ayD^?3A>d;o}r;1FA|nZQ^HTn{R>Fnz1XwAcX<jPQOkM5B;gw+A4ne5z;5+3d0x>qd#LMNE*G'
        'P<{?`#0lcaW{4Tp;2LG6tWD5<6)vUAk(v)d5FEAWEtVO~<y-G;tz*7@==PnYX&Zbocn*T&(dd{Am=T{0-|Qz)B(^I!z2F@X(gn8K'
        '@i~%2&ciWt{d#Zx4ab)Zo?kaxVvO*<*mn=Xkp+{3q6kJg0Pe&gMQKd}1#rs$lrqH>VXjnyLo9pM@g|6Mm2UciMmu?k_8t#LxLCH<'
        'P_@Gpc|HSB`Dq06k0u#i;-@57Bb_x|XlPX+$#DP)eom)wndQGyft6c%6a6t7ICfoLv}svnjZP_!%`^v}S#UT$!_{9EUDDMEv^BUi'
        '#DT7sL@*hUv$8?+9P81StK5%hX<X-XvD6>|Dki3ifWdRA9vLEOmIvO#V=*;BHvve%b^yew7CuZ@@mB{galb>WJ+%p|-$#yCRZ%AE'
        'swlm&>h5B+i9-kt%xFr641psWc)!8t;|&Mh2RAUm=sD%!uzJQ_asnuC9Iw&Gd-piOu4L?zdxhXYbC?KN2DAYrd^?uUS6Dg+e_p}C'
        ')gXI-s}_x}!cwDI!Zl<r>+0IwL5~&aj}v<2Qe|BTgJOf-Gsy_9BT@k?Ei6PyVAme>2_CXZ32X<@C%|THFiB<sL0_N+yZW^fdF5sk'
        'wV#yB+2UAq(s#PfiG<?76)E9t<9mV?v{d+%Ipl)HcI5lh5Dc7@4m2W6fdquZk-;i9sJ@QfiM({Pgj&ec>&kVy`h4fkCkxWDQ0KIF'
        'a1R1DrEVnh>fi=MiVBT_kR?^PWdI^+>9Ac2i4Z*%Fx!c~t)4JVHcy*wZ&)VxJws5wGcK63gRW=<_;{y;iV2V-^v3C2R%MGL2!-o3'
        'XSmqDwyOBS6JF-PO?*`UPCO@dw(~eZ@q8AR_=-=)j5rJbf;g#+5}f7;-Wz=BU^MuLGp|AwV$(`&0h^=;^Y?Xa3;#(;i+)Y&JEcR)'
        'i8m*lo#-P74*xix1>cb_j&CbuXc(bfNsjL)d05a2>j*yP&{L+<efpH9*Ax8I8+lM&dlM=Ys8O+UDb5D!&{04r7fw)1F!R=13$IMT'
        'v492F-dPV%jxB&u?Bbs8*X6WNmI51HJ;LgQlob5pTFF5qGS$Kmc*B{(@tu6mN2nCEsN^#jrA|^CxLs0v{fHhN2bBz>J08Np$v~h9'
        '=u_h@lpx<U<_E5P*At6rsxDgdb@phiF9xDRW`%b^)q^}vc5Iz1y5C$%={qB*AWCI2%nT$b6b?k-3i)s^pnVi%L$F5jbze*sKTMEL'
        ')@CJGOe9xNck6G=4vXGL=$%jf*>!<#uyC6Twtk8*)-_-ZHp&tMAB}?J%EwtP^eF**+EB1cbI@0Z(|hn|`obqbj?7l4+R;#aA(&N2'
        'NXiHq>aqVkx?=;hD!9L8@CR4qvv6QblmR{w{2tE_@bc-|x|~8%Ecy?Pb=Fr`e1w35$I5Ex(je{1w+PX2t@RqQUhof-$cFbI^o})@'
        'KyqXuQ>{JOsjJ(|<#aNq1^(<MF1b@vVOP{c=|KV}?61Oyca-Gn4@8&@c6nMMTd)z~tEIw~7inE0KJWt}<xM-;x$AV*%cdr{(76{I'
        'oE@llR;z_$xnK+K4}_PmDukBNQT%|3s$f;Y&-G%ciK{$9Po|Tdn*DlB^$4B9lZu@u8B~iNdKy+Bz!8E1452{ua5$p0DhyOT%pzC<'
        '-Vq3%!%UeR+((u08z=h(SFvyjXzpL{qr7N4nL={)$CM+a6_g>I9pb|_E((6s;_J$f6dXL|a{yooKGknht+3!&%R~3IqjPhD`@!>e'
        'IZN05Pk@Y&-G@Mcpqv^E3;+&=Ut`1Wl&Yj`&_@dZvd2L#xT3hOFmw=p1zs8~#p&KHrXSI_J{9IV9~e;9=q@}A#byU^hjq>l@`XV5'
        '0bi?OhB)X2u@)<EZ#)Mm`O%tyfIPi3VTo=Q{f}gI*GzG6q(FB$P(B|oXb`H<(=KtU0nMj;4TPdDLB<Gc1@#kGkNK4*xZ35kAzB@+'
        'yP~TjCoyFwkzvoRs@;-mGV!%@ObO&x@R_}!)tO@xIf%<<J3GjX0@cr*#-0e>Yq&no{^c<a2ozp$-4FcRDhUH@Qc;+M;!H*lVx^K~'
        'f>$QdGm9RRf{jwXur;T|kM&Xz^w@445j%XoqAMPt;6y{TB<+NVm<592g3p6(P-Wuu#L)H?3axQPJS;QU*u`4L44yT`<ikR-8~MyR'
        'BNlfzOzwJ9r*kNbbrI(C6(HxnY)<`L+@$jJeOcUXvDTeSBlytymvv6juh|>kYhB+bqV*|ph|k^YD(`Qmhi~40?!0$#X5YkF4a*w?'
        'J6W*?g0Tb76b}mmx4y9!4)FCgM;M`+6xId+ui3#7*G=4Ax4XZHvUfLTbxY&sc6o3G>LtSwy<>r0=7NeUhE`;eCMFIdmB1%lA@%|8'
        'L`D+Ccg#_9f#1ky?=tj;%E8*xV_BP?qif@ywl+I@`{8(?td+&$G@UdPEFTm!8#|^NyG=f0Q)G74L*!?0@YI7S5?d*@`jqi}y~!Ov'
        '=-}W`^#d=K>>XqrcDdpr;ZcySn$T~dMdK>&+H+tFP9q;QizPT4jetN@oX_&~;5MP<-oe<X4F<lE?q4fb&Dvu7<mCC71ee?{yd;vZ'
        '2*7B<Ov3-jF7W}r#7`k3_Lr+ku$X<sT0Lrkp0<@-F#QYUxm<w~p~xz-Y*>1LH94+6A_~DD^&HOP17)RD3w7K8KL|hg5l~q%ogUF*'
        'S!q5$N)1l~oU^^7F$QKf!}yiVJtcS)lDW+BNi%-D>AW>UDady|K2@@F-ZMI5as`Nc)M#cWi0-M|XScd{$CzGxi>`Z25AQcJgLmI='
        '?8%cd5E0*ZVMSE?T_~S8fJfK2R~)6Ct~SN{JiEQdZh8lUeodF}mTB?xyUXcf`R>>0^3%H?e)!WL-z`eIe)sDqx_+1P0w(u=y<639'
        '-~P(4X}X-&ci(>VPk;LJAK&q&gK(%j%l5uNCtTm&9IkR&F6ruKc~ES9`#ZC%n@d_!S6hX_zvNR6^tZC+f}Puo_u}9ZY8n2;_4;Cp'
        '$GnOCH_Yd=`Qde2zW#`hUmyOy>F(PM(=h+cF5hZOyWTRVt2DiyUVogdWz=N#PN<-VU$<DM`EuJ&zN{>yaGvkG!DZ>(IGg!|lq|FB'
        'y7EYNS~p*quInV#8PD(Dm+yS_!8W@2IIXLrV?se?9&DnUoi=&cc5~zx7suLo=#%BN{Cqcd;X~})WxH3RiLZW5_>lOfT<*c@uivmZ'
        'KHQ(D*W9!Bn>(=U6V#K<YP>(_>DBCdw&c@oJIlmf)q%sD?$~7Qj^?Y=-B||{)_Zjew8!@*@NxIAego_J)l(OS{x)4cX+qY!D1bxN'
        '6UMxlPRiQ)bhPjxj@uQBzhF@}yz<Bqcq5F7Pg%8fU}ZCi!FJs4>`yYa)v@Od4?iHl_n)TxOlEZ!w9=x`bxpfhHYYpmez<j~+`?Bx'
        '()K9sP!Xv;7i$Ujzg>|dhkDZGgR~3lYz&i~nHIan3vMpc5|hAU`90>~_HVl%zmMFW#X2OOJ2F?I|4kcqdNARje45@YCj<II50&&}'
        'Kxbs{)4Kut{;m-4`lP_upQh>SZTRG36WqL5dt{&G`#oj3*{AQn|JU!n{o~|^58r?D?O*;f`R4n7{^8Hx{`l=5_uhP)S6gxpX_WG1'
        '*X%BC(foP3n9V0Wl(_qr-tjD_SL+-TTi8EPZ8v;N<*)<qZ$70}ZpHVVagi>st=9>A1qbZD_YbS7^}0^4;5Oa&W9=sObfYJq%|PDH'
        'UMFUKPQXJ)<rSQiz0^8?4^h3%W$ZVJ=qcat=>pr5)0FdpW*9_mwKu?*@qD8`1YfXR3XWICgp0;C2!*JkCL;jGTKxGVdT-_EzFA-|'
        'mZqt|kOj^X3aWC_h73y3Z~*y+8J}A(p(vQ8q-AiVHE&EV{)*w#+Xwc1f82;K-Za&m;t^QsQsXn)1!NQ=jA>OmC0j&F!BkJJ!f-2H'
        '!Gfh|E`@aNz@Bni1m7QoErP0swn(um78TV5&ebGJ){YNNLpvzaxkTY9@_9Vx$b<%o!1-bA8wK{F>nDh2!4WW1#ZeV9L*`)pjppOU'
        'u!zkCs!n)@s1F4n6^x>!vD0FLB64pK*n7*E|L}1=AN$uP6vKJ^tDz7Qgi3*(hG7PaM@^)$7KWfFk`JwAp)uAfOe`d#RMFW1LVD-1'
        '=3`{9JF;h#jPW-U*)v8sI1gc`NacAWdqK+HSVEAtKLYgd7Z=Cc9>y7@2=+G;*+W;sP*^G(k4@H@B75uJ1Q;Cu)o);3&k)&L?IJE|'
        '@RTwCT}AdVf++d)u71J@o*LPE+>RR~djmxF_7>}vBYQ7)hK@$|UhIwh_9J_Hw0EA!-h<f4(Wu^`2lfiy*Q29)v9JEZFh0}cqI&0g'
        's(v)6x9g?6f`{^V7te!8o3<}+6wXt<9wA?<=WBFIaTZ?A#Taej<cFzbA5}`tV~a>_Bd3<CAs8#82IN4IRoFU)^Ikoir=%-fkHyd`'
        '^)2V!;PaH(tAuUIX+kZnk~}&?v`UHu^5VpD&M0SdeEV?Tk%Lo$uN(Qw2f<TzB5MqQ@1GkkvRYbHJ_>5d@-;Y6wT`Y9in7*LBBsQQ'
        ';k-e@c}Gt0Y9TW0k4ogD^rSEnzQ>)F<^;QvGF2`_4*_b3?S{3UEZUi})niT`j^Vr$2SfW$9Xcq3CQ}5{X~#DM_@Zy7>@DYau*!ld'
        'KnjU$HI?t<7A>+A(6@rLlw&yWw;s-OK<9pKiNE7;o|h4}OnD#QD4Z8f|IwgmjvVNE_=}5UZ5_b{W6f_RoQJMPFW@h$W0Q5RaNepn'
        '8Xk}Q>Nl{iX9(x5c9D%n$0v;W?<$;!5pXR+5udVZPY&ljYR8S?yaB>_dyDnT;k*|+Lr24TFZM=$`{BH3&VEquFf{VpiRPKkehlR@'
        '{f44>p}QADIVgXxr}L=3-L+d~b+2Ox(z2>z%`wNxa4OW6bma^RE@7q#bDX5rRZ~czB}I*M++p%%D_Kz*uid_0I1eTxcu{1`ocEYh'
        'd1~9>??#t>7BW%vNhEB80^0@h;_Rr@d`_Xl09E<s;XLS)e&A_n6p*ZiQHDtI5;nQ!1dCb&Ve{qGO5sesu-(}d*jA|=Wj;s>3^qMp'
        'yB#2$7hV5|AZ4s-*(jlP%{d5R6<3e4CW8~$VnO;C6Cr7;lg05fQ)dN4Xn|pEdAxQzUb`Ky-M-f0Jnw?>zmaHO41jSoHoVp0ycmu|'
        'Kpw^xZjSuo;#gZpY{6^sTZ!hOt4<1K;?c=ES2S<c8?S<QU;PHw^$gLx)h>b~>Esi}{C5@2gKr0~DeT3OPLANo(Y#0PxG|bHL^Lmo'
        'vqke>><b-@=DpY%`5zF?3-OH(=RF9G{8nz>?s-qI;5m&qZ#!?^{%*tN+dO+f{3_G^bg{VI7th;wfM!0@a>DVo={lw9s&zK6Q2yX='
        'PGY_(mboFQgU`8p=jL6Y{@KqD-ZTBkj>Kf;E^VyKisw3#0J6oHU86(meXubk_gjFYjmzos%l>S0%<w=3ItQJ!YZcj(;#2&)uW2rv'
        'yZZtxi#Yo8?hi)E{rd{ibM^u6opRDiBZWQH+-Zc@Ch38tn$Kp-#|={KkBQ4~JY|r3K~W?2FDmX1!g$MtIZrg-kMY6I=?nloaQ^QT'
        '?(R?c?xrqIM-SiG7Uzu@uv?WY@EKz*aXq)7z#}k^wybi17THv4WK+q!5V4ElF4ueHCM`elSN!jv;P<YBOr4?hJ>+i7mk$D5ql`3m'
        'K;X(%g|COp23J%%r7WkLcPE+$M=p<23;81Cy3@#A4??)8cQTguG!KW|!x`U=_i|opFI=nD`ewNbnk|*sM*Cng`T`9ciiVjMtw7Kz'
        '=ac1J(MpnaVrb}=8I;GW@Z%uh)!2>Jso}t@4b+NxxN?rGu?25bwEk4{;NaExd~eN*z#C43cRdJaqSf+L^KjrjobkOXx7x|%Av^;Y'
        'k}_N-tf-jaqUls)RHaZ2_ycduLbcHNC=zGush$gZ4GrGcPz?LFQ43|Bjoldcj~v}wOYIz_qUd7fz2;FcJba$hkKFzF-aTJXpcYiq'
        ')@v^IXA*qX3d<&}%^(O79G8cNj7WBs^}2EN4-QI9DZpDukHGDpzWbMNzx(m~5C8Ut*xgUf2keIMZ0tIG;sGq~;c27L7S7y>=2PhH'
        'kFf2`#J}&gbc}sx{QB^9$yGfbym&C~zSq>@3x`-g+_Y9f)@Xa=E%=)g!G^te{Kr8wkBd++Layj4(|qy%WEk&%^3J!9+WCiQ-7S*V'
        'h^r?z1xsaW$XXauk&;b1dnbcbIYgUU<$7RTh1O`wDz=&}Jn&#2vG+F%wK_<%s_AyIs_AyIuIcthTwsUe0uM{1UGHX>fvaPlXdby>'
        '<bv~X!690ABco+?y*vr$bK*zyI;z}~5DEkkYLQ&o0(v@-R=NtvSpykM$*~YfE<KA2{yMvzU#H7Aq5(G?4M?Y5?6>*BnsD&x51U6C'
        '7-`@<G;oO4-NI{0N+GEvD@v%!E0<ESR4^A5V=A&qm6Whf7j_73!SYnsM71g5C;t)}fGAkJl_c<ka)B59?m>Xh@7;;!kqbsHI2#x2'
        'p>_8mB?(W~3YPmu<myb8Rp}^mGfp=xF)gl=uUrx?%j_itLL%%Q6QUROMO?5tGtbY`RtKKmh7`hZq+s#uv7Zz;4k+x2=8+UeQaBGO'
        '9HMnEAF#<>6A+sm>mzhdMh7d1AI4ClkQ4leT5L8Jrp)5U6dDLZS5B;B%Ckt}s@z<xo|#{4PRP6sAH)IU2H4ZRF+?Y|3_JD4dzwc+'
        '82R8#af1W2?p2TuK5)fv8B)f7MNlR2nS)rW_C^`wvQb5lqb6A!P}DB8T0&5|$@*+Qn9~BgeL-(Z2~rG4379FVL+_q<Mks4eG>?=p'
        'Qo?yC;SjC6j};^g6x;+^B-N5klR>*!x!h3-PUaj9$wtYQ2J&zs!HsAN_|=IMKtAuW!pdJLX+EFQ{EfIk4#x$W^K$gd0~mi5<ca2y'
        '3q~$D4;LJwb=O@`hEgusXP2|g$x(5}Sz($_)w-Iki^=%rRL;-_tre;nJdi1nPZXce1^6r~Zxl|HYQS)!w)Tjp5b(Ppo@gGaV5EXG'
        'g%c0Zy6Y*x+;hRP(iBPjr$jHfq!T|~ERKW=6u=A71fn90Ew;I)DO*dyC83^A1vmKn8xesXR1?V9?*ITn%KH<|BN2>5a5haKdr}&S'
        '0JZN@j>RY!17&5isE%^-MhTH^%0z~YGRc!l%|b5(p@oGosLhw>6T$Yf*4uEwfJYD|oc$1ckI2d>jIyViM=}`6;7qFE5Ux9HAhoWl'
        'B}y7PAStawq?8h0XqK*otd*9fMBOyV!t0P?);7a;aHNEh^ei^u%i3=x2?jiUh?P2^m0i3m%~y8CiRO_7Miw{|3ml+zR}w`2y6SSa'
        'N){Kbkx2@pLo>FK^hpISuA^OnOCXFZMn@|hxyt7fNIjnfE~eLSbq-k$cmUDxExpjc)jfpOspgRhMkYAZ!-E5~?l3{FPykiO#z{>p'
        '=a95Mw`voK8cGm&Nl|pIG$ACXLn+V%PzjcV(=L=3Fu^LV<{MFgACd~xK|0U9y>6^M;u>t4M=BVp;9OL&kJjCQp)JV<;bW7W`luAg'
        '_ouV1UTR64EYQd(gP>fbcd>>H5{SWOMNO7wUqA)7*VA8a-^xK4@Ytb=fNgJ35EHLt&?lNlE*QDsOk8k))*UWL&8HY42k?!al#=8m'
        'S6R)5vWGfoQgXSuU?`{%YSk@eAA@Tmwvc3g78h(Xf2aA!+p87Y--Zw3pbrzZ?2iaIV-5;0cQlWDF!I6K9wzRgb@yCBQdx`WjcUmY'
        'o4BTiPd2y2$C9g5IwaAeQl%sahZ6aKoRv`}$OI?#Q~6-NoVN5<#|hMsrwrp^%9*_#{@^ZDNApMkBLSRC5bS|<_nu-PWs|Ee@LfiJ'
        'Y``Hz7h|qUgA<%E%1c!tVts4TI`W+9Q!1dzNA=Wuii=+^r%T$%0=}krvEWCE*X50T1SJRc5rXOu2zcS3qfRuBlrU1l*?fdOwC=_W'
        'l((T-<uj)<5=!W(qcA~ma6l^QOAS>8%V|Y}lU8W*D(H}7#b5JNHNn<9sBf0YM5$pT1?C6~@T}_-%_9qpEO5R^f$3%e&7ndgic6V-'
        'iP-b-py3BdLoqvTJYQb+vRD^#u|k?!iYJ>mr9q-h&trj_mTz<gN$InN3qzFAi4)Bu35+E0=HbGuBv9aO)3Ve?o<vL7_s)1t3XOQ#'
        'StCL%5n>>wqNOz2CZi%4!^h{5z+E1bbooX(jg%Rd41E7?j{!60Pc)BYFp|Of$iVm18cVS5+VDLCp=#pttlos|vWTteRw@x^J!;l!'
        'YfX|#fGVU*_-3t}RL>)W?fv98B7y-=8FGE?-W-ScdLLB(L&Qz<NCYDhoQDVw(YiwfrKMO)%}onkE&Kv5{tYz{j4i2YidxqeTxwR4'
        ')72LPeUYmd+T`Y{eI5}kX?`_*vn+?o4VScA3hixgnnS1M>T2hS=8*|TCU_|mm`C0^IDqSJtgsbbfCF!&Z?>o=yvjDJ&~&OQ2u~hD'
        'A!e(xaXG?GNYZ;BQ?9Ai_>{CI==JR-U5HiP*SFySKO_gp=ykuj=iCFPp9A;=xE>!Dj2v(_4mg18?#-hXNk@vAs?d?k*;AFZs042y'
        'gplx$^>W1&+G^Eu_C!>j5ng7k!_zrHz99#ML3Kb7{bz_f(B9EJa=^#|XVU@uaNRAJrixanz~8qr*Ai_h#f7W`Nf>`o8l~i-k*>jX'
        'Ve|W_ZEJ~I@LX=yJ)Hy88*)G#k^}hBY41rQ>(SVsmt@mCa=^#|=i-0^xbFD^qAHO%V2wSklTAKDGmt7V=ImT{oUBN~U(m_xl3X@M'
        'aXC{{Wk@<codfhEIbiVOiP{YKfWSgpg|5PZtIV)UOY8KB=CO9-lR{hj6TWv<##kzR9@bV<vnUR(Y_=}>7|1CKGMUgg<Si()7-jQ~'
        'A@3;(h~CGTv4d0^chG!;I*KmDFyK?~!+Oy>MFfRp;^5OlCz{V_$<`GXAKIBim_Nmm>Bn0#$A>7v&qkW4AMut)S+eCkT`z8C^W{Lc'
        '>^EA4@{z~l&s*R8fCuiDY8B(I(>b;_R4Q2Ek`kxmrR5uOf*bG>t-@CX-?gM73aqJhFf=EcM@|?y;ar?>h}Yf6-vuUK`&?73%GXw_'
        '2`q9&$=Z>JXB>+nol6v+BGn?DBdCSQ1;SOdPv(TTXMz}qOuOfN*Nqu0q=XY-0imvgv3t!U6O2r7E+#m{>kbpB=w!0KY9eP#thwld'
        '{U5v|hpq&#;4O%(ODIW5(^`fz4u`=MCJG~7!UPwMpMg*Rliq|9q8K#oR?tRuuc(5HZMF9*^f#~SevXtdQo{KhhJC#5P(su25Rz4?'
        'ISDdwGJ^_~#d1`YWoev*Cy=k6q*B^~1X4+jllI$WylPLTgvD*Xna>I>7CZXjcbgS^KbucKGEYoa)qWO})Rr{Ihb-r}w0gr$S}fqE'
        '?7i~ka+d1k{?f41fRkA_eggfhDdp<sl9u?@&Ffzl(}M3|0$J%NzyJDGx}G*p6}p|!`+CZLTL)<OQDP*pWfr9xaBIRp$_EEe4F86l'
        't;{wzFLlGpMyIPxK}(@)7Foq=R#%Vyd)<TiY(r}Ai!%1&dNrARmZ+`+FU+OW>%}r%US3rCOqa78PEK&~S+0k+;oQk=K7ngC`%LpM'
        'lV5H@y=}UhxRx##>zSL+E@{FW>Yi}kKe*WR)q~gfPC4&1_vB1?@Qw$?oF2TRy9Qj}+a5OT)q;4?y3YOB{qiOURQD%tGRk*1Zd1#4'
        'x2`f!Kb*?dt&!c|*j_X5>D?wR&BG76J8arH+lQrcdMA8Ufb-#}@19^=@6*i(aafRUmg#G}`Rf&2PvZ3JElwBs&O#4&_~!Ng4JfsB'
        '?!gWe<VqExM9g2{AZXOBaT1V1F*Hi0NRdm?Bz#S#s?eHKL4_hI6qCdK4%~KN^Kj+v`+G{5-!txuG>SLT4H?utEc?DOF<^FM;VHTp'
        'Wk+H1{pP`=^Q%$%{ilM558zIXQk}H2>p@`nMg<>xn>}ZiHAk%M^on<Fr$s%S-QDUpja2oeDUS_NL)OBOihKrLLrzPWrW~S8t@4?S'
        '5|cNYU<4Xh+4M2oyW6`uxr6nF#NB`og$_%M9{?*jWjZdKZ`Q=H3_N|C{QqCvouh#JaonwK#E{^#uU>|Ii!QEMWy6W)5qy2%J4e~@'
        '6X4rdghQgxy?O!gJD6E7oIlY#qVNa`U%g;;4+<Z6E<*zF^@~m4AuM_o?1|<PfPDZwM{(pM06cW&hQ#3O7dYO64ExQRUQ^8RCu2qu'
        '?AL*3D9GD`!M)(hfZ&U-UrKi~^G<7sV|}7|1YaNc&QbdH82C1ExFNCk`lVa9;KH_)TAXMevDb&abCeoAhP}IEkHewQ4_Pg=`%Lcs'
        '%s+ZzM(~~e{OvL9-RyVl<*fJmRch~OEy&>giRKY_y*}?5s;VAC-uB_vkl=g$%BWj(SsjD7Cz?m_9WlADUdgiueCtQGL!#~sH8{7p'
        'asngOCz?mt^>W@hYDONz-MTW|kl=g$%8#3g_cDs8<ca1Hd%f5@L#4u_&|4ov84`Q1Uu$p+E~TPW@kH~8z24}`8EWGl#op$S(U9PK'
        '{pxmGbYaVh-s1<`<`I1T;CuaQY(3z6aBy%)0LE9(k$i`+;I!8#nnwWk0`Lqaz#al{d+c(+pq>z~UbSnBDdP`I1a&lzkUJ7wdG#t&'
        '4<L7>pv;gUl&@VlY6~(eY%uXe^N7KI+I#gvM-L#lcg%lC(5Y9iO>_q<W$}g+%_HiL7~5B`rPBwy)zya~QD<Jg7S0w{j&C5C6U`&)'
        'j!C@NuHDjyy1lzgL!!@~&B1WdS}9L7kLY`bgE3gqkUsR?-O?HodG6IKer%!TeefZiXdaPw40*3zp`s6YcQ^QkM4o^35))f!LHoud'
        'GH~5IBCq${${9)`>>+P2<@u113$I_yU<)d^QaZ>J%_HXeAK#uK`F<DZ<lvx-ub(}CGvk~S*T#6Fc?4ZQ=+2Psy$f_|XwXUV`sv!Y'
        'sEXp4ySr%~L3f1dUO&Bf7wGihpp&nkAN-LEvThzhcjR=`>*uq+OU|=NjB%U)N@Y2@xy_f;k~lxtB;77Q&F0hpJV-6`ndZ~>g%i-w'
        '^rkb1hchy6FMz$@&%(oN%wMtiwEw9+c}I4WjBOH*Y?F-aO$%Q%@i7Mq%0oxw3}pdb3|HR3*GgGZ%L(Q|o0L+-97W@Vk-92F&b6@p'
        '#Lu(K+jY(yc{eq`e&Sp@YiDb+&A{^@>(1}~`*;5jL$klh'
    ),
    'capsule': (
        'c-rlKX|r3&apm{<6%2kBTeUBqPYQ`+D?(OxP||oNCKQOQsw@(2Jm49?>u%cN|2`)#fcF6MUI63+MY-Lfg(Q}XtgKwl$y)M1{>O_K'
        'FKMxu={#Gn7Cf8Z(Ocfk=wbVgm)m)zEw`8d@M61u;9ng+YvSzw-TMvRT+I4>fsdEf!?MlF`&nHr7F@UU)$;gDmF_nW^6<^(;q-BM'
        'J}p*n@zQ_bpLn6X-|`0kbY3TCezkjX^Nx%Uc=ct7!T6L)>@{me&bep;*U&lH<h_lC*yUuY=+>%s-P;yo%(`VwJ(ibv;D7FZdBL=N'
        'xS#QQy;{pJ{=dJTyuRVOS~hvZ?p|Ll+U(yRXff~eVGNxXoBbeGclQh4GDg4V*=C8+zFTcS9#ga_<owZ?bS1)Am2n|*ZyY$q(0pf`'
        'T%_u|YBhIfYU6HWDvCq5ma-382b1;Dm`(**J*+G5W=J$@b2$CfFyR~C&K4_bAB}0vPb0ur?&dP0m(@6^*|$<_t5&({RfIS}``A>-'
        'HMN|*sr}`CnA<hWb6zH@&Xwvax!QZ791F2my(*m*<zh=GvQ(c2)7JAJc)cIR=1CU*>7Li~J6PxD*YD;uThbOEoc*|3e~*u^nc7T*'
        'oc*AG{oCJs_ou)7;q~lK-~Q#zZ(q;8`~4sP^v%C+2HV^{>}Ybd_I^J%C$p24$sJ}CNCl^3(ca{iQt%Ymm0n#5x*F0jK?8*p*5rbR'
        'k%q#Jb9gyC@;`s|8N$DL^ZVCtt`a_36-H#Qz4g|dY26glLx!)opjc%KF;!Qk=2RVHJ|c#f3_BQ_jy>8&!83in?0<Rl=Jg-{Jp1jp'
        'Z!Sn4lXc3E$gXt?HYKvwn(U~W6hiH=uWCyw9kY<4&!pf2S{Z!F+1By7LZw6%)3as&{U84~{`mII|Ha?F`^%rtSdKH+jEq2;LPn_!'
        '?N?*r+nREZu=?f#ek%ptQ)yf<3mPVso$WQ~!uX5~_Vcy>kFWpu`ps|t{Q7sZ@7{d-k8ghS&u0uLgmK~Vsv?FU8D^~rvBtT?m2*k8'
        '>Y^R~+mlXN_2v=+fa|4p@096;aeu!0|L~i?{PDN{bfw*!oX70Ghl0pSO;dzp7+4Y<(P*1hN;Q?Fi*b$+J(&wWn|gvBac<t3u2j>X'
        'E&Q9;zxmzlPp|)c$z-xNV>X{PLWi%lBkEVDN>YJp3`lK-oa%`9fg@?_qDqBRHB~2t>}S0(5gFmL<^Gp%-~4WNh?bYkJw!VeC}GaM'
        '8EUPtDgn-E$+&2dw`xJg_S(bjD@@8OYq@IElkb*oti@)2hSCS&AI%2l^5@_D;SaO__51(x=fAvpJv|Pj($S!qV8*%?O`%gZS$S93'
        'mRO8vyoF+Ptga)Bl83wMj)b7_Z_)$gaQ%7XxYmNSg)xi;9S*grgg8z$A=0#Ld+$^tTsL(lI4{C}wX9+z*G%d?m}FAb7@aGh@3*tr'
        'd^z9FX5ZYuACL26sxBeBWHZo5t(c8Q9-#w&4T_RMf=bFO495}BU~SnTn`r@n5qQt5&(E#pVGcA`X}zBFdO~6okncx?CaaQ$B128N'
        'vNNTqM#UH_64q=O!9>{_wTCMpH#7@Ws#xoqy)Ml?SLlcJ8lRr+G4+J-*6BPZymA`(Ggh0s_g!*nYXLe%3hEKSja>si(*?#utq>uQ'
        ';?)8d$V$i9ZY2DI9+vgpr0R9@aV$P^f&BQt2%E6A19(M5zNRH2M#0Zj1!P^LqA$LZjonr&dS_r9-PJRt$2;wk-cwX#dIv;6q)w`P'
        'mC2YIb0WB2?AZ`ySV*FvsWOr%OsYfO4n_oM;1O-P*jq?`LFvYX=*E<eKTUHwF<>oO9UNpvd}rh^000kFdj!YKA-CES!g=zkGPAP;'
        'IQIDw<zOuH<q!B{wSGS(xN>GJA*HS&pe-lh_k#Hc@bbkvZV_>W9fjCZsel0>FcDxlXAqLsOA<N~Qhv7J_v@9AuPIZ3V~t21Z5Pn!'
        'YiX53@rgC!xy#_VNUXUk!vr1$Tue?&tk1~08UsRLhh3G=mb$SJu171`+01-3A-y+2jUpJOTcn<I0}EGLJB?gVfQ_{quto(4hVfC('
        '5l-s>AzK7G1LtTRZ-2g>&zGC6)FuY0hj&11CuDaBj-v(xYc&pTnp{zUv={|207y3|6UODKaB0Af0FZ#`t~)lGjX{Po$r69Q@Ea)n'
        'j=<WN+cnkgWJ1bg24ibbA(`eQU{(W%a9V@iLG7s_OIBrD=sNfUPw*X6LICfIBbZdI%C+Z8eYa|ehnp#(eIDf(t_7uF=*~kNP2CH7'
        'U?x~X#w0KRyyav(LOp1<1FiEdP@~jbhVDOK*AQ!aY9;#;!{h+Q)t;Ja4#L&~S`FG`oh@M3R{78(&{nS%aK?ZEA{IuZBk)z~K#v3('
        '%Qb%T0M=YrKk)kfrx!NVXknvvBu-@$MAQLrtFZP8kT%0IT5MHUZNW2i$(E%s5K2Hs(iJ(WiKRVr0H09Y(8-SFC1Amv0k0sl?-YAX'
        'x^~5E6aY?kMEIn3L;C8*A>4*)OzsZgf{33t0iVWFQyjwtjT=k^NyujHJ$PJo4V13xkb%l#aY(aWBb*{&BKabPWkmhfC|Dh{=4TDy'
        '0$dMc7UMhv3&J*xVFZ-!Z9*8aAV5aLO#?ZPk#uMuycJ&4E%>>!##-Bb>fu=e?|{q(IA9v{nlR?6Rg!w-PO#k`Nkt7kCIENf8KzDN'
        'KpzRUcp%@*NKL?9B|Fe2pd9;5Jxj3_7(lSV+cn)yg~{Yb2@(>z&l$=s9UvUqO$<)0gM>#N9V>;%4h9XIu>g!YWr%Ja+&Ke2y81lP'
        '_b^7*0#=hy9pq+=heAB%vQ&^<P&J7Ggc7MDUIs8yL>m^yg!~C?;JsvBWCH-35Tf_|iBNsPwBb*&?@?`ME0x{etxGWMQe0!?8_$6u'
        'owXhi9k3=svj71WqoVEte1V%~Yq>pF=6%7Q+TDD!nXi@;vI9Gf7LOpFlZw29mbpr8#c0)I1WrjvP};+o8e)tpaO3JSMrez3+&#c<'
        'Kh$3y>+ie()8Tfs5MsVbFh*}x4nb)f;_$gXU((`nJohwTPb`zno2)2p-_Oc?+2+f)M>T!$&F^`M-#S|8aUj-QIyE*({N8{&H?~q^'
        'YSt8h_R<K*CPqUr!B`yvWC-0v5ESnZ>ks<{rr8abkoHgB&*wW{V4gQeKcEq6SZCIySA>2z0C<Ns1lz{!)Et{4K;B>?QY*oXjJJqH'
        'rc#O+Zae(I-cpV#56E$mJ=p--uB}GA1y@NJN6~}?;){b?bV8CgI)U~&ica}vn~v6Iep*|ZFYh0=vpZVOJK)gAD^*7|z8hEg4!=L3'
        'b#4cD7`K?+y42+*pnZ^CAF$}`2S3~Y#IN7-lGn85Sy|89+o{~){Af)RR$zlmKtus)7eJ&Uk654})m@2*SfFVdY|)!+3JedaIdzzg'
        'sxCTA&o9-qU#e-pRMUQ`ru|Y)`=y%pOEvA6YTD1Hn)XX6;g?dvFQtTEN(pC6347_^@%@%AX)%wLc%7{+X)tJLDS&Hr)fyw^ffU9L'
        '^;TfOL{xwh6A}rM3Uuo#@}z)4u48i0dOPn(3$y!&vXK3))7pVMj6paBY9EV1V1<LLr~)TgpcrAZ6`oUcGvLMsfZ8`QwMPUnK<lhQ'
        'Yl3QHQq=`5-wGPuK1>EBqwxK)*<v4ChNai!Jp3705!_U}RFiCIBI*{zsb?vnXaG%d_go3YJxAc4I3|x+8ND4`cC+ETvY3L4R+&-e'
        '>=@`Nxmu-2ffVm7Oy58$vU5qwD=kC<M%K|HE+yq$gyAILIwFvZVM-{dh{}8+Wu(4X{WvLA7@Ik(0Iz!ly$K*_rb2Jc!&FS*j{j=w'
        'L3<3aV)Nd(46BRYB`zKy%!4OS3U#PIAT+m!I?cq8qwVNYOl9Rcx9$*XTMtl&x7EvrL667);!Yt16G2}RY$;GjR@VxE3Tfz!vSb_Z'
        'V+`1bjVWV~X)F{3o2vl(mZ7d1QbWMCa7mvLTulH62bO?A8H50#xE5eYg0Iq<Q`7ORXl+h!m#fWoUPW`;Rb4G6L1rAw$GtQ!E?C9g'
        'J)~e@M@)VUP8VQ(BwoizVn}OHAi{1p_%OcGn$5Q6N$K|aYKO)S1*oZ6^=1sb7uDclwjzpxO*g4<09zVz)N;@OkWF%!_r8M@8ccKz'
        'K*YoPkKx#9O13AZO$wybs82!{4x|`PSAcI)0^xDW+Xyaag5a2#0eBN|0C+?;9<Uv+7O-ffT1@VgL>(MQ!l;xg@A<r$!LY}al@PcZ'
        'petek%(?-m0z;V;p%kYojLKw}VwP+ZOK`{rAak}waOF^d2Bt(4BC~$jNq4_OynlaQJPV9GN+UT&4M)@&WC#4Qn}!sbxaJl(RE;_1'
        'j5O{dgXkbV0<aqG*fZ#ku~Xv7iXlSUa<v=|Q=AtqrZLR{_ai=#r5?apYG|@|81v^0A?7=WkEPI%u8<TA;&ExYi<cBB()!rWiUuCM'
        'YLofs@qosuKplCGhsppZtVJ$@%$ftR0q@YM%K3#ZRbz(?fT>Ql0x@$Ut}uMQLZC~LY&7_L7+8p$0x*NeJYn{fl;>bWIU*Y+c1E{G'
        'n7Sn8I?xkDS)hG<w3SL{<+@*UU(DaW+fKTq*JC(Q7m^*N3_^*dLsi(1hXaIC5wdFa9so#HARmAT;GBZ+i;&xu>&+slTqo3deQ89-'
        'G2GpJwX%<aV9+fq3jqospe{K;fC>}_XF(>{%(-ID!6916K87?@e)^PbCsqB)ObG@uHi?vkGXk3;CpX<ed4c<&E7-MW1S{ls4{Qz0'
        'N>DjMGZ>80PK8=A#d=DnJF4&IOP>7{++>v3VJtLw=Zo%%Gyw`#Oi_c!2T)byn&N}6nPQ60yYAtcASK9DnxsO8Y^lw(M7z}U2rYid'
        'm(T^c@u=Z<Q=4hjp%P0rD*U@AKzMEq7+EnVZL?4-8#)<nOA0P9P&5*JZ^2xUaDI2cT5o5Yy1JiUT^WV<hz4C}gO~u6>XDYKRf-{G'
        'gQU9J!~~WRb5&r5%|qm&SP>g|H>|Ks3AU$4Przrg?gpfp$75L2N`NZ>dsPvWDKHT<r)vZe*na}F@QiUORl(vUdsZWrFa$It*b9>F'
        '*9@nMf#5J>^XMF<06jSCkqix{G;z)q{|f={wTM9K8fG#e)X83>Xh}{x*uqMv+mukNdx@#jB`0UcCNJd@JhFL{-8FzM0@^7_h$=wU'
        'K(bI812kk{L8E~zY6!Je1o{Xx8~v0t2P5AZ)NHe*?UY&h(b5u<o}6}a#YQSXF)ZmAAv1xZWou$=U`R530iFt5b4ZO=xOoM`1aChh'
        'n3P?nOdP*7Hfa@<w0Fdw9tVAdZb*)%bPWWp0}!B+I$ZRKWV(3mBxYm_69=br^^!ER4KMmTpuwrx!`Q}RJ4`5KAv_lFPjfPWjHWX1'
        'AUL*bvaSVWT0lxvEMizi&h>=?mB~4{c2TU$NYJV@=6W)E%`w4<m68%$@`Vwx2(cca)Fbr;xT1px05F366o5trLe2yu=W<E1?P|4{'
        'v~_3H*d!7lCXio%j*2D2z5vXa4r)}4@t%PF8YpEbnR`r0F^F1@9@C7-75k*Nb~WEA>yD#A(|2$&Fb5^|Xb7egG!n^y8G`U2iaLv!'
        'UhxS4>55z(0&^n{5yUJ^<GtN4oS!l<zwu~^F@k*wcTXv>M<hpxV%Zh|b7v_jYVQakKr3KXDx77R4iN%`SWlwkeG%)9?x%`II*+cg'
        'l?;mITT9Ibs0g?><|eBV5`Qe~9ApCq;AynQf<gnU!jgg%kic_Bfy=7=D_3N>flW-;Xh7`7ShVX!6$_z^)Mk1BXI4^<FQEFqJFx!d'
        '6yEEgG%SU#PAa(qlk>X!4^PvbO7#A&Ok1=ZC>xtH>VN<ZifJlg@RX|6DYF%L5Iq=+YXsZ`LxOE5m^e4slg<r)4Pc3<0u4U3FRMRQ'
        'jtXt-yV>sO@MNued~YpD385o0x>^83Ktz-H8#tdh9B?0KAR*}m6F^v_*c}B0EALXTvFD|`4zL@Y$KYON5NIhA!Ioj#FeLmsrY|;R'
        'x&S_JKyWRBJ&dbW3sI4&@wNsvlvp+<+T#|L!RXHibhu3zT@nXkL*8@bfJRJeFe|G(KuHp6kMM~&<jE+w1Hvba&HLm?7X?6Hfd$9p'
        '8bDsX-&gHtb+Ou<t4_vI>P)PR6t38);JXI1ZwO13a;ty~9_~oKbN~iWnv5`_Tm=LK;V6hIKA9=O9zh=6Z-Ex}d&(xc^XSTgmQ%w('
        '<s|eV!6|KLRfa7m04XMQPD)p5pk**bwmQhsI#wx1u83?GWE)nPX8YBqhkJp^Q)>t&j@AWB3BVPdVLmY!Wir9!7}5k=>aYttBcRB('
        '^8$(;TW>}dp7631Zt_*~U05eY{21Lm9+6c7*tCPEBC&Yz3kHvrjYeQ+U~k~k$yvl7P+VvgBndDOMnbX~ZE{)<=0B^nnZ~4X6gp5L'
        'aZZq(95VtO{u5$RWGpfdglh#DMww74XbZ@I4BF&GZ4Xj<DtuX{cQjwl@UO|rgBkNppio$i$xZedc7zU_6@YThpv;Uk@1yr%WeUUs'
        '8QjL;Bbc0I0B3~aUY2VypMs^ZjWLNZJBi4E7q`X%AW=ds5<zsfAq|0sWki2N$*RV&$R2w+cMRI4ZM0WNbl#|RQseayDNZIvm;gR?'
        '(E|w@WwR`}IxrYarfarZo3w$@K2`_Np^L#Mfa(!EE(*pSoOe5&F2Q<7E2jvQ#ucO)Ku{nYfWX1>K`(%P3}8d@PJ3+<R3(cEI_TED'
        'Mif&N+GVkRlIXCRTtXjR^%v>_+~7f*D_oy4l66ZMgU`C=B%8WGTmk&RQ-LdBd)9IC#!AuGrprF~J-?S7AZN5Sigsl0XG(4;32B`H'
        'LnHhzLL8rfRT2ApLHvk4L9kqF)(M;lyeG;6Ub(ET#T<}gGriqy^tgzTEd)|LHr~pSf9(fuk+PGcBQ0aTSoY%<Cq4+g;~f)%9DBf2'
        '?=K2<_psQ`XKUWz&&j~0qZ=(E0qFq(68x*m<{hJ}l<FDE5X#dl`wB+{S0fP0CiOx&@seag$VAsK3b&-Y$!O|QNTa^kL3V)N1+7-8'
        '<sw>$JOEy?nUs2gp!f$A)eu#ctn1~}NP~R<Ptrx9RzEJeoe8I4Qh9VIgXuW}Pa_K?5FsGIlqx`vlp|_y$^q3QEh0*Q9U;I=nW=D)'
        'y@G^qT$Bq`vGQg!$Tzu^m;Gp@&~hOTl?-SFWC*guve_nNB}*-_4Lnjw@l^H!AWF!YB}c6xgAaQXFABG2&=1kuVnxg86(BddaT2gu'
        '%M~dd2?hoZgx_+9cWP6qILPQ>fWkO9q)?4qI0PJougG@))-Fr8nZJc>Qz$HqE*NmJ5El%?NZNt9BRiJ>_`(SG2|sI*hNS2Pu$CL_'
        '-bE=;%F>zwfV}LP$VB&>=_Oe^rYR|oRN$_FkT2T{I)EzhbiiDuVr74_15mUz>70?RfPV6@%x^4%YS+t&XxLhJ$9HFTV(QUA2A@m0'
        'gGrjM$>uE8QoyYgi?E<!x3tSr#FeyN0$@f3>KCEm6KQ-7ciZpZUqe8E@KP9G@b9U>`jL~Wff8zP1rp@Ol{A5sX-MWFF&pG46RTu%'
        'CRx^_r1)B~&VU`+Uoln>Fd)$YEo6gI8CqZ@E^r>WLDQswVu9@&5L!>Q!UqKtb<AZhh_kM`^5MytJG#G@^D6@*I=#<qkE|;#7Q>xl'
        '!#5uV9oDX7LntlZo_ue3x6R)UXH(bn?Ut7xzAJlx>XzF+0LY_c$VczvOWOhRrDH#P`#{Lx)4w_#1v%2@33xny(rJnZ6Ves#3Z9lE'
        'yxIUF*PU#iFp@}JYM?0*NeXGqgj7ps14RRnAW7_*$>V%K9!Z%LQxe#~J9Zn!Up~IEx)<)eyKwGF8*nZ;mW0=y)=XCqTltB;ptooA'
        'F`-_V-%kCv*1=u_e`6cL?;qVj^c)*GdD1C7HPIt(npnE^QMSHh5FeLhDYI$0MyEkRKx@V36adF8M<aI~<))r?>3@ce$h~&25Hnuw'
        'Hpsn_g`n-Y#h4L`(O=ABZljT}Wijz+{quPibM&NBT57Zo5eUF)5E_oGy6lS#vU}O!O}reuQ>oQlB=c1ZpkqCO2j$vgzL~}R>k7)C'
        '#Vd*9*Bg%cVuo`Y#r%8?2Y^;KTkAgDvu9*Og;rXn;<&^Hbf&dtlN0DKhzk&<+=vAi>nh9AeR;m&3?=W!fU|!4FznX7-gfL4vz^=M'
        '=BwC_w^rqwK$+7gog#f8Ji*Dbr^IAs3pty-+#?~^v2rRD3xO;Z=Tiov1_4gsOd5P$PAt}2+0I?Pe>Hsb)oxkvdfRbd%yw?0o3CO!'
        'a+pEg#CA@f^ucX=Dzf*g72iQd8z_%%#%5g*oh_nuRv|QwO?Y?FW!QR63}bXD$HP|e=iAO9U&+CXAqdId=<5y0e=!5Pje@?40fF`V'
        'qrDT)Frd>Xoo+0x#u9l_VC$r+b2gg-KCcV{Gt#*hO6sx)eKxi!Q{j+uW-(-<M29<KZ)QN(n@sp(CUYB=d>yRgg0|@<Sm)$Pr;Fnn'
        'a1S1&tL9e8b)78egHkaONQ0a=W8GP<nQ|!x*{>7&a6=UteAnN~WQJI?KlFdS-NY|uH@DHt*U43|?UZlA$3J+~X>HotW;!uhxRI=i'
        'rp!bnWoW5$7Wk8{H6tvWkfR+=Zu`>Y)?p)81>DMVhIQxbO(uOYlevvTzD}qC!;7~GH78Fx<>L)1X*MHu2i-s+s%%*TXJFM*O$sj='
        '&Y{<?l$K?VD!b62BUZ8%px)GAhJf?_db7!2j*Z_$EnmfK0Jx042`WB)(kY`dPHt5wv4m3Ogag;$f>#bq6wU)Ih+OSr52h5WSe7@N'
        '?5ixCI1=ZZW~kkQ|0h)czFfihHhTG5c5}Sf@_BZ1^rTZZmAV|)C}5q4w~31!L2H3QE1jI^mMbIJu``Y$8|ogqOG*xP%8`LsZ)!Jd'
        '{<jCY8|!+*`EqsR+bHJiKpX45y$uaNdD7`h10Wq}gR0%I#{X4N$DlY1U8n(3H*u2fg)T8y<$U!$bj!timd$_WriOEmzkh<&e7U0W'
        'ZM5>$ipK6%>r+Qh`f!_4sZLcm7R!}D4J;uWImyDg1S=cPf{nV$ihuP=JE%>r-}Av%;=(suZD_RpgleDua;4(iXyj|f8GDqvpBHD2'
        'p7g=J7zT+M1_ja}r<k;|A<Fh;lJaQN1{6Vc(U_dwlxyIEQ(lg^wN!$>!HVYL_KHt1moHcyzKJ@%5`8k}Xm`!C=+p6&K0H86J}J4_'
        'LbicH1<C{4`4+X+>}tw#uV7MKs+JYtRKO5&^2KmR!1lMLPY=sE5X~nT&X=nS-$pTCEi*-RtIQO~;|vpGs+H^9sxpmoH*hkzOi{Ua'
        '+iR1ny|n7miO)OI@G>Wd36-4b@7mlfGp%`ZzgliS#cIA>VfZ#$`8sO}IosQy;L|64upK<bB-{6OLjHDIB~#_Xc)7vFB1k(IiZgQk'
        '0=!6;SUB5|daEfJ=%?LsA@g83pS+f-zg&U%Hv0Kmi<u$E8!cuYJ?Rt=i}z?oXjU~f6HOqhp5@XSmOUjJK14<d*i+Kyq9&hO=&E^w'
        'j~zN%+-@<mu0Dx=f4MU8Z4~o$c2Fo4Z?lMb`lJu8uaeVzt#qqwlfIVPYc577a7qHBM8s+xl(Ksxr?6smF~riMvaa;d{LRwUme+Ul'
        'Pg=&*U#?1g8?AhKt5N?=w-CSDDGPt}&g;$JXh*R+8))KxjUC16zvYhNYwYFb`-#um3t-FF-%tG5uHo-6#$+9%mJTA|2{s$)nywL+'
        'RW)*fVwU^QWR)e7_*QNq*bbg4LArYv?K6o~T|F$fe-ClxHfs18+lgv{qBdOQmV)Mk+`J*@*eS_1{&KcU2UfjmQ{*yJa7`6Dx$K<p'
        ');weX@ct&KSN9-HysZ59U@f;%#?RPVn6lS$3t#P}XPtd2a1&E<c2)W-YvV2WrGwKo$Dwww92aFsdcCLe`J46{*ZCco(Qy9x@4-}V'
        'qlurfsk8vL*o>9v+L9$l5lYg;#v~^_KIDS<sF1}??kqQ(TZ6wx%guAN`gsWmCNQ-(?{8}-w^74avXh@RvVB;7zg+#eeD!1-qvm4&'
        'wz$^(7sj<eYjgQ`UawwBY`LEPs9((Fznz(2reCf4tF?US6V1i^VlQ9KUZPgUks{-?=_NL42i=VJndGjo?yFHLB^PVqY@=(LLJuLy'
        't@_F6tUlXbc+p?g1#SK=sw%h9!dEnt@N*3-yW^4j!Tvqe-)<97@c(~3zCGlAwV9t>BeIK$hqu?<A2zgje0R6;^yyu>fa>FxuGTyr'
        'fIYd!FBR#L;R3N!ty)uUa*$O{UpbqjX^E|^Ir(aHvCg;L0O2)Rxk9x+wRGL-d;Na6G4gCz*VTIdcIX+rn~u%UxM*4D(hiooT;}-t'
        'xBv9}Km6|aUX|f0rl&#GcXFp9FCXrnrv7DFJuDly7x?8RFJ5eE^Zkp(e6xM=<9z$>#dqKR{&z1nm6k7le8<ZdR5mc8|M_C*UVQk<'
        'j|9E97rUQ-Av=KQYkus<TNg~rhx_B3X9(VUcfbAEhUD7z1#kHyKWAzSxoDn$s&cnj``Fd@ZI_pW6YAjH(Y|Y5uUG5gVwt}_z6Pn<'
        'uIJYM$8xMN%=Hg)%hsT>k4^oK=F9o=?W|#>Rc<)Mr`AIRI{Jytme$)xnR1LCrr~u&v<v>^-k!aVj+#dAnZwKd56}{m+*YEqlONmv'
        ')KMV1e>-o3-O7c7$L#w4==I}`SNHc5U)W5&F2kB_=k@!iap{l_(P{YeuZI>~(lv7?{k4XpwI{Q-dvh~BjPK`5`Sq83U)VLAn(a0E'
        '@<^Jy)pE6!Mj*#()>2vs*_|xepD5tNSUU34yL;AlK65aLtA5#Ql~2x+ef2r{)wK%dpXS@^2Rm4^tjzi=#<ZEwK3xCZy()LrKgdJX'
        'Cr--VcdwAr`C!6RyUjCFj%Tq?wfbW%&I<RTYtuf4odlDY@8+`2aA;%GcvE@V=(yYL>?k50yUtu*mAf+N&_U={7wH{-V2O;fei#Cd'
        '+)hV}<M{dVo_5V;AGK%>x30guU(gl<z7uIM-iMzKk36-skqP+F*&l=9f!s_)gA;`!T=M*WdwjxG8R@x~D7hf_ySuJpOtF;EbFD6Q'
        'mlg1+gC%2*GW*K86rfnEa<d`7e0=h7wB;DcBu-BH-t@rKVG!iB+`iXz@}<<KTS&G64HRj;=b`#0d+|t1Kh7H5)000ox|jPcVE?ec'
        'xcr-UbNc3Ro7=1XU5l@FcP;*)4^MjZrI+9S%O79=ZuZ@qZ-4vxPk);I_S=8{?hmj3{Q7r~AABf-`>X*6s4PCz;^qNw{V?CG*0YgN'
        'bo}<H?A!Sr>}EB9<iTto@y@+8#yh$DZP&SCd(@}?(A~Psm*bc7rtupQZ+f%X9vHrwHyHYS`~Dlb|9tck>KMkZ0j1zm^18P!*DltG'
        'mt!oXm2^<9(owlb(4>%ngL5{{$_ZrY9IE9q`NvifPm0_1aURg8asJg_Jh>0?aHf2}KLcrXvAUPw@M>=uFYn)P-yKQ+B)cpz9C|2Y'
        'Znp2_`M-YHtbYyV|9bZ|`;C6I)T6ss4J#Nj2Ssveb*gfqHefNEp|c&hU2dczbWX~L0w=3Ii083Y72fp(fp@<$+c!_%x%NTpvxm(G'
        'F!+3oczNjRIaubtvFA9RK74Y+Bd}lF;520aXxMW0J;J;=nb@dHpIYg31E%6!DpWLgY2L!t5m6pmZUp7DZN_m3Jv|Nka8mB$Nik7<'
        '^t&xN7%M9i0|+)Zm!baLE%KU*g;Q&C!*o`~k~E}6tXHj3iAMT1w%VS4cPy@)wWvdQd3orLDrDo>gZHoRI~qN<2sn0V%<Sszc#k7J'
        '-VZHcpzxpqUq!|uC#?+S<Y!0TO5R)P3nL9Nq4L%wsC(&+84+T$MlAl|zRtP=UKq85Bi6C&uDBnKINR=^LJp6gTl4W4c0C#n9_g)b'
        'rB;wZ<s=CQOpZp%RUy|TZD368PwacUX5RH|sLqw@D!JOlbPyxht1g`&l^mQeoj@8t=vX$;ug4Cy_cUKm4(`#D+Db^v=42A6e$P8x'
        '^<)csGY|{-X8(bw1oPr??S1-7hc->eUpjW~>2Dr?>g4M?Vm$rD-TU&D6E*Fhhg5WqSqm9F?yYvBq7QorKQ<QIcO0Mn;17}OsUbyK'
        '&)eG%IzF7(yv^fxlvqOCNint12+%Cm$lcn4q#?a&jq(-vtypieLF#Z6Z0az7fV&9nF|s4{6FRAncN!k;*nBE<0nth}LxZ&@1<8G('
        'gue#a`k=Z>%B$LxLt04E5Va##iEl@^vRC0*Lhrgn?5|Uql-vYF^YI(-tV)_mx{S)rTc#9+s44dpL(-bf(A2`#sC{ciJJT!zk7BJW'
        's84C`7Q*kFrXHg0)F7-J?it^PBYmeztTuP=I|5Jvo`;SRIFWylsGT%y)Np2L&`1=D!>h#==~fV9yWt=fB=x~FQvqZg$IGK!<Zh6n'
        'B5cJ1E9e@%F->a=kfIDQlnTleX_!)cB^$e~R_1}Zciq(uMloD2eQ_RARO9pDU^bvts(ZOJ-PD-DIi#g_HYAOkVxpj_0wIX00S9IW'
        ';{s9e1NE}E8o|X$FtQ_Qd=l`dX-+2&-jLP7LH3X$Yd9?C4yyOXlq{PMYEQA2<P*R&J4=LrJZlICBYI@N(*sb>OoUKCOyp5c8UGKv'
        'VBdThx~d}XFd}A@w#=jjp-MN&oQJNPWw@j!jBStpi~;Pi`m_mUKfdoJ+HRD}2=lFSD8dpzTmhYfum&JaBR63<vKCA;z)^Asqrt$c'
        'R?_14S<*Lr5N{o<XJ<<v_JBM-+F-)Od0(xxbW+S9V#zA4fq%IYSat0NAW3DpnE~h~M>w~WqiHcoXEBf^y!|{s*eBzi^us#<_|vHv'
        'L3P5As&qbsI|FztKsk&ibdsC>Sz&x~cSLC#zL2yo?7Cy4*%)LxgEY?18^jKyPqc$MNo*6hbJ`kINT&HH-HvRpPHWZ*(;)rtytLj5'
        ';0eCKQ+&r1k;X6?$fL%pT)TzzdxSJCyw4Ly@>~l_!4aH?SU~e0hU4X!B0?!9g^OI^D~;ePT)H@^aJ3-)AVG_y)#+zR|40|F!9ro&'
        'Xq;yx)+W7n8QKLWNzkd)NMsta24J+TJ!n628DZ|aG*@xfNIl4>9-b}uzH648Ts{LNOc>XDl}H$+ZBQ*;nn-GChy_%HWWdxZ1-aOt'
        'ig(g3ORmQi{_A@0ND+4Irn65Je~+#YT_>k)C%FkUiYVxF)^dOd2nX6u48pF1*o=;jl@fX!rCq#r(k(e-2-XEk8M%1uTG~$?!afJ='
        'y1z~1pyS?ZAM7TGN-pyxBh7`A7)B`4^S+i~J4VGU@Km~kXJlguQF570bs<FW`7?0PjzxZw{ZD8=+uTx;HsuM1Uy5r?(jzvol$)&w'
        '{y|QN&@>{a#pvWZZukl}%hqzch3tna#i5Py<QR~C{KS0~K|5jb4qE5xyG3kQU77)Na>{5ABWqGqE^zniz}dmmo#XC-Ao|Ge(_QPy'
        'i(1X&7a}-YThh@uXe~&aOVt`9g-TJmL){gaGZ7VOxPpYFq#YDY8F^R0C)X)?4!2^=?jOoxUs0Qmcy<CZs*KEC3<5I(f{H3|f`y8a'
        'He2Cga&v9;)&S7^MyB?m;R`6N^c@Lfm-+6bs|#Ab6*T^F-_R2zh^LItBKz1fJfbG&;r}c>M3Z)@CNEcSP`4m-9Z*ac4S+k`p<5|h'
        '%qQ?woRaIQQ>T=&@5*8trdnktn7(76wd86gX_pPDEL_AuNh+10tkps!pmZHA;#pG8$*m8`ORrdI8GTMTsEo>dAvGUabUh<o7@twO'
        '0n1C>Fa{7vQ=!Kujl4~e7H!i0SV>78EYo{A2ct`r{-JUa1$prLv%($fC*xh&Pp{-ucH-b{W#u`y?hvwD4^WS{)oTI)Mnp*pfhGiL'
        'pJ@|pEs&ho(Fy<#Y3+jYqy+fX0)4En?@8yvG#)~NoQ?<4Xc_9OAvFYU3m5hoLD~eb%TOhE2BAYJxdr%=Ag;8uq15rBh;2@9m#fWo'
        'UPY7JRb4I4fZRBq?|W%pT((M>@Q{XqU11h6I9+6gLiV^IIU-#`p$OmI;KTSzYc|`O&q}$^gZp;(`_kI<Y<n|KCW>nCNLvw&qcTk@'
        'HFAQS9JL%Y0Bn=o=)LdYt_B8B1CY6q1aCNYIw#|k63+;x(}WMp{vT;t7<B=nN(qF_NsB;mPH7$sh>`)k6YvK3O_saoy0jMs`$sBo'
        '<*Z~K9PF^NJJAvRWP<&;@)81{H0ea_fcZDzWnedxB9!D*h0&QTjie-tNsB*Z7m!ZdA~=31Kpp2q6rv?vorlHT74paXOJZ8%;{@&H'
        '7&RPME;-ELyWKRT;KVhzz@ci)HD|yD7a2qh=@-D+XvdyG$BaEE=Fqmd(o%K>(Bh(qF^y{yd<1cYEcF0RB|94dhB2?s5ORof_*e=J'
        'X%I=qAg-5|yLeNPTU2~(7exezU$rxNE=`@m>&T-#R5&n^EpicL*c<>Ac#%$WF^2#$;1pyOm_V`>2%Zyhg@f>wf?bY;6UoHG07K*y'
        'fKfc=53{PI90?oC5m_#=GrBd3vW`yBU}=cfU?KQuE0r$FH_?*%#D$N#rk-ByTqqQ2?cpVvQ5BZv;V7Zh;qoo-0lZWN;sR&^zA6ag'
        'a&Akx-YkOA^}=1!pGJHQQ`ccxgqcb({Far4AO%oVmmDBS1qy^)0WoOiT!-eNs)g)hNJC|-pOf)q-Q!Fq22UEFTuQ=qrOyROuQc5S'
        'S%kjC{xu`m0Y`XXeqd<ABp}FxX({cbaWtl0pOfv5>O0x;_fv3ZvWA{$ZR4FUS{ktsKv>1pHAD(&Ta6r6eDF0>OwoDQJv<rY2^mn6'
        'R0NTYwK*@@E~Py}nIH0HGy{e|;UL}AW*T*<$dau610p9-3~mkBT`?zZWf8gB(8*|NQ7B!@wFZ#rEto4L-LK4U>gxX7s?-GiDAEWt'
        '8^jWzW{>n=tx`;KM=DueZDIl&in%Iq+U6npP=tw1MGY%0=LCFgM}7cYXX=f>y?H7IHmw9mgHXt7ydi<Bpk-Yn_`pvRpp0jXP^k*`'
        'DcQLisr?}!B7t8a;bBp8vKR`+H9o)2Q3}wDwBmHhV5$@6T=BmU@Lr1u$gW|A143n_UZSN6PGAcwp`7Q0Tir`+K38IMc6?G(E<qZ<'
        '!hqlqW*`-mB*Yb<eIRQnk(+E~s35#RGBt$SDiViWSs48}sSeJtGq_=Y-?Z8JiBcMpD&*>}SlP~I0QZsh5qcA-Wws{921X~-8sOQ|'
        'ha0KaO0A)SA!nN}2q@*HX;;ASjZbC;weB6UtH(h<p&N<>PtZX2Isl0(sY6DONT`d~PGU{Aa0PHtSFe$3qLb+HtYW0&xk9?VN()w4'
        'BYcmO0eCf)flE7*Zj*IFAmsw`q+$`nE3z>m6sVBE2HREQU4uxiO5?67+Rz*mj9n=yF(zLa5s#2NvNUa0ZrC&fPXTZRTPpysO2@(k'
        'XW(*;ghLn9Y3(_q#wVA`ust$BXL5fy`vMSUI;dPR#(M$=ZJ@-VWbQE~#UPkDdQ3keU+ibKx2uUydqJECzP^J)g5fBs+e1K|prJ@k'
        'uEuACS~xgzM3sGw3UVT*1m;E@A_!$Tk2`n2a%n2TTc@Hf#thadHHnl0dt?TLI7aeMa0`|atM-l%I<x|Irovg4K@nL%?e$sIzAxh4'
        '(fxF>Z0bIAE*aF&x0ad>P+626TTNDTBz{@eImjUlz-8ID)eCrBgQW#2oPn230;W~@SJ{fcV?F0;QbGIis(|Z76${~{r!W#vA+KZ^'
        'qx7JBcTU;n6yEEgU@V2cPAWOMNWx2Z>2yi5_jl!-<!cuv)*Yz>ax^HasRU(Es#d4WR^UkVU|6mZa2pH_K9JxF+~k^q-0;@`miw__'
        'yH3Qr<%p+>S)pxxH{0!-I#b)9Nb|B6qX3H|*w+I1145m|KfzhWL4iL(V+lz$m;mA(#V#o*cte-^l)WtFwS>axiOT>hGYBHMB5WQm'
        '07HWmnAX^kNkh#5z#xQ39x%REEkp()z}p(sR$}3lh>u%~rdv&))RAqN*rEXBh`j2^0R@@VV0Kn{fT1KM3xr|BF;7OpZ4icGjNT_l'
        'x+oBi3QRgB-vBo2{eIPB=<s~LY8xj?0mRBk;Z815@m-FBHH5V)cftXlc(||Jlnj6(SFj`eC|3bRL5vEbkx%BFfRA94?&Y{tnJ?RX'
        '`SwgLU}A+vdm$2X**j=Vf)m@$stj9&0FF%RoRqHAKqq0SY;}NJRaPlSu853R$T+Ov&GxH#5BCD!r`KXkoT!tQ5`bhn!@OcJ%4C8`'
        'GNcN&)Fvy#nPuB9{%L?cTW>}d_VBV4s`AxxUR<X}+!;rCHL{!z1*L&!BVkELc$RK2My}3rO12ia<SZhWH2wfOg_CQziYFbdJv-e`'
        't<Pz54kO12s6vIrnL*BS%m|S9Pl!cH!=oDH?!f}=q)ez3v;{;#hHl8di0e{vD}0@7?`Xc9;a_JeD`wo6fr?>OCO6p^+YxeP`)^cL'
        '`lT=cg^%8YO)3x|AO#zPkKmw^QJfK~ew}<Dwv9j8i0{T7q{xPFBIBedJO{v43E4<2(aA-!_-)yFrVJ&k8pmRN4Wz9DU6ftSS4wut'
        '=yXz3bss6(CPsJxUUty~k;)-dS@@RA`Z39_*=lXl2EzMT9YBsQ2A=@yK+w5Lz+DTSbLm*?I8j+fz%{NQeE|{!Spkd=9s(K!%w+&m'
        'l6Tr`lb||Tl+i)A?lq#IqR_4r?<a{Wn=@M+CNE5e%{jmmt13bUWq^W~FdCnA%}F-zfq(;mf^P%Iz&5Sp<c*c$xJ}pj?Dza$cJQ3l'
        'o}X+`p;K~0DNO4OSRCQ65n}lS?2KH}3*t`f2?FL?vrgb};Av47PRn)L8}5?YoZIGTCpOs0mJcbm8*hP=llB7#N*R`i5R$bVRI#Lr'
        '6Q2dn@{UQ)yn4W9@2?W>?qRW=?~gQ}34A)biQ*X$C!i?7AFFK2GFrOQGDA5+(RyWH;ke+K1VY@TehTE!lPtKI==xPc%IWlJ;am!7'
        '!go8!8Q6uO=PEUCL>Z9_z%MqFQZEn~|A68eqO+3q)SMb=uq5DGx=Og+F~f6V8T>C#>_9O+N8o(ql?37jB$`qM*phOK9K3U29Z0)~'
        'E?{#=7*bv<9AwWZ;Tu=Uw?F?i+nxWKv_d(bISyf-dra^eA$Lc^pvT3EmgiR3+{A`jBkgS=SV!W5BY=Ul+~LjIR4NX#dKjoMBMvE4'
        '(`0v^H~0$JB{I)-Qp)K@Zqq1m@;bX>Avl<jk#q*P017Aput`n;Cj7ibdXu6bz+!Ij4<`q~Se7ysfb4aij0|_bIk!Y^$2BKKpbFd<'
        'kV0fzNC$8R&JQF#XsqmScL1!mCY>{~Aj$QFvMs|{<`C<332xY8dB=BWck1eiKnNdAxq}ItuF2*s)nvfE6pOI7Vb{IOQtTFZPy%30'
        '1uGHZ;X7%1Zg)pK-d{(QfHPB=+Mv;gZav6#)j%mVxB^LX<4T&qCN(7Vkem&2pNUma1CuPLQd0aW;++LqvP)*X&SAWUV<@sgsSK?!'
        'QX)7S+@)!fK4;(_4G6JI=U+@eOtNE+b3wdz)jer&<k;hEOY64`kN}J|ALKY3NxS;Oim}6<^4h!in_(sPaKOsM!#mG7;rJ;h|6c5_'
        '`P(I+quU2w9$kqp3lc|nr5wHUc+Ea77N;NBUBiEP!20dOuxoAXGt)imukKBLrU&(<Uc-|eWiNCNz0e`@QX{~#{oW?qdX0B)y40lS'
        'Y%i88TW(zHtT1+g{>d!>pL5Xio2S#0ho_7my4)S%9?E`4yZ83>m-)YcWbr?~6O;d7+vG>?@pMS^>Stg3<p2C1{~uq>pOy'
    ),
    'ordinary_read': (
        'c-rlKZFgJ8k>>aO3LSm6;(qV0*-si<lV~QfJ&L`%IlFss`lVVzOc4wKTG8yuf8VD7kOawlK~e-MQHwaXMB)Od?yi^Tsp_u&zrTC-'
        '?0K%s(|k0^^X0VT?~CXE^6dZO_jsjDkMsQF`Oo;xwBe`c$9XyZjbF?;w-=jdzBzkh@h%%5<f+(NR6fPho1zf8HVQrl*J{nVn`lDF'
        '$+uXF^FC6^hAelJRLd4G>5I=ioloTh-%azseEaRWoZk+Jv3kcp*Kd5j<bN!83%`0|K=kS|d*`xg)z;LU^^nt7qm<J+*OYa2wslh|'
        '1!a?STx`QoyT+(`iFXoxCB$0r-))3{e)i;K&a)Ffp48d<li4vJFDEB?v0xd<a(>F|XHS>!X7kBnb~>-TwR-%I6P{1s<4uci@%@wa'
        'cTPUc=D+fMB40hJ#`(!_`rGeb{`8k${`6|{mmhz5^WCe-Pp^OY%kTfTm>qA=Uir9OeY)1()4-gOGSs`bA*<kYEZQ4tDFvScyV9#G'
        'L06M?=xnN0g>`np8=peq#uP5E-JOJg^XB!dH@6Z#SrvxXySLt&GqR+n2f`}4pjeTGn5wH%DOJZEON-$p!>$t6x<}h`@SHzg_Fvw-'
        'dG*83lka|fbA#kDS*QGf>{_Q_Q_9v_LoQd7LZ}^DTWv|DV--^Ll$8!fD}y(Q=Hj`MONlC`d&~a%hyRX0eth#+{OzY-e%_%u&R8=r'
        '0%c(PN)cwi8VgUMGxZ1yY%butQqVn>#s#aOp;F{*uR#~aGcwpupZ!0)`r*}^mp{Mye)7|sAOG;?<)3#bP6)%o<F_g^1R<!k%06i4'
        '5?7{@YSl$M{J$riNcHAYx54#NyLZa;jB$VZ^#AGQFF$<u$6M;XAsW*A9*T=OH=QF4!$6Z@h(=pdDb-YxE(Tsu>%d&_Z0ZSm#MHbq'
        'U8$x&S@<`vUVcCM%d4MnQW?@_Nasnzb@*E0B7JqLBo%UvA=y;2Q=NPW9J97As#G{tQ*}~YgZ0Klo9UC~{vSWS`F?WdEpJly5bcno'
        'ggW<Ta%+WE2{2BZjf>WqT1!gBYY(-rP${ph<*H3jzFW4j7E64ONnZ(nt~OAYpI`pzPm_Op{Xc*H<;|<{aoCs!oo0d>>sE9QJ(D5j'
        'U13{dF*4&V6r*Ex9d0yxn5*sx2ns)E7)5J%<$mM1tp;feWf*cg9BNYuejM=}o~DuQz2_2Px~X%9@xtv_%PO|)nn}F}lT4}_qjM$g'
        'L3;e{KUNE|djJam3=E((OsuZaR_1_THeb1zU}4P^U9ycUA&fB;J~m=ybn)557LD)4`nJCT{P^beA720P@)oM(Ea{=e(Cn-$W(5~*'
        'Q;uN@Hg}a3ew)0`h2Z)t{3m`Hdo@6mp2ReC4~ahABqo#T@pL(v{Ql(QaL^sn`w|HAOBpj<VHz!a_;LI-sGJPYLQ-Bqw;YxShCl|;'
        '0>M|{At$ds9q5$P=@EX)^ZAtLBN78tyCH4KRwWIs4mD9_XG#IgF2-1q5Q@U^?8?@tJ^T^^b+a}a#adVLx-@rRp-<;?L9aEREKZMj'
        'M0o2o4G9m_4KNd{rS5$fVAEQ_oB|K@NFH#kx!QFRWZp{7h-&z4fj=UpV{Cg8{wSXw*LR~+ual2M!HNsy$A2Pp!qyHH91(_^mhcpn'
        'aiOXJ2xL_B#n)_Ox7EtLGXSUV>Ymc$m3Gs-r#R?hfY%T<lj>ekHl{{O8GbN!GC318B;^1)#6UDqsgCJ(P$J+okI)B7v=7N|m~>-8'
        'bVHMlKTUHwF*ruHIylITV9Nj$Kw}<L?GdSn1GU-{Vr%jVo)nHK0~>$3dp}c_>G5y)V>bUdCb)8D2puGGaG1&jGF7ntK*7FP$MD;|'
        'vCAR0R4Oo83|I&S$H-o_UQ(uF;S29A_{n_Mr{k&u!y4lHwhMyywY18i_{18))lmf-292u9a4ulg)@G+A@Dd=9#()rIp;zUTrEYi-'
        'FP&-0T4$!S5$U}NY7kB;-D2)UjldAKb{fDd1H;#jz*-dWFvgdOB8=7n&$kGu3<B6XUjB4FpB^uk`RHgZ_3D)cFGpl|aE^lt18p@9'
        'W|~}4;1?JL02y}+{)%z=T(~p<d7yc4Cf9)oG#i5mWs=SO>B9g0G#^d-$1UO4PmRbQw6{Z+n!#3~7AY2ls04By5R9VH;NBT9A7~!_'
        'gkj~i=Fmd02xA6O4CI@937@Vy3n<L{JgKwe<viErXh5YQg|{`RkWBLtn7x6JI;~kNs7-2!@>SUux(>d;l6{9tVJt;)1TBwMxprTv'
        '-_IKS`C?3HPlIIDwV;$_u{^}lxqG3a%o&<YP$C8!w497bsA5-KE!nq_TTaapbm!A`1!65PYxyQ$H9COdX-`cx2VrZW2&FgH*%Dl^'
        '%7+#K-FvNoV<tnrnIpm}CD=8nh-ewtxUT_h9@#kto01tCgEmepuu+ZJ6G<V~yIyoi+*?*ww1y)hR|mwYP@E3;*{um31Q0B}-rd8`'
        'xz2v$`Nz9w`qW^iuXcbJWfP`Z2SDD!+ADB8f_Asqs;=6Cc<VxzB~unk04mTGcHG2T?m2)vWczfoL)ZX#oCpvXGW(umk4e|An2iF+'
        'B$qRu)NTbKx&deLp&CQo0pR7#@m})ZEp3zHAob%0H3tv?o$?;4R9&kEj5QFDaV!o{r)z{X1T6p{zz9O*Z7sujM$&w*0o*{D!jQ%|'
        '&%oo*4PzKiv3r}~3athX)^If;JCBic%)Sa4mJfX=a@JUDyH7pbOW-w_TmXxW^9}@^Aw?Hp6}e~VZjV_-jd@HUPr#I%drlx*05!#f'
        'eGmg40Q(kly@QlSd(U~6ls|Bo;IX&!{C>>UCpSn^0jfMWb8V%A2w`>;8yDeP;No?3tQ7nVJPLHi0<=>ih;ALsnE>Hky`ShCD7mgo'
        'jL{_!%%NNW#8ZwWrHbHRlPEwaF<1EfU^_+wJGGLAF~Dcu3-Uok1Go$!de3*HOGlg+d>8#5oNcmF>ge6N1jR1JHAc(?YGFuctp`m4'
        'w2YWp05SORl)DSC1#XtD<#u10*Kuf)+xzKaF`XTc$PWBEm`#Ov&MHymN?aw`Xte4v0xKp2S?!@r4L(K{m~nN45!&J$cMrnR_0{54'
        'Ic;xwyN>wXPro4K18B8%LTfY5+}fNMi^;jS(@qjs!EL7adBsSNPfxbqyK(2wg`u3kFGQ^kogw>8flutF%BNp{^Xznaa=M&c)PzzB'
        '>g+o|2p+$9k5T8t+HmNt^5_{d4=K2f|Ja6zp($MzW95Opy9Pb8@EXoIQ%&n2%c;qb5r6<zOaPGYQ0iJthUu=E+}SsSCCuIqe6!bS'
        ';G08~bW<w$U{IS3#sX7ga4{$&s4omJvjfw~t4u85hX-1XhzyMY3fF9G^Ua$T;Q4$umv8)E|7ZRC8C>d`08Cfa$excDym{&U$q_FZ'
        'z<SP;#W7~>-E4VX_GnW$BQ)FSsOF3@NnQk=7qJ0kAT-|@ju&14Sh`h&VuP>&M3jK3gU|=WXsv@;rvm>uB*@xCL~%Bm$Z+|o`3x$x'
        '0;Vvqy1ZOtJ$tIH>B8)2r8rk!x~zDc8o=h6^Edsk)qu}U^Ekift*Z1YO1%&VG{xNh7lb&s*K38})o<YiczUv3=Dv)gzq$DB)*MG-'
        'Ojqt$0Rz|{5W*0O0hIyuEfvi!K?5s-1(O64pgYyzcBz8km<<A5oBX-kIv>(zKf!$VVI{-4sMj|b3~w^H-A03l+HCMC8xFQ+VQAyQ'
        'Z8je~)CPpRZ$h|O*sVcb)zkA2d2w=Dj;4!u++O74_5#N6e!5(a>g}MyoPG8Je?pqSpMq<>=m-t(UTkdXW-EYa-gxv0i(k6>#FFRl'
        'v0_I9&kV{W7K;EpY*$+AVZ*xjvW?C=Ak|_vf3XSrnC<fM@)Yr<NqWm$0q<6euyeo{pnktbH#*$4b-j>*Jb$u-!1Anu&I{Pz%F1q1'
        '<CQJd$tK)Smb2N>S!f*`?kXx@9&DYp)px&|{PFe6$;&rCzy7zE-~Bv!{r#&Set!M)U$^`MSmZKKj~3?}zwox>)1#xUC*DJ^WCi}^'
        '!g)WNbBF#NSAO;(FP<IGmd^k=Pq{st9zR>Yn=YQsPmh-Xug_!_7ALv#_IIAV19V+|-WgQges#`E;8}djbVY|T81RTHxpd&Q@p)c-'
        '((&7Kr-Zrw+d6{ZL3P?RzdfEUmeV>COVgnC^gtcpo<UfG_k}1!MOas`+t`7(YERq%(sF5lbe0o1y6mrrY<$jbm&LE)=8Kc*F$UC6'
        '7y0N#;V$@KvCK<;!T5ZMrd#h^;SbE>>HK)32yWLD;J;^ZZoY+U*G_yTgMrRl-%73UXkZ9lMZm3~eQYWaTpSS?L4SU><8IC?*;B60'
        'fs)k>X532#V}N5+y(&#g3Kga2Y;)ZLYb*bDo9%9W<;Krg&`F-oM}TM-7{!}3-i{BPHvE3N{5XNrY0#tX4UoD1%ExW84Xs@P=7jvf'
        'Lm@YBbZL#PZ0Ts$6dglpxdpH%li@pJb*1+Z;7Eca@6TrH%*OW!+Aq_ecYFjExtMGh*?VTFsxG|(>j7XlU$nte1*~i(ENKo55FHEI'
        '43cWF^oC8%2vFc^XJ2rZ`@G2DM~s#|+@UQ^Tb-RxnG(iPboPpUahMjJimpbdO5Ww@lyA1_Xf5%D7HsMvz|!;CiZeX__TB6~fBW~p'
        '3lV;?{^l2(wSTcrFT9BT1&oegfHMSbjQN&-lO?TumWOyDYAkPVYpes1|Kbe$n00#S+r}re<+oTS2m4K&Ol-MJHm9m+izVk$!OXKL'
        'b73nvLc$`G%$>GPKy>Ko`IS*@rfOI}k7m#zNt~R_7E`Gd-n@l#lM|YsrT-_t`N`(nzJ1HbJcnPHl=&3=d#sA&2lpgFt%P^S)I!T4'
        'VU<9>tSwq~S7I_C07b)Yy&+Se$vN26p@*u1vSYmu8!!$VFb*3q4jV8I8!!$VFb*3q4jV8I8!*0*4H$>Y?V)mesN5bZw>vAh8|mNi'
        '$ui$Gi!`*O#@X7Ej>ch@0=QyVtuaD2_-*W%-U<wxaxOr*34stn5p(M*;=F)au0wL1AAwwFMe}lec3=)eflUz*LNRcxFmM%B-~<g6'
        'C2Y3Ba*A#ydTT%kd_zd<5e^L0fHY`XP;E%6dX$gf3YuS@jyffy@cyCIVjmkp(`#}b_6)2GZmnIaNe)!y+%1S-C&?*k0A(?EsySM$'
        '8v=A3l1H>Gzg?N^V!`jr(HPvd$_z4p$3TBcV!QKl;>%g6zQLr($tlS<wGcBfzK#}tDJkb76es!C;elKXV?tqya+w}UUacR^K8#8g'
        'hE~oh(1RX9&jJXhshGFsp(-YD$N#nUN~-8!q23!u(7Nbd;^F}!J$U}8P-poQxaM|R$C)Hzv>n{}R#|zb)*W1J>jBf@ZS`_s(Ze$&'
        '1&0xWiJ)Hzx)gFxvfB@U5MgM?WJ!hk+y`vj#+b6lG~^0`r7Fav5vHq#)ZlO}Owtpas|j8gU<oLcfeR3dZUKhG`6^AEnvOd~yGV}9'
        '%q?eib~Fl-<4`>ArFk*ID(3DX1q1tH@ndkhfU6+zIz|wSf-wW!ZZ~)sZ)wevy}IXdOS(<GTBEVE1lriDdNV{mifXVhTj52cGEFix'
        'z?LSv+z6N%(<L#?d*8un4HmivAo|sIJHxT(G1)FAZB!tg25k~^;XvwPbOrb(B@i~Jyp7<ZCJ2s+1i+hs1HgmGc+d{~w)7&Q7K=M3'
        'Q3pp8H!8W?6W*<6Q0$?}N^o2a&=o!aYTbZSfuT%_m=vcfl**7xktEv05*(rd$f#`*Tt9#-jH;OsvH9s*x|13F{m0$nSzzQr8q6_j'
        '7@{VSHSphV8bV~^N-c1x8f(ggFzzCQs3AN8uo~^yGw7PJW8%pMO}Mn<*)bx~(G8--G&FO-{qPUj<{rRVYG`tH8SCdvhR=5nkEPHM'
        't`HOq{Bdd2#Y&1C1NE`(6b(Fn)<)ye`5vLm0(HbWUS&40U@dYHWY!#j4S0u6Rkqf2IhX1X0kG7`Rv>0hnJW~ZZz0f4o@~(hdnj0l'
        'oB}X|$2wv4l%yA-LlhB>5<8<?%UHT3=|<2Kcv+x*JlaalJLNi=b3dBCeYYGnNw0@+qApoZv@!@Kf=;f&emo2ylnR$stM>pvssi}{'
        'L;&X$xL>&3u3T>xPUUt&?Vc|U&p3p;o3B>3zGo<OBV{2#0R+^A0tBc)VK5d%a?LDfCP6b*3*=)+tISm&lWkL=*tyAF3j-Ni#GHgP'
        '0-GWxH{C&bf%`C5&}+?bR*3H&*czBMW6I&0!C;hjD%6T4)?+fg&-LB(m?!@TZq&;|dxj)(zUZE^&VWJ{OVnWT0aO*Srug71<(Q)L'
        'u6tM}NC_g9&XVCnwA5x?qIKvwhZeulP3QvLcu?`Xsm-+9F(o$JsPJ=7fbiTJFtTD!+DgHx+R(Gnwxr+!14Sdi_ZG|z5>DTr%;w9<'
        'qRvjnt3!kE9^Rm9GVlpNsUBguTBR65Hb|<gO`O3pB2@)u*gQmDB`abB?}iqZF~K(U=mPkR<_&=~Y1oG~tpvCNuuG-RWPypGIbFkv'
        'K>rh<g=dUQsR|Y+(X$%K<iVjKz}_I)rieP0%mjxST1V${3YZ6HJ%XXZk|rjq_%{T+)*>9KYgowuS0~3)qRrB6!4_6R-NuBPorq5z'
        'PdPa|w0Mb1@QCJ34l@9@2x!kqTvP$729m|3ag(xU1z`lTs3Fu=;pijKZ1iK&oGJNQp(d+631bsAm|8;6lWr@n*q94Y3`;nM%S@nX'
        'WKE0>3`v$Rz*3=W4x!NsH?Lrr;O#pEleEj2isPGx7OjGk_730E<7z%aH(6R^bPWWp0}!B+JY4j$m#cW~#AlF&ii6X+dXqG=tF*rZ'
        '8XQ|ajBUubLxlnf;jw^!nv(%!G?jq|!LePFx*U*c0Vz?jh+-Alk`W4~O#1M&8^yXA30jqgOixCyIVLEvQj%gzzA!vihOdV!^$2~d'
        '0y!)IfD!Dc05mEPa?Vh4E;mUgyPrmN-5E8Q$_B&)@(Y-wVzXgi0A@@FH7dq<pMm`vC}k+bJ*K1>M2(_s#DV9EeRQ_gIo~nuj)P9q'
        'cW^N<2POGv2&NNeBxVO@2*Lv|>MVSE#S;M16|p)5=9W1`5VJ6j_txLAd&$83hP@@m2=*o1J*B`No*XVpx-BHAJ4;GYdzaw?v;tPm'
        'g-Obc@DL!xdK4XRl34Ha$ym}z(_oFTkZiVVEj1f3MNxKNG^wVD|FNto$c_}iQ`v(73Jt6ZO$w4g0?!!)F0&$gzb0!oF`lCVu^VF1'
        't`}7-gffzw=>eQsNjkoO>ih1%`kPaDt%K6AB)WQ5$rY%a*WF+3=5tx1kMGO4MoUARp(V>55TIdVno1aaPSxr}Yy}=f560qJ25y2P'
        'LAMiBoE!8>Q^Q{aSmKqAXkt^FwE9KnsN`jRH(Brc8qHM?AIHp+Lg?^}t`@)$5YZ&|2F@o22iyl5m=W}X2_URd^ezVlE$@=AvAd<a'
        '9bh+_hTvXh5NJsgL6@Q0P$YaimM=C$x&S_JKyWRbJ(R0e3sDiN@v;Ur6kj$Z+W8inmD2Ba=rEfwSkeb#L)>%O0gaf{pjK9SfRZHC'
        '9_|x<$Y-Nq4sf4PHt&<mx+nnp3M@Dz*9zp-lTFrsQjcbfUD?SvNS!k)BZ(_ED)_F!>>J!t&D1L3f`>U~UpfE-C=J1lC|3aiK{yJ$'
        'ice-tuyc@?PnJLnn@x73+<CCFprvaWP<a-5kYJRyvns1CGXN<jbxumx+(65qh-`I`);_EfMXvB{H^{cCFikeqrqdIF$zwGH69@Bx'
        'r3B!L&QPBij53s=atvvLEp>J1mEch1q;dhpj;%K%g(v)45;t@!`EIC_!hZ}N){TfN0c_gAQW01@_yvPU%0?-$Gq5*s>EtZ@4=65X'
        '6(k8T5K59|ci!l-o~i$&=EXQBjf2o3mn_B!vO|&J;P6j~MP*|Vc_3UXz%a^$nuE5042YmjI(qdWsi(p>%k(Z!k0<zPH1lAFY!fIH'
        'T4Sim#>)=ZVMzffR{~{bgn1vm2P;z`7Kq?B1|PxXBmy`i6!&Jij;3R<6uL1a5mqPVY`}|K;{cE-t`>nHI@=J2K*I>$-{fRf<5=WK'
        'v-CX!?b0^dTS&B9sdQ4q`4CA?CWe~;K6TLp2^wWd3a$<e28-#Mt=1-OAheIw0d(kM@B~mjoX3rVZFV=0hD)&C!OSTfrEvve1`reo'
        '2Ow~z`JflTJ_fKMd8fTL2~#D-1RZqiUc-y29NNud{X@LNVzh)lSoIg`0^Hz1n=4E|6M}V17=tHWDaocZ5LW;{@KoRm=$>_)ys?t>'
        'wdrOX{FOh-CXgMoHHdbkyIe|cl@ijL07E0}FG3ujfK}o9dx8ImJwY(4m2?6p0`G}Zz$-V;*3lG@Vllp5Z}4=!ku3z0JT~4+%R%i|'
        '+#->allqOcoSn2;6(=?byyG2bI63x!sovix)cez;<#e(>GBoPAbaaDBBp^LNzzqAUviZp9Dye$LWC-Qyl~*U_z|}GcWs`iNG#E%y'
        '5HivA8--h)ni%sDDWpML>>xWp?}ApV<Z|IHL>>UI*i1^jKv4XEiE8kwO6q!)TGn76z?1n#p=KYBx$SVLU{W-=lfiU~z|)8V2}B48'
        'Fr^C6Bk73Rn{q()2#fF%U`KH9l4dF#WUph!J8qQg?1-<(H(JUgKj<m6oMp&`0Ih%wL3UU++XPZlYKd*dBb6jiWgh^%gtUloxiv)a'
        ')!xb*g<BuPz`PyJ^6_{D$PI4%1Z>vQqO~KyK*53V8+BNxHZ>Oq89fwG7zc+Gs*$s>z(IHmSQ;Y5&C)HVZz0<l3JZe;11=Wgf?*g5'
        'J5YB-=Mn&47|uT7Yc0Z%B)tIEs6p>tlmw-e))WBb&6bHsbg~#P$=acrlH^DQ?h0`Evb~@Kr~*$1tYs=z_E$RqMO%|5LbL+<p;ejR'
        'SO(RuHwU8C?z;E<e#cHyJ?O|_bBQ{br0F_aBFUBlZlzd+1+8{_JCY=>gzXXlGb&KO2o0M^!)ti9<?j{*1PCvM;evlp1=^38R1GGf'
        '23H^fHLh7_urdwFJS1j=7-eFWXwF&6dO0b+tynw2j_j`($_E&bXn>Y%gHnW9U<5939+*MXSpmfY+czMzo@#{+3MT4UOF6JC+qufs'
        'Mg$x9T=UV;(d)W7igxwP^~Hgzv%}(B$HBmt=O0(cNIqWe+H!Rdh#fiGEBqi67`jGW14RLGh8qAx2R=y#L_XRmWgF62axxBck`Z4@'
        'l#NH>3_4vsbG$jwvT=z!Wz)%~5!rw?yW-q!^H>aWI$-6sl!>J2wT5nb51`ixUWjBjL~#N%rLaRB6YY}i_lsrY`TX}_fMb%W5wQ?o'
        ';q!o^QkU*Rj<O_!YLcC{0PRrH4CxpknhIGtc1E&?t^hZflFmHOxLC8(<u0)<ouhw{lk}GbTgS7VOSpx~uNsl*-Z-q6^$wE-B!_^J'
        '0K@?$bCe{K1D`@z7I47CAc2v6f|9k?0A+3x>Gzux+Pmd*A&klg^sRt04fG0fL9b;4o@|P0Qtt+aGm&Zv-U&?&C58$?m6s~7CA~|&'
        'FHOVFrMf}E9#^W{EMRgM%>8Nr0Z9Og3|dlYau}j{)^HlG8EtfvGk|2Rk?mv9cR7ZFfV1)^h%+(tU2O)|Cw&JG;Hts%xBHr*3lZLL'
        'PEbog*nPJ4VwcBkK7G47mYTcdxL$qt$Jc-Q{_5%Ol`>p8t^H0?PJDd&Uh;~YQ_p2~dfd1@`;`G7kDe{_;@4+K)5Y@Hhw1X&v!8x?'
        '{r$5=&BxC^yyN3%xhxQp{@b(Fso1l(e8`Ap?b%w4XR_SW`POOZi@q*bS3fV8{QhKl?PU7dvEWsslcCod0^*U><@p~~sMw{Gju*l6'
        '2>4DKrK~%!Ah;xV`GL!AX3l>PY1?|c^2xAlGfcz$Hz6sjDII!b&hInU^!V+hO;@MNS5MCQ`1;o^mU+HBmy=@B@SZM4fH-o4CN<ir'
        'XmhrF^@aJkO>&!^tlG$Iefic`Z?A@&*?zlf8v^R6qxIihd2#EtaP_s59dBIhdQFBtSx)P(7h_jeZ$0$S^S^IR+H;n}RukFQEW16g'
        'um1Xh#qQz$Iz3)>N!gs2UGMpwY*yp>6-nREj%Q2RkF~u_O13<jum#A6CTn{%-`p(Dn*OeB^-R%jFHNw{m~WoIx_)!lh2eipmv@_x'
        'wH3*w9(Ne?VmjG4Tz&l&*>-Tc3J>>K)Qw-c-3YvLPWzPZFoNNzabJtup8d(XGsNV~4_|YD&)-dj=d5-wHeOUdZh8BV<YddcUp3vS'
        'ydsAh^4aFmedSQLzvLK^bAGyVj*^_nM_1#(^OL+jA9*p;X1fi~$x&Wn65fksn1j=QY=8V^%^g{+tBz-@3*7ia8}D>&!Z)3{CVNEY'
        '*D>5=kGT4BBbGsheZJlZv1%qIwe8=7@c;gd@Skzd7i-k}+oexDx6|i8{*NEl7w&xb>MwtpeD~v@fBMs_pI?1{>EY9|GRZlhQ7%VA'
        'v%5IO%fC&fXUK?4+<s(qJkqHKPJM+rFZ%3k!@-eGJ<}7OtbkgE?VS6-t52=BvWzs5axrK(2x=AKMGyNa-sl?0JDs(1Hg)GaYq|Ca'
        '+LLXlL27uRN{?C{I5bsSU~?VRZq#L1lFL~C0g(QM9BYF1c>(^Kj(w(%c^3`I*3F%yDcg(HHjJ&_f6s@TTb;E|I%{(Ts&wTByL%<9'
        '+!*0wA54LtSH+X;(8(&t-rz`#&A~}apOm#P>@hDfg;q<@p@*VOR5s?ghlG_MOQsQ4!boA*H|a2KjY>+I<4ET<s~hygVS!ra2)EbL'
        '>e48ZJL-&VRMY0`OjwZ~kt<c@DZA`3WvO5u<SefWkWOn#$;%E=Bb(-AbBc4Eda0UY%sEN{UOhm*D#(e}B2}y0@ZC8(Ig%#33r)_6'
        'JN{a1GljG+s>Kj}g<(0>oPm3+c2D`LI5uTIKu<gzpveUeFveI@ZJl$VjPHj#CU`yTt?`*<YkSL9I(5LFQa98N`KrgsSH(D{U=0Re'
        'Txlg#08{C2g|F?d>p(yZ@Lf$AhBeq=Wruq;2zFXdCqVrIr%%jRJz|r{vy_#{a>!UcSjNgG6TS9NBxB{3*OtUFeXfjEG~*mO+8vpV'
        'Yj0fadToF|BYZuTjFnxraELb2uE~0=jFm`3(!nEr^90uQ5i(Y5D?%)=cNp^*m9fGIECIEcyR6!sGgh~<xI@Nj9~rCd#d_e3)xEL#'
        '&WzQ)k@Z)Qv5MviWvs9idN@l%8LUxJlr|=EY)~s3qMR4VPOgF1#-^+~8M8VpEqx;c3{K9Jwp4<)cg|RCqx}cK`cEfgwN3ROfas4T'
        'tj=17-!4)0miL*c(rPSGrA$`DtrFIk4g87k#Rq3XQ!6d-a-uAj955}iYcOGrLN?HWW@}A+|3npyra5divfI^gO{FKw8MaYU54|$U'
        'f#f31nrc)@jtm-Z(kLYw=xDLB#j1RriK@#a`9Wy%K2udxT;dGp5nPa+nl4F;g_=_9juqAtk&EQaR!}9ygk_eqZVbh<a^mHoQ&qt^'
        'e5tdTuh8HkA!#I&WG_0jpS;{@Ag#Y`>~PpnIbYxlvxXXmR@fd=RgaRY@^(z;dvh!;A`2GGP)N+aN+;Lqq`6|sR?v@<CWb9zS>@~)'
        '++B{~Ye}Np6WLmYcyP#5Jz$;+E(q}IiR7ukXPlhzq41gVRLP8U`()gBKI8fu7rR~?V9kIbPbE(UQIjRI6n9P5W96wt8fRU+zLDrl'
        'T-Qg)Q?0ECUmWf*<}WHwg%LzY8m#aRBe-*(>Q)wa$W!ehPjzXr9y(8TUtqp7Pjzot{q*xxm)zbVPj%}&)g`F^06_og<f$I99Da{X'
        'm29cHa?$7mZL0FJwJv32Lkq@rU9>#RC8-*lvc5(YY7bq>LHKHubXw5f!RbSDf@%BMROLrx%h7h7JtjK$q)9c)6*iSSOoogtQIYXV'
        'y2Z)OOYFPn-fMJG`lH3Fzs_7$qOr7NPcYt|9M(-GtRBO7gX*mn#ADJ}P%p>vrKz@bVP4&?R+(A|hILO5kg2LI2?dlU^;~7oVobSY'
        '(xwLlJum0A*`^@<eWZ~cRro`binJ+!%7wP4OjR1)R0S2z&R7MF*A;(lcGY0HL(6kWwF9h$5Hi6DBc^j8>BL{)Ckf9dbI4SE=1o-{'
        '4j|=VlyoXJtpFmVCf&U=#OW}C#+|wxYA^T{>9W^rHm3DtV^!6BVy5cR?r=S9sd}74fYKD($ET61LV$+HO+bvFFIBaR-p5@jjj$u7'
        '5pF@8lY25-svxRdRpHI9OhSCDRFy~*th6co<_WCp!>6j&Rul;k=?-K5l2TPN0w?#N*?5N$+&NWsD~mg%s`iqqijS76x;HZ4y`}2D'
        'xcX~IRfR*UYL8p0_J#DHPO2&mlZ<`Q{Jm|d+GnClD>v5erRm&ztX4Wi>QZ}embewC@rTMJ*X!iwY}1VO$kKUDF0*l5jMDk+ZnuZo'
        'RHaHTaF(W8x#%jvDoRgW<@yDV+Sw`{vf<o1L3~&V=wFe$=_t6=LUvzgqAH9fs`f>b_n4^io?2&zX>l&8qA1H=`{WB~p(?DHWM^Vg'
        'v0+i+@R~%a7$tILtD<}8M3uChHX2Z`Mi@eKa#47d-uOn#LD!m;gPuhn0q|3Sq(vKOAN3ZiWJ3>$sz=&VHL74_OSKMOK;sKjQ(3vd'
        'xrXHB;^Wk;ZS1>3>@vB)wF5vUJgHoQ`v~c<rRtEUl020TK|hr|mDMIBc&(&ASDwo5;P!S`KEv+FXV_chGmO?xWlNQaYLYcBq+OHs'
        'NO`KYG|-ysX_+r^T^}J&wXz~D{dDdy<}WHwg%OZXKJ7UAcYOqR%~RdZ;tqMLedMX^<K?OD4a|3Msk$$${tEI`_K>Igv@KO>P>y{8'
        '{il<sdbDEr-SbrIURDdB>+?4(_LHbGYK-YcQ8!Z!D>!x|JC|Z3+q>N6+964-SP7?E;zX?E8Y{W=Bqa(e_g?+I6IDj(vCIps#{lbb'
        'ERhxY5({->2%72@vx&*d9U;_n=yDhkf;PFqpvBZgX};1nRabVaZ?9$Xj=NVO_~f|hq~xv_Ik@Vywpp7-wb@#NYUH_8gb{ogqB?#c'
        '%;y7Ss$A{Wai*G9x8Y#Lbkd4S$a0@|$<YRun**JdP{ssMkxA<w#0+cLTc&Dk$}&(DzFgZL5hx3@ZvZqEj*fJMQ;b$|qeM;@WiW)`'
        'b&ymw{I~Cc%OO+sNPX4Ec3mcikO{dw^w@HRZ<f2Cu&k+K;dF=d;u>1FHp{Jh@aEnivU$WfCKK%^W~$Oy^G9G5asgVy3J9$gPh4OE'
        'aGzGT>qe4m>0{7cb1}7H1{D`C+jw=^I!t{%SG5WbhiugYW~(%8{>mx&FE?8iG~`WW<LAp(jrU$kPVLHS(2lGI-GV!Br|7=$Y!!Tw'
        '!nne&Q*}-~R<=r{u?n6@fAa*^^%1gFYb!EI>pP73i^^7E1i(&#$lqZEcg|Mb%Hj^$s(oauoO-lu)xE*_&TQ4aq4n30t)eHCty0D('
        '^243Ht!<`f&Nj6wHx4J_oU_=F+#y)3vAR~WU0e|WcqX}>ulW$zC~$(i_f{X4V_#_h>7=VJvHb_&`rA?n!MG$uuD>47K0x2!uH5Za'
        'v~($QT;95S<)^`bahBtn%x532PWSNe5fk1|<&w~qCtF;O!0>~75jWrpuPvc?MquJqzU-=v+_u&HZ8CUso}KXV-g9_*jF=l3qW2sr'
        '!^r{<s2EevCM5Xp92M6r$xM}7vc@Y)rBmqz7VDZ^d>ZzU!!u(iHcg8vOVvW9=(RY78moet5J$x0ta>kOEoU!RgXgZni76Ma@mndA'
        'e5H3IhS4Lg$&_N7<KkPW!NkDL_mVW0ST@iDzNi|kY)%e6%2lb_MQ2Pia)$&Net;yNmSTl?6EfboUPEa`u5SQXkQ<+CRu0nG;yixF'
        'Ecq<=Vdrk6vOcDLU5-d&Nj!?B%0&w`Ys^7wMVrDtaff2Hq<Td>NcancPpU{B*|**>b4|2SA3AtFRuXUQTx2c1Lz$X}PU}o6!D%>`'
        'G*@XuNJ+_N*=lk$nzFJfG6TZP=4k|YeQAs3U6OcKjoe!TR?t{`Ac@qt1uDrlsrwk+C~DOqsYWdAa>a)u)wPGL07L+})SEdZ@jmC4'
        'Gk0Zc&=;J<gR3Oj{O{A}O5(X4$sWHe+2eL3d)#f3Js~}nqmd#iD6m%E?V7B|O5&}gLD<zh?nnG`*7XsRcxx-Nu%bJR`HM>8kq*X7'
        '!}+_6;Lb_BTUp#8iMNj=o`1X~-o3&3&LrNwq4igg#B+xv-X|vUhR;Us3++Fl3lcBU{RbfXkCMf+x60y~Z*Cm_^)#NkA&qAqH;pGB'
        'z3RRHqEF|GJ$2x>G<I0jgy^!I%5)8GyVe-lcUWe#y1+<th4%LXB`F#F(i03>7tIAumQxD%?`pOqx2PR>FcUQ>p01IL(g?L=b4pY}'
        'f^%uwrQS>R(YoezE-88kl3ZM;puW-${C>0zoDHgHt$nZ_f2*#<7IkJ5dhez?=E%CL5VBd7C2Y$@Yu6G}g>x(IA&!g61)nV<`U5Cg'
        'Wyo1+!P%8hr4(qMAP85Bl|G!_%9e8PL!wd|K%*~v%HM^t<DwQ*kT6LILK+faWn%!~O9W%kF&1gZz(B_}Cqpr6Z3Qux;FGUCW_8Hl'
        'edbMgrYGR^kX;0Za5@1pHp+>yc9fxNSuxbV20Yc3t=?tX(c4^O3u4Wmn!odLcvCx^4<~PdZ()e!H3N=@6s!W4N!`QSc}yOc0^|c+'
        '3x66o_^L<~tl{E#^!5CmxcNi+?%~pR7HUkF_X>Tv={sn;hQ=X4ezx?T-;w4CyV5*<N1DgqCe1_1JeBkvL<JKjBC~6<9xHvfk|w!8'
        '>YFF9t`DESTU(JA!g+@=e@W>(837=cA*=2%f;*@0Ze?+Y^xZzvcj58UclXBTJJWafM%G_J`p!S0^qto<f@zy~o~xV~^>VC4)j%c{'
        'A9AF`!En+UG`xhOU{@W8zsGJ=PLTn=n-2ThfwwQH|Acz*U*h@?!1TA0RXl$$nEi?%x&8{*ynPTnI@mIo4g_pMZXUMXFvGn!)2t~v'
        'hSG8iJw{2Rh6v$$522fgIq{bcg2QFyquJX_pB{`)sl;C4s<U$rAHg+%RM{lkv<#+~lK7U^F#X-z7U02zN#!0dxuj8ka7Lcq@ewR?'
        'u^m9TXV%2Jbh#hIxX^sjCRZ1ftCeDd{vmJ}Xq+^QOU7Go*vJugOvoil17nkv-PWh8XqAgaw#FqFd&fj-4?U4=mTZA;P6k?)$|g0g'
        'fcMD~bBS_miLPn4ziox0q1G@@utuMhG09|4B|`X`qL-e3k%EiaLVII{s>(g)Ae|<9-7kOo;$(Kb;H!KL@n<=gge!3MVnYuv9Pc{E'
        'xk+SQa<^Loubkua`HKML1?La749&qxqE^n;mI^G^H-rSr#mHG`Og!bNVzW{w@LjnqP5Q2W`r`Cxc}3i<4Dq#BB*L#G*`zAZ)2>%g'
        '*M4ulxc1qn^XVo-{4d{rd%kJ&+iOBydfz{<AU0VQ%)ETicc*i~B+u3#@azpf0DOB1q6q@O@+!ao-^YiC{y%x>DuZBw9Mj{sqA91#'
        'p02)r3{{)d(>Wl@s+B$r`UPB}0@~vMm>6S|P#>*U+Oh+LlXkb%sS(44XmQ%Mm<-3p9WJe3YC(8Kakn7YnWr8}KyQJ(^GeEx+5A_Y'
        '!$MAG^W}@n*lw%tGP#sB!)xpJZ66hhU1}cLf&?^eF+QKNM0YA$&ieb}5Ylv#?!15;1XK~hCYo(JTDa%uw<!Cp?D#039%CT$+m?UU'
        'JGu8&{~0~QtWyp|Huk{XW8kh>M+#iYTZvUzN4UHcY-M;|d=9IEVFUIkt%9lhsQ--R<|DpE8~9skOxuMVfX{WZp(Rzo^Dz51lF|?v'
        'oS``h$qkIoC~sNWcBub+{`ybM6k4&yM~;Z!S$e&y*nNoxs^@e7n{>^4U@L@pOcr2Yh=`e4whZ*W)qlqJZ-aJLBEtlJ+hFXTv>ZRv'
        ')HDfD(*Yvclxzi&#Z2OX*6^AaErfC&>OYTE{~23Auf;RR5+azP^;rRpDeaA^%>x2!NiYE7V)+93qFPi%woqFL$i0O_{pV2sIjjE&'
        'uX`dr7{K6wuSnG9Gu3}+#|<d7>jo6saRUn7<^~k7F84(0KO(B}3PW?dChL*vKWk~6vT?`u?Js9tAEExUvZ4fdPj?ve7ghhEWK8gh'
        'g1f^A?ppu3oy8sMKYOVE&?DY#b8l?EGaq?xWc~E(KlGGtw)v9kKf`Au_XYJ2^`Ari=TQGS)PD~3pTk3k`p=>M^JUh5*0cZ6^&dr8'
        'N0*B0iIhg9QH8-Mt8s``OubmH(ZwK_QdY2n!if1<B}A|8U9k^Y|7n0O;390jl53|+KtyD$iEBoh^>meiCsalV<|u9CENP9PO-u}6'
        'sLKC$^`8c8j8$S4nSupsNs$;|nz<o-LO=!V7XS`H$be#+DV8D^;H_>mK-vS;e-bqZM?pa3A;2m0oB%{}jSAea0kJv2_o8%&>?9Rl'
        'i*p_3=$!8bl0S6)2M{B)7>lot6NLg$LPq)Ia<082bSu@w67X7W(y6}NCMQ$b+AdN5Q2+VN^`8iIm<2<soGl^|P$c*vr=kKEV-b!@'
        'aGj*i%>wF!v8gK1q!LSxmlW(S^`GEJ?s5Rj(c~0@O3%*rq*=}rs}ePwD!f!{y%dlf{1=#3%U$Da69|D}%w9Uwe?DIiZlgkSPow_h'
        'yw_6w0qXiZ^&bN}8_PJ$b?c*bf`K<KcD;5z8x60Uo=E*iMD_4E-o#y#^+@%fl{C>CrN?`4e?jZ|@b#ay6#*o9eTOlBN%fyqV>t5G'
        'j90J*MsU~q&+RPkQ2)7q{pa#xJ#hW!-q?I+KJwnk`pMUSF1x)${pY^*pM637ub}?3FQ$K}|9my|9}OO9EapJ!^U{^D$jy4iX882x'
        'W0qEIp{Ys+D-sybFq9}eh~T7Z@yPX`5)n>J@sY@BYh;r^Z#8(>6PBOS>S|G&5yqpT8VX0HeD<9cbgLG9sQ(Pre-1^D!$TJj?W6t!'
        'Am|H75^$Tca!0E&ja0CKQY<ipVlCicMBvwOGp(tp0s0a45`0f@_E7)1PyNR{bp6KyDLJdjMHS(|YGJSe?-6`rlp9Y<?K)7k1;Lh$'
        'bHF|-xPoAwjNH)sko6w|jsrKteCKKcP)$N)R>4~hFi|stLT!W>Y_^~&sY@^Pp1tuobh+I6E3N;4%8ngoX%rFnb8&@j>Y+7Y;?4nZ'
        'So&D%6rtt#0RYPuNCzy>-bZa2*gf(?oc~Gd%QtGv#gKv?Drk<t59p9K6>}-KgvfR!F2w|62&mPp?x=K@bb9Fe4;7<qbgbkA84*?H'
        'ZoLMI1~>K^NJ+L>Sx9Pn2JDl(y)><WAs8TDI@EtYbNwe#OQy?JF4|(nq6M(^M()*X(dq_BRzVhh%`gezNAQbOebwNma^K6|>p$HX'
        '&}FDePC+tDFgz$0kT_F<bij%k-Ze>m$OY(LtR3Vzm@M~6w`>mepU-#x2kVgZ)2RP=xd%N-q46{Ie>2*T-uj5w!g!tF`WqL!UK_|p'
        '2YM>kH$YUapjM>KuE~0=`j1G1ct3E>>X*2#4`2V;Sdow8*EbA|`Ae$*U<9N+kd(D|7{Q(EKew{DL;YtD^`A?N_0aX7`(pFm*Eif3'
        'SwH>ykG`C}Kh%HjSO3`;)PF+tpG#c-0hs=w{`1w;f2`cjATh1U<=HMrECK|>M27Bq#gt{=qXQMS3U9GmD-1KRQ(U8N{;}&nt#j+i'
        'RjHF;H6xi?j8y?qnmhP#>dGQoCt{bNQ$^>XI2Nn~d!6#3{xekndEf%W{R#@lr$<MJYQUYV0R?V({&8Q0fU)FWG(BPTj^MScvfPVz'
        'K@Jhd1_%x3E_;{@!byt=H%do1uwcbBsr%B*9tr_!EXN1u3n(c*KP1;-Sk;uC04H^(QW);KX_i}?7y(8Dt|Ed2ER;e(BzTywwGa^0'
        '=&2r`$cY~^z(bv)5@>C!X$UPbJA_I=dujL#a+h<ktq{xYT!>~RQhb0yK(_!40QcVMkU_z+<}7vw?~bLD!$-<BAjgWZR6R^fK`P&^'
        'gw@D#Uk5?lSg}dAy0I}GAjT0?E6GLXfW1IWmJoidyj&Vq5bhjG7qE!EC047Tz<ekKJW?TGYypdNO$CXxHA0h&>Iu$EH2}5{yfTr1'
        'd8!7m%YekH*VUc%#<F##_F6u*5m*|&Uacpqd$Yi>9rPENE_gW01c0o8&@I#r8fE1Afudj!LH4|O0=<&%=)k#$Lcr&{$JwgnpU6GV'
        'J|yduv`kl@sSsey_<;dqb{rVE{>H_w*RH1}z41@wAc%-6J0^TkyC&<A3IS_rAWlf%Jb`t6ghIgDigeh$JYRAl03!f61}QOj7{Of&'
        '0k^ZbLm^-fg@8+o^}vOIdt>w62SM(Ote<`%;F8-r6asEv2+)Ia><j8Yr9wa$7Gqyb|4<0{Y6<~Z4FtN@b*pC6LW>HQEcr@AJvIbG'
        'DBg(dNl79T%3(=5z4(%<dE`O>lr>Rgn_))Afg~$-90|6YorcmxnUlteQ!EW^+nG#69`=<rl*v6rA>c~Nbtqkm$frC+0*0U<lT5)w'
        'v0JS<L&Z%9Ir$b#ao$HNS!TVP1Se&Kv_<-qQou&6+ZF>}zIylX|Jl>am;d?t`+t4;%OC#r!`pxV?(O2w-~Xrk>D9l!`pc_-{O5oF'
        'w|Dige|R%1fBaX)fBg9J-RtR}fBpBr{Pp-hzWep>|MBs|@=w$B;m<$6{;wat|Hb_9UvK@7e_N!Ves<sPssxn0;NT9mfPL2j7PHfN'
        'U8};rssU!K8W2JXt}COU#u_LL(N#5$r8WuYfOC~9b@&vIcxn*(YE_<UlKVMS>HDY#jAfF67-P{uiU=<XF(o7FbvfYJLz0eAfm&*a'
        '_sUsk03*pzah<jIjo@hMtE~pm*n}a@un-)B1q&7asGDB70VhNav7L_!|8`ZS(xWXNmoAcon2~_?AEFvy!6-t>$~X!^u6yKKn}<i2'
        '9Z4CY;Uxw}A?KL8A{C|n>wIraz7XxH8sJA;kEI+1IN8#Jsf}gzpkerH@wEt9Y7G#y$<_*Z^8`leN&;VrP)tncp&IZ=)c`x@z~HPY'
        '0_DVL0V-l5sCEYzV3jg(mFrM&1?uSmBdr31usKxIZS-IXjXtp&aLJ=yI<H*|1`pP3gGW5U@LLo}8CzcgoFbc>INFq*^jIVW7-g!Y'
        'DT2~XAF2VLtr}pQgHAt<Y5@2M=n=St{akIKOd4;cW3J~WPj<X<vFo*g++;HLsZ;|Xsx?OV>aNLptZKkYnxHksZ=S%qK72J`ZAB{4'
        'u3Y-H*S@4`fQ%rdD64vh5!|^Na4U;DR0H-=4Y;(+;9;u)_r~VC+tl9|S$_r9fXiv^Lp9*G)c`x(7HUsW|4CH?hEE^wi|HS#0bflu'
        '01C!BdZ=g1@Z4J0TA+WG64pnT99?SJkd$O$FpA_vNp^DV3+|SDedKC@F49*7|0%VmsI%<u&4@t0$x((BJbp(}!LD)*0pX_0fD#2I'
        'CxLW1R09sxfKRIith4J+^N7Iv>0*KDesQkXdnpe%rAE63so)h{pfxrb%!Zeevex)dQ_3Ln;Q<qD%NkRZrAlujVy;iF64$(su0f+W'
        'ntNc<s-m3#D{QzKxiCmEEN|6fBdQRTTvF12`w@#ew9_!6A7^Pjn!nES0NF6QZyH|9%Qbwa16Xvj2{5TAhPwhl2nO?nARd?$L!rT('
        '5U#xD)_w5R+Xtu)WM9QW8n2WC=Kvwe-buXECORNH1O`=Vu?iDu5vEKFl@SsJ9O$mXo~i?+M|;k6i)pcn3?NKVTJES1B=FbRs=Vy@'
        '&eDmLO1IVO;B<z^AObj*eujtYz~fX0Mi($wjgL>k#$;^h*1=a1x6}<)ap4pIDm);h@wyhE5$YNGrvac`57~V3Sphc)+k=LyjZONl'
        'fxWa2v+GbJDPcMWy$SHCku52sTX)IG0Yq&?2{rIhJzN^``Kkl(0q)AVwJ*0ikX(SzG~RrsOT&%b(P$rxX*`R3{f&!VuU*eo!UaE-'
        'vjQS&u=wAOPCS^bN2(62r2z~u_M0cLu8&Y1SXq(W8bNm$^A}YezzBi@RC0G&wYydaZf9|a>cAeV1D6)-fvW@e#^$@TRrf{KPro{F'
        '$?YAg1GlaY(C}G-eL?-FQysWO^&f!fABqECO>rPXFJtLg8iGOMCxU6<<0!!at4I-s;306qB--HQoPh1VvC?E^;U2g+uwqizv-cYp'
        '`25x6kFQ@&UcUMH^}oIR?&rzt?_d4!^Xs4gdKCgS>0)!Vm~18eCEt7%D8cDNn3c=eJP6X+8PU2j$mrr3fYh_;VsQ#qJ3W531QvNV'
        'KRp)b`|LR5?I*eN)$cxew@K6Hw#w1YuC>sCSBLY(w{51T&gLtgwN4|9CdIGTO_K5nI0g!xJuzu$99$eoY|7FwU1_gcre3O!9*^|Y'
        'BAky8sap8w5T1{u+~@o^NORbKFMpmaPLEh}?eFulzI*7-{3SK3jg^`;pbz!hwG{BY$x1F-h;r3&s#?K36Jo9FITYA37i-|->s~tZ'
        'j~x%_)sr@?y>!~6&R&HIfn2woOG8{|hGs>VbF&?;1YTatHV-(wP#vp#=Ge_>lbJw0z!y{I;AJlg&_-chW5QP>9#n~TkP|`zLR$E|'
        'K-!Xuz_XAw-ZRPmIWn`K+?U_6b^!AMKHmrS8s0+q479Fce!Mk^DK_Rt24F!`ko$Uo%)yb!>Gt4#`E7&3gNBjwwacyJESCV)2vvh?'
        'L)-?G3EqK+h-D=FMs*GPW?QP&#Y2kyGxy~O0%JLs12E|;I|CuRoc6AO;DG$HPsId8AvnMl$h2UUp#Yc?@Oe(@Q&a3CbVMtdKLD-u'
        'S!==<25BZ1tZImX-Ag?Ylg9<#B4j~^a^ax|f6-L3itausc6Ugz-y_9tNeUnKX{6YrCPPu1m_Aouez&7-i?ez>73+4iZE?40+Y%`G'
        'r;=iar~&aqtDTeeSSfaqCIF$w9VzxNXI&pY#lE&8g@8bJ81t8uV#f%qamrG-%c|Wu#eOS`JEYk6kYc~ISP$Np|DM=<cVGVdBI~E0'
        'Vt0pjJp1g+zb~kNyA-<_o{W7_|J&u*A1lv)uZ)#Aa(=O*8k?-#esWghjhc0c@aIr8R+YPC{kcfjFU)?1b8p#~Y*J_)p35t&j8|E6'
        '<j@mwBX|Ftl^V@>sMIxLjY7of-D?Bo<kn0km0B(e0ms7IDO)S$U^SM5v+fmo8ZunrSK36{1ZT!K`5G5XEv0GQiz8MZfw{8pt6o9D'
        'cB!K@=H5D6atgBvpM(hBIu-K(St|!J*kQ)m8_Q;OH%-?r<ZK<np^mOL%pBYyB_)?1gaYcw)fpSH%%$upYZb@zzawmx9CC@dI!U?r'
        '+Db19QsoqE$~u#+nObxTKWb%rL_lg%i-TwMhpg3SZW{q;#8$DDbUI=a6xsrE!KZPw-oRmmg7x!GZYsCE2FM{N&w>wz5cfX0ZG;+*'
        'tb&6ZYaqdv8or!LvQ5sA7`XsOtFB<0aGo9C4+B+l1FmMya%_fr+tEaN6&nsaLm#qlM3P|mMABA{oVCeCXFgNf%B%6tyI$?sL3sU*'
        'i(Ri>C(-fgbdeTOl|iHke%E9@Qrc=IjWvRqzIg)c`Uq*Ol@-P0g1N((zo@hoMi8uvDTF(W;I3(_c<3ViSZS+Ei}k>1t9yg<ooTCk'
        'L+huXwz}l@zVx(}R<LsN!>|^h+H^TGnp({U$b*1cv)GUhH5F^D1`W5}nn2PMjf(Z9`4FI2-~{{X9I-F7|8(|-UZ(pGK=!xA5QcF{'
        'id=s^o_&DAzg_v;t8nR3=rD2oCp#E1&bIAM=Ccp0v3_&o_z@M}Bg|}k+0{jYN?k+_IK!(Sy7G-c#jBLrRV%qgDsMeQzdMV8tFfFh'
        'v1!8-)8)tW2|OP{jAyrYZ0~XoKEcglZDMet!dGCiN(MtLtg25ex!)3{wSFXMm0SS{J99zXsK7Brihpi@|4O#uk!?SAwrOwKrZb7Q'
        'vtKViHaijKCtmDfcD90=wpAO1$@_Y8Ce0>-U1n()Bvux5cD&KQ&E#%2_id@`MmI!K-)&WqQVqI-hr>2Oy0rrn_n1%9RjLN|a<PZ<'
        'Y#;Ax+n{lNv%gi6ux*{dJ=;v!z#EQcCt?lTTP2^bcTbKK1bk4#el;iEY(>~JFk+*%v~CK@W|IwsmJ2GoQBjp{gIF<4+e^P3Ia#sV'
        'NI77{0|9a8h_>V6^W~gZbI>XIo}-tpGY;VyU?4QANom{3_X?Nm8#{j~oxR#v1CX*DUKFK6a5(^tu~u;1DGLVB1ZAqZ6I`m4B(%Q6'
        'qTst;OpjsJM@OHuFj`ARcDP4Tf#Nuhx~g0``5YWm3^v!&leL<Ot;4$mprs1RC<H%Bl%lFNb=G%SnH$G5xI{o=DF89G*2RsKRC8)J'
        'R%?|+zNS6t2BdZ2uKs!1sy1J=h8riR%f&ibwCxP8VU3IJ(HEUP*1x}LsWzL82Uh9%$;aip6>t>?cDlIY1vam4JjJz_=X}HvX|e)U'
        'RrvnL5qEO-<hFudXo3w+le_MxrD1)9kK-iwYW7l!w5qTL0oA3F<?7o4v;$=T9s&Z0B&P^8;F9AIdb;q_o2}>KSbv*J_DC28;Mnqt'
        'oVU=E>yvq=BF{HXQLZiJ=J)UO@w9K_t}Xb7f36L`fxrP)L|d5ye%XBGVqgYMQ-ptqpC^Q9HqpigmuhtJ88d}=1{mVE!W1y{-&Wh?'
        'R~zy#k9hOa$!R${qcQmu%RZm}*Of;<yqg`J2eGpiy|&)J`{(ceACRwbPy'
    ),
    'native_identity': (
        'c-qxj%aS9v5&RdPXEyLIKu1T|C*OQ@I2Z+>Fr>sGsb+ImV}<_Ri5_y;BuCOpvv!0pv&((}+4acE?EZO?x%?p8y7=zrMcEDV`tS4e'
        'dR%<BD8_kjea)rRVwEdiQD`=3PgR9fVok}L(iRVkaS+_Qh+Le@#T9m?wake!i&w2EofM~Rb7Qt#7QZ}9+bs`U-XB)GvG1E-Mma3L'
        'BO60X4~xT!jSpB<7v|`UGA@v`DnTNJ>YLc;h>LHkmeianRhp%kl>nsW<b&41B;7Y_gB(`NvfI?<k4N6D+q&?$-ffrb?MjCAD2PDg'
        '%|RX(>+L8{GAyf<^)qjloAne8XO((b3^MY1D|Pu7JA)id)GE#(XG%VYLRwoJV+~odkD|mouY=>NOI5ZYrkoWqQ4E=!k|r*v+EVC{'
        '4`n6KjKx;6ANkX2&7Zcw{8=6c;ri*6xKE!o!hhHuha$`Uuxsm0NA&Z8hjHDwj8_?T!I#*i`D8fjQ~;|WTeeou+WPEUX(36NWi+uP'
        '7uabROR5w?iJ=v$<PFDCl;cz*w~ja;4~Wg-aJ8kzU7~7LM8zpro#<+HW~EJa+K1E&#8q?IvPe-B6_dwZJ!;rfwO}pE$E2i_GpGjf'
        'QxWkntY!EgKIDdvTV&>XOEiS5EL0;oT%J6N97%0XoGwAPP;289<+7y)3X6I*R^i?x(wam~4TYWwB}|0^)i6EeAU_`EaGlAB2qGG;'
        'kw+9+2b2=kR)ew4G;b4{Q%vN`j>;u8aM3Axm$EovO2z?Nasee8q-a&yxvBQXTP{#0iK~{IE`$(f<HR<KcqWR?rY1V-n9VGxsuT%$'
        'zTTxSH_}s=us4bfVAiM+vRrxb3pN~ic#^))X1zWB^!QT@%itb2`!K=D>up_cpQge()&26V*8)~Yz`!h3OyKH`&b0zvtEO6$H3jTa'
        'LnAUwCZG&+Yauj4!6ok(y^2QO?4IUp2IFJQ)Jg(o=NxX75|ASs!HHN&T#6R;Rcp}>0k455>6$b*%2@NYSC=c<>}5Dyme$f(bP}Cg'
        'F_A!O)n{!$oB<455~!7fAXt=>WmTd91sgGiBjFJ%mj1FEegHweEy;vu6VzO=xoWG~`G{%*_N>{XQ?f%4kRDx(MuB_BU>jd;)nsjw'
        'S2n&-<BSa3dJ761WFve4zwml^=c3ayPW1vhKW=2n$8og-ufEJ!(t(iGj3gBjVGZjNlZzg;QNWnNDKLU6&674p8xh?+DvU~2PMSv8'
        'R1%BYDf4bz?l(NP-S9kTWu44yJKK~CwpbLOqM{Uuwa9ZYO|__PZHRwvXk7vCSmxSvZ(1d_*@n`dw%a{na3CPNiDmz}04qPfrsI)o'
        '@05r6q3=P<h~Fb_*__VslWfPgTZX6OGkzbgPCl3Y<9fS4j*q7iFh6--vd@5NnYP(|dGCs=W7E}VuAHBEZS=b%(+w~8OLUeh<Nfh7'
        'L*1R&<Nwz&spz%yb>|UvzyEQ&#){W>VubH^+k@N%>wMz3;#GEso8*i#JooBe{Oe({JL1<8>G<4}`bO~&3(kk#1}B$?k@0uf?Z)}h'
        'b7R~dKexf2$JL^j%@-L;zwmtGRF&9zzj`@LHT5>RFW@teW%YRG;7eiql&tAJ`;6ztg{baxB7azSF}L{Z-~Wam&$~J?u~%v_>jVr('
        'Q>lOeq3~+VkahxkXD~?aJfTgF=z|84XFwMq3oDp4tzvW%#z*gj`+A!xIHkP}*ZAJF!Ph|qGPIy)6`&wN6wW3ChF8h}R|Mr^Dihc{'
        '3MNcd1_M4TBMdpgkpsUA@wEspICZcg(T8wa)>>&PpjpUagDJsKq?i-{lM)x*K<!3(5RVF0L6~^VS}0b}j9>IV&g<sB0!+$$2(S_m'
        'pZBWg(y3g7!w54rfmgwf%|fS#P@!ZXUNPM=X@r?UmCD6Ls$K)WqpAy5k6Y3W)(cI14b+63LPaZV?M+fPv%~OJf+-IlAW%T4jao3>'
        'd`!@FOpKXFpmHc3apfNBEm6!$79C|jgtod!(N+k)$WT}C0~p!XR+~z-1j*_`hDU*##T4uDlw?C}wZsU?rf&j!McA_u>VmfM8s>%8'
        'zpD3PNi@=}i<SzT)^tP@RE)#OG3cBV1bRawm4*j`s#IMmIfZtFeAE6Nn5Us|L5U*5<o-~ZLYWHZ0x29as*t<*g05H4yHI!m)f>8I'
        'Z^2~H7Z4Pw84$BTkg}wAV9tg6xkh!On`q9s|EsbNM+du-$ay$`3<;A=1UP8xD8WF|vx^N6p_If1^U|mp1t}*CVWGo2IH!?0>v;>k'
        '`LSSD<PwAmQDsEq4@9O4sJ~96C5Q@9A|eYFCU_R-VX5JuVVk_fz{<P>a%M>`NryB07&k>!THuVvHv#d>#%EQ7ptE84RQ6~r_!jgM'
        'lNfFu1rb3H9+|I=ZW{j0!<++&*@3b4=f@_zd^Hg7Y!Nr^#s)K!*+Q&q7)EGWt0CY)qCihJ_V*n=qgsO)<+Qv559E0@*|o#`b$=eB'
        'N?5^H^bA}OY7yR$wE}H6=V8$ZJzU@oY=D&kt%icR>UEG%`zR3e9>iBEIO8Cz^=;Su!9?eZ;DH%2fkJ;9(2A$rFcU@9Sfauqj88c5'
        'rWBgr!xvb%G3!yQAkFs@eO8QfoCenEV~yi6*rTG<G)u{77EE%JeZ`Q`m@qIdsQL)=Szxddq!bWBAY}uNhlRPuc_;d3SW|-C|H$}('
        '>txI@-3&~Pz&Q!b7KTuEk_nN8bJ7rb(MdEh!r(N{;3!BD&;aZF26gt@=)yp@8@D;QnRNduItMe`&XVXKQXVx4l<cAC`e?7(pj%W+'
        '20D%rWteXGK(Mo6#1td%jPCH`W<AO&o?Xp79(t6v<tp(>``=c_|ClOfy8pM;T@>ieP($oWvA2A0u#i%QWWuAsF&fy^8jPm~>llO}'
        'NuZx0S}2(}b$8_uud)tz{~^&~2<F%ubdU9rhRP<Jpwv{aMr|~e3RN1t%@(=VURfa%ZOoYXAb5KNaPnr?Rp~y2&-Siyn2KQT2vt^N'
        'H|3^iCn*Pu0S?hgy7&-t@v6J}(%)osz08v32H%yR{+8X7jn;w4L;sfAghVw4wBX2!!ATqr-YM`tIKAt7aG<lEok@5oN;f#)oa!}3'
        'QXj$C{h7C}4{c>Cr)H3y*ri2k&9+iSx*2KxmA!YY(NIu}nBT}c1g5#c_-21+atJE$*0=pJjHPj^rJ@>@tscqNUSo{w2vNb16cE|9'
        'K~tb)C0KY+%sa}Jly$j<IuRz8hC_Z-pYnQpHNGwRTetRZU%xIe1L<y>rWIQPDRP>cFQzF1r$e_j$Owbpfr3meVT5LA_JowPCZg0|'
        'R<@ez45YpT2}Nn`Hvp+y5}VK^f=&gRz>tfz7)Fj`gjVP1Nl%XgdNwU*5)s%rMLJ`;&On;`NJi!THvkDgW2ZNlNOMMS_yY3AoQ|Rq'
        'KIl#8qktI+u|Wao2sW)jK{Z$<%*QYTY41RGo-*Gg-KuuUjfTah7F|RcITFa=lye9<bWfpC5|#<H1Dod1@xi$YD`(U6e)@Ml#+=@O'
        '_Kz{Rc>TQJNFVXjCnnr<y0mv+zkJa@G95;cnAGLzW$yi3)!k6hpTo-%&h^)?+P{pe=`+@}-sziG#op`jWqCZzt~|f1+6~J=%I>pZ'
        '>HGD5=RxQDoIX7r^Y^fS%l$EL&L7oIZ-4(iTldRqw~_N>oT1!r|9ZiH?>+zP+qd0uJRnH@d*BAxrzDNTQU33~1e^nTkZZvfpiABS'
        'gJk#clroH-A+T76&o3Z*3^Rur0`Stm)@HE|jt0t`QU{@7c$^@F@hd(^zNT(!fnWXu*f2D9'
    ),
    'collection_manifest': (
        'c-n=PdpJ~S9LHU9D`HTRdv-+`4GKf#zFMV3@{G0|V{n*@nK{F{<Wf<M+oD!3xwk|iw`XI?y3Cdo*+pA6t!;Bpxve~Emt(|v>v{J4'
        '^O-X<=ktA^-}$}2*WsX*i=8V$Ur=D>TBQ=7dpEAIU%LzCxMG*U`fK&~VpZ(-tIum^bK6H}PBu7J&Y9cVPdlh(ZL><yh7l>8?XK%?'
        't+QMC|Fh%=_v1EVJobDh4fb{JY(5-EaMBqinFVc={qah9msflSVo{m%>~u(s9}M9kUkV+;dqD`<4^L*$XfT2U?4H$FyQA#NeYj=`'
        'Ni;0C)h6X`t`KRye_ID~CDFiKsKZfc6fWWVui5<>92Om-g3D$`3Sq>*^W;&Q;snR9OD62pDrp<{)JwmqCYvupZX%1^bMJlAQzG)q'
        'C*q}rvk^7G9t7B<?G;dN7W@0?v(uIh-nYAnN;BkXMN!&NKeJSciDdjma7dH-)Xt(n-uPe!E5L`!2;L6Fc<&I$#OUx8QD!-McoOV%'
        'gzIc#HV^tv4%da<YO8in^(ZP{WSSp*bZ9MxMh?Wo^gs@RXOsOXG)M(ZFp$I~G!JW_{O!WI=T_WCD{<WdbK*l|Yuf<prdN}yhMQCU'
        '-rqZWKn0t?qOb!QbT)+_0=|p7N1~VzS0%lbs>#VEE35VwzC8zbiE(3<?l`H9QfDrB=K4%oYUW38Sqnj{M21)_n8Mlu*vFr5z}U@3'
        '_o7U3Dt!<ZaJ!Dqvp;$yw1-v$7e;#36DAiYs`48XLq`BR#m9$2Mic<~#s?U;fZKf{${xFM3FMo@6}*%<x1y`B^r8!sYAZG;rK?4%'
        '7f0kyYz5?0h(lj04NDHtQ*qcnio0yOvgu~R)jRc+r|t)Oj?DM-Uib}fc<1oC$*yf~dhGbHzYw4gT>1<a{V7nEFMrsNQhdt3G|L)J'
        'tn`qg*CFbgNR2OFeo-`7?shba;9)ut4yaiaCWpdCqyf8cku=7x6=Q``&U{Z<K|;HxNp?xWpAa?9K))k(S}V=uMwLg8&)^2tH9H$&'
        'uqg6?Hro<gk2|`~C?(`Mz4gbGVb|?4Hc56L6!PQU3#bf&eJjzKPTSNw2xymD9!9`E`T8=p3(wPBP&ODQ5NAYH^cPRu?J1LrkNQ=1'
        'gwZLWbe+n+SanL&C?0e#mn8(O_L-|#`Jy0crBB-3#d5Zf|HKpVs_BzcJ#@(`Icn_ZplflbBw{Kjm1jXYhYl~*8=M2ixndZ5X@)1t'
        '^3ZhsDWixTs*s>~_1GEGTioDPr?VITI8YiA`zD90v}RwPFccOZV)=4tOZRL^AR$o(TX<13Ka?4}32D{~fg~BDP>%&WoyVG7=@i}e'
        '4r;Quh~lm%wQ^_z3xRzgGNKAN1)8vXr`^#XrO6<P=0}F}4JG8^%x;4PPirRL>%_lT=)rZ-TEZbamz``T6-Frh#V=1_JbSqj>12uw'
        'IOu`eOl=B4+098h7B+oCNI3O72Qm1uM);HN7&Bt*7U3anlRI4&Rm&->Rq<XrnZOR$0KD9rER+@xS|$A(&u2Y>Qgr1<YWGIk8!NlT'
        'wFw^Xh#<M`FKb-q^@b2g;eTG`(?g*sD{;P@Y2|^T7Yj2!Us>$d(C4{|_h%9_T5vWb>-2{q>$D#aCWuM}2Z|}6-#-zJa+Kt9B%uj^'
        'V=B#|wjyVG@%boD`uINAyxbYcUqtwT>^lAGFbCBFg;;f7!X=cQH~ODV3-`q0oX0fIpDedXHJ|sN)g$+{28HzrJI?j2QzH}>4PILM'
        '$1{hoR_Vb`lQ#WilmjiiKty4-`3<WkCCRiqDk3x|^H_C2R%TvsNa@q}*JuoH4wZr@=y}0((0M!w>l78sL#dWc9BJ$#zVn|@X)eKC'
        '<Z@$}11&8sd+H-z_gXTmO!!Xy&pC&BvChcvD^Oau>}rLa8}6U%@T*Extdaas0$VYR=@TLQ{w<sTR(X!^H29oT^)}YYrLAn60V(xj'
        'c@t$*QW)DpH@)7c_McmFJX3aifUSm+?PD&H?=)O?{s(PW(e('
    ),
}


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NativeReadComponentEvidenceTests)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"expected": expected, "tests_run": result.testsRun,
                      "failures": len(result.failures), "errors": len(result.errors),
                      "skips": len(result.skipped), "runtime_qualification_claimed": False},
                     sort_keys=True), flush=True)
    raise SystemExit(0 if expected > 0 and result.testsRun == expected
                     and result.wasSuccessful() and not result.skipped else 1)
