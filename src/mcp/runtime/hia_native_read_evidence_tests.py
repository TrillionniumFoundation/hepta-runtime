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


_CURRENT_ORIGINALS = {'capsule': (55660, 'fb8275b7741ad8ac3bc03d5ba59b4323046dc70aee688c5f9f6d3d5b74fccf76'),
 'collection_manifest': (2612, '62ffe702868743cb2b5fbb33cb5eb7c98395942ba7889dc8fbb5d984c122e8fa'),
 'installation': (111602, '8aa4d46de67c08bd646a86e233495bbd35708ec22ac48f99ae479da86c8963e2'),
 'native_identity': (7768, '21907de51d92eace49aba92fda05de6445135082480bd9a01bbb642057ddd625'),
 'ordinary_read': (113869, '27ccbaca07572ee3d15e84af6b4d3e0dc4574e447e635e8db0af49560bcb9f98')}
_CURRENT_PRODUCERS = {'capsule': {'commit': 'd288749479ff883d03d85e7cf9823998fb301880',
             'tree': 'c974abda22d5e9eb71e1b6e04680c96744f05aab'},
 'installation': {'commit': '2b9efc6356b8a2128edbbd79b8e5cdd05bcf9758',
                  'tree': 'b2ce134c166cf9e93c3d2706190b5d5ac152b4d5'},
 'ordinary_read': {'commit': '83be1421d785133cec77363e9b17ff48ec29488f',
                   'tree': '71058ec3f571a68ce4c40d4da1be3f62a6fb05d6'}}
_CURRENT_FIXTURES = {
    'installation': (
        'c-rlKX>()8k?nW?ijMwlO0_TZKKaRdGmh|BincWKCMG5jwPba}A_)orTke_ge}5;jkN|iuz~vH@UR*CyHwsHu)v1#w^Hyd3&+p#7'
        'd!KHXpJwyPVs<+(w0Qqd@BRm`;&uA_4b7)lbiG`B{b`ye*J(NZOp{+`^PgxwnNzBhpqw(3&+_YU{_y=@fBf^elfQoV<A-m)oqYeN'
        'zx?&9zb$6hci)EZ%U_nOua^=Z`u+CR#iyjK!^`izFQxb*Q&lQ9mki}<OB7KTMbcA{jbxLFv@T7mT77M$*5XBUnUa0K`pSR&{yElv'
        '`0%H1KRn9%prz|DzWHEDrX*mDlF?K3s#@KmsU}DjRL+8=)1E{qk(w;AXxFlBK1*ft3ylBq!-sGG^26kt?>?L~-Qq)C##f?ZicKcN'
        'U>}_IfeMD7WROw{=Tj;*la8uc>x{@~EF#HdQX%JFZv3DA@^ARpcOU)(fBOE%AC7>>U@SYjkgZlR2Pd8Ix{9P^YLY@p#w3S1@YYA?'
        'w8~mZGRYU?1;1E>t}e&;{4V_Sw}1Ke!ykV5_K%bAKYaJkAO7&KM<yT$7ej~jQtPa14aLJ|;hd@}Tcf;IIu}Ewq~NPd(L|}eSH)$l'
        '6qAK9Hc%Dq`PTpW4?q6pn}2yE_O%dQ*r#Zm#YzoXw+h2NdF5-iAzD}~T#-fk=BVXRs%bJSA*I3$R4VvjdcO4^zWu`=Cx89+hf}Bl'
        'sAY%YsbbJA0TtecRE*N#6+ud6ld`~iaDhkwI38Fx(n@qGmZpIlVT+{a8~*R#efZ<#ZtOAUKm6g(f1doGKmFeye*Ez5kqPiV+K!II'
        'EV3sTc+Bxf8L&!S2vJd~_<!*YOc{c!wn-h(znG1TmQo{4PRAE^<gwErb=1BK{@&_DN|(woG1&`kvkG3xoPCnIW|wpHIeB9O-k_}a'
        'GDh?>Tc>h)zWI~M^m@9SOuoAL(q*vkTC5?vXo8Lj@GV%aHQAg3{^&#sN;DCK6{QN3tOVe}nYF^@+29)mD_+2s`F46)Cne42Q=0df'
        'teo>*1Q|mF3<TDjBCx%aN%P{XH8)Bid@E)0Eg3B|II7haJ^o1G`Ya>X_KU5)ozL-hSbwv)y`&!NwNbLmdRYVvDn1%zNYoO61_95B'
        'wMxJ{-i3kJG6bb1I8(SJz?dm|hzOCL9m@L4bbDPs^$tE3UW{FXUyPN?)gZhHC8(OEbE&lmMu#GZN{eU<>~#%p)(UhdDs)q6o1|Ci'
        'rRJllp0Zsj7e$BdSe9A(igC?RE2kS&T8107WT3_rRj^}qx(EsE_~ugu;}ax~b^&Z-o^Shh(5Kg*@vqtZOP}S!bkd43kS;pG(K{cE'
        'jmZ>+0fv=ENTD0R!`Nt|#H?!bF1Ap}6q&umYL+jz{ANCD(|)i=+cn_Dfs~DcQ&kRh4(@2SKodlkF4Pi4q_*Tl$)K77#DRK@X(flO'
        'oXjs6@QQb$Z3~n&Y^Jjw^C2d?e35oKx2z&%mx6=0f&VnEy67y7D+*20fg7`h|1l{U00nbXEY<*=?+dU#y<RNS<>lJ!Rnvl&J;oal'
        'O&7UGZ!1V#MNp&22rjG>A_=C<j3rP-kXBHwF%&6drWin=K}Bd}871lGTfe}NU!_TzT`%XU^w|wf*kyKx*lj@q1<BMF;MDz!MOu=T'
        'z?{-z<g2q-rdEo8Af!1DZJ?vEsoDHuv#(|qtiI^8+TwRQ%&t}ixJn3=D71I2RoM(cFQK#&`B<<*MZwS#LJ^ZN5w!@YG(t!iba{aQ'
        'gI&vgplkx*-X3%-_l!8mc^|x05bIHZRN(Hju*#?e$~P%Ocd6##vt+<ewGzPdaJB3L)YFywoXYGo&A&W7>K3-kH5H6G$S^2`Ojxig'
        '695jri9T?I&DvdipdRE;;6{YnPUtL4F1F?n>I*yYguq({-4%R5T*auWhRwENTz!zGVZnmieTg6#yi*!tiO`e*=eolA1rscyTJkTl'
        '|4Gpk1Z`IkQmMl8b08X}1-F!9;P^|C4%}aT298{l64F><;kpdfkTl{J_yOtTGlG!a4xG@xt_v~7l2sYlfcBCYbE^aSprutxmP#(c'
        ')k@ni`jBA`@)wbLG*}&4Hw)f*k-=*{vw#{nA|X4I97R;v1pf)_LZt}sb<)8oC;){(2)@dhg18S%*&?MFbw<!(T5B$N{lalBv#T2j'
        '0Tu)w=jp1CCxhvXI27Daj2PV95Sm&h5`~D?QN}+ZafN7{T4Ky-BLt*AOxFg>ISQdod70@OEwfG&_6c9@Raa^N<_QxMC1oI30t3Jy'
        'q${yxC`t4N>r}&)lA;JfU<ASWid+n$80Z7>G|Mk3E$Auu?i}r?BVy&&v<U!q&Zbfd6^e^sorWTJGS=uZvNA)smyqDIuokFl(wgc^'
        'ZC?AKNvc=V#bP?U?y(&qP-iLt=0S)vluM*yn<gbi^S&7hMkr|krV5S`2sBhd`~j$BW2jj;-nJFJzuWZSeZH+9X}OaY{^t81;VvOl'
        '>T2RQ3if@fbxw=L<c{s6L9C;l*$naff}URA-t2sKL+9^jx67N`<=rPS#MXc>Hm$#~q`Uu+5_hI;Ldgk+=@!HOPw!f~T+pToN^th^'
        '-s(HuhnU=KzxsaEoaX>NWZ&SXMKZ<!&xn!{vFl(h(4EM{pi`C=KGA^m5chz7Ym}+^m44b7wdp3!=d(Hg;(z|v`t=!j>*w2aIc?KJ'
        'V`rC_RF=~nx3ROZoRRTv5O*wwGxISAEEoj3jk&4_uQL>#2^n@$%LxKivj;?6iO|^zBXvap?OY2x7T^8+<R&dY@t1%7X?8_l|NJu}'
        '_F|3L3nqq(m43Ql-E^^0+ZV}4x`1MK68wKLmtWK8X{GBzUvEFSVePN)f9NZGFC^Fd&F^2`T+)&tedjb;Tw_*0&6W>`!iONFd^ixw'
        'B%@lxoRGp4K~*8{j3EiQODzp_igY<xp(!F_H6TySY=yhB!h@7{2V&2V^)lr6Z3P^+4%Y78Rkurdh6SFuSF5+(y=QjKYyQ3)9kaZC'
        '=hbw%(g6)_AEHYXga6qAb1Pg@wjpy~yOMw>s!F`STlAaga^>7$@p^7HgT5YMAulR@rpwt46VSzHdH>-#-OT389aDB)s1@Pfhwevr'
        'B&63`Simh+tO?0^IV=fqU~`<jgC|vp{Rj@<6K9=tMg)>`lCk)W+`6Mj{_a%(!QcIfZkCCm@zs5I?)q^zq+jj!VmYUE|4pq`2pHK4'
        'hRz`ZDxs-RNoQ|dv`q$2`GA}65)0>;k=6RS>&3<0Z$E2>j6xr~CkX1Dz+v!6g@i`{RT>*&2>hRX^2Q2qRzx3cAgK*T2QnzjtRbYe'
        'c;p1FMZsR*?t27c_&B}(IN(feQxe@1RS=v5b|j!3BBDl%V6j>YSC?$`wK<Rj$lRTns5vdu^qT6rJ8P1gJ!^U-oL?}V^8>;r41Z0+'
        'Y6DuToGydrZ&`t(qPF;Cs6jL|HUdS3YP2QFC9ykCPhCLUZfr+zw?CZ|qyoSJGKa*G+A3ihM32l=1b<-(um)-&=tH4UW;bwbleIHn'
        'Oj28}rfWIB-Fmq>?Xux^@>XVIg?W)8JX%mTTJTCXu}TnofDptgtJ_s}XD3=~NGhmkF~b0oi3;SDAk%<t#C+_%W886cZF-$9?<Chv'
        'n$CM1@<+OcW-F6zLJ8`OrZ-FeXvzc{-+%kT+fF+1txHjxq~-gY+k81)d|G|&cD#Bfc4PeoNO9|d?`LsHd9eA$&$G+ht92*t#&Pqz'
        'nCu<tz<r(2-&0xcPWt^@ujne%e8(TMv`8O$RpqoSpDykYaks!(Ml7exFZ*k3vu^+M?v;1%oYVIYCiy?`>!3jqc3*?j3VSa|A;i(Y'
        '@BYOh0Mlx(*@J4ZL<DrRjzVMjPBh=O{?`sO+@$$NC;aE`%k$Yv0zIaedhchQKd|FOFZcRnM0DMq@XC7l4XL}EgU9;SM(g`NKH#b8'
        '6{fqJFAqm|moFQs>Pu6;C{sg5Xaku?$tL&<CxcWuM4K9DRD}}Z-!x?vTji}4G1xo4-18^*;QJe79%x}m+(|VY?!1sz_sxm$n3EvG'
        'iRKY^eYiUu-QCPZQ91!-!a?6c{uvz=L<TFD)B*%=;4K&t8VW+U3I!LQg`(tQN+G%QNZf(;7K4(W^uvKq!mUQ%hc1kLL<oGMc?4e{'
        '_zp*RSHveNg(S#VQ9@N-xs;%4ivz-9Oobo3CI#1`i@*Tc5^SihiE0ycW$}*%-&W}U)GlYg42eP|2SuS5st;z7|EJ@L<`IQQP`Ed`'
        'J17*0AIVz5uGENJ5&BAgWGFL&eciN-!nsPm7B8VFGv}fsZ_gAaVBG5|6ke4ZXjnuG7k5f`C;&P=p!TzxA5Hg6jub19i4)Bu0Q&%V'
        'IJ*1WX0qkyjlx(34V{zG2$G4E^VA4&%qsU}v#|k@Gya-F0~mERkvDQY27q%~+{~^yq8c27Mh~b1A&~Wm!PnA(2cx_Dc-90TbR{DL'
        'Vt*q=P=%kr>R77wMj7L>QALoWCYk#v^2VoHcrRL$CrNOf7F=)X8xnkWz#s&Dl)5j<kdimxJ9(mc1YaNc4o7!4_{DEZI9ypI)sjq;'
        '0h+N2;X?{e^7CnuynnMaz|;vuE1dWd2wfCDYaazZYK_W}F~|WJUWPrW3?+MsPcgXEspb)Teb_r3-CgIa45eJM=grqLCw?5t55Wv?'
        '@w5)25TUN|&8eKhdaV_z8Mw<7$R~=A!d_Qi|HbID14=&`eJ}ArI3xboCz?m_^(w#p!QI;zXb|l}v>01W&7!!dc&~r*F_2RfWHO-v'
        'm_kr!G0Mifqf+pc1XbxCg}s}7!(NO#F9wWxwYB|nZv@^8W8Q<&-9;WesW1G{RFT9#3WT$RrsI@faU@)z01AvI5CCdyvCTD2yqP(;'
        'B-EpjH>aO(Y0$Kv3t>=~E2HT{mtl07Q_Umzj=0>t(cMkB1c*16GU8t4z;s#JEUF_u_{7`dEFusxgrFmNQmI+E;~;o5hEBEllkx6q'
        '+vJd_ivtE3QYbz#IKu9gIPY+H_m7`e)e<EQmP<<O5GkdkNjm9D$XaPxO4LmQmR^Sxv$h!`(2){myEXO%?k;#I=78YyV#pk`@lN)F'
        'i|56PQ_Umxda-vfy1SGY(P%3|467t$o;5N_VRUH5Hj*B3Y_TC}SKwxaafNsAOGl1R=Ky|>gC2X`FN0#w4VYcgQuYTKm~cK`eWH29'
        'UT=2gV03rS?o=>c)v+1jWYw}2>vO9%k*J{r!Dk*Rx>lMH2!O3C;6AXSg$&d#JkH%-++I(i_J#zX6hnefDXT~Dy%zZPM|Us8Ey)Jq'
        'BUdyj8Nmgg*UPrzcO{t;qJdBhf^w1G#ftEkL<}}7E*{cOruNnc3@+0A<L%YnM&uy?IADgw#OPh$9s|icSd4NfnnwWk0`OpTcZ**%'
        '&xf33Q`#Y#P?DS!QiN<Mdyrt0Qu2m+LqUa5t8OX#7+ezwhLg-k061SxTN*T_>}4D@xuRw7!!q8tqJuxtJVNeBa%FFH_s%A%tU0TP'
        'V8aUwp$F(Cn_J@NyHzTL7NSL^N=YEZ!Ux5Ll~E<opOd;Da*LlYr%T#UA8)C;Sa6Qzx(w=gl^K%vq*WsZUyJtk26uO7RUl=Pt1j^F'
        'D~@$J0&y|ssx)Bfgi&6q>R?}M(K_-zry!LR+DCO{XVuo>)?s%sdld$Cwn6pEIo>O!O*qj!qV9;Z-5cFqwWqud%__tf8YU>AqmIHr'
        '|2gJ8=}Qe&1<M=sgOhw%4HK_Jjun5*`XuaXS`N8)#cMsR#4{u6UQyy1+jCeCfrSyprA)y@V9ZJOuF_D<P8-kr_`EFEg<PzVhAVN9'
        'O}wu(QKplqyW7N^E-wc~pFdN8p?GT)T)>Iu5q-}HFtU>9lebOFQX6>^jZexu<25NX;$>%z2(?78UQ9(xX|zp7ML^ZZljz%S-5U~l'
        'Mh%NR-xp^n-WR1@JkdNN?-=rYcbvhegRD0E%vPwHVpE{Vz}p34Yr2(6#2f6JwOnc-Ndz6nNtbwFxCG=$<Sl7_H68ZUkT(OSl&t`V'
        'x@RJfH%%!$?iTIew{kGLd)1UutX!u>3tcVTt+bNBb-~z@nx?3AZNVi-L2|ls8CvIaWovSCwI{2$F0OSUzRJ_<At7fEpP(u8g2%Vo'
        '+up-MTTqRdd-mhogW=r`E?UtAz4Au-W{YYF8ncZmG@TGs2u~gy7_(K`xE$ebll0!llxu1=)}x@4gM-cv2|C0Fy6^FY;*C%;$`j2a'
        '==wo-Fuc2a23jN?5l0XrRG`Zxs<IZ9;8{Zm3I9d(wt}X%TD6=#5mje|ms#s@6m)86&^a+E(*<Gs;#tKzQTkJR+vX8;N0@GZcy~+B'
        'siIXX5NlRu#0|ETg4k6DlAt%Pbdr*bM!KfG1KNDlwzWhptf~UKqoC7+gU$>II!*_vXHCdm^9Z^lyQB7pch9|w%A1Q3oB~7|v4ziI'
        'MN%ckoSn;#cf?D$V4b`!$z?7stDP}bhNKVU*p4z9y){$r-?EvGSE|fa>1MY4dXSnSJ2r1>+;!JjxtyiS{lYIVrd&1X^aUiFB8u~E'
        'vDwLIyDic3^{Qk`TGAxXr}blBZAfEvS4GR96BnxUp}Lw}kfC^LT4%{sczjU8mMnSCn~Ex9StqAMla&iYd6SGC>(7t%=g0c<WBvI<'
        'wKCS9AM4ML_2<X>^JDGpvG(>@d;2lkcC5X<^Sp_RKAsxI*mWm@(WM6HHiJ<@h+YuDR;FA8T)ts=3k4BU%3etL>@2``8c>zs?}i|u'
        'blI`p)Hzudt1PR6$9>GDeb@btB9ip*zCmGu^AQRPKp=y#!Yzo%#f7|u#FNF=qzVfnya0Etly;(aSye96^+(q9%iCU3f;UxNqZG;d'
        '3O`GbFBa>W_~tSAFxE7@Loq?n<KNLL2>}Y*xx7(9h;KM4ntYc%jIz}x#7SB#=qg`+>19e`x|mY?j993unz&@OW1kM4(=17N9w;nh'
        'pva(W4HRzD75GUKipL^gLI<koGYUhL^7L}L{4(KMUwu{y*EMr|!q7HvymzvBRWNSV0xHT8U+X8e70RfR@v2oO0(IV+K)jhfS;U>a'
        'Mr{LnP;<R4{b3DnnCiT{q!3p-uFZgIYjb=dqApgZ*dQwm0^#JKT)l&80hSQ*1O-u!Fb8hPyMDXoI~=f~jXtpZ&_xA~>%)Z1;dg<0'
        '4i$u}u_SE-xhj^T8R5A%3KURtN{AVW$ydlop-O+$v^q^6uV;(pwD8C+XJvNTD>FNT@s_LQC0Ka5TUbGmGnjnujLd-~9IqibF}O7h'
        'AZWKKycr*<RYzT7uXP)LwN_)>j85OITGbVPWKprgbTNEIr>e!3z;*8+)oXOpVz}6cS!)qLfgCtC$&^<YrYQ0)_1ShmXuSr>(3u{>'
        'SeOE&d&Cb2iGp;+2&?^SX|j&-5m6}?C8pU&KC|2KDuNJpwV2#KiyFe5Rqb5-)D0bn8Gzk2SOLUUrIBzRfOUnW=6gef$DkNd04juW'
        '!AJHsK05<%;Ih@#TZC#EYM{?F4rS)In@a&^;QKGf%|kfe6#;uq-a}FcKJy%di48#j7?w(`jvU|h8!5t#8&3{QTRa4-0=Zez0*;~2'
        'JicNFly*J4h9|l_VVVzJBPT#vK_s1;vpyGB6+|fJ&!_~>M|cL8>?+(9oPsh16B!$?lFWNVK!8V0tB@46*B^yW=7)}ikkJM{8WUDM'
        'adwHSfv_n#$-pJ1SQzoesfkPCA^?G6CIl)4z^6wTbc)G3$=`B84Nt*AGg!<MW=~Y;bYLj@3i>02vb82mT?h#ymJt9dsC~S(=8}%u'
        'bu*`SIsN#lFWi($n9xbDynP$70jM8dnhVt!PF@R>IR0@pFn~<e$>hjI8gz`-lSo*UK70Q-qmGZ41T(tMpt2w|L?jGASFZewhyW5$'
        '=IC+*<yP>Pj|kd`V!@nqLearG7sw(`YJIkCGUi9GDU%$5bWI{(APgBK416+zTmkiwMd4Ihm8AJH0BBGdF;Yodguh&eKuE*2=`qE!'
        '&!($XK25J_@^@!?Szfv>YOuy;$p?v&7LX1etPg-ARE4j})>$s)9K5lnAw~z`I(RD15DPfYBvrpfYu9rpEk4In>H@KGC-9pptiu|H'
        'L?`V9{@wy4Jk<(~EQo^C`~-yW@lHzW9Gr0k6%7a9s#7N{oL=$$0h2|U-Sj`M=#=+hgT{wqWPnNqxMR^mKn<n}OJ&i45~2(ri_m-t'
        'IZTe3jP@0AH&B@S4BLc9_rj+)^(L{@x;d;$Kny{JcKql_C6<W@bD9K+0RI8f!V>x=L_rkC-m@qJ|E2iqUw^`~PjrcZuFrj2#4x5a'
        '4V!|)I2di=3>Bs{P>cotcMfgUgGf!qOgd1V2Sa$BO30vk5*)hq88y3MPVG-Q8QnE`A!cXc%`0C=mw7KXWN85YK@znxovB2XpR*MN'
        'j8GQExl#*=o=;49+h@%d<ZD1p7R$8kgO%+}Ey3x*o@TQ4DMQ5&yW`BsMevkX-d6+|Jbex;6<Fg8vF6ykAi|6~9x;s5E`1QkBy?FL'
        'eC85%LV_+e_{wLY!ISVqWkp*y^KC4!h*P*W5^;(&BtDuC{bl3{YbFc2Y@eV8`(_V)>*97m$VCo#G~}P8pdcAlA?QKG*rpn+J}A?S'
        'pad2(upk?vbs0mJ5L?xgW}Q}oT7<5p=fD+`d;o}r;1pZ1nZQ^HTn{R>O_<daTdV*GMnpduqER3qrv#8wK4sZ*HoNS_x>2HQ<t0c='
        'C_jfW;>vKulcp7Xamh+qo1pzFLQ0n-HNM@65U53OQ>tJt-+D)Do%8KOx9=oP+YpN(auA^cC)vq>5%J0Jk$wV2V!49T3*G@CUEr%7'
        'Zy-tJJOVS<ulLr!aD2-6p<pLlqK}BaYAYoKM;1&DiXu4W(7*zmQk2&4gHkD=Ra2&zBHWcq2#95`I^HC)uF_2(grLN`uA)@gaPCTC'
        'J_BYZBc_35k^J*M8#oeZz!bETT#1siG>vbsX}a-VY>-!%L9_ffDsXeFaH2m+gUGHcj5aNctP%JrPR_s@tni??OoJ1)8HD}S2(&fC'
        'G{l*%mPCN$lZdbzM9(pczFg&gNK3O*L3QucG&Dd(L{LS5I8UKy86s)c2i_uNF*QLr0Z9ON0LG~n-bPpPM~5(R-=Ni^+T_*mQ%9@&'
        'P$uj9P<oTqo&J|EJ<FvDuroh2<w!K}f<w^9D-OaBabSYibIKuN^$fh^1Yq7cVWW>*_ejMqW0&45gb14RL_ia;?GgkX1WM(n<k=yh'
        'SBP+R^9l@5i-xIi)o7N84VlckOuO6ku|oZEM#s8wU6^Od2FGWT5qyJ41*~{GQBi?od+;ZS$R;H~8Q@QV&Dww^k_8lfv4@X<)^@E_'
        'Ub)$%?I-1Owm6oa^qsMDBB3~QMM^l^_=I2uFBRTj4!vNlCO$b0#lYq0z$3yGXh1|98MI=9>ND(4<)xb?<U*caSH7#OFL>^Jv;Zc6'
        'PT_)ghz|l5rEVlLG5p|vRcI81EU6a6@+HH8J1mz%B1BK69quQ1VB6{u(`56w>Gp<oa^FJ)<vSCDIXg(0MtoM<@#EA4$Puh@I+xYG'
        '#Sw(!_^*huJ%~*4lPA2)nVa}1`%XM51%Gtjx9oWrEW&Anl?u<ok3Wga$?ygeVfez9T7%KxAFjE|+g}==*zmj)1JvJV+7|wkk{11<'
        ')OTu!loKz`%6EQ65M1M@vsv)z=;HXCLWYPD%9Z4#hGu{Zt#FUvW6nKgI&IUZG`*hSZ@sAp)wMPuLxCC<E8oT0Kpi>?DCNSXX$gMb'
        'dTSAu2}Blf;o3Xv5z4U#Fp6W`({^1>`*f)@UBE{GQ$tD$fpM+mpc0vC;Rw9p8sYd&ieP^QFDWYd%(qe}sSV;Tsl9%LMaMxU145Fn'
        '0ADJ|Vu8RkMUG6lIx3`bt|@~;xm3P}><W#aQ$mk&qANQOf#LXK?Ck1E!`4-z``x9KzB6^2xoiTIM1lr|#DNN2As_Jt#E-JM25Y31'
        'DqyJiX@YdJHY>qmB0a{ezcV{5dY_@|F1&N>0^MK{Hy14Z6ydCEKp$+BB?h6HqbzS^wU9vs>}f;6D$QA69Zs*opXdv30y#2TooYuz'
        '@`YelIUy+{bg0Mr^DxH-h*fYur>`(@yqhQ%zEM7T7|J#15U!pct;;DS#iD=nSmy=niuVw3_E=dBVagj&IJgMW@MY^YV!jX{CXo%V'
        'LFgT8D1qe2LZ@1L(x|K3%jI-3rv?7qOI*^M&MXp?9wcDG`YON^n36Y85n(Vm=4pj2Rs|tgOT~sNX?;h0;3q=Ln|9K;>vYx2rY7u^'
        'UEKwJL$m|=&T6%AG8b&Y_CR>~ssffK48>nCP!+5S$H|ogYLW;)peNHwqh`NcQ$0eb2&H1@RtD9ghn|KP2#AEB07EDcJ)DmytqP+N'
        'pqZ=#7GVH2aGoiXL;R=^jGwj(v0~vnpxM6OXL-?fG6lqx;KT!@6_g?33@Ti5E%N27*4I@aDL8w|8v(!)yr18sTH(Plmxu9dhjDX4'
        '_`&0LIZN05kARGj-Mc`5pqv^U3;+&=Ut`1Sl&Yk>x*Zk(<cNb@a79&O5vlMIglX^;r>$E|Kf<;?73Mmh7*N(Q7ZHYHx5L+DN(=_%'
        '3n#t<epbT`an=iBEmq*(c+ODrvo!$$d3t5S6WuKOpULX3k>cz~f$nmkeBNKsAXK5JUE(4G8j>F28D_8q86zSTsGqoc&aX5f)-I<#'
        '<Z5@_6<r<Kk10Ee3~MgLhDcI1nfSmth6HjeAkJm?BtZKnau%1}c6N{%1*)Ho#+nG-bGY8y{^c<N2ozrEk`##d+p7Emd{R*ugyKww'
        '1+h{|GVvYOu*||@Qt(mA7f3TOEI-#vLC|B(IwE#>gGE>VMj?oXXi3@$5itq`$Ay>&%b?1{g^8i<D->GeyYMj0fLy~|#tfb{#pJ^)'
        'VmI=ct3@pC&X(L+Q>Sw%jP-5IuXO`C|MF&&&&5qDKiyw{yS<ck=WqyO@%fi^?a;3{_T6h;pBq};L<`k^e+TsXOwIK0&3hcPUvTjt'
        'jR&cZ5Sdc;Ap#W?NN}P&SP7*W927Z_Ye{oy{HA4f)jQ28ZQ;T;zp#7YWbX{j>U_q{?egHL(@VM|diw$|%oisr=*}XGG%>Z@xUwPd'
        'zkr5UK9P|GsU36FrX&-2s~tLSRSwpk?#tTI9Gx5Yw7EGb^Ske&LdXy_0qiCs{DIDtBbY7oJ{>Fx!-A;6OMzH8A;o#loDHG`2s$0r'
        'Q~LAOrbhgrom2aDP!67wI2`~qCmLD!-%uN;(H#2=OB^#7N;Yb~h#_0w2ow-O2q5u>cqpCj+$NLU+Zp?`&IE|@(Ayo>$gtZWwDr6z'
        'LgnZS_|gM!8Zv`;Q@G<j;=Erk@k7U$`N1*owXRf8cjr+P^t7b}QDb|1#D`Bp_I%m_k%%-wYJ!tT1d}Xca&4V(#b81#02vBjOTZgH'
        'Qv^_5C4IU_i)E$x{3ta%4RFpLfg7A^hN~+O!_5=o2Z<%59B(Y+r<u-MBb0(z=iO2zJLf$@3e2G^R=G#@W_E(;p16GWZt?Eo?w6jQ'
        '>+aLTbBxU3-RBs4>Y)ro#P=qwh-%-2@`=-RbbWipIoauIQM}Ky+iR?*cRvxN_vO1~TKx3xa=KW)`(?WP^zQrb|MbUqi;}M2{ql*f'
        '-=(~O%l%*PR`;}TKk`eOE~oX~x8MBBpZ@&Ecf9Bz6Y9>iy)T!Pu5WJ+XE`mGbak^lxKw@nnc3CNB`v9|t-|47@}>s*ds%bA&bh^V'
        'ac~K3jA-I|{Xhi~ml6AKn9pbP!(+94@DX3X-s^qSZQBgPF#pT}-fBp@-ZH1FG`*f)f1IpE(`5C|IbA>eIY^}Wa%(3)rxDHu<9Vyh'
        'PQ8tPJRDC5$1=OFtM2WzZhkOb*GZ}~9^btm-}&i-Wpwj#T33%Rqua0Czgl;9P3o}ervGD$BTd}x$#PnLy6?B%xd(Q4h3y`DCO+yl'
        ';r-y7D{&8Ie*K2U@vi<fy=KGSZ%)3hH%m`8Gx7ew(yQ6^Y{?thcBe@5&JxJkXpfB4ZfAaf+M0FNV7*MY7<;@i7V73uw*Km-^!HDl'
        '6Z-pf`Lw}UEuP?F6p!!lVmc{npYyQ0tDPFREAD>5d~Vp}aUFoh6&BIO<2$g<ooxCbhFWU7V?W8%R$H4l<okg2-hZ0%W0%!_&q|9z'
        '*EQ{)&7AB|`r(?Latj{=N!#tVLnWQ|;;JPm|8~WQoXts>4{9o`OD#<92HJ+*DpEI>X^Amlf&3mraQpY&Z{LS)_f#G7%^iO$(f_6m'
        'DLoi&usls~mXiU)pNHakGGP3%_wC(qeSdey?|Li1SD&Wot8ISdVw1hRSO;OB<@-G`xml#|zx(&UeEY}A_aDCd=G(vib@I)3|N8x('
        'zy0CcKkmKxHm}y>9BL@#%dXK~+@ksObTOMxy2)_&9lhOIPOsM0Bes}-pwn*n7|P-AzrXpER#g+<cV<Gm;<Vnd>lH$-d+Q(Glhzw7'
        'y+WXLZ^t??>M^6IQq4f|&7KjnKH2{;G<k)vWUpw>`LlML&%H^;PMITFp{!iA&PIM5rziwZIRi?jakgFAn46^tl5{zwVrz}mWY+v>'
        '4}<UZ`7?HJ70A9>;?9vbD#L5>^HT_vm|a$0C@f4N(HrnXv>G9>EQx9$D<f~{mbs-0p_ku2acBAycP->7U}O_1m|}{9t{@M7L5C~c'
        'vo}dsVO>I>nr$`-P#v>UDOI!>&z-naPK(gr9o|`Awa+!hs(52gHGyj`iITPBJ<wQaigYefc#6Ec4idqH7E9ndul9`+cV71P$O1?v'
        '>+D0YCSaZLiQ5{XGWlt%lZE*}@BwpniizLNJBaZor+EY68zk=DGN(U$-p<GVq-rRJ>+x3u;!cny1zs6$SX&)6k&Xe5+{%=EXe|qk'
        'zE)vkArYmD&JK{WJCE-kGj~0iI{?@3*PQzmXYK+&!pADxDO!5o%$@DeM_JdO=6Ue3#gV3tbb^iMx01PosY-kAg+DS<=gQo%F;F!s'
        '*x&!kr}PY&yVc?eK}GfW4*#k$cfmvCT4|p$V^7Z9J!+|qnY))~?sli@l{0rQj(?73?p_>#{Pr_<`{jzyk-2-24LO>%JB+zrA>Mj)'
        '*3QdLJBEsq9+$N{*K_itNxR*+<P~C)H_q2Vh)vs<H%iy_N8=bE9}<{QTW^(DE=r(1Wu0`cN|N$qbcw|qzLZ>ft{}<9>zvXx%5723'
        'F<tkH>AKVy#$2>86(!-NjP~$ETuQYO`wdZjFoMs<mnJMfj55Rpdig<vYV<2e*QwslX;KZopQw1HxIiXcZ)~2A6p^<9p0gI8t&lC1'
        'zz024lP=p@lL^J^F<m!Ey3X~dgq(Mcci3_Tf}B~dfP|Ig6GA%F7(~<A!W&c;HM(*Qwro@Mpkgk|ZN_xn3s+C*?~ZYei#n$Wrqho1'
        '@$<3VOxas5$6%E$AsM1XwwlVPXNwk)p~(TJTFNn9_Zv^wVd$l?;kS{lgIfwh2Sf*Nwb3s2C!u2K&+R<;*y2c2M-BlJ{<o5@gQ=E}'
        'T|balyCZe3blu7rBf`Vn;je8<Uq4;9Sv=AU@%Rq^n$mUL0j<q`s_0Y)o}8|G)KVMMbuUlX?M~Gzr|VuE{~S%%y*L2*?WgPZ?@>HQ'
        'y6!L;@|(%lx$Yd*P(jjfC|ei0tr#jK`E~5BqxyEoVwLL8nouqzgKtVD<tiLQOioCyB-!{}a;d(8!&)|!B+wp<v=Iv<fIUl5C632p'
        'UoTx}vv<y=pt!(HbfsjeqyxrnDhca7IH0psE<vk61KtU~K(F%kX}SsR-#%Rz`hjOHA=<YTO{-i&wUKGjB;lI{yCSNWnXl&o-z7|q'
        '%Gz5ilWx3U9Ra-`kHrp<u8XGsz<h%UmKJ;vv&O>Wf*2u@!}7;UlBA5$#&cn-5JUlGSjQE<C2<`eQKA`-#g4~f$78XtwYe@BY5i{`'
        'TW9#8bL8V8Z<DR_qBl{{v779s|6_|IO%GED9-R0a$=0!{mP^;WaAc&;l&xDEga3N>`(OE#o*`SeT09{*FCO3FUsbja9Wa6~o70c)'
        'z*Dnzk6UVEw(iB*y1l7-<!s%H!=Izsx);YEzxiz49^;*LbKQev$ZzFj>|VU|3bE37GPd(%?C&;2zO8cyz^^LJPZx{ZeYw1S2UzAK'
        'Ehn5&o32ZWu3BgF3at<F<|5*o+bTEwbnrcQ@7%l#yg&Qt!F#43Idqt;0;G*=S<zfa5k7VovuhZ%UI!a5a=!#PiMX6DzwD1TX9*9q'
        'pL2R&syKyd4g1l6=9_DGUw~T?NB_S27o+sP5R^Xp=n$$YD-`C`?jPIjXzujDYk%~>P0eSs<>NZ3_B6!m{)?w{a_`ed?4M5B?S%B6'
        'FNiqNeBZ|hE2lH$e-Q597rfmc@V$Fc_#Q?noKl5^SD=fARpqeOiE9*lV@2d7dCoSF)W*QZV6x1*%DAnIz0Yu$>oszdmY?`1{`ZfF'
        'bk}L6&Q$pxa<^BA4*^_nqxL$+;eacp@!{dLc@Y)H&^r^ve)XG<=An_h>ZS7GMaXq0k-O~#yo;0OMDuXSJsk1fJ2MD?OcB1;YLkQI'
        'D@{r%rezfXT5a*kP=jb_Y{a#%D?4-Is~D)*G&FR}49a75^WtEv8~3O6W#Gk94^DM)j#XZA71Bc#J#2m*+TG8qJ{i2>F|^B_2vGW>'
        'n|61ahXe27i0|zt=87hKKW{9ll8G|<oND1~>>EG&%?*(WlqG4UJ;e}<Mo1ZRPBIqnhX(I!C<eEWU7^ggu^Z!l)vJ4NsZ>N{ro1}Q'
        'JPL+~PjLE?yFcE$H!$#R)}~440Nh$tDmAUj&^H7meD{}j!X@L#+XhHuY1cr6uq4-lMMjUn?VtYgZ{Pmqhwnc8#~Wf-9q_IQ;n~<l'
        'm=<*}Jh|MF+ux_((R>QM{n@phk@(NOmX5yf^#8%@l5f>`@S-@}<k$V0I(*>}>kk&K(II+s<SmA;#Bna{z2m<QQh9s{1S8~%t}@LR'
        '?@#9N{(oNi_E9VU5Usm{s}Wyc+>|fM)R46>q#`AoboNdLsd9)mwaWK#@inkUQ&zE6zJopn`-ru_nW)u9nbn<Y7pptfF4lLdy$u&='
        'IUE<TKGv>xvHPfD#EIsS3q~$D4;LJwbvH9wluo>V(LuKI!+0GPB&!e#1Q4KO`DO{;L(TfN3Wc~V3q{GrltOapSzPe9+3ox~UA_?w'
        'sNrZp@+Ii~K0n0ZMLf|w(!fXq=b?c^wC;wnNlGE9Br8g&d@4JoVyPhHq8JmxS*el|*6AWJXto3!s%xU!l<+tI5*mOgSiF@a(1UV;'
        '7yaP@T)wd3MDxf6BNv>F3--{udn+~xPu2>S`v&p8Gg(%pqs+}X-8APAU0t10ktxgUB?LkutR92O6!k@1u-Z<~&(c=goZf~M%y6V&'
        '@$q<s6kHTXat7<>krYN!I1ectqII`w3v@r<$%jR5RTMfW%#syE%6a1JZPP04ZL_f<YKy<7&_EEna$y`(o<#~*<>q4b%=}`rLFR4v'
        'zz&!<h*9_F5QD(9I&-3V<b#n9&XhMeK<nNO&cO%1aa)Fz@lOmwNm^GOOV!>eV_Y_>2y)aUYXgG94Xu`d(Q2|jn-Au+z-nL6+fsrX'
        'juJ3ZQuhW1L7HIq_w;r&kCZS{!g(m+5Usn96{OS>VS+4@YDuO^tdm%U@F4{!bB=~&qvT2hc{q^}Ml@xF(g`@0&wH$}iWf?n&!;qh'
        'BQEg6aRFj0CHv(8KSs3vMDxf6BNv>93l7n`8!jkADVOZC%UR~+s5s-SFwLiGUCq|TWPEcfXJ~`g3e^lA$P~yYiqGc)d>56sN+%Au'
        '+dyh-k3<S8TIubH=8+0UDmYU*@c^y6kpkSkFT5XFk;Fd=A1FaMz)u&8BjExeux-%<q9TkfmM;XOY%K+sgnB*|+~Ch|L<DhAO(0``'
        'PCx_p`c(5s1S1igO%v>)b@#bKfZBH{$6}O=fwHn$R7W{^qlCydWg<gHndC{OW}z2?;H|Yf)#l6diC}wJ>rJ>||5oZ3iUOf*i2ZI~'
        'dl&m3H*A_mG8oC=Ose1zuDiE3YF$-Jlr(feQW|qaDJ4G5EL{m%D=kZjx@nMw*MW~r+Kkx2krGDIv)F)7YQK>rFaz#Bl*V_R-Pta4'
        'i*fh<MDxf3BMY2~1rE@<D+wYRE#LECl`Jk=Ba;-Esb*{=>5~e@hNN9VNFa<WMkBCw<SOq=AoY9_xR_qQ)jni1;08parS$y|53JEb'
        'x)aSK6O2r7riTXyXx(9gT%iD}j?D-stCp=;pIfzwL=7bfyrd|)R+<o!YoQcq0;mK_!f6-E3z%S4Nb`-TKo3a;O4;5s2LY-|$WzTD'
        '6^vAHE-KhZ>u$o(mSltQu}Q9bREiVUscfs4S`wEB<Vz@mpj;#Z+8Q!QAO@QiHCdW{0TtX{Pk+9Bs{moZZHHX!%JoM8E-2&WiRO_D'
        'MlLuL7aX8<?<O*zVuTz}+Idn+l9NJ;kPT%Ib<m`gq+&1>R0y@|ma>n*H4$4#GCzw8)}?$d(){D?)e7xz!v}WIhlyJDZzA&6n<G)g'
        'x_RV-kq^%HFmVs9yZZ`~%3PApsFu92Neb{nvbiPRmRzOMA&C~1DkVWUlqj7MRz{T|6P(mf<%9Wh+R|HXCon_qGK_~MXLeV3;3BH-'
        'MDs`hBLSRC5bS|<_ncxNWs|Ee@L5KFY``f*7h|qUgA<&<oJdtMKEAbR9eJPm778b{kLs!C6c;~VPM5Ti1$<2LV!@9RughD-2!7BQ'
        'A*lXGi9sph-HGOr5=KfmTa2)W*4=!8@-{T9eC8{qg%UdIC`=HX9FR)-QbSe2a#_*fq!pUH3OeLi@yGmBO|Xp)>YEiZF=5zDfjPng'
        'Q6T&}(LA!i$O7lf6d2o6h_B>gL~$uoFcE9sNsa@gp_rXEo)0g3S*#1Wz%)}!@njR1G)R=`c`Q)V@{NulnRvEzVRVS1<ca2y1V$2g'
        '^K@ZW5-9MtX<2F`PogEPduO~Rg+{#WcxY;g5Cbt4Ev3;m85O}8K0c2G?&_GN%QvcNWW}&#(0|}Ca>AuQSGZ{&$zUXd^O1q?xm_&5'
        'yKBSe41}tQuV3{hWS2#3O}A2sxav`}R$FV5OafFPUBWMG-K2UR8EnrdzY!4(xXTa|;QMPFMk(|`hO(o1B!ZC$&O-!;Xx$-#(o(FY'
        '=B9<N7IA^JlAs2Hu_ZN4QR~`*OU){By82?EFLL!lo7`Nr&m)2*&9A0!R^`yD;fi)+DSO*r<}k{jwbv(_M<y7V;H6Ap9(n5E0Is{a'
        '!d7%~eA}G#%@);!SJ_4tnod;(;mJcN#B5bITp2y)1p9nUxu#a*Q_7aW>f1}Y5UZPB--ZM9kQ^YR*ZqrJ^DggjqIu+ikps@f0S9p1'
        'J$ck3=}0kC6&j1(C91L(l@JYt5EA}ty<9Pcwpz8EJrPxBgqK<C@N^E4Z^!{=P#qA2?R{9#f%cB(kpo5!IGYaGhwJVgh^lCn3gUe$'
        'b1l)9Qe4P7kc9K+yVFu~(MZ>{cUb&BYTH_(7Chgz>YmO4>J2%-4#@%h=(PWm9_xbC@kH~;0V4;Tivteex)%$GszeGBvm=X6mahfY'
        'npBA~XXmoxVnq`1f=*tS<gzh}uQN4OhNR=uIY2*>1BSmmQ4aWkz{=S10DvzJRL*-IOc_r!k9Q|NDYdmf;Cn}9jHSZ+VQn=vi{cQ<'
        'X6urVft;cslL?Je-hx7lQ8wQg@}81_=zWYEJ1C`b2hBISM{&SIGKcp??@&>2$^{c$Pc6Rt=5u?p{ipPuFn@|C(@*haR%#`UiTLLu'
        '-ts6<ww$Ny#m#KK9MYHl_HLnk<hJ<p-fw=u19wxk%5m4}97`K26|8VciOccQ@~t>wz(ceOKhaZ=-&^CQbh;-AcHca5!pI5d;)FxI'
        '?mqr5aPivbnqpPHwpvYKkt<5pjyxjcSQP18qVN={7RlGuLM4>IkIL<nIpJ5p1a`=>d(QWqnBfA35o^7tD&Kwc$OI!3oQnw#@w&qV'
        '3Q9FuUp0}lCDvSY!TJy0k%Jk*D?|$->k>*5(zKSnQwSJLVWKeNB}{P9_!;>0zv-<g!3`NOXrsC(T=)=`Ft$7OwbMLO!bl0{3mEqC'
        'x<d&~BSJ`4rRF5az{w0MP*y5eRhFf35uQN4dXh?M3lc~rH7?q3lkuuOnGzPa`DQ*Vv{>xugWqjt?EP#${m48qS>5)tn54F(Ilg2$'
        'zope1Zqj0bFlFzRFPF1aC-;YjoepxH*?xcX3G}n3l&hOdTH>Rd*S{>L1;4`tveHj}|MjbMJ#AbnbUUE;_bK~rR%`cBq5xx7Cq%SD'
        'R;yZZ-e;e(GbLv)d{ZSfr)wljDyP<bi>BBtL{rVK9wq)`ZNYrDAvM@Mr=XlN7uTy1<qbu3oqb_Kon9}N>GJZT(r3Dy-Ef71i_dc1'
        'zYXzDX7dT+v)N~wf0_Jz3;u1>)#$Z!xmXY1e0E6_URC$3^Zvo<rr$q!eQ&GtPIFJ;ga_|<aHG?McXVF_*Y~!E4SN?tJZN1Pfb4#G'
        'QwXa28#iU;yBoLlWxHEfWvCwx<?86j?kBcq&3mld)TVj(MRz++J4gHQzMS3xU){p_@Y{E{v8@;D=8HHtNH@#$72f>SJ!VgW^{Xvd'
        '7x>{q57+wU_5P(Ob=+RMvAY(%)rpiY)i(q(Sbf@N1#u&>5|h-GuOf(^s|}lgHz@0|q+^zxFjcwSuf?qao5w77zu$A2`91f(Bu(!G'
        'A8{P;WZ&Th@Y^J{)IvDEtWki-Pc#pnr(gGS|7Q;$#hvP<I-RFqcLJ_WNMU-L;dO(uNBr&dikEJuZ#^8{-Ft8vsp?Bpz9>^e##oYy'
        'yc=CZSW7sm9HLFF3a3Jez@w(DV&nTZeGK=3_pV~@puQn-H{fBi!^_4GfTj4XjXlvk;;s*O=eWxKIPTVtVnFak@#+_{Z_#BWq;@#b'
        'Jc6$eeCN18`~>*+W#N!0l&^jj_#MoAaKW8u9#MD%g|B{fbq@+3gfBw^P`&!K(_4gDBSX+9nnwWk0q`8xBp(6bVMI412KB37b-V?c'
        '^V+y@qItw%uMRxJ)x13z+{>^G2|n}cm+EfO1@RF(3gGTHkKpSA-#IRUJqEr_GHyuh*;l{BbqlWO+(8|;j^+`2eb_t4rK88Nceep@'
        'DD+t&q<Qt-xqBo3=!qG@clMpQ$FO&^Z`jLO&%OG6wVP2lTvWrD6U`&=dSl)*+^>2JdD|ykLxRu0`W>lv=!zg&b)tC$-w~Jl>UVnf'
        'fN%Z0c1YBP*T0Q(iz`0OWaEkE5q7<tcaGa5kKt~8N8FI$i?4nM<Q80rBcc^2nn&#QV($!h79NG(dN0a=F@_MYe(T^CT!t&Ho@ySk'
        '*PC5A!!3D7vA5Z2G$i=stKW0CMVB>N8+)R81YbY+UjJUU9`HTbJvbx))vH%a-XhGwbqIN)c?4iD0MBq4*h2tr_g)SOIsNMQcWp6+'
        'AB_DQ3O3Cn<c=g)Uj4qQ2ar2*wakzpG_QSy)D~nx8fDFi<`IMawD;;)9zB5I-d_J9L1$n6mZCdYL2@X4qIpE!5oi1Ax9ar4Zgu`)'
        'NYuGkzZGW-tLWe`!inY)b;l&$Yv1D1hq}E3Ohcm2pDV!N1iI~il(uOe(f5o1W3cN(`p|cGRBK4&g;&4(V+$>X-!t(<^N74-$b0R('
        'D*BLjcZ_dH<i%INY+?&7t<-_6>}Vd5*Sl}!43{J9A#bnv`H(xM#Oq&cumzPdAp~)vdBj}*<J&Wo;qL;S92|7=_3P+wQRNV?MscEf'
        '1YJMq&QSNg3v_C5(5cri+`dIs6h8Ft-P<&epgY2JuU}}q3v_yL(COE&6#mEwSvQZMJF+|K^($N7mFd|O#<<OYqq3ab+~&(^NnELG'
        'l5UruX7lNPAJmumO!H~`!c}N!ded3M!x<U3H(9^mugAl4%s;XCwEwL=#Yc9_jcp2!Y>SNS4GSMM@i7Mq%0oxw3}pdbj8Gn0E~hN1'
        '<plSjO-d<ZjG_Ttq^`=4b1iJY@$>BRc3n6}-VMz!pSYmTI@p?Q%kVrXz4N<&{O<n&VY+2&'
    ),
    'capsule': (
        'c-rlKYm-~Yk>&UO6%2kh<$6D6KRG1sj3Ydjf|hr7W5a>Ss>&i^p@AL%Er~PX|Gp<LfNr39FB)WnrbnZ2$RrzRAa7OX$#b$E`Jeye'
        '#fz7;Sj=>utyc@4&2Q)}Z)SA2eaFk~ywaB2%YS;YUElF<4(~N_cKh!A1}`pVeZIik%j#~~X65~?t`-Zf+xcpF{7aQ?H+S;ko6X(n'
        '$Kms7v3iRi{U`p3AC&i7-r%3k>*UODc0b&_BjW>p`ZB~|d`czunzbV5Tr`1e=$vfw-bO?0a<Wu(YgN1MZ3{7G-Lj@0%S(LV-*(@;'
        'U|QbY&Un3Et>qj4-(OCCzTvuBHhIDBe!g0?*}vb>V&3P&Gjv*P_7AbTxn1y<@$_q+ZI*c2cdPA(&lFQqT7URV#*s6<!&o-3Jp_}w'
        '&WV&tY_+St=}?kamb25{>BM;CroHhh233!q>C}+b-MaE_hGay8SEuh9CVa!&*<wZQgJ)Xv!xP|FZszhtFOz|})v2f`yO@*l*<-|u'
        '%T41cQi#5X*3`@WV{X?hpYsy0wnQeG>{|~uB$o{<O@UP^#ds}qm~(n~n6{q($m{)6Y#wakpKp0Rzkzpde*11tvn6fu#@SD+^$&Ra'
        'nyJkOBWFMA-+ukO@BZ}XKfIp(>DxcQ`TF(jyWjuuPhb6YGdSn&(~f3GYy8r04nKXEo)~MbvBG|1au4LVG+(pIwi?!vlkTj$CbqVA'
        'ZCZ=1S2$l(ITR-Ua`?!<{pM4wfAi+|uiso`eX=@?7~f;^tO>4^gV8y1i>7(ovuiGCOh+k-b+8fBP&0R3bG4xtk66*hm1h|L=QnR&'
        '|MC0T*WbQ*(sYks8Z*8zSGYg90)t};J|?ahe%48AtwJQKt+36edmo%Cc(E#iBU0rMo^Sl`|M<W0$G30(FaGx3pT9rjJaGN7M=0K!'
        'TvE_MMcWh^ppfQNfm{?Y2hqnIf;Gh&&5mMqQOOTm0&bO@Km8H@`Sl-PzxmzwufLgn_vYJwe)GG3Ju?AGg`7sL*VY!>TB;E?E8tQy'
        '#XA$Nv86h$l~Qa0K#;YK(bP~7DXu8zeB!41r(6Gr-~IWIU;oR6zHgNp^L?OY@QBn@Y;Q0uax}3OpEB}9RH5psV-MU*s?Bv>4A9wN'
        '1{xBI_w?!3zj^(;Z)Sgb{ryv31E<y_hEv0!dxlp;pQt)xfh&rQDUOOlJcPuo;5Yzb?X=f;q+Gj&-zZ--f4brS_U)T*W(UxG%H=~E'
        '#Y=#VAdGGrFi8Qf+)Yo>cJ8W5zK9xNq)d&;#@>5Dc24*ovR$k>wr5&@?>X?8?|=7)Kg|Bu@Bh#De}41&jQfBe_>l+6MU}`QiO1lt'
        '8vG)Jl#sV-!+#aV*OpRfzH6H>JII0>*^oM04mLmYK`wP7ZL^JI!5h6LHnui#a#y0VzL*q^E+vw-t%Oo?EEJtfc!TjV>YVYM#RpUB'
        'r<*^U&6o4-Z1&ad`!R##7}TT^vP(9Dh|~(KY2*tf{52>_Ms<~xSG6feAcnO8@f%nXxL^eJ^XeH`U+(5$c9quaIj<*7HX+0@c+V-r'
        '4HVGAFmhGUWCc1}E1e1H%4<!rle5YKVSDR2;;)QMRdlX9w(~5j@78O)eYPjq6V_X2^qBR!Di~B_cE+)4HNzVe@;;D;;qQ1C2HxtF'
        'jMYGV6$l~PC`V8rRf4~k^$WUN)_0SGkHE`$Z15{Yf(b3D=n{~n6&(Wgo{^8hXR@&>`wDwQ2TAY>kCP1^(^yX$LgBgQ<E8f0$Rpgw'
        'yxmq%cSKy)hEy)VdPM<@QX>RFZ35f}pjgSnZD4HB)oVlmRdAcCa=eP^PYk;;A*&JFfha}C2A3$=nqWKVaRGmU3;+!_485gVuvKZe'
        'ee97MQZ0j9g7gC@-KX1r@R#}WNBpr`zn`*Pxlu%P4xG^v7*>eM`An`F_y(+WN-HENW5lhIrgAZ@$B=uf?5ZwN1BmqVEx%o_M2<~)'
        'OZH;}UIX%pGhj0&AQJ)hy00K(SvVti0(-ZfAp{FhvLaZ3n$GoFQZYf7XAF2_(O~zEvU8jHYQlW5_^~u<gDt(7%q36?NR%KhuD6hb'
        'hjG>5B^?0k#Uph(A_qso+*FV71?zc6n9i4*t<)<9vxk=;b|;K?z{s&k&CxgHAIMhURDr7VK`By#_5~r(RMK8?YdKY|bK#tT{ZP3O'
        'Cpv4kpKkpILw-Y$^2_a->Xh9e<6~wQsEnR8yntNm34A0D0N6=42Iy;#k#E5xOa)n>{(6X@H8wj>-Ir&ZeY0wS#m$t}9^W%!cJn47'
        '%Y$2GWn<{Q>F(h48Wfi}=86ba6+_F=fQ~Q`tt!xCh89n@K7;wfuI;I#>?;qGPcSZ-3Iu3~F-32nlClD*fT<MajWdL7<tT$PnjVpE'
        'b;4KmnvkNv5+r+>kC#kquB#t;{r=<29m<bo)rv6(7$yU)ihwnR;o!iV9FvqbL^Rn5uLt-uurY@clr6fJ>RU;vJ@WxRqT->G9aDYa'
        'g*lsMVYBZT*O+we2v}e{^aTJ0@6?Wk-E`xCxuHs7$0Z*LKK3m8KT5WOi;t<l#to!JDgaq~U`wqIoTXMBfc-5N_)+LugVh@ZE~rA!'
        'WFZ)l2Q;J<KkEUWpzdMJW1MGi3VZ{!QDe-#O$=?Py)n8r4un*zJ#-!-g94blHK1sS4r{vy?mWxj9iQ2N4V+=Wqt&IV8f-%Tgzti-'
        'DBv~O<O~>qfrdk_3a&zM11WoE%Gnm^B?rYCpk|*r&QgN~5fDP~c1<@^IGNn2Sb}y2CC1>EZi<X<V&kF?T=4&3=Sp>{>50!+rxa8Q'
        'Ot%i<oRzY!KF{<$mysoc)g))P(Tvq(V4iZBn2ZBqN#XzjYP9BBz$EcBh*OJH%7#IUy;F?jt4ehcVBiPp<1Ak=ZTMsSdvvt3&5-%M'
        'TbJP2rMSkF8W<PDItwuobZ$9fWOae&sELrX5DVNaTg&aaHt*~B)NbaR&3v_-upR1cw2A@qK*YtBYv$^^WusM(u{%yq8SUXr4H%=K'
        'kxYejf~yqgxO*htejvT~WqDpe@o+m@A2DAgS=n&eBD2MihB18E=Sy1LKhG`A*AuHJ^Ck;T+xN3FU$*)3?NO<}Q2l|I_^$h>fx9RM'
        'L-(nAmkW$9Qci{C0Mim%>v*;#6-%zhml6;n&Vs$ep&Wqquq?4(cbZ*sWoiG(`}usw3(WK8=nFu|h;?RNdX+Ma3(Z4h6MP%9Bb6^`'
        'Kme$TNUb!K$}Et`NRhQuYlkn`d&*HvW$@7mnxwQWIwT6Ff)GVANn=o|H44TDaZwOcGC%_IfM94J1YoC!C71c~_HH}7q2;`T4t=<Q'
        'byV`Za>4KL{R3g=b_j=YkJ&9(J-srt2if(3jLv@av;9~6_AM`YO<SIo^}M~E${o(zv5W^Vu))FWTR_^yv%uZD1q)K$l?cQVx6B38'
        'mraS_e2_gDpQfsd4(agM(%P@3wO>nXzn0d1Ev@}pTKl!M_G@YF7g<{SwXE=KS>e~R!mnk8vt@<7_3!w0OHYkr9xL}cTN`Aqfygfb'
        'x~r?!1act|W5@7TPAU<Vs5EkRQ9wHjSJlAp4t-O{?4b2_-jNq(w|8YBTVSV02jMWb2S!2WM`Yh*5a24RzzH5GPS}tZKudKq(SzcF'
        'eKs;x2oZjObZv|cs*PDy7qomUq<DKb2};POW^9x)``D0Y8T7>?o>}&TAcqO3amZW*ErLI@HyQ*Kwj<ngrD!p47PM~69`Q1IJA~|J'
        '!#8E|eiA8_8$(JP3uIg~jbw9ckem*l(>-fs9xyEDz{tRB9T+az2LB-q#^a&&@BmFs8HFLDGG9nZsV`PPO<ASF*vwhwW%HwpG3Xvm'
        '#ke&OS22NQtC+T48E0z2PrY%F6(xF?xcC;yLo!bqb*M!En%iBSR%FU3JGv}WS$WQ_J3wvgK{nYz>uAayw8BBdQvh>~0jveS1htlo'
        'lfp|!8j4}suJsWH>|tZd*<%`mf?zXZut?>gf<31Oz_kcTp8>8$sAwS%hcbYGR)`>XS-@B6%&F;k*0eUKx69RLJFhZw+f`jHCTZqq'
        '9if-zB?PO4yN4AFI)llN!ReA%Bk?*$5<^<U00MTq!JF|bt=VjAp0sYCuXb$gP>h<IRd2@RM^OzCW~-BJpQhDNQw_?1s<#}p$8bpw'
        '^WH;00USh|6fVPBkm1;A%C?6=n>0wL(aILa!c};Bgnob|N;*`hyp2O>3Xh2ysuV$qX^z?WqB?#G5hAG;lRITmhs+Tem9ph6pLa7j'
        '_Sj%009VsaBYD8B8z{BxMNJWd;#7rGLB^$+CELUj9I`<u-nQr=)e6|alxZSm)^|JWZdbtj_vg)n93NA_(Q=HS)CoA2b8@*u1OQ>V'
        '<`y`}{_)HiY1~B)K-wBXSPj5UDilZzQ|8I)As}tJS`Oze&YKp~*vKhBR#IfC2Omof&47er{+uCTKI9ova%f0bND9VPOl0m7CB-Z7'
        'kl4<e)<7xRWIjrx$PXR~B4ZtLG$yP?mcke}2VzqT=~NYl2*gM><C4KtLx6xWGlWWo<MRauJ%wbW;P2sJA#w`f3?B1@*;5TX9X^y}'
        '1N<?hY-@z6ONlUI1p?53?c=SjR61+d?V9^y{`TFJ+|)+7GzzalDxA?aS;=rrpsk?gSveB@6Iv1na?O$}a4RseoPA_P2+CMuyv(Tc'
        '<E4R&VN_IBNJA)LICRTWi7oiXu1gN319BU1D`to`=3Fu7QVR{RE+qEQNqx$;lM4T2rc|RlFuZI^2MtmVIT<2XfqfKJrIgk*1FVqW'
        'J=g|DinNFPg=Qe7oeCB5H|Z&xZm7PSFM0NJaFZwx?-{em`J#IwO;&+AM4&z#98wjzrug7%rkJAhu0x{(a04=x6t@);CuuWn(JuAe'
        'Q;Q$-Q|toTc+~N`slvlLhQyMM3jgj26rNiHM^?;9+bq(`hE7J?l7b5i7L5eoTQE;pIKR1Ft+%sHUENNvw2abwph4H!029Dc;oP}e'
        'rN9QM!BSmqVuH$uxhg9MTVQf7>}+h%-SEOPW!PRGJrJMC(wj!8jbm8Ta50Dq8>)(!OreR8IkFHI;QtBK!ZV&rsR|V**|Qpl{AFZA'
        'c6`FJ{rcflJrEkkjh1041&o8U9?8&PN)zW?@m~mdtwjK-YnaIZsEa^|XsM<GsAnb8ZOW+CtzhbO$;sKV$xFEek8Iv#rwwQehB8os'
        '{})-Q6*x1*APpH@&}cA=8bWOqKp(+oqo1<o;N&}pnr*hUopLKbT3SNVgFW398>xWBu%zQ6#YNzhH8C~_44J-wNQJLSh1iNVuTYrT'
        '<}-##*=5SbF$rVVs90pFR%yVc1zyFXEN~Kes1C5@iv{n8MN-1`nORDti9ARx_?Od9STo!3qQ3(hoSHp6+ZeXPg+dm=V?qBkCj-i8'
        'DuWL~W4q=MePE^qq68L;V}Ukg9}0$ypsm`IW<AXWtr|U46@V3*<vbX4gp}BlFAT&YU_GGJcjW>?(IEmr7@>X&NTY%vXM&S+dCIcw'
        'YPFd3b%!)PcIpKb6U;9pIm<<cWzwucF0REG?+M(mK~jd2xyx<|hEU7V6Ez@L?31IltNBiOcN_&x-=W2z98_xXlM-~oh(vNwh7deJ'
        'QD=ea74HC%uE^CPKu;5g2w@hc`QGju&QF=FXO5yJo)PM+^;%O3?1AKfC`M9F9Vj3rMeUue@eZqTR5(*cx-tYotS8y=zKC^0x0B0+'
        'E|2Z9GsQ{mN@G3~W~M;XfU;=$`dAzi2{<4n8#FoSjp|!(O@(f|%UQr{%%D~ID_5ksK~78;X`t-JWVGu=6${~Kq&Nd>5a9{*sX*)d'
        '?jZY{Q+TaI)38*!I;jN8r=hSrNY6Qo-rtmIm)0)$u{om-4$z<ono1z&l&aM!vlV_2JtT{31mXlwf^#SMI5#+y&JBMJkcp=T4MDZ9'
        't3Q;E3T^AV+3tApWU+cQ|H|>`Qo8~=%c7|$(If!}(I*iH;s+f_$a=v9DAp*BM?t~OyA*8fdFw7@>^hI}y~<F~QYV5p!M6i}(1D;d'
        'S>P`Lg5E&k+8zxMpj8V~k*e{shBg#18#C>GzslhC=Mf!o6UKaAD4UZ*gbsAXqz1RLvXjar(e}Vk0Ffu702#nfIGgtgAyO0=ef5u*'
        'fOd8bEU(_~%l5OnSZ&UgC*!DgCRRo&S8P=9T|?S8;8LaBD)@r;7A&tI00Cn?14opr;DAsZ1+e0inKJC2<<adHbYZ{2Y*IXrE-e5F'
        'z*7<=0`x&bP}<I_u(%)cuSuO{-xakAEnf=~ctE&RRw+lW{qa_a4{RHjm}dLsrn_6=$y196CXN;cO9`Mbo#8$)$Z{&d<rvlkTk5bS'
        'I|ERH{1X~G0?3T4JmJSuxycvV_ryvm@MCl<c|=+XkkiA-Y)mZ#2Fuxh+54g#<Qv3vau)bg<RX9ql>{CLCm|gH{ZpnL+<#VSGfhh4'
        'D0iSj5}Z&wIc5M{m(|&#$XKKv7}p9&j5488&=#BlDYPLy0*|HkRQPF|-qCzH!@nj=4`wVjK||p+CO6r1*a00jD=_7np_v(Z-be2t'
        '%M_FaQn-!5M@Tuz0M3ZUecG<Ye2SOCH^wZ&>?9%sVcZ%Autb4cB!cK{LmGk(%RqmFEU6mDA{*{WTL;~xZL}9ybl$0Sf+QI|m2N<b'
        '6@)2eQKl|+5Ia{I6+kG$u~^Wq)McGA`=QWPLIlAGvgf~q_M~ClA$qsd=@PPcv~&ufG!9IHz(GNAzyb%)hrR&$F}}3q<+Qd*7%Ev!'
        '&_TEEHBd~^C1(9B=&+ewL$_o8F4_gW!9zD!gg#{?>z3ryc-A#1Wd)-=m>+~Hcm;gVI!@kLsruUVbPWE$?`0Fnnb8_$I~J5LB{$TB'
        'w9eq65%Cvcj!z(~z<w!TVc=vpQLb`Wh9V60QC9HE)1$SRgHmj!_q~mt9Wk<pK&r>aTM$#(fFj}|WhduITE={_Y|brCVi0`CJ0^e}'
        'd+=26pET;`Zn2%u*1W-=lfb2;8?7RN>45?g;;X`+fRwU<iW!3;nx|Lxhzf>Sqv})BygUAqWJSnC*Pk?QNjH;d>e7B+_hYB;P&=US'
        '!d9ykbAc9O4~SQ6CLuIoDE@(gYCu&aPVnc{NJD;rPtub{t$tc^I|HYXQh9VMgXuYfPa_K?C?PPwlqyJ%)FWzd%2^0BS8PHMCP0JK'
        'nF<H!M*}hbv|Z4Ol{cHgzR9(`>_?G8%N9i{8Pp2Q5ITb^hA(6#Yb~)2LQ+ZfR5k(tCFB5;qt=kYF_(|^>xgk{hWwCmTdZg~y#(Zx'
        '9^VB54=U7=VBp|j_$_z20LN4+PRY*DQbloaNTHg>LL!Z9p49k-_Ox}I`CHgF#lphqiUAi3bD=Pdq#e0qNMkTSU!?Gz@U<3cNUB~S'
        'Yq`PiU6cx?tgR^!$fqL{ndo*iy(VkNMoOw96}&3|@@0QP2T=u|4wy?MAy9hAGt6L3I%g;pu%A4v^Bc?1+V$xSIqa^x;hQu2G4&{r'
        'A?8x<P?Dx=vN=n+6m%;==Sq4~fPI&xiYsZm1kj8M)-OgQCervE?)KupzeIq5;iWN30lnW-f%hXPRf9pO!4+7L8_V`vx$O#;d05N_'
        'Im*NeY6gUrbv;UoFE#57*^vzvWAz&Y5e?EpHYk<ltOybpG!Md{X;NUZ;Pwp+t*2TMgTjeA<}w%HtgH7ICEXuoxS`uyIm|LBqSHIi'
        '_RPA{Vlmu1HvHzjp~K>pYzn32+mqiLUTyQY!$H;ce7oi4<5y)9P~CFd1Au&#Jo3@&_@(VY`O<Nmy}cu3@ab<I&V?L}<_UQ`{-j4#'
        'yO|tyZ2%C@z=w(yi8*gbo?zXGPwglaS^Urd7EC;3rzQZ8M!L!S6n{V8_vce4&6ET-=#JgS@t5~6tZqd+?=Gc#7!3rMoKeEh9u`ek'
        'cU$?2zM!{f#$#f5;eNZ}zxEjHN8s=5BUx^DyNZvTe9|dBH4)?BO)TB|D0^QrgpULD$HQwQrGNw;0X7CoAGF+o7r~za{0)CC_LF@?'
        '?!J2k%y_liA@@pFg0|xxV@5nie>RV~&WL;|kBLVMpwIJ|qfa`OrAF%z!2m3xs&i!3Wn(1xre%W{@#El~O0DK1nXg(99qS1?DAyMA'
        ')jZ~}D+~rLUI~t0?l|VNInH$k=9lX@z*O07t-G;OX*5XOT4|Mv;}RR#nbunF--P^yZ~>$2R3bvGt1N5x<@t^?l)Uc&XZ`kW*sgoI'
        '@7T|mrmiwJU&MF3mBTF8@SW37dVC(P2v3$xB_=Cd$l2uOQV9%~l$<CQf><ifrwm370i2+jH1v8Fm3}SXxv96WhTnX(TNk|Ccid<5'
        'o$HLv7x5iA&7iL0JExy?y7b8^viGVL-yudDB#)NUK)L{(Ezmlv5E{oOy1U4MxF|;%;EXQisM@uB=a8@D<i!9&vN`&42lAiIfvz(^'
        'U&Mi+`u)-7iDx*_=_j4;EUm^8c~Vg8q^ff^n*u$r41gKwT#F=i*+V`X+mxvYNM)EpCQ20O$_{k7%Y@J7GS?ZBFT-^p`Hs#NK8Nd^'
        'eA4OSxCY%r1nH`|RoTLjEaZbyF%d+A95`bw=jdy9DF)fF6S{E<qiXQG{#q_GV9oyg|K)xYKbzlNXI#Eau7Yo;d=)+Z=%XHA`P@t='
        'CW|nVRne50h@=cHb<To#(zRy5vI#lbL~_kVX<k;>lsg<>e7@%l>&}<EO!{mtbDaVCGEf7B7q0^~C!chx#~X&E*^Ja3bc2MbvSkUH'
        'fmKU2DY?ynbLh1zrDd6;$~H8N5i8jWP_ODR1K_;B+->sbQ{z_|mM`KqAY8|nnmog8PCw~XQJLW+Ly2+=wU+H4HAsgFC%0Po04|7J'
        '?P3q66suU4H=As%ESxwJ=c{I@-Gcu|RR2C-!T37k@}>MnXLlvPIr^kiHI=%Y*C<e(z}v({&Y-oxa*eqh>GmXtTiF>$kqvc^u}ex$'
        'b;_B6Sg-0gYyS5;xhU&$$N7A9<LeB}m!US+dwU%je)37DD-ED@kPWJK!y5lrAsvI_EOMa+pl;$M+Y4P{uFA<ls?aUV)hV+1&s^1U'
        'Zt?ez@S4w8G``NLe6gajyVm;D(I-9Lrc|m^6@kUc$vNkMoF+$EIG11n#4gyVtE~7}ue6g3R@ft-+e%#cYO4*6wjWXL)1R+Ye4P>b'
        'QaEFeQup(4=IE0iU5sInnBh<m4RVZ0D;uJ0UnVJ!Hf<mgRF@H}gb=H8LzD7y#;v6i^c7Y#57$?Ggu8sk>hM*D;|s|rV~%#$JWD<u'
        'f70U<wB(bDSvrUzvTBgKq~tmYZ8f`^vI7}Pic8h90-OpILQcLIY1Y;Kb>-9Dat=oG5svfus>0V9m@k%@qPkXQisLxL1WdI~616go'
        'ayJMvgiKMnciU@YCaqNmA@bglMwGdrk+bDcf7j+}nQ6_N+tqUOF<$fe3d7eKl`pfFkh8rG3qJj%N87<uOtO7nC**IZRWem>kC!W4'
        'EI``1P@Iwb7Z63V#KKwbmTXmSD($*mb0PEKI3K;1sXt$V_&VeBr4}<oj#paDJo=<lJ}l9r8PKe1Y9^XMR6WbBH7t8d<eE}4O30oH'
        '5SKOi)IwLy6Jo5!YcFQj)kn$i&sQeC&cJ+`9TZB%>nviPe$u1+tK>9aE8QyFJT!y$nv2m1nv$R>fmp3WQg(0T6qYo?46(GRtSdb<'
        'f3<YA<@L?{qn0uC=c^K5XH-7F*Qo!dTZmun1`B`m&g;$JX-Ba-yH$(+YwRdi|1EbEU*a!U-%otjUqD;F{C?v5-VOhN7-N%{3p(Z2'
        '36p#6OaNm95-TMaMIlpb&D2fH8iN;|W}Usq{OZQRwPy;cy1H9#{}FKII>Yb__7j8(d#j97Js000Dos(u2qh1#V3SK#ZncMUKvw7M'
        '6S6fvP1+EorVjT}e}bRvuY!7Y3&F(8%Kr%7a-G5W1$#@^sd+i994WKca(oe(Tf1!tGMA{?(4;j^Mu-(dwQAoX797WHTGyYxzTLRa'
        'Z=j5Z^UwbXu5z7`_yxO4?L|5~8C#-GsdX@Ys?k={wKRxvBv;oM={(U4vzNQmK>AW`y)^JT{k#MO7ns_c_xJUa>kPve@{?aQv%OpX'
        'uw4DLeD&ZPqwZq=zP#4_7v{CUXm|M!UawvWwp=cM)UR&x-_A`i)2~+j)mq;4k?vxC^_MT^FHwW_6GWoZrXvYUZ|G*U&m?z!bzhB2'
        'DY;k+XUN2sDS+4|xmG_Joz*A%3orVsx}eQJL{;TFqwodYB>YlgWp_Ms|FHiE^|$K)3jY5u$G3;vt~T?NYeaUKczAiu{cb~x`&V}x'
        'Paj^D3#dNq?`n-c?C3b@sF<Wb4V1gKTus&@>NPtroqb|XKE!HL=~=GCZ*Azb<FaNZYjfE3Y1v(hvK#O9`{BmOvn^g%>-pQEf$(lR'
        'Hbdv4Wt~fJSn6__<Lj^g<@bO1=J;Nf;VPzwhpO-7PDNhc-8@YF%d)y#Hf}HQ%}ZXq*wW^Q7mN93`{Jkh_T7u`zWe<*FE*8yFMfK*'
        '%NJBOaH9YDVrXT2_?4ds<KABEzW#;m0G_Y;zBzAQFfH$Hk8hqKMC;A%_Cp_%d)pVh<qzVVsV(HDdH%V|-D2&-P~Z1pUJgO1MISvZ'
        '{PKFeS`Qb?{N?^<u&V8vZry%p#|n?R{!wn(8iwpcSHGe8a=v^!Yk1NsHyq+!>j8m|zGAbb_4eMTEPaEbmCI>OO6ug^p8Xgdb&%dG'
        'hnM>=pd}``tz^tjzHI+hM?iG@cHV~l;>MZd1?$^~A0MAuxxF2K`)1<D@<_Aoy#Da;OkTSKG7W$J<<Ngi`ex3gxz=#3_GHF(FK)&k'
        ';fMKBzWn7r4tCw9X8X~6d1TGaYPs4<7m(v2hB?w**}FXP^p9b5<ePU_tnI?(;0u?1v0Tk}GVEV+I(~EM*z(Ww?d1<TI5FVN>8BrP'
        'GoL+P_1*ncuBgA0&r}~dANz>Cz)0tnQ`$Xk<ap}(Sa&}j!&%`z^lI7z*9n5Wd^eZ9g+ue2#+%B^M#qh2XGbu295ZwIsa%jjhrU7A'
        'x;^jk1xuun_1%CnawQ!tjzRO~E$!OMJ`7?wyt1Gzp7%zK!Q<ZjeE7suH~Vn-AIJDT{vGtp1PGiAClHe7x7(uu@l8$#l~BOyIDlc6'
        'n2Q^BF)3*@5<opv@3F?(joj;;kT7D7F&0X_o0s>WJe+1ZF3I`oIZF2#Exnb%0w`47tClrI=S}UsO4YV=chZxl$T`78+JgeS6w1RV'
        'f9P^A_q)FSX@6JwSMTQZ)!_oSSNrP~U+u0}{81l1={}HNe*15KeErSryEor{{rXRTntlE4zkc_J*WbVX=KhU$Wr&?M7yy;U<5Aq)'
        ';iVtvo7H;uAqXA6I%@iMegmgj4YYXh*?Wd_E4}beZhPA`tJog3sXz3!F7xI1b-Zc(4#cb8CAO!6ujUP2KHt9oN^U$Ky>>c=(O#ht'
        'F|o0SEe5u*%T!2O$CL81An3fb%1hFCszCiHU5Z?*DiMlMH2(2@dHeRwgVzB|hMu>t_BP5jh=-%(`)wJ>sEgIDz{9J(bG*ELzkPS~'
        '2oDe7V$?z1hxPWIe93R`HtXMF27bHyHT#uzFF#<u-moH&-k?bCs!mnz(T=IG89LfQ(q%kvL~P)x5e6<J9J-2;t*T|$nd5Iq#?AI^'
        'lXu~L82Z`W<`Mfnj}tEs-8={P+&A<br_qOZZg_<4Ya5)z^#_kFN8SM;39}Fzb?Hwl9c~~{oJ)m@<}OWJ*g7I<0UxC`kkhsq2ej$w'
        ';js?~<UX7f6XFNoTdI@GrUN|0;BSg-%8m+9$HKcfNJBo(L7Iv-o!Lq2rs}L*-Ksj~=;3?Eu;ppDI^fL9Lu*tK8ppA`|M|Y1(S3V>'
        '<Iu+RuHKF}IMU<I&_YBwq*P+BNL=KkkD;9U>_}h9dm9ZQx{}4Xw^p_5-nI~9M&xP4_M^Kx>k6!4)ESNx$F8;F{%IuacDQqByEjDO'
        '@iXlDGYl6f$N(bIMnnXB1nM79<dANlWeJHc$knV3n(zKWw`<<5OKNI~OfuQGE=QalfJ14y_dS(jyp|`<`B58-L3-V{uf3)Ddh+4!'
        '!>O%Auxw5yf$9&uV^<Fjv3CRUfUov%c*ry_?$_O?f9cSp>G+q9BYgTdkKc9j>pM|A{foQT<yTIIY5#dhO6OFy2*KmVY9~YVxPkC}'
        'SFwG&@!6050ACNyD9U=?-ahK~aN_eekKa#X3E-1rLa-AUTB?z|wFPl3jcJi4Drj7>-eiOLM_RL~YgzDf(UBY34f-*C)W`b_kM?Um'
        'wYmhrC9tS*tqDj)9t;Y91@=f!1C^9l6>JR2AxS&b-kO%+j)-Ni!t<=&^@!MCrZQ=|0o|K8ai4OHT?LP<#=sXX&33$Rt;mHZK6))Z'
        '=g3)U<Cl8t;Qz{kLl#U$Jp|@6t=~6IJpk_1Q&=~3Z-A}}hE=4Tp_yQn>)KV6{*geFqVX<iE+GrXV05;qKq^V!mFT#r68trvVnI?L'
        'JTn<OK_E|EDCe~aEvYC?m`y7>1nNC!mm{leEJS^6l3iP2FGruU!Q&b$y)g`3<1vQYrJtOM6wP=vSkYk)2|zaW<RWcMDX45gHZ2r}'
        'sDg|zAP;wf(bDRAXze67Jy(_E)gIx=X)p%raC}dfmEJ*e7e~p~1ly%cWU&T0O*ZT^60K^oWnX%oN4bJQg~}ON6@W+9J?|L~esr&e'
        'r=LJMJANR;Ijw@Fs9cEBDuG-z@EKU^lvcJQF2wD-s=1gZb=;oh);+mK4Zx+Z^8|bLKJ7)>k551i42UsVx-_L+0GHC_7|w2uX70fK'
        'XrXbyrh%>%;UxP%T(2b+6QFXQXMV#w@!G+GcJB1J6Xfyv1`{TZi3eMHF_}xCgj{7}4z9P5rTaBz1TSf1F)!!lrHh|~17WVJmm4P)'
        'KQo;7X?bV<@Dlj`bW#Skjz@Hkz9s1(gscG7R-+Ff;nHoe7KBJs(hq}M%c*K)XU?ff&%~@kl;-XBc~7z9>=RvKP8$16TzXbIgh>KH'
        'uH;%zkZo}Q&Q7{9l7{w}i55J<S&#_4vxivara>on^Ovibzh_I+*84nh)j;zmfjv~@Hf5nLd(+(^C^XbPam*EwtSW|@8*5p6RC2}<'
        '5pJtVw(=*Lf3F`ep+#XlmpRYglqOAgSp#akO&pVjIy1U94&ZCjsJO(6Y#hLfq{)i2##-B@aPe%z_uaGP1oJsY5hk|ZsRrACH5woz'
        '-6XX%#&QOzX_z|VSuXge0`KXW<(ga(#IE-qQndQ{<GyFwhxU`xzLVSpF*OL)oV6SzGDSu^F%-NGT%25%$x3y(pj7(CTPJOkGakV@'
        'U{zMij$Kdtv5&CN1G_G8(|qW-$J(P^1;}8Tn2dB8PU0A$M3S!Z$jW#sW@7<6Y#3C-I|V5({r?>3E-+Pn{1faH<wyDd#OP<6TT0Te'
        'Ji+lxag9lu#X{La!h^5{om-9=X<fkUYLaWY5i8s*Tg&YlwjU}MhknMB&j7ycC+@8XLUP2_Yi4O9&IWQ!x&m`@%4iQKYf^iWW#0;#'
        '3KuHQarXeJv0bRU7L-qpY97BB!P(jpsIJ4P1!;GwS`)~Ie2pE$T{)>lREFhdQ<SuYf-7s_e}~?xQ}!Hg$C%yTmBqfqHjQ{TPFzEk'
        'Sx02`WB>?C4o)O^s5ogudI25QvhEK`DXl}v)IKzRft;28BVp`P-<@@JLCd#7%0KKMdO`>BDdV%qJ~rfU22Jvaf0kaN$ce(8<O&Xg'
        'Ho~9T8x7)%XOO#eD@E&MwTI%AT@M{QrNDht7Vpm>t(rP%6ANUfG#W1=hlMkMQFYH6nGB51IWR!*Y6pf*w!yzhgIRfKQ9MXf=ZwRU'
        'QJF8K{v!*p)7GglKBICImhVz54!TEErBE#$y-ko-ZPEu>8E0z2PrY%FIVDOTQMr(UJS6^E;|{fy@%HSeS92;mu}i$N@|;_Dfb7<T'
        'at>6+Ysww;#U%xx0dtmiUkSbjHJJ>=0Td+CS`6pyTOapAA8YV?(!nr|Lr9QQ@~KGWqk_e!2H>^`VV?ogMyT*mHg^Wl(FzgdISYs@'
        'E$t|EeA2`=r?<=1W;?GklG{~XEzZ!~i8@Fx%}dBufe8<581xBl5rfkuN!xEA9+D%{B?c7m-3{K1UujZ*uKBE$`#iYsd%rKUP0zMB'
        '<FcrzhKRHkXdIPkHPj?0$srwD4%%b*BsY5Rq3-}HqL~U8BMIJc>~zk?he14Jm`)RwJB*E!=7kZu29ho5Aj_^c4xuc(DQ2i>1hMp8'
        '%yI`^mo}rlNGivqpR=q(h8-4rCt8D_Oz?!JOaMM<)`_G9_iv#1;BF>G43bk7PG@8>GfNheR)5GYp?KS(homfE9p_9GsU_W=hXvjh'
        '^2ht9%(TXjEB9zQMo|1DmmTKha)&qpQgh8MaHtw{%^7sTMGjp$)Pp!1fTL7ekZ8`CIkYdXw3K}Uw0P3Qn8rs^DOtZGOFj5lWQSuK'
        '`e`~t$RQAtNd2K94I;@HSEU1dmuM<-n~IO^NfR5(%Ib8UOB0y{d=>=CI&c9@WQ!~XKyD6%sut2oF6a<K2A&ehzy%<Xz~C7|sv<!6'
        'Lc^X$!ii+!;ea7>3g9Rn^M_eg4f+8-mSY2eGDLW5gegt3YYy@WXblyDx3*I0N&6;RQ=c?CQ!Y)wwA}9j?SfPSHXzrH%Hn-ijzp)0'
        'mc+qav*b#a8~<$1KC&X|$XQ~%+_<O4PXk}W)U{ZUv{3SJ{FbF6UGU9ammEr$%^kqKm?1Kma~+z9suo~nNbI5K`Z*g<)<Di=V(6st'
        '$)zM(SNdH*^h)zxh(%SUbl5Zl?1~(i)fpp4+G|;*45YM^2GW>%ea^NUs_$g$-_OCF$r^g1#f^8qXlckoR)MNSWDx`cq&9L`ku$uq'
        'Hy}Fix<@2KJRt*0(O)4klQ!oq+oiO7D)VE0n$1ArPXtIeRd`^>5LuFj@}S5G5`$X<cbB%l+RCbOwV{*I(yCCpmun3o(OWPVSh`=O'
        '-PG0XxfQAj`B7w5IU8UJSTlkkSF03QsdQ4by4u79H57AI(6r6N^jz54*i_W;(sItg`?ll<!gZ$Ps1cY`7}zvi5aP!MS)Ml}bQQ9!'
        'Yk&{pB!S9!#uF-4p*|%$SL2Wu0f<Q87g%^$;GC?7LUFl?vNWZDagmmsE*VU9;+!k~3jwdS2talXGaLYw5y%oP)l`r=Sc&93XWZ&m'
        'u=!kx&DrruO}PYV01F2~K**hypvehwQsgwDz@Z^-vbUi^@Pf(I5NfMP9CCGG^yjQP1jEkZh8=&?Zs#XTX-KNDtGi-lhnoT2N7^q^'
        'WChMy6JvuAl4%WyZ0X01)N7^IP@#~s%}*F8<)!IRz|@RerDBox2TB8WE$}WDWr4TIZ*_n@Uo3P9ER)i<&&*OXPUJzd!T+4Tz^aLk'
        'qQ|p}Cmqif()CqZvBDb>dz=i&tEmiL+L3gdL$rb^7l<cVE{+G9l6@!`LV_A>7nyenBeg1xhiU-IXpRZau9TD*lP?U!Bjk=O&6|}Q'
        'cF`bGKwP2L3dpO{u`nSRxLji4&<%BZ^c?8G#1%Wkj>&*AlY7KjCes?^{926hp1?sHBylL2drV0&1ZIw&r~&z6KRbH6n)q}S#0l{A'
        '9U2k}N2LZoDnTcVP$VZ;<TIca0gfC|@eUCD3QiCLb0ZEBf-;=vox5*&YAR**cmj3t%utO@P9vwl9+?3U$4LIE13jd~s=br7^<lM>'
        '3TMhlgoYsP^;y=wFXG+M?V06Rm-ToJxHzfZ4ckpIV+9%vR7r~&u{b0sa8XJ&Xz6+)RjJ;Z3f*?u=nL?hGHg};Dtq#Gvgce;DjYR>'
        'Kg|WbsA3^prMWONPa)YDDD4n}^4&RQn^SnLLxZtY`Z}ou>Zya5Hq+@T%iiCVbFQyl@DsO7b#RUb<<eAwc%W3RPMNLnk?0|@Tq6)S'
        'cp8ErAr`p7;dE~JYk<uC(6C)g;@x`0L&>brw!WL~Hc_1^?oZ_TL{cN^3TQ8j)uO1A1SmwSL?{R-bSxpO1{0vXqc|o7g>dLnpt4U}'
        'd9k9<6So3ZW++66#VR*^a3By%5Thm=FG{Ex3>b>AM+4+&)xu;@0=%rDZ3PUcOuXM`G~ILhq>v2n9``^{M<iB94m8N52Dh`ygAFCA'
        'SpbItWS)!y)CAce4ctozrJ|rXsvlcgduY}zN11lZ9z(0=^JUvOQ41heMk;q~RPbHSgf-w=mCND4PrSD*S0;m@$X)EfALS~zD3nnF'
        '9QkC<8F<e&=~m87mHD#Gmv7G$116SefFR&Ua_c*EOhORb&Z@AuC-S^Wos-g)S~VJu3Zf7YR+UxCk!v5@vhsnA!xG+Xznph>EBt+W'
        'F~-D+LTM=h)TuMvD+XE4Cb%TSs$ffPC8d^GHuB=12ILb!Xk=v%KbA^WzSzzuSE_+K<Akb4mSdvOG>B|uELnbL*%K*ymy}bo*|;TV'
        'fn3r7M0Q|x@KLxA>4;Qv&cufv=(IUUl4F{>a*rgKq0Zz=mY%w-k{2bNk7|%h2n)!QGNDq?790gBx*`1n*QMrG_%hqx(R?|>zs{6a'
        '%y=w=7Q?GdZn8<X19EIuVDMEMr!W|WkKRL0DkvaO1sj8p5TTM$oDr>lnSGD@$Di!acjEz4WQ#bFkv+_f1Nf>yHWEv8aux&M%^BIm'
        'APcL;u~=UNY3raDwT<>d%bs#Nogkpb3m4jet}6&^%A&Ac>L8e|G%A2%>C|aK`%;&6V(?=r^py}nXb?Q0%b{Il;I5a>xpb^`oG2{='
        'aE$|VA#h?)E3nZaLZE{{x{NO^d8fTL2}38VGCJtiy#@*@y41X%1ywd@_Bc%5oD83HpeI&UKn7)yf|l?!KI@v3vVw6Q3>1PJJO;jL'
        '9Vc(BRL5<)EM|Y;_p*uS?CAN)P8B*OH`Kzk&fvun@fu;4Pax08B~re_K*}z$Tx-^eA`F(BnIO9_8@=IDsm;0lj^mgNE@fn=W^l$^'
        '5M|j&BqAtf7ojRz#ympck}6JO7Cg&4COQ1-!JECm$he!k#df|w+k6K2baWHdGcZn2Q9?Xc_!|&cHp($$a73f^${x|f5SdhcYMPO%'
        '3F9d%ZYH{Zk&$vtecCveLK=_V-l5JQFN8f;DS88C#4ZrO*i1qw!(jXa1J{7gNX&9LzmbMa0<WcujN6?&JO|4VfO%pIis?Cm=OeEq'
        'C^s<Clq$%U)LY~*p0f~^uGoa2O@I`suN4l^zlQJ|7umNz6*k+Q3Y+x8>?aWB*+&O2F>-fe4CA<1(em69n^SsfHxE3lP)FiIAV7h%'
        '+!4*%R4Pu%&f!u;8F5IVn#MwAjclsb_=R?vm2%>d+cXQDx~z=l{x%F;Gm_5aw1>vvfHuj3LBiKtq&KPhfh^{R_;67wx3ZS0Kx8kA'
        'WMsJ8&ABylJ3ew!1*+hE0VzcGg>(>S@ccm1jK)H8KvrUAYtlJGNr83cVPA%^%*b??W#D0#<qhAQ-LI=BfDkd7a)%N&U6ajO%E_R6'
        '33^@9o<bUNS*qPa4@v;7sZb?iJYpwJ&+YEK$NS5K5_o1Br!Wp_YiQepTvrVSr3P1ENp39LwxK4qoGXOoY>@j*te}QKYFSUEr1)dZ'
        'J4>=;o6LB<%6N^yP-KHr8Kc5TiO^^Wm!?S?o<VywFvKn`fHD1W$&NYB1$gbMdl<oy(~z?*t=}?80yx%uu;Xwd>f)O##?FAs&)&V?'
        '3`?<x(^mIqO`m=6@na4IzSv#*x649D_Yu52x*%PaC5~=RIeO*((tTPiPT#P*l>hJn>$i8q-nFs!On0!qxKsI=j?_<e9-izk`$Qkn'
        'C;CM`)fVt<_qWL=U*o-;o@&{1wlm9x4LF|avoLm@{>k+KpM3uEtA|6ChmRURi@7`EJrn?sHuCK&G4ucU!0mr}Cw~8E2jvGb@^FCk'
        ';?KVHlmGTV{y(8#f6x'
    ),
    'ordinary_read': (
        'c-rlKYj<16mF4&R3N3xM;;K{co=<LDov1sp-HJUkSu?Y^>Tya!Opy#g+ELHSf1iCWKoTVH1xW#<NDX>*EQtV!bF0o{?|tg=e}DJl'
        '#mihz&+_3xo}bP-{=RtmFE9QtevVhl>?qGaUi=$BnKk_D<xxJJ{mQTAoZG9_d%ik<$Krh^=jC0YwV+%Kr8kv);M$UR!P{1A&Yc2z'
        'pQCG`6zg0_B~vooDXNwYUecGp^K3qoU-*8O|K;niFYNq!#Ejt+|6G3X<thK;bhGipJ4Q^eHnX!fQ>&)NW{rcLu98w#>s({j)tc6+'
        'r0A82)^afokJ>e!s+Vvt(+4A#hW~D5{LAxq9?bdpgpUsD@rRS+BR)DkILV6z%Y&TG&v^OXv(xv-^Ml3l*}U@F?D0QNcs~1p4=ujN'
        '_a7|3^WeAR`7b;_kgq<7<jEfVs=xmBn;-x3^PgTH{N;zA-+uf0;Kw)L|K<08TO1#)4`2CsI{bRA@u9K#4z<=$b#6qd`;0+pt|paC'
        'CDwtX?yS4cY)tK%;2o{k)@p!v6wdDI<lWEuw{PFPetReDqtSlE_#UETowI^5q*LG)s5#S<Z8mC(RElElO<)yk;;w6|22<^ND4J~9'
        '!uX%xzJ2}uPY2)r@b*^I9X>Q>d}FS*x@-#!4iRA%xnlTPN3FH;A?Ml(n?&6?Z&ksIRb`!RuI&Bx#=rUgzvGV|-u@MT`|;<WHaL&P'
        'SdKhGafVWfUV9ZxQ<-$`nq$p~LZl2EkRiM`R19ghIaC{z{IEsSd`aokAK?$LzkmJqo1b2PcktueAO7(6n?G-ufT(<mBi3tUkN{e&'
        '0X8e|sZnv3f+16?WhA^9n$O85Z9<^x3nIl9Wvz?cRR47A|Mbnz-+%kZJNmv+YRvaJS?>_3v6znJ90CUlt+<#RtX011szdkOORUXy'
        'T}Ww7n1RL>AIzU_{oB{ye0T7d*FW9nHE?P@Vt8&CbjR?D;9{<p4DyO%qGEGVhzB2;6&xqP*R6IMkCbXR@Ehf-=1({LfBf+FyMyzj'
        'd7I1oIGQh!Y$U_zrjaJIhbwpLF__L>)krP{jbx;#hG;_XC@Tr!9JNw0)D+s5)?auIJm#lw{`9AVe|z&kfBO0D>kaM`LUJPyl8P#U'
        'eH4$uUv)%|@i8Vs$;baHjIS+5-(1%wVs=uoIyugr4SSQee2}|3kv7SMvEU8PWF}LaIJqrB8CNI<(xrr~O)I{X6iN=(M!bPs2s$M^'
        'XK|iN-G%x1+kXsGvH1y<He+$18|O-u2;qQAYEm&3^(qXQ#i8IL79xso?ar&@QgeuJ`5UsVgRAZE34VC{<_~Ya|K<+fWUY#0Vd0ZU'
        'q191lK@q@Xb*<^5O%C3>i1J02k!#^tl$BMUP~23>PS9kj@zWpX;9zz%J3Tn~{mI8MgTq+nkHse&P0GlH6{){vS8~K(y~>ePS5Y}t'
        'o3hzyWKR@eJd7v7iX5HVqV$%t*<m}Vc|M=<e8OZv>@ZesQ%s0Th2%{P=-_oWlF8vcoiosb1Ii6OTcZpLUT-}G{FMP5icTmLTU&iL'
        'p9`3+`DAf+$P?BZOM1+DT@?(fA&DobRuh6#0fr&*Gtv*<g@HFZMlu=&Sow^M*>Va%q^fwgE9(#Q*-?EzIrzwfDUA(&wN8_7Q3V?j'
        'eXVHFo!%4R0pMjKgUGC~*LOs-Q+S+2cuX=bgJ0xr&Bsgawvk8n8}oKk9gIe4(g?j&P<mBH9x)mr0Ho>RKB!SOJGc#u^}0HZ2*?#s'
        'v#Jz!V)`w^PUMpsu^kD%=+NL2B^mOjgRK<6Nyiqfgt!4EG;gZXaQo0hZa_W^sBe5k-Lju<`?<f&j()`-$McU<mMc42psWRiNBUFN'
        'hiF~Owt{6gSZS43zzam;)<6xZQ0u{`9xL0bOVCI}dV9-H=Er?D?JdcT4S4k^@0I{A$paW5?R8gyjgvrl?ipmtIQFU*WXXzPLDsak'
        '*AfePUA7qThIit%b4OXa&Fpx>e2}U!RAam;y-?zU!s3BjfFo^hC{GT?Rl-Z!Bdr$)Bx7^7a1_i<bqHU8&@IArcC<LnhlfkEhnE(7'
        'I$^v;jvR~B6kJ37p@gii3P?68zsgFoeL)B`6}3|+qbXLcQ{fbm`y(ZAMV&O8Pq+T>XZdi}KdxE7eA~nWc#R@7#%UG6dvWj#hoV_b'
        '(LHG-8;$B@D|6r)kWymy2<Wbr?NVD+B@|<0w&Ao3_{@iVP>+vJ=ebS|JjmVHxWg3gQNxY1Z9M|th9QIZ43LJZrC~fZ?~rFCHL{A`'
        '2f$>Ltjpb%t<C;$+>qB7Q&u~C&xqMTgb^?WSUo8deD6(ni>TG0OqoLhwp6OZH@LC38J^Ut0^MRG175daQn2gvs;94%tjQ-Br{JYj'
        '_-=^75m<Lp$clhkMLDvRQEqKcpdi!(@Pdx`s$L^%EMSh5U+O!1g4KIAK7;`P8_V>7UdSM*r@@qzJCIE*HdrM4+M7r=6*-A*K(sOd'
        'PDcv0nY&|9NUPNSGyR<F@vl7pcz+F0xiM@5Gw~9VWhRZZNrjPSko8lDqW6iCU;=UvN-(2BC11QkXx9ReUt(-qKEOR>KpoAP6asXf'
        '5;X&xU59go2-bwOi3$tSjWmyUYRiH#J6TjdUq$V-(S?ja*~<QVX*nRMV^pwl19TKwEFrNfkP-{zSgZD^z%3L6gYQ~{>JqXK09#Ml'
        'fHtBU>ySP{5?OzMTL_dN^BC*cQGss&ylafPGm%3y+7ap6*k=G9?K(yuINl@28v;;9h#S*EYW-FQFHz+Jm}~<F8I@eCYOo0?2EGfd'
        's8BVtiI#xFh;s*G@V44qknVfpoRTS}B-?xUF_<mKS-Js$V*<<G&GUz;WFPG)WhH=tlrXrZQ<2e)Og3oGNHrQ9NvSSExA=@fQbDSM'
        '>Bb_QlTyak?Mz=G%4O4HiaD7;V?rg&Q#NJJWC0taIDjt!39}a9c{~l`)Bw;hF~|urA_D@cQY~mOP@1}*<%gUXd>{WF9qnXNi?MfO'
        'BOJRF+c?Jt+{>`efYN!LS_&9hUBLWm%qYBw1#X6o;kK>K%Q|$B+lSd=F*`n*upJzFRN8}iphM!yHF0&_Flp68=$4~Zq#c~8A;%~%'
        'RjMGcaFt>$Y7)>x*Vp@6<*dEq^%mo|KmLrG53JRe0@vy}b8B;6EDkQRokkgq#@p2pzpQxDqqCE>&#uz>OCc&3p95mil>GUxT@4rF'
        'rpj->`QhWU)04B)gUgN!FoQb(&ff%-Uw($v#bd45^jhci9G?5=?J9q)OTVQNuwZSvi4KaouHc`(HmfD4d5clc9uNTKr&tBr?UA)}'
        '?g32Or@<-CzZq2F_}$1iI~_;9*#{AyVhI2jT4if3LXE5MaK`8y0xz>o(d42V%C$v41~EouXh7dRl(lbO%>d8m$8-6{|Mh>CKR-rF'
        'U6O#=(5USBaKWpWKAar#DFa*2`CxH`QG0)Udein0qtg1O?PRm1-eD9IYy@lrGY17wC}l=lU<mC?bjol7r?*IKc(jI6;#5GwShM}A'
        'A<GaE$63zVlFnYfYkmxu8jvXhte#$Nzn;IVEg8e{;ovyeUb^adtG2-EJr^JPU&8}mgyvEHz-tZbp-R1y1T@3g{uhk6h}RoE;o+yq'
        '0z5le?|@&0(O+HubdB}G`%qh(^dVI0F)@a@`)-^?2?GEEPY|pC-#}qt+u=S&z+f*(73Wg&GUPAP*2N>OmKw~De;aJLF!kozgYoqT'
        'cUyz-Q0ovrWi7(mD2%O1xXZePhgzF(|Mdx%6T9|M*ZuV3m%KVTD~Geidv34tQG118_%J&?o%GvLhdKY<3;YRd{(c6o^{S&ZynnTd'
        'rQ4$bnR%7b4_NZj^>>`|`~zm}aO6FsHc7;y0FTF&)_Od!ww|`haR;PY9M4~^iatiWe7rhDd}WZ{@mj&V(<E$s;7d@y+n}3#++}pV'
        'k_UPDY###CGZdXyh`%AqZgb-ymg>Q(+#j4CA0M8V*3rius`Ax`t;cQn?$-x@eDlr0H*bG>^KajL`_sXj?_PiZ)0?0Ex|SEfB2V+|'
        'aB;CF3?Dl>J3L%_#|QY8%)q}~Chr$>?(n~($}fJ)ix)@7r!N3G&$zvq9lbbxKU=(*pB<e7yuOf8Se)d_>)(0u9?*5!)n7r?^;hS7'
        '3OtK%nGJLp4+9=iMN<b}n;z%kHyypZNJ<#%zbz~HJzS^F^1Gws#p$e0)Y3TWJ>91caL*tt-no*1=2Bt3YUgvTJ#qs`0~kapH5|dw'
        'wMi;4xt!akh+o3ZS0}S0JWxMd<il5myWoSxX+GswjNdQSbnTM^{=g`n&5u@&U^fi`{(BDR=4-finZ$?2r^sK`s-SWbL5duZtWCwH'
        'rh(ET7+3eLsh8)A@#Z|(j#pa*ilF3L_r^z?h?UOZL$MTcTCiwZwis7nZOCtTSqayNG=9#4PV#I%0YtmNC|<JDO}}u~@blT}#{(pt'
        '20vO~8=31beAEsu=Nn{HvFk_}6=11=8WmZ=1YQ(_F32Sv%qhwuA+F>~@gU&V=nDGHmRmg^sq+}$A!xr!f8O&USma{u3pDr4a8+G;'
        'm6Z?HH&--eFlTT-S!@E($J$dU$>d>migCmw>zX>a+W8lpYoC`HG-bsBEJ$ft=NGf5%BBW5fX1LyLkh-wA;9p6OvTvjC?%9U(EFY*'
        'y<pW80hXR051irU*YA%%@YjF;yAa`5>wsl&%~ztxzFK|i6+(|+ks_~&^sBl4ntzqKt$cxWR$|cCjZcnGzxJKr)FpDH&~g{;rmA3y'
        'N!G@Kac1CMM6(e^F!>&mjFdKwECVmcm)C4w4a~SV9v<f=&xLPZ%%nef`&!PG0yICD`wxC~2di)U`W+wf99iI?%x7TRQ;j2M#^g9S'
        'k+AF#n{U}iE#BIVDR5m|LL?<#oeE|@Q9&sL7XSxCoL3O^Y~6nK#eVh0e)YwE^~HYm#eVh0e)YwE^~HYm#Zz2;v2WV$o3{I=?Y?Qd'
        'v1z-q{ym?Z=G#UwjV-3JrZ&)gvKS=~;@DMdl5#<IL&xw|jw<F{g3<sT1;qtp3*dzO-9gamm>m}zBbS0`KAj#NSsXQDl}fAw;6o$?'
        'xC+X1ga?WfHk1Y6YTYO}U{t{8mZ=J&!w-Nrh>TZl%&K~rkKPHYKRugFN`M12HcE+IXaEWf{N)hOEL%`e!vvIBRIUs%g+FDp1`srC'
        'N4Te&gTcHR;L<UB#LM!#A!HW|{!k7-PG(AF$1<e}1(m*0%hFHv0!jeXhJ|KT0U}xpNC{wW0nxK*@Sm&!*&N6!9-yfyqcB9d%nn6T'
        '>xaj`O<AS<*vuK_WWS{i!RsEVV%(bR(t%{zou-XbWT_VX)R6@*DgY}2V_L`#oPW}&b1?;}xt-N%N~uVh(M4~SmE+X9MXGJx%f3F4'
        'HJwujtgulbVE}pu57Yu*0^N*cWph_Y847;duK8LHSf!0AXAf~K6?l^ngGHo|3iuxz60Si=x`gCPf~8A#a413wXeDRxb(Z9-bmG`_'
        '*l60NE-oW?dR&hWCvozq5YkI?5`tC2-N6b5oWbM=Z*_^RQFtw*h@q@u0Fib(;m!C+Yk-+GO<K3AS4%W@uBJ`Rs-rRfR8&KRnQCRH'
        'DYfcrtX>hgMoU1=7%r({&N&c3BnKf^h0CzgjyUu@W!vSTO&X-*s5FPM0Q3f61pxx5i`rMKoC!l{3XTa0v>HK)X%2~8Q5`=8i;_}{'
        '$(^#OgQrOv71{QLH@g`edu*^G5?9k!qj<or8z8l8e~kfyVr9)Ln2?PjNwo>ZTT}yIoN2*<YZhN7-AuUH{A_96$uaW%$Ia#$a$^)e'
        '7!CoDIwFsy6m9At0m!giQ}gU)%X;F3GHwHVWZD`4SP98ZBo-8gDf47)CQ{nb@ewM~;Vq_xI5u($DJ!aMa`!Hj>Kg%sV*V^;<b3c;'
        'lw{vfu22-nR!n5-5+&efz#*Y+G_A3;dZy}89L@Z|kpMErqDEuFT3}K3xLE+3TC$E+VTb^XWdCm_Of?7y5Ho|QR5(80!JykR*=X{2'
        'a4;V@dSC{JdBW_e2AmEbN}(bBF}QeZ8B-Ty#)uUVKmyvwTU)7lqg^L+?uWB?@2BXdCS~Jjdi5gF2GgXIV>tu1O5;G;Ed0l}C=O(s'
        '$+p0)fW%UAfmKFOh7!WvjM_Y28ky0LlFABd2qp}NZb_u%f^Y1)BwxCc_2dYa1k%QwD&}0oTo3C&{2h2wpR#S$t=PD}T?+#ln?%_M'
        '4;Z8@YBET!0{SSbiWb;3BUz!oJD?4WRMrmk7n~t0ZI!Q}zfn)w^dZ;xvm-wEhqsei9^Nx%k#$A)m~}P^&><k}!@)sSQEQ6xuF4v`'
        'V4dyY=t#I8l}glkg~FLNO<S}qJr~g8*K`}Y05=|W{7zMHSjUi<Y=XkSdjy2%)_{=}bJRw<PjVbZCT&Xe)-zBv3Vd&#Zn1Fo;pBLJ'
        'da$U+C)2H>QFxDR&~+l@1fWzncdAAypuyZ=sjen+2FnPkDkEoUz~ofen$W<z;e}<&uoXSJ1U{46p+=~U=dh;XVjva9OWTgJz(mj-'
        '*=+CO{}Ir_F`i4Q3Kl2Tvyw&qBH05TZn13DKb;aZ!C~yEj+~>%I9TIQ3<*;jIi-sKd5_mxKq9pbGwG4)0y0D}xyFK2&q}D<lu^eg'
        'l2fN8Cu_zgFQ(!hs(F)r41g^dN}nVAzeuNA(ivrL(&MZkj6fFE``RiJeE^ybZpxZ-Cto_$!LS@*YM@4?B@{i_(`_*!7oZrHa$H0m'
        'MV>MgLIc5&>GOzG_?k%EM!0ze!%QY^Fid2ZDHq2ij9H^Xkyf?RT{hfw{8Jg^Nz|b_q%Btra6c>(4caAU(RgEa0JXqhR^MWcEGX^o'
        'fd;2$56?E1+u=e!3E?q-f0`o!GE!yWL2zu_ETRv{w1AYrVsR|MhU9#~kY#YIcB@&pBSE7^&vEg{6`JJ;8t@2_*rF?pjFpk=kxE@x'
        'cIcKP0st7nehNUN0wL!NC+BjTWwP*T($_7@^w>cgfS5pjKFaYinOG*x5NdHPM9yVkzXnR_OX4m|j~PTQ1zCfG%oY0NXe~A0Den%W'
        'Nz-+3F)#-e8~mhr9Wf#yTQEZq9%NB#kkc#P0U%vbtGx%G&g=t-nV-gc%Wv2`Wzvux&6apZu&>r@jnT71CP#{56y?~F1w>NR&PtPd'
        'XeZ{vDJPUG${@sg5*@EZtPlBQvd?ML*d8V-R<tXP`HYyE0!{<SqUGyDu_z?KfH@kkvjyL%uJzWG@21<7BzcV)bX;WJ*TIrbOp7$q'
        '4;jndy{KY9{7A$ZSc3?UfKLTn-*pSx->kxG9h`<m>FQZUKt2tI-2r+wS@iKknRaPy{b+wCcVK`9M$l9QIM1;fEo-#}9|Q-=Vp|4q'
        'f+xYbBYd1297?B#zk1NbYX_xCP_1<JOX;ZO)B65kx#DY5tRAhuvLe6Ku8^Ij>nlt&O2C2iNyGv8fd^((Jx?BtHHhP7ubOOS1g<xm'
        't-B*)*P}ZuD}zCcP6Tg)Z~F{D2Y}LKg+lQl^aO@$dLU$gRt-#za;!?w;D(aS#!S0da5H%Q=8P`gu`!<)$Y$l-A`3V|vB9m3tR$l-'
        '+#dN8iO6MANEyhVa5m>6LZm1l`s%K?fR=U*D6gKZWc!19c)ZvoPli$MoLP}5S4_&gu0ib^@>0#IRp15Z3{YM{0CwpCB9ACrfdRod'
        '3et+Zezwe|VHYSbpPT|NtQOc!lIPLZ0x|(`N(4m!KZpoQ(^(Z3_e1@q*jd({<yOJvYe50`2$#w#rogpdU(0dBwxPvzuxdA*od`~z'
        'Y9de=6$VT3fH0lmKEX>rIK$-_)_7Cuu;Dc!p?LWxICelHBk4Th$D-V%JK1+jrxf{Pbfa!SS@EFL!(nikS`ZAD<(RT~M_JG}km+a*'
        '@=uYqnFTBfI1o;fbwKK$GVR>`4{BaagVHdH9dgMMoM1aCBqX>l-Pxit8I&Fv*9t(4B44xD2ABaQw4ppAAB*->_;#D#=h@K#{xvB*'
        '&{%8&hQezoHCc4okvdFLK*}|NGc)SE3(kR-so~@zXM%SDR8A^@CE>WY+jTgb!lm$yF^e!eF=qlXZjC)qqNG|Bf?!QU83GSW$o_;X'
        'sTzkO+nKXAR?9g`!Q8>3%}%8wD9PwScm!CiKumKIW@=*xu(PG*f)t8yEC#SEcIi_lHwazD2LKE&JF1Isw;Hxu**sY;L3>A~QzS~V'
        'KoS`k6c7g}aPWNa3xFSTr9~$P#8JdhNjE`z-MZ7rVk+Ootba&$SWNcN&6vLncL8p2;LR1GpA(98i*it1(lte8Bu6<QKM+;m3izI}'
        '932@^eNDVQ27lp?vJPa!XpN#B1IQPn9W)`W6L4ri`~{ffBETwgzsOe@I9U#rs+^~g0}ORRI(X&w(K?&~QY@wy?v3uuCs{)v>M=P3'
        'U@9wUgj~dAWtV<Sm@k&a$;C<x0`EA>8A*;EaH?~+8uj7q@N{;t+%7bkxOA|iDiV+$AYev(RrnJ!rK|vB#$X8N>6IO#f<e}Db+Kt)'
        '9xf22BSgXWTa6obOibm7=;K%{_71iK_%3L*ikORRA@%@xg+>vf2}AJ@3{*o_Md1W~jxB4@58%mst5L_l9dX-`PC=#8=u!siDF9ES'
        '3Pdm=Aix+aK#%AVwKruA2%0S>$}w<A4Wcs@_TY~MGJd;V=i7V5zR6x*a-*3-%NomE5}*~3A$SH?Ia)3$>9vG55J@HKsVoFQmXPBi'
        'Y;Fw|9CLY{zm6EU+=78|J3P)u(=8yY^!O?ecu>h51qKcdgx^w^Gk2-xVwEgyEmar?`{*k*77$6Y`cvZr?RM)Hvv;s<3WfR6jsX_~'
        'bHOl3%8qRN&=?HB7ZJWAzSf`&iRuNgmKyxt22m)bx26CfZ;wn=qLamRPj>W3L{Ud7aF<8Qm-Pi5Koxk}V=hsI0O>)`FoQMfl)zAc'
        'e$vqAC&S>{_4W!mEU^2)A2uu~)uV|FF&9$@lccV*NlD~Vz^w?LE9FTc?aNl%=%s8I513Jb`o(C(L>!;P^HqO$ARs_^aST#`@Ap{X'
        '{isQmFbLJ#0t-@OSwAcrtYsfMEM`KDqEG?NkYS~-m!smlnzaG!$O4No{f0oI0a~*0N+sDVgTe*QgD_}1E1+0l`v!#8W37lm!9*Q%'
        'nF{i(trurAUu-2=!RML}$F^P9)i$*2`>iiGQ=M-VU)u@>zC8ap>^}K;{lu1QX(xuMeZ3y|KZ;BzC$@x!qH2mtu7HK&VcejB0I75!'
        'W9iUyb<1c++7<*qzTbGYy=9dWH`^93bI$eprT}C!$dv<1F{BlXW(}SNmR)k~Y@!@Gnv~-lQ0B6n4IBpdDaKyz3LmrW_lwiU^ZD<='
        '0H-Wd6K0{lBIf}`#V#ic*_3<fwqg){2WW?rX11CEqEku6)@+k3qAS1+RN{H&nKtYA>~xb^SN709$S(S;hAr#a#wm1{0_gR$<BU$B'
        'p|ApHR`y-AJ=<l=7?5z1^_kV93<Fr!(BN6J#v#N4B2R?Kyv?NFuXbl|w$IR%i!m@#Z`CKRO(+$pyDX<qAPE&d)O)ts<>Dx4q@aMo'
        'GMMEk60T^?b(4Kh&BHFNy2ZgB*Q&crAXvd<{sO@h-P#+#S_c3EeAJ38zVa4?i}6!H77so{1?)YVsG14ZB1}5?S=n^Nz;c)G=;m8B'
        'y7zWhBXnuPht=+BDF~bQ)m|?1IG)em4O>!k7me%nw|{)|r|+)s>>ixq+D`5FB02HV*$2@TS391|@!3)1_Tm=?d^~({nis#kIGim`'
        'U;H*ZegEReAK!fUVo~$ai{IY!(TiLbC`teA#jqpx{3E|*)Ux(sX~qkg?%8~8C-mi+F4t#2pPurElhYf!($BX94~LwLz1C0=52Z2B'
        '|ENO6uIzifES`tJcXCL|ve`_abm{6Ft{yRS@pD+)mg|*I#%(*sFwB1yk}?eG*jwiOA!AOD-W{~ru%mo<=bVpje%<0U&rdJx1Xps%'
        'n>ILdAi|>|HF-+WYG3*Ah54u*<aT^A93ivz<!fKPJ{z)M``vJ42*9<v?C6}ocKMRI{?f_x#}*r2lE*$coz-71pF60y_NISc{C#b}'
        'Ub5`BI*>KZvefhD%rD=t*!-x!%#McBQC2%=mkWLmRx|PPnx!9(kB(1eG1mGN!BpTzsc{=dYW-opy4{*3^IeANxsTo57?bEK3Ve!F'
        '`qh2sg#R%+z29IA!J`2h-Q6E}F*{hLS$*>rS#5AO6ooD3bCpf*_5i?JDa4fS{s7~pV%tz#ANzylQ4j~`$@fOqd-;AQ<Yrj2*mzO-'
        'sO9wyk_T%k{d&yK<Q3V<kk6Nl?n*dW|B@q=%lX-m5k-;6hu4$;%agp^8hJ6$>*4+K<S?IN3_gfq7=p8ZtpE0_ZaY3z*YnNVp>NY~'
        'S|z0$!@W9)>tKgq{3dKW*ddg@dhW`oyS`j5ei+V<l6Lm*!SR28&hgLb=Bp*p{dN5at(O-;`tpbW@%{4Foo`?N<u3={{_y7?|MdE&'
        '*WX=v^H~|<aSk+;%i-AQF3#}suQNF!WIP$Jzhm-o<Xjr$@&RRDo~pAB04L7nnVs;#0L?N2=OX=Gf7f#L%EXaTHh67EVXR7c(II#+'
        'SsD}Stj=0l6T5YtwH%{SUChQ;FI_ud<wRQT*~_j|&vX;UuDoU3lB?+c0kHk09ZO2~c_IChfPJR(@h*=aTOQ>kN3gvb7GA8K^!IZ7'
        'D68{>lFkn`0y(;NmE9H+6|G$obzM~TT6VWtgK4OZ91$t&g6b-0xgAH~I62!X$mV{MW~5b785IZvcD^ZlD~U=^*`~YgjC^T)i$2N8'
        '8>CBZT6(YzE@EV9o}5I(IyYOW4~NcV;z-r%^SvZrnnabR<d#^K9A%JQ=pu;wEZcXLhjki`8=Wi)C0QpY%TX}1v6rejge<r4a8M7R'
        'P)YZvkWZMQL_H*i1BJpv*G~>Iau^X$N{&53ETNn^V`8atN`$XH?@XbZ^!^eu;EMOEXoP$XwWOM5ykz~H%f4z=6Y^dokI_R`4pthK'
        'us26@zKn3MP(8RpMH5C91w3sl3_)ErCOF$*1t2T2lXC*PbdgD;YU!YxY07A?DFQDw>e1;>RHz>DNXT=MN^IF{R1c?7DUu@wo`*)I'
        'NqO&+>|y>)8Wl~`W22@8jT;|ZY<OveI3w3Q7mW(00(#>=Zo^1DmPRGUkPU0w1E1=YKD<V?3LfW@yZZw_C5=iRK=$57y2k_DTcf&D'
        'sO>eX?KLW+9!;a#8jf$&sI~^v&tIdW^o%qr<BT5HWrkB*RSI%eiR=y33UeiU0<v|KnkEyo>WQe<T&u5gZkuwlakRza&$kcVN28)q'
        'J9dTcpN~ehPVOIo+D}MS=SPCyO`3YgJC&yV6gju9*iOjmlnU8IE@)&TOhkm&`QcQ_O7Of6_S9rul`cwUpRH^Qyg1@vD`_fDX)SU;'
        'm@KTVm7?}V*032_ik{@~<Iq{QXvAnrRI1r*8HNrLnyaYWw#P41nz~AhAA}h1P@FO_sYV%(Xywpb#t<dBHO)%0LBYd}BK2ibPBo%X'
        'VhV&0^g_KQr5;+G>ckDBVHBd>Cr(;NU!qMa$yM4#G0TxPEIScY%$z)PLD9x|%9)5I?!~Fc5vPKlyrm{vOfUYEOUb>HV*HznY&0re'
        '5`t;E!KfZJyBvM9NGlERHKoy&34F@Sr%(^}%GARtQ%-vT^yi{X*(j&bqY9?aq)fRmNs3*ZmN9O8Y_Z{`n{-)IcrMD6n5yIi=?(IM'
        'i;tvCEsgQu8s@7fKBbSKObx*k<<OeDKk$=MrtknU2D{m{wp6C>7HWHCYI|jBeX1T<nc5nQZ&aqXM$*q;nQ~#TOnr(n74*b4a=U@{'
        '&qtYh#FqCK+LSDtx^{Kw11+3lt*IbU$l0*9JIsDl1*4rzx3)7?4k{Y5a#(kh!^Y&UpRP$ZV#}pDyI43Cr&dLnY(s8ZE<`9^$(b_j'
        '4Zd9GqJ3r4QWhnuyX1;(A;@_+NTn1_&%Wg^Q=N)w!Y<XLl#*zhGIFtz;*gYAy|sd3oV2Xhl}+|WcGRPW5BH^2PR(QPb&n6AO{Jue'
        'R&vLGt+uW-IlqVzL2?{#C>&kuNGvv1xjZPtt-RJsvvHYBs9{Iil$q3KgRw}{(Ueeu_#BXn9GB|Z2aH;g!>3yfTrh8#*~B4=kXwpD'
        'QAZ8Vdu{47FPsW4a2t00DmmOKnwA^DP_a&NK?$pDnX_EwSfXmW%ek6Pu4rMSG1Z^CweQhxW!*2EdZcAj0998v`#fQBDtI|?CITdW'
        'CUMHENnY&rw36Y~q>|z9!kC>i&qbVqsi4JjG~b4idMt5jFvbGN`mdh&ls<wuwG1AeZc1*`5B#LWDLjCS(Z&sX6K_1gy~U|Jh1y=6'
        '+FqPmpQ;BIr?v*;8^x)uq4e_?r@Y#WQ#)KXwJU7@e8j0ZPAhgr?02?oYNyhapOSy@7_zfij(V&rDWf^r?ku}TWL-`@XbtXUTJ1(|'
        'HxlO6a_PYb+1?o+a^X~y%ix2psmYqDTIB3%-@Dvd=H&Qs5y&bSUg{=sD^29o7EDgLR8OIQnbMR`lS@c;LyUKM>QqW>Dy;G@XU0%<'
        '*AZfJqPFZ$#+<_Cinj)-L~%t9^0E~|N7q%vxIVNrm3l&nE>34<QK-FTWxB3a?hzsYoE9k8rtudPT52}o4ORCpcNEr;!(N(tq-9fP'
        '>SVg$2@Zuhv6wVpWR-714pXkMTt6%4L?>l|=Ls_@mlvcIfQXF4N2t{OvZ=i?CCZdl*O#L{S!Ifp2`M2YKASQXre%z<LB<HvGDf%y'
        'U5-XS7iDU=3p)gr?1qtgEM-cJkt2FHEt`58Q~L1A)GBy@2;$uz_$et<cz`JM3;giz4{&c~>Q14ySEjaCro!VXQ(I&4%^Ui*Mbgh-'
        'nF@Pl>eH4@nNd4-1?``YGWBQ;@B1rL%QLAKz|$8WSnNic(r)rVpsq#9LBb$YqP2}!*Fx4CV%aR5;ibrEteV_!=uPXo$Ys}z>}IOp'
        'fi#u;<eHmdxn~JVHwh6StQM?XIodh*Zsb_}7@8vwZ?$s8N0q&aEh;2a{LFlr(iFUMYD=GXo_$QHBq$7_Iyt7_kgWbzHRzbD?a5}u'
        'ZdK&TMQ$iOQB`(P+wc%u`dW^qc^eDMCB$;2yzkDCtN6o(EN9nMx#N%J9%rQ!7Z_@Em#c(0SHB}|%1)`DMs7cWFJtDKI978WmD&}R'
        '5f;ux<i;Ymp|*_l>w1!X&4?H|t%3rZ{g%E*(xzz2C`;AJl?auKTp|rz8clYQ$Rc52f}-^@iSTz+)8qkO5eUvJJ=|Je`X_2rF^+e7'
        'FbFy!c`9aPEeos$m+sX@U}IU58<N~8A3U6h3)O}ZR9u`a)zzg&o>r%Z;;`4J9#Wrz+dP+TeFSex#>M16n?7Zxsj=N4W|(O)!`x1q'
        'Nvr3wtxrr%L2i%s8%FAp^r@vW(VLs6Up=)ceFS}K89Z*&nc_Dd_(|zgm`2iaJ<vTK;J*6Q-9l}zPwhaTvX7=uZH>n_>Qh^z=`TQ^'
        'GS5h#Qs98=hwiN(^$b^_o@KRCt8zOqIAzXR0!Z%rD~61&HJNS*g~i02<R(2#xMxye0rwWDNKF9h-QfG@BT!x8_Yc7C*R2pram9#S'
        'e>pn-4etJK$hFro(v`A7VZ*;htHrshbud5v?fP(!KRyb=hnZaHIV7^h)#{5h$d^R}nefIGN@4^G9u%_cF>=>K;_sr_&H4C*k9M!x'
        'O({LW1X4W~*JG9YEfEyTdN!(Qs+4t>T&rUX2-m<qgI)HXeX0dnK2X?&Y8NI?NpjWXs&is$s#46h$==M4oX?`2Cb?fh<&HO*NVbNa'
        'A|Y=mLM@12=z=oxcJjz<pOv$TYG@Xg84iWy5Pn@!@N(f}r`A;0lvT_<HB{KnMO)=NCRMoyknK3cEXUMk*G$wbqPT}+ha{~nL00S('
        'QauG_<kqJQ$7<~GhTyn`T6ZMdxhdJs!>iaNO-P0+bf<%nHlJ!n)@f@Koo0}os4<3ecV-DTs1g~N&m}|q-HwkX+fDhrGE`X04Lpc^'
        '<Se<`6sVA6<&4Bdnro*j_uk5#-d;r*E*EQ8Bst&6f1+$>)Oc+bN`NE<7~Epx=2MBLNvB8dwSZrBBvvgq2suy1A|f?vDgzJ|=F}VQ'
        'WxLNN+kwF(^3UWhLsWqjA}RdmGs$*odPU1kHRNRaV~Y(hjc5s0({qvSV5;}lYil-))MLqZgE0vSal<+BPh(0SLAD!$M+Z=zyFc)g'
        'lI^@x$^khkefI~rw`_N(P}|FP+sk(AQ}w{I-PU+~qinY|ntuMW-Fn8`%XasX?Z*4yyTbR+=rY4A1pfi({iEo1=1#gDeRb>e-xTiD'
        'Ey5i=u5c&6dN?)zRiDilJ32exOr8K18|BivoO0O6n#NR|ZHiQ9GKHKoSr+ypp(jLQ2{j`mwC>uLs;sB26+1#|n7r0eRavi$9N%&z'
        '<GFi<LR+~fa#bY*Lz8X<H<opE1+GaMFC$nrHT8v_o$sz4qqBC|K#V>p#y=~@sMui@Zy^+3)nG?xt%@vw!1fj-wukPWF4?qhI^q8w'
        'K(Wg)b)@qULJ3{vShD8kt1Rwy7NgdYdwpy&G;lto+-%@%+G&I8ADi2eVmEo+0KT1a0)_#A@6yWgROGVV;EFP(g^XgLI})JJDTfqX'
        'mj0pC52_f|x>xKz^FljPK3mkMjQrI)CzZ3#$XTSb3f0P?lF0(87u8h<3rQ&hdQ?DBhJW=>U1;Y*9A7|>U}_0mM{Z|!Ox3igxEg$2'
        '4=Ay4_N;mVwoz8DASpmXRT(*J7EtH%qR^X)ouv7_VE3Scop#Sfurr80iyWB}eICJ1PiqC>0h8*^&5tcMyfmUB1Rb7>U<XsJ17419'
        '!$>`rU^f`!z$fijPkc%rUa(sQk1;oIxtxCBrzF_P1NcbEIe+&DxVK<;r%>Aqc3TT}SElNL1-q@`_(s8QYcT!n1-mO5@2LxRp!E|d'
        'wmIv#%05shn?+<dFva3LCM~ijjyl`ei!Ta6)q(LrB?;~nI4f@2?`oCZuE6~>Iz9giyMF*~za~%d{DYwMYlh_d3-a<>R68U&c3n9z'
        '8a$(RwP+Dc9mRmhY^`h6kuz%GO0E>&ikwSWBNJP`8r8^H`SAGNy2u}7O<+Vis>svXS{ul-+$<XnM$ZJo@XF%KqVb5@c4wLoA!)gX'
        'wudX}dy)~H)1~)(h=^RQR}b!)bz)t5#q*H$%@s|^R9@LyQ)nuCIlDiU;n258&Nu?EgR^&3k@c@fu!%^weq>|nwOJ3>%=mCroe)B7'
        '3n@%<XPXUjAW~)o{cB!_W|C@@$mCoToPTq=t%`E6s%YI17uDg@#$i0=zDpHI2NP=axmc~dQ@xXR@XHvAY|F3d+FdA%ljEZWUuR$_'
        'Kc{n%Sb?S&D?)ggcbBT>O1ip|ZPyGQa^uVSE3e6=0O!$OuDX=<E7sN)3#;ZD;7rPeWQQ{b9_2w{G^8^C&$C$$+q?eT7iWj3*UVkh'
        'gm1he<$bVZB~D%lt=ACOZttwP@w?CFvy~?NFJFIsu`u)N8%ACE+&{0uHJKHRy!@hX&*lP1UMzpXi?{d%VA!XimZ0oIR{8z^KH9(O'
        '|C2XeXAdlpV|MgTJmu`P$Lp^j!PO4x*&GmMI0PR7{R*j2kw={ma;8F)QXdR}jX~mS#-~cDr<OQ4ttDxjLfIBzf1Ogla+KgT$6Z5U'
        '=b5^VYl3SS@1l3|+wuGto+Cm|j_0SZu0p%DPRqd+oeZxnKev`PLjp(%)<>ml03*(xsvM4z39wa{YUFC(>{|*7Nl6aGkfSJ5LO@5;'
        'dwzL`M$Zt(hxzOX4>G@N!)Li#dsiKw$xBQk>lh7CdG2y;yPO`OF#?^nRlOx&hJ#PNBY8(+S*dS4+@M5jdgWbod?t^KM9!y{YL?ol'
        'O6$4jBxuIM-Lf`v!MrPSih@lI8Q24dX<b|=pd4TOzT@-xJ3c-Vz??6bm~LbNNNS*gnN+F;7$jnvFloUkEhl(5ujODMB?qS2A{BO5'
        'w<YVzLvLjvitgPM)aV>5QP36`6aWozfdByGHC=wvTz5zl6)>&#NXP-o^S<NrNFATaE7dhM2L03)6xA7&A}72+GXbr4Oq>M^O$k{9'
        'a2;;nOZKQtNo#IEXnEi9*>`+a9iK${+Tqwwx8oB?QM3w~^D}jP{Nzn5+E3rEd-G$94KLl4p$#SVOgcVdYM_YHqc@DyBXxWRV`L+9'
        'NMAkiDSd>F&k#Ju>*=E;Za(mn>i7haj8Zbw7bf3)fctiQ?iOnMj?eZTAOCn4CT|VLH=q2uEtr1(9UmX|9iLC>_>A9|yen|O@A&LH'
        'KKqW(zT>m+`0U@b@A&LHK2NjbvmE`0?)Yd`RP)}WRvT-IGbj!=0+AP_XKi|G##oO6444%`lsOkgor5gq$~yap?D*izI63c}w3iB)'
        'Nz9d%b*OQGTe;xp)}vl%BYQ^yY$8gtGXRFb2Cdis?>au+m82~ulC+HqxEEjre(F);3Bwgz%Z(z+sO>2#2OHttF`J4S6#z0GqT`cF'
        '&;U*x6NO3*6oKS~Q3)nXO&g;OV<JPfT5g-9?lhjl4qU<&dhm{q5<hZq{pvC@U3UTe6m%kinS$gn{I8|vYRBK299{*8D5uI->i`PP'
        'zT@+mJ3fpA4!8(ht~xh2Y$mS(s2nI>>!ONx$s`aXaD^5!Dw1QypCzXfk@-Hc<AdKi&XqG9yS9d}5I)jTMoPuQC(j=21vozh?zXAe'
        'O|=23%YzB9RyAvjINEo7K3~Vjfk-}+Jw6CR7l2FvTRu<6hiGzp0a2K258V9NV#7-#GIaFM<*qj|Rc`ojY12qOR>wz-LD98ldXLW&'
        'nbL>v_^g7*q@?ctz)z{;BM*>bQikl^AK=~{pF4%xzT>lX$LGpaJ#@!sTR6VC<FhT8e)b)oD;aO!@!7WHvnz1_1$2CN#qIYUpD(84'
        '!^WYO1&li(#j2oca!yAZoARYJT^r2INXGbWi1n;<^nu}%##`f6dgP7|ib}Cm<TP!o4aTvy-sBLUUNHSBqI8os88tkBLi@r&DO8ir'
        's`(C|+jo4%IzIb0$No*1Z`wu2CpM`yDn^@?LHbjQT2kKl6hlEE6l1LGfRJ7H=2}xh1M#EmMO931X5aDIrsG2o-SKe^g-)S@vd>CW'
        'Ck<dujR7T4*OBa8D!^1dA`=5}c)1YTXi6$|z_D&0vg2a`CJLiG8k90UoH!?tfU-k1h}Ag!gNNk`9(asRPd2FFIB2fHJNt!pe86KT'
        'FV&E9x#he)-+;R?c7-a+r$fQ#M2wOO?7?hIgfU8c3}GRllG>DJ^ALM{#DgM(VER%qT&R{kpx7f#0L#Ib!T?*mT!zb{jCYIjsT+`x'
        'x6N>W=#CG|J>(#uwyBh(0T^O0SW-7zfW}NRS{2cPvy%-Pz)VW6>M7*7v}WzT<MX-q_#_4>O9I53k)^5$R3j>b^sFipcX84SW@AAZ'
        '@G5H+VrkhsACWCA?YQG(jO3w)VJVR;JlV;`H9k0tVWLvxyp!%xFk=r&mS)Kstl+(d>w{X@eaGjs-JWXnjnf~WZpR1QO*?Qmt3Ol6'
        'XZox%ihjC1aN}c(4KLl4p)IKDGwJw<sR~t$B5fF{N9y=2jY-KE{nZnn(nsj{48aqkxBBi6{G>WQcmRw4PwE~IaNmy4-9l~O@!7uP'
        'vp!W1-0|5Oj&GJAw*}MBzvC0#zT>mQJw7`E_s^)~bA{bM0Jq<Fe7=~DkE^<IEScqAsbpHPNUB{UpAv!+A%ibLh{R%iHmFl9J1mW_'
        '_&g%cn8)t;w9c(ZTctCC*$jzlA)`D>G|P1iu`3h^xgFTXAo^p5<Aq|y{dCOxj?Y-f=Yd-a+qDpm&JGXv`v1N4|AMqU|F|pZe@dE7'
        '!HGQOYxkazJbbe*OBYsd++s%2kBCua87WMzSCSp!Mlx23R(i2Jkp5|^EfG}7B_ykzwzW9qVDE!#D711Lv+O}aVJMi4)O1Hh(p9zS'
        '0tJ(RFID<drGGzVnW+sE#BkSQ3^07Rkx(R6%j8L8^dcZp2gJt=Qf@9)tysl|To$6a{Vc6dkp7LV??TS+CZO`5loPic5Nwz#M3=Jx'
        '2(ke+=#Ee5<Ox7R%XMs#dY#%#bYJP8($s}6U^s|h7kn(*05TfWjVYXJDy}ME*=q1~E>uRPN;&x;W#4B26YucDz4ZS$(*NX*JgUig'
        '&LZ#n0!(O(Tz)*@rq}^RE#R^SrL9hG8zkFutst?$UDS%{oIdq<uQ+~9n&v`5`<y^YkVU&@MMMdhAPHc|9Vpp^tX%gQ*eu)N8DXlO'
        '^}0veOaGrw`u7PH%{&k3-&vGkBytMw^GN?@`d(pU?W9h8^J9w*FWuB5<>uLEBK?c0pprIPzhR^vN%~(J6G61xS5JIOA71)j1&`6w'
        'y^fm?{FJ1Bd4L!|N=V=R0q!gP-!0Vk(*M@d|COnFVCjErIKEMf+8Rthd+Gm5#@kE(cb5LOAHRQjN8tWBN&kM_j9qd2z4ZU(9PedG'
        't603}P*Y4!w@~ogb;LMT7Zv%CWapknB==m39FAvG<CvYx(S=8r{)0i#1U4Dgk##mIxJLjj&e`fvZKyhlbsR%!;MW!dlafPxW$oeF'
        '4<Y?u6IsVZ$kqZ}KS+j=f>m4csBpH`nsX;OtIu*LLMhg{kV>XxxKl)68ZU<(eTw+MGV8AL|2MDS|NDRT_{}%}`R2QS{pROC{OfP;'
        '{{7o`i$8z&pZ3Ss|N8nbumAC%|NY<I*T4SZ?Q!|zzbgLY$8X-hnf>{ffB(y0kN)G^U;h3dAAdXj(=7h>=bzsE*Z1H3OyB?4JNLui'
        '7V*cQ?AM#L|B@H%?Oy%gwfes}KAYF2E9^@DpOVigBZt7V6P4}~09y_&AfHz`qy$;TCc<-v4$6^~T;m>WXdH~n)gV-Na-sXws@}r*'
        'nwT&V9<>yZqZ<HPWHh-ausK2q8eqqeL&(W>%uF=~K&7$qNO%0j>i?5>wfJOv0R;j?@F)S*wQhT-Qk*WO_Ur`|0J;Gc7+BeQvnXYO'
        'QJ|2R)dT4N$`?XfPv8R$%pmzF$NQ3?HITB5%&MC%LN>FvwICFYoH#5?^GwvH>}ct~n(}|ooTwL7ECNA-o?t4_jt8N11PUxCiviZB'
        'RvBr&gH&2u6$5a!mSfrL|Bs~q$I0tGf*cOYrN@dX>alddWI&C~9tF9@lAG*#4mBf-f%*e>N$)ZT>J}*L6ZL=Onejc@1@2sn&p80u'
        'f<)^qJC(9F2Ke22lQdi&xDS8^`89WCy8_$pI-~mNzSsXhqyDe#bJ71nPBfT^GQoZx{ohWnI<^~b|F+Y&f7`p<{*8!!E*HAPQ~*j4'
        'SQ9pk)MM%YgE7d_+JE)Lr}W|V|7GxybZ74Vz)wm4mj`eH@%%j=;NJTGokDG||8K4T+ef_6eQP+rQIOgiOh0@5-|jDT|1|wSPF(M?'
        '8*u-u^#Aca#k=D6d;R~*S^A$1tnNLvoaH*(Y?_Kru2IVPvBBR6e|N#v%msg?8iVOxdaymhaUNO!*CkSH_)n=YMCZZ`a?Eh#3VWk>'
        '_*n`{&T+5ayOO%DwZ!BVJdJeO>;HTG|I_sUrJnvgw*h>ZEfyH=R~LT0n}z^Q3ARO00q5M{*`~|UY`|!xrUY2WDNE`{rOg0?4cUzo'
        '>b@!<xjDoj9qC;(1g5mU?t3$ZqL=<dDweGAC88E+WIPRP3d$2#lY4U+oWK>itPYv4WoxX7UuHufnaSpkEvY4-qu%5Mz1oZk-86&w'
        'g{=heKyqcfYN2~D0lY0y3h-{Ju))U%=m($zRiiZG1!TdRhCg$J394HMe?wOFl-Pybj7Jre3u7!>7c5F=$!b@ZKiJ73BLq9lQ9frI'
        'nstDe7Qmp_QUju0*JL!N8|mGntWuWbAAxgv_w3caAMjX50r|<>YaBejDGRuT>I@7DPO6d9s}yP^bkYE{x(%01YUB$Aj)Ra;&QzD<'
        'Ctvp+?Kp#RaGP$yl;o_mOa#oXkeuM;y-|xz1&mv&2*c#r<&GZ%cv^TEkUsOiAMn}w0RZVS>Sxjq@MJYO`e*A0glQ=<1T`rh-~8BO'
        '!%H_sO0T1RCj9_06-g<ks5gw%BlQCYW3(gVr?2~dB2)SZ{eWfg*ks(@ANWc21MmPg0I*N*;JEn!_w5JVE!6h?fUWxhSElNL`vF_S'
        '@r?r2)?oVC_XDnEynR35?neQQ?+4fwxPLzVfGgzw0jT}H9q`4p1FZ6(lh$ccO(_dZKsF1qG13~VKDwv|r$uzB+9LUwst-{*v@u;j'
        'cx~tHfPp*R)azF%@a5}+Kfd|q;G4HUz4^CqzWwRo&3CWA|LM(7f4vTWnw(8@xHwpo`9)#A4w8`bVa%{6ZS_Xb%+4s)l|erjF94!m'
        '%od9?@YvbWi&FrR7xS|tNxm<RGCqEiD_{TallLoOHn%~QJ-%@;4zfCuFTQOxH1&8sFsr3-Fe!sy@03IY7eEXgI=cj4fX5-GS$1xC'
        'CpRrSRLs<ioZW}FbUC60UghODboiHlIU%yo`ERghzs6qvJXxF_vZ(7H@@akl&?oHoo=WeMA5o`BmsXS9$)gbd!8=s~QmC^)N+nbT'
        'rA0bu9-~!a3Z!)0g{nSvMKH!6Kn?jv4u#azP&c}&vK6O$l?+)Exv6f%^J?-H_%s!y@*0~#whUXU>NKtP18pJ~r=i(jQUcm24EKpB'
        'b*Klm!!D2#xh^aw0}$eqM#c<GPWl&H%Icp(i~U4Vy-|m!bQHxvMtr9OR>vBF<bC5J+G7UV1^_@@bp({dklGM6&{U<M9{PO!fbvGF'
        'SF3^3bk?>Mxx1@@d6<e)+ojMm%bGmEI)s4kzyJebh#2F#7u7%W`TEU7TMQ6SZMlN4p(JIvnXw#NsDLfxWxtRDb|X`jDcXi&V!)#`'
        't)2N)QGJ4rB-4OrEz%Y+r~~=}aaCMRs@#!KOY||TUR(hj%09z%ART3vrIdQxMpU<ZQGE+h-6R0b5TA*tE__!Z=G5moWG8^<PUv}f'
        'Nlz)TBOhCAcxgoG3;x-N>M)f^nQQxlu8q`ViRyzf-Y1$oWap_&=_82hL-3%A2Y2@eeo~@39sp3&kc)SJfP0JTcM7$=sJ^YJes!uI'
        'SXAE{j&GECwg%JBT~xoC@%Eznw&&~b3f$jKRHyO5*cI8oo2vd;%Klawm1J>#HIR#y4!0YXN;{gmYq4kP2d1WhdW&YxDI@6zlL)y6'
        'mD~nTa9BAfg0drPyW<iR21!Q9Y^_qs?w|?VYWFhL2o`5l;u^gPp$8Sg`H=Zq#7AWxNr2xH{KPa5w+O_>E3I_-GS_|*5a-lNMz2YS'
        'P?JeP$r1Vp+|rGzNdZDM)~$Li;JKMz3uPUZZ)UK&udh7Yp-u&VX{=hw3MDIN#@}kt)KL69M#L!Nnr@{PJeFgY?LN`QlF6V(rfPPi'
        'Q%xQ?f|RBeN+u!4swm^uU1En3Gc6~?gQF(5`B8DQF{ya#Wz<rpn21Z?>r|ilFo@KvNBDO`y|RKKsAEGFB_^A*MFmrYRDqXUtTo8l'
        'Hzu&DRI2G(ed=KlYNA~Y5R5=`a%x@U=2MBL$vzR%Ey*c63I){n*qx_h<$N6%CF{!8nA96h>r_K+*suP4z}24`Mda!ks!vy_Lc&ru'
        '>I9$qOhT2TNsjEyw5s7~Qq{Qm(oOaZCSab4P$i~1<KxJJ%e9euB%x|B#;Rak`09yI>B9?EtKflw_jur^Bvggr?slg_3U_~i`wCTe'
        '3$?vawY^ZaK2;AaRBesNHw#tUqUq-^R5^M+LX}qJVshg^)|f^;b2hP6OuvZ<{*ontw6C!kGP;6k0(korOw6emSDIWHMG7onSLZ?O'
        '3g17U^`BP>{sYkabu)xhT(Kh8UyhD{gTKEUlI?Ynbfs=knEsa;Ef?oY^A6_6zYWj&)veEulJEgFW|hjWPZC_}vTPt1UjL;-Y6K1*'
        'M6&BqatHBlIYPfXFMz|doO7>P!#ifDA1?;*;t^!I?edpiIoTws(Aa?p66eZrqmtpbEi2d9TkEuODw2(=w3L-D1qqU*hM`!|;6?vj'
        '|Ng<Y@h4k<+xf!0(>6PnQhWT%)wdm=2-lM&_AskgK}OqfxWU1PdU9^fs(@YPWtX&7CiM7d<$tTeT`k~SbJvw`EE_N}2Agb1y+=@P'
        '6rAWd)Se<C1R?@J=@>5?E$3@>S8Fyok|(=b$ST@vTk5vws|Fh=!{PCXgv9!q$d}7yk`sLZBttcEWMrh^N(ffVX*SiA3WFVBODYzb'
        'Rav=_0Z4{@jMeqj5y*Hw*j{T7BYl9eqImmbtry6br*mG8Mhc?2XQJjfu`E;svSKAGIcxF(5JI_}%M~emSVjZ1aymXeR1zbR8|O>R'
        '1fmV#QCdhP0v)ubT)|8Q7w<bg_`+ASBLw;3;U`Uz*4nG_Y#UKr;QNToP*p6lHZw;QH)D|9VLX_Wid;!nic7BsB_O1Rw^Y%kneIDB'
        'w?5S9WEHBcQF65R!-is0QMQBf$TdYS8><>6$ToMG!v1+R(pF!zgditpr;DXzw4NYt;E&5?(U)g<EPsBdNn5Qj9+|I~Cm&DW4}exO'
        '+u7n;dRV=>N+CC1p7SBYu7d$>RiXbMC-ThsJJ<bnO)d6TCwnu2%Zc=Z%OZFiAV4Xpf>9TftUzSB%@zs0umLW~sJbD^76Oe4vFv@1'
        'mkE5e?p!kNuQL&ngm(a^onEu^t{!u9M9-b&<?0}m8<V>F`G<To>+7g&4IEw^)4dK0!R;!+>rHC~;1H;<mV&w_x8u6ZKqD@82E}q-'
        '0R;i;gM#62q_eA$F2?`>`)|WS`C&=^)yH1FbaGY>&pA#$!`#nj|8?!Hzr8;`yeM(!(|TjlfA`Pd{Xaj?Ija'
    ),
    'native_identity': (
        'c-qxj%aS9v5&RdPXEsoHLq|v0C*OQ@I2Z+>Fr>sGsqW^k#tQwr6C85bBuCOpvv!0pv&((}+4acE?EZO?x%?p8y7=zrMcEDV`tS4e'
        'dRlz9h}vsgtO|;g4Jm4uoY<6Ys>D`DA6)abs>Q=%8U*()aJ)v=Q72cMH$K{=MG<>ZF=y?l_$DdE#V-%X?Uv(~_v30e^?mcpB;(?{'
        '5Thb`Sd1&y&SO!4z;3PC=0vAxyw|Z&imX%=L$<g|K1ZjFBumXw6fdQc(@q7iO5dyvGOm_ox2ek?54>5ob>V5f+b-AJl?>}i5P`;<'
        'Q63iS?Ice!EUT3DGjEog^)VXODD|)yWa9N!>hdpU1{r`z#Tn!rlFPmXB4c8#K1+5{lsN0iTdq{9GNl;BSp^Ou`W&p1CN`(qlJAhm'
        'vXW=UVk_BC{Aso3Pg`LAERTb5{d7v)r_Y4&kGsQAWVs)9ZN2G;eqQh}ts9r=Dx<YpvRsT2UA6U8IT;C+qd`D{Hl`E|alB;IdS9F6'
        'R*iU{*%m`tOcRQ#;79eiI@Zh`aXyTQ%{X2ckypAZXOv^%oSSj2sFY1$kEbUcdX+KFw~RqKl!^qUgVmv=Og1}Ryi^?mimJq9U$-ng'
        '3~L$whYz{o!xovj-m*x^jgeukR0^p$AzSebuCPl1t$^Z{;{9by9XUl$x&o1LTG<v&-?gY7j}onM)=D&e%RzoT$atN}EToKWTBH!R'
        '%o<H%tW#Nw*Txs^N>inp*^Vh7&`ReTYOq0@nv2IKtrgrrJ?e>Lt;gD%Zn*%RUrT8y+)$JVnlB+dk;N-zbZFU`<c+SE{Ul;-uf!Xq'
        'xZn{1m_ko#4z0voQ_|iUyZ8kgPCPtG-)FPl9)5cKDf*?ikDI->$HH1~>w5ciEUZ)AFW-92p~A#9<zjIlC&WCH#3D||KsnUfNVQmF'
        '34*BP>}zh;P>G_&;-MD3iYDIdo-S*8gv!O(fhJOHE#d`E0eM9eoijl*h%g!yaIJ;FOem5N64gZ9LdKe}y}De<W-r5dS(>D=5Q3Kx'
        '_ZU#1)u9czSg&j;s1^mfB(FnGhE)OUqCP|yj-hew0sgWZegHweEg2Fk3D$!*3z8Ta1tg{f5HTSH#b^b<9;JrjO02W7>~s%5imtWS'
        'Mw(IMj11d)3kn=$BRqm%cs;yx(dikF^#VFSY-GuYX|)5dzRXzCI!|gwlIX2$(E7cbqXUB$Fs8StLQ$o;Kw1;(o0^Nwgp!q&MhF`!'
        '53FCyyc?JM4Nq-1JkME~lAdj6nzG&?7}YD(unJ-f^6Yg(d5}SqDw|sZO}SbPGwP-`PD*MsEoOb(Zuf-2fq?9eEc?#|So!fa9gkdl'
        'r##FLeGghj{2p=3=5&UiWIMgxGCUog@q4^F`CRso>+Sw9J)TCu{N#DbJ_C-+w9W3zdskc?J6?U}%K3@cM!!39yy4}332C6Q>Hhec'
        'q3%xX@&D_XRP@^Uy7P#--~X^(W5w$`F~aw|?I?G_I-mHhc$M9FlblJ0=U&~5e?2UA2mD$h9iMwr-zffJ!Fk+maB?|LjK9NfH_eZp'
        '8{_u)xefL_trop(zQ|Deh36Bes>Ig&)ysISskg~}0iSs)tH(13Ukcl$WOVP@XFNA9M0KAN`NO)4xy4`q{x|%1-qp^;%Bil=-Z~*R'
        'OvX?eMys|pW`oYsN!YQ;!BZriBl@6K1z}SX2Wuqj)M|DOGSKx-xUaXFf>Y#-zsC2b4ZaQ{kf8+~D<3jQ&{~r;Cah8#xFRSwmJ)1&'
        's4^I2N*8d6(!xG5ga7zlh_6L(!AVf4DSQa0VIoC>F%PDOI?<jP)4xFUK<9Fy25Q&Jfq0aM1}Y%B>YJ*L8Nb5&IIo-g3NXg!hX5-9'
        '@j0h@F0IPdTZ}Mm5_lEt*bF5FF$B2;@rvn|10l=|s#G>&e$;EgcT{!3>TpZC!Fr*IuYsD7Q>bW#tud{XfiT1Hh4|1uKq|+~sEt}&'
        'wk{^)@RMT$Y*TG2V#__$TcVhiEIP`32yKOcilz$e2WR}ns4Z+vH3=#VGS*t3t%i2;m|{JilHiY8Eiq~c)0@Cv5%z3^Le83a4f8_l'
        'U)B4tB!qNRA!r}AjbNx!#W;)%J(_c}n7C-9((pi#=qQJ#twK9OO^|yB=4mKgP@;%1xj$5<Nn5yul0)_xRmfd@S??f|16KzL=g{dk'
        'G_N!03kZtT42W5x1eWv;%(-ws*C_nJO*CiR|5aIsql0Eo!MbW|hJ;Bv0vv-UA;cxZD946}P)cG;iCSn{LCOgv8*J-4IFBQ9*7F8>'
        '^JBrR$R!9BqDl+l4@9PdW=@?*VXBmm5)oObFt`acTY;@_pnT^fdN_u6K+Y`5CFzvx$G9n?(mZE0zV?V;hFn+G3p(4vSY?OCf@DW8'
        'aS+YTp&%mY!6Eatg`0+d^DyT?Vs>Dx{rRy8FJCppI~&A}HJm+WCbNN9Cl5n|NkkCvAW@(X1_m#Kl~Ao-;O|J@fd}%un(SmTf9;=#'
        's1jCi6+PoLp%$GbCI#AT*1^tpM^Id3_(LQZa=2iwI`ZOc9|fY{gZL^1XB=dRZoB3WCOTIH56p-O1bc3%6&G^DOcVv578MR*eEJ3p'
        'tI+%ozQDkZ8HZX0X}*`}vtpd%)UZw;Yn<-iqY9}J!{MV@Fv)dx6+?#P_!<ILAC=@n0W6Bn7x*s+6Aq``ZpiXZ^v|#+nDg+F@dMY%'
        'm|@i5<<T6P1ZE3EC|iLChG-(9{`SmD)DbS<G|u2CND<HgQ+|Uwdu?=KAk&T89NbL0e-)i~)7e=P{S%Z!O#&r5D7rq{D`|9#YDq)K'
        'F`^994Ic=0){K~9<ekxtKW^5OoZ{Kl+~e4zv@KVOPvm}E9slE4F~|FVTir#0-t^VSt`vLA_XhJRWk@DG3LK+`O|4$L&|n?C1V|F-'
        'XNZ=N^qac7a)?)1hr9of=+FV?*y+&Ut3etnlT3nAQ@t8VQz#XxG&++_f7{ewkp>-2%$WEfcyj~r=*_OH(tZe^>0M(n6~WvQs;tIt'
        '%5@<tDSLwf4$&E?I3IIys=N9EdCFZcvt+r!cjc$QW%p!F<U?@Kzoj+_q8bC5x50?UNgVdhD)2ryz3X~#pf!%IPI#!0Zg9Ri)oYAF'
        'eFS6oXU^C@w3V)$nnreFmlmlt(@GWTW~4zbIA@vAP*97Q-^e-yroO@WW`AdL2rBT_xBW4UrE#jIq8gQ{4#_4*7~>QnDj1RiBD*$d'
        '3Y4sP0}qOM7jg~C*xY<Q5+;_0Lw;1B@_KtUzD;nqZtdN^eqCS&(%v*pE2j9Mf~C-0(M<(#I&@oujL_&ED9F?jMrej+Pe?ga2qAH<'
        '@WiRkK++vZC`x0#0Z3{|OhT6kIu&R<LoU{$899y-TAiZ{bbJ)hvu-&D5rLgkfikA+45Yq~WK_<51Ca1D=J@6kY0l^kS3usF(@_ZF'
        'gWiNb@|ckj8^HrzfK6*qPz_cI^U=>hnmdr4r}Q^Tx2j!oqhYbBK^KJ_`p1C+9?#xq-#rDPBn$`84s4o5$9roltei>5_tU@gG3N9J'
        'w114j#p~z&M*4_9eqzE+r%QYH^~)FiBhxs6#H21yFLUqTs_ur0{v2MGaIU|8)&6B#9Y13o*E@aFs@Quyy(|yo?8@`Is@<?0r0hNm'
        'mcC!_cOG=U&*{_CA%741x7;7{=KN9Z^!E4Pvvt3$b{jcA#u>`}_OBQG_ulirzJ1#rrV&Bv-vc+meoWFd9OVD*OTamhqg)F%4_#{K'
        'A0)en4=Kaw=>QhX@c9K~k6~spLjYb{hF=k5;b@?|L+T(1hR2HcEq=uZ$=B2!Ti}=f0Bx}>Z~'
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


def current_original_bytes():
    out = {}
    for name, encoded in _CURRENT_FIXTURES.items():
        size, digest = _CURRENT_ORIGINALS[name]
        decoder = zlib.decompressobj()
        raw = decoder.decompress(base64.b85decode(encoded), size + 1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or pin(raw) != {
                "bytes": size, "sha256": digest}:
            raise AssertionError("current original fixture bytes differ: " + name)
        out[name] = raw
    return out


class NativeRead82624ComponentEvidenceTests(NativeReadComponentEvidenceTests):
    """Repeat the finite controls against the actual new original byte fixtures."""

    def setUp(self):
        self.original = current_original_bytes()
        self.subject = frozen_fixture(self.original)
        for kind, producer in _CURRENT_PRODUCERS.items():
            self.subject["evidence"][kind]["producer"] = copy.deepcopy(producer)
        self.captured = {kind: self.original[kind] for kind in ("installation", "capsule", "ordinary_read")}
        self.reports = {kind: json.loads(raw) for kind, raw in self.captured.items()}


    def test_original_three_reports_and_exact_21_original_owners(self):
        result = evidence.check_native_read_component_evidence(self.subject, self.captured)
        self.assertEqual(set(result), set(self.captured))
        for kind, row in result.items():
            self.assertEqual(row, {**pin(self.captured[kind]), "schema": self.reports[kind]["schema"],
                                   "producer": _CURRENT_PRODUCERS[kind]})
        self.assertNotIn("qualified", json.dumps(result))


    def test_source_inventory_missing_author_path_and_different_count_refused(self):
        for field in ("author_sources", "loaded_repository_sources"):
            with self.subTest(field=field):
                self.setUp()
                del self.reports["installation"][field][
                    "experiments/hia_native_worker_read_82624_v1/install_word_read_set.py"]
                self.refuse("malformed or missing")
        self.setUp()
        self.reports["capsule"]["loaded_sources"]["../escape"] = {"bytes": 1, "sha256": "a" * 64}
        self.refuse("noncanonical source member")
        self.setUp(); self.reports["capsule"]["complete_core_source_files"] -= 1
        self.refuse("source file counts differ")


    def test_old_and_current_originals_stay_separate_in_one_process(self):
        old = original_bytes(); old_subject = frozen_fixture(old)
        before = copy.deepcopy((old_subject, self.subject, self.captured))
        for subject, captured in ((old_subject, {kind: old[kind] for kind in self.captured}),
                                  (self.subject, self.captured),
                                  (old_subject, {kind: old[kind] for kind in self.captured})):
            result = evidence.check_native_read_component_evidence(subject, captured)
            self.assertEqual(result["ordinary_read"]["sha256"], pin(captured["ordinary_read"])["sha256"])
        self.assertEqual(before, (old_subject, self.subject, self.captured))

    def test_all_six_mixed_original_schema_triples_are_refused(self):
        old = original_bytes(); old_subject = frozen_fixture(old)
        for mask in range(1, 7):
            subject = copy.deepcopy(self.subject); captured = dict(self.captured)
            for index, kind in enumerate(("installation", "capsule", "ordinary_read")):
                if mask & (1 << index):
                    subject["evidence"][kind] = copy.deepcopy(old_subject["evidence"][kind])
                    captured[kind] = old[kind]
            with self.subTest(mask=mask), self.assertRaisesRegex(
                    evidence.NativeReadEvidenceRefused, "schema differs across reviewed domains"):
                evidence.check_native_read_component_evidence(subject, captured)

    def test_old_reports_cannot_be_relabelled_and_rebound_as_current(self):
        old = original_bytes(); self.subject = frozen_fixture(old)
        self.captured = {kind: old[kind] for kind in ("installation", "capsule", "ordinary_read")}
        self.reports = {kind: json.loads(raw) for kind, raw in self.captured.items()}
        current = {kind: json.loads(raw) for kind, raw in current_original_bytes().items() if kind in self.reports}
        for kind, report in self.reports.items():
            report["schema"], report["profile"] = current[kind]["schema"], current[kind]["profile"]
            self.subject["evidence"][kind]["schema"] = report["schema"]
            fields = ("loaded_sources", "driver_sources") if kind == "capsule" else ("loaded_repository_sources", "author_sources")
            for field in fields:
                report[field] = {path.replace("experiments/hia_native_worker_read_c245_v1/",
                    "experiments/hia_native_worker_read_82624_v1/"): value for path, value in report[field].items()}
        for local, kind in (("read_set", "installation"), ("capsule", "capsule")):
            self.reports["ordinary_read"]["original_components"][local].update(
                schema=current[kind]["schema"], profile=current[kind]["profile"])
        self.refuse("source evidence domain differs")

    def test_current_reports_cannot_co_rebind_to_the_old_source(self):
        old = original_bytes(); old_subject = frozen_fixture(old)
        self.subject["source"] = copy.deepcopy(old_subject["source"])
        for kind, report in self.reports.items():
            prior = json.loads(old[kind])
            for field in ("core", "complete_core_snapshot", "complete_core_source_files", "catalog"):
                report[field] = copy.deepcopy(prior[field])
        self.refuse("source evidence domain differs")

    def test_every_domain_source_field_is_bound_after_complete_repin(self):
        paths = [(name, key) for name in ("core", "core_snapshot") for key in self.subject["source"][name]]
        paths += [("source_profiles", role, key) for role, row in self.subject["source"]["source_profiles"].items() for key in row]
        for path in paths:
            with self.subTest(path=path):
                self.setUp(); current = self.subject["source"]
                for item in path[:-1]: current = current[item]
                value = current[path[-1]]
                current[path[-1]] = value + 1 if type(value) is int else ("a" if value[0] != "a" else "b") + value[1:]
                for report in self.reports.values():
                    report["core"] = copy.deepcopy(self.subject["source"]["core"])
                    report["complete_core_snapshot"] = copy.deepcopy(self.subject["source"]["core_snapshot"])
                self.refuse("source evidence domain differs")

    def test_all_report_counts_cannot_be_changed_together(self):
        for value in (4396, 4651, True, 4650.0):
            with self.subTest(value=value):
                self.setUp()
                for report in self.reports.values(): report["complete_core_source_files"] = value
                self.refuse("source file counts differ|bounded integer required")

    def test_old_author_paths_are_not_a_current_fallback(self):
        authors = {"installation": "install_word_read_set.py", "capsule": "build_word_capsule.py", "ordinary_read": "qualify_word_read_worker.py"}
        for kind, name in authors.items():
            with self.subTest(kind=kind):
                self.setUp(); report = self.reports[kind]
                groups = ("driver_sources", "loaded_sources") if kind == "capsule" else ("author_sources", "loaded_repository_sources")
                for group in groups:
                    value = report[group].pop("experiments/hia_native_worker_read_82624_v1/" + name)
                    report[group]["experiments/hia_native_worker_read_c245_v1/" + name] = value
                self.refuse("malformed or missing")

    def test_current_schema_does_not_accept_the_old_component_profile(self):
        old = original_bytes()
        for kind in self.reports:
            with self.subTest(kind=kind):
                self.setUp(); self.reports[kind]["profile"] = json.loads(old[kind])["profile"]
                self.refuse("component profile differs")




# Synthetic declaration controls; no new native evidence.
_DECLARED_CASES_BYTES = 154210
_DECLARED_CASES_SHA256 = '379e43ff4a9545849a41c83e9642bfa23d9d4daff598878231d3c90a39f4d7df'
_DECLARED_CASES_Z85 = (
    'c-rk<U6Z3YmVNJE;mGH*3w<D9_NjNbH+CX6b~j>np1M06LK2lsIk6jXR^@cmf8WcO4H!FdVvG#%kdgiXUEL$yd+w3IfBv*sJh?nl'
    '8$VD_e_8wqui+iJec^tv{ztS8;LWE$e|u7|zEpuwzdij0UJ1U7_M800F5Jq!P+|Vj_T|No;s4*BWXt2Xr%%5<#i3H^S-j=(+tZIv'
    'Y2%*1$<CBYY<Q^TGT^cQs+Qljp<ITF%VlowQmR+A+3sFc5HDX*+HNGC)eBG0e^$GgubzFrdiP4J<m{w<KZs(!*}&Jf!8`5{Esv@@'
    'oR-Hm?ub;p%niTZCGTG5;2Zd&AMo&PoqYQp=ctxP)j4j<;~M9{e_vJD#V@B<$XrslA#b`kM=lT7injYuz;I2c;l<|5*C^&_e%`7$'
    'FTGeXaRIIEm+Xc67OM#Ur6#f|PQLlfvB}aF%#KIqaj^~63Dl_NQH2_}JdO>oqW~uB^ER&b7GXloYG+BuBWp8MF?e0cwM(ikGHfHm'
    't~N<K9$AwawCj9OMOm{vjD3%b_{8z7<xzEfd$<yd+<gQ-h@z9mt(He8)Oi^C4Z+23c~slJ4*d<^2QWcT8*d-L%Z*<*4np<EUPY&f'
    'x6h^Jwy&GxQQS1i+ehYd%k4+#j~}J+Ukv_aYL{n)^8D{vcKN<jp`S$J=rcskbrv<(S)fkS)4GVg>sRy{F8^Eb^r^yyvbmeEA;Xb2'
    '7KFJHVaAogESD(6uynacU12iIwhgYZu&{C+N^Rm2&mqV(g=sO&iwj44_a92cWtLUpRfq7*Y?g-Sm#s`b0yC0C!sF+(Z=a*LAbwV{'
    'FFu!(LD8Sj>U*rhfNwq*)W!9KEH9J-Ad?0XhH|9i+Q>sLVMIZ1FvS8(PdU_<7*UH`o=^%iTezOWO1PMtj$=E;^h+C9^L_lh4gL77'
    'o@N*_s_hzrx&(71Y-quRC@Gk*7&RPltME(<VT`a+$TMw^Si&`^@(^-8!%+lLDT-jf*?=Pt4D1l;38M%u3}5lK;S0}3=70Y6=fC~('
    'e@2#GUU=YpFmu+$IhY|_e!pZa!=9%s1KZ5DD1pAarsui@{xg+p3CAXm=}_!)z~7O=h7V2Y*i=9-l<j4c>_xq}Dok6ls=i<zrWUwg'
    '+1QdCPIet(STJ^yA>?uwDbMAOs|bY&>oCu9C^IM`5>v&Pmj$oa?PmXybw2TouB<&&yKPv@%cjW;^Ek?hO*@V9fBpMk|LfmZ$=s?B'
    'c5Wj{gheox2w{XQt^_j(#~i~r<ih42HY~&S2=id<1IVUHEgKVngCRR7ljEuzngD^E&K$ctBIT}LfW>m9Evd2~4soGulQXIuixCd7'
    '#wG+QnDZ1YVuBh5GqB-6RJ9%3G6c*uh1$UKxV1|&K-8c{cYrE=y?_vru0;VJ!;~hqJ%dt*Gif>o^&k-%4uaUFVEQP>BQ|6{h}R66'
    '0%DVCNbd0K5V}-F6>)8yCFiPJU`i*WHoIhLg3S`fEMd$N#w=mX62>fH%o4^dVT@hEsFm6sRg0V}Ky;3el|2_<RUpenvcnC-u?@$g'
    'rYl_oVUxPHP|6aF6K)BcahF<_10}qz7!{UlBm<DSLU4;(8H{;|U*9yCe=4%o`dMwjmr?ohP+W6`9EDs@VB5kJc&&>t7fFpRgkwpA'
    'v&3DN>kw`T8=J($;4N-j9?$t-jz#IRQrUz`MTI0-U?i2o22vDBn^F_I4#%!ET$?aU66x6%Q>H?R#zGy>6PA%X{bjdN3GxL+JLFv$'
    '2+NF_H1aq<c!jgJVGft{LnYv)pN_O&|2!5B*eDkc(CY7rW|9xdU(0#GbR2@y?DVqR25|NCjC=yY`(OP)rf>c7U;mK_9*s>ThVw58'
    'F>!e;o|nb6tBzSH>#($hhb@7rv|VCQg&oCBPTZsvN7%I;lY7#D{3IM0Kt#FN@uX{dmSd;0yJWm&Ad|2Y<B#$FBliCTW-1g>C)KRL'
    'goB~UJcIE<DRHpt!Q{YTuPp_#g|Mh&+KONz4J-t84XikGIJY_DHPaCz%(4109h@JXxSnu?V5kai!eE!!f|$XDnFu9VISv=dgV})%'
    'lM!JsVwl1<ZOJ@Cnw-Nc>(qYBz&+W2V65I|`>oy)Lm8Gbp#X(3K@C?j>LQ7W12dg6;t}K+j7eolVIl4!*FpdbR|LkI?O2Aab;N`Z'
    'oYRgRve!rY@gjCmgzWb5vf#(nE;ukYOqUs8l8GIIxSSFwsS_dAQl7G14r5FT)1{{E5EEW<8=?myk~$DdM12~-6ec}%Ayg4uE>dTD'
    'A*pTI1cD*5xeI>{NJpFyNgRld7R8h@mttWkraYARUpa)?o)or?iHGVyz}FG6PkM3SPao+;ULGH>P>w|i5d^~q38bXp)I$)q9cdVr'
    '&25HU$e9XxFoA^!9c2d0{6x_;APfL^M)g<(;|`-+Pl&99@;oI@=CgyT;;wKlm$@*?A(;tAnQ2hZ;?iU=J0S8<%VXGuFbmfZO1faW'
    't88U)<<zGEa;#J59|`1#t*>07JbFwD(Z_HsYDx;kLNEv0U^KT99)XpOIJG_KoM9;2a~$MZ9yTC5D{d%>SUnyQ(<HsPe+U1c7!P9t'
    '5`qDlOd<FKe8ONbzLP{C7;rIL*?@#YZ3TU#z_>i-K`Jv%1$@cCr(*{>v=8IUF`yhnZ5YWw+#nEP2L5)j=^BzLh%^)%hHJuvR#d?p'
    '=9a?TGhtxa5UxxZLDIA80SG}7guH!A7I8eaOzI%IVBmF}fS)-g#0Kubc|v;;6F?_0LBQ=G2|%wbVspoZ=n1od0ZpSw)y<~BIq1!;'
    'hR}b?d<+L#GbPMb6C)VwCPf?>5cYvrdq5E(rU=vKgb5fZ24w>Hg^8GAGD&f&K4K_AsA0Z#8!?&n$+&r|o9{|+Hbi#FxC}{xJg6aD'
    '54eFcq%CX%-U1rIJmDDz1S69Pa6bTI!d!r$FHX$Iz_)ube;@cT<WHjw5FgusG6iuZpf+K^bg*kmNUFf!ljTa7gSMeufh@=Z5Q!8N'
    'G^UFocL}c^?5X2e%(`vH%@sNxe%Yr*;mIl&1a?UD$iq-wD2$O}K<EtHrOLGc2@fFzWZI_6#<ndb@wf}I6et{oC63(FfJxHT+iDk%'
    'Ld}(ZD4$m;A2FmKi1ILREyIK{57u)Nm~%pXpmc><YIqI?zRUp?;UGp0NJf|g20#c-9FNRa)ym(}!H^K)<@?4*e{B3%<v670L<y4V'
    '(n5_z+Y0zTlgv)|dlG_@iOn3x1qupXgyIrg2up@d%kvzQDGR6^)HOi%EC*Ys;|L1RTaBY)1j&ZV3mCs?dnS~-9x;Kr8^j?FFk&Ma'
    '?Fb`FNT>>IGg+Pn_G21ES=dfieI)$rl7<ODZ*92b@d?Q!$!w*-4j?1hz<wndmy8xfmE$r31P4gJg@nm$SC~e!hd@Aiz>_+LD_8Y8'
    'adW#5Wfv6dCxH_q#4O8%x<p7%S<3J@n9Qg}6owDsZDvvf@)_i+qz;3?PKn7WcA&GC(_p`4+}Qqt=htmd>T;9Ngwz;Va>v5}x}8um'
    '$Mc9Mq*6&y=>hXHP0A5WWZ>|?Z(#HQ!LR2m6R34VwcgG4ScNZsL%A+I?nohFv>Qa4Fldm8faV|@$QTDI1{IU^fQ!MDP>e`R02i=a'
    'X&HpN9+Tz?!y%U0P_LhjJYaab7<qP=PxghS(X@L<dV&aM85TvBXA0~Y7UU}6#~#ox409G3yyH1QC0wYn92hzrS(fE+S8`7}^2B%`'
    '_k`Tuc+_M(@*G7Rn4JnD2Uy8C&~+&=hp}SYP+M`^v{2ebNI}?hT}vqiWxQb_7g)xr=WW9@Z*M$qG9Kzxl8S^dTwIuwrhudbJjPZC'
    '+zosm_$C9c03^*~V6_G1xd)8YgHjlH0y`zf5JU0pjVH~+#*j&g1OWt$AuxL_7jRclo;a?{n9Gvd5W&zQ+=B23<vGR4o+>J#geOU?'
    '`8``d&Q->W4s61V7d+X$<atnZdIp^8B0wAHpJxJ_HKhl&0foB9HC$o|l*D8yA;B?-7pbw;1&N2QJt1&yw{fd|8M%%N|8?IIR$kUw'
    '?>0P6Hp11G_K;IsI3*rb6foU@ml&3SFsul$FvcLTcs5+!gGO9nD_oht8#$DCFh98ieT6V@yZK7i#s^-JFQWb1|Nea)DX|S?Hq7B;'
    'E+r(A=(zC?3La|1=t`m8C?4#0rE^HJB3gXk$QA0t8_YroJIpxh{JU@~k|wHG3687RegJOq<0TK|5<DcnrpRyi@os<I5ePHVX6f2z'
    'o_Y?Sn3w`}PS=mP_}Xwn6iXF`M+?nNe*OmNmW;y2kE6}C1(rgx%UDRq4WRj_MH9`tumEBM?B`s-NQNnCa1X`;G8K$PEFne{n4(aG'
    '8bDoPI6^81GDx|Jp_o(1JKd(R@q_*M<#(H{8C{;=FR<OIkV6z%7E9jCSDYFbZcmpX4n#QMFX}v@&312Wk|EbSy-fjXGUtTu9j(H>'
    'lfP4|E>w?4!$_~S<UvDkFsxAvKN?1RRmKmi6b*)*Uu-y9XZE`Ea9F-NZ(YqE*6W(oL4j|u=R`?A8fEpWs~@$+2CI%d>S&JLt7do*'
    '-p*N5($9`IIlZcBhoy&exRq8AN)goPbwS~vX`eHyT=$i%Lj5Y$#WKM;s}5>^$t2vX_<xX6nsUuS5-FKOdR0gcx?t5qWqGe;3+-3!'
    'D`eucldYuomaH;+7k@3|3}6*4rDPK8Ra!Z$0G~;~O)I%2<E&m6b`M(}E+pZ@j)js{cCQ;44r){riWOC<WRi1pk?Hqyn`jT?2`Z-q'
    'xa{7tRnDO!mERz>K2*jBzP<B<;JAsnQaThAeBORLZ@-<l-_F}_N4Whqh7wrCr$WVM$7psN@K1}ykK~SB7#k5p1PHxB?29P5WB2FX'
    'Zu7RtZdF()>BrF`-Y$yAseD=p9&7_23V;8fYVpmFpBK5Cm4ug}S|ozbzbv9Rz&(U-!ncy!L#2ez^9a7E-RhJy@UoA2a*6z%eE<_T'
    'TBz^4jW7K8cxGzQ_Eo`<mTKY0tHuAsFuo37@O-tA5!jSo#`C``xmx`4eFvYx)gdn|{AdCBLhV$LXhzW2ERn#c?%M*cwMcyOX%Q%B'
    'WD)bP3N90FU(%0?6twt-i)Z-Cmo&kE@lgy-di&%=KM<Qeq{}Z0S9vf9piAF^2*Bhoi{0~El=$xR3v@R0`DT$ybkXYRfJOqsuj$Ry'
    '*>h{)ZQzNJ6XE?h+^bK;yZJrbsYjA?em{Jo^6svoy9uPBN@V3dyz_MUPLlGI&yr6zDuzK&2yW{g_rv2Ci#xg-+DYJECvc}1D#pcA'
    '`tgrXXZqmrO?18!`TNHc({F8eSvOt)_=9EXCy8KKIWKcSKE9qxZ~uPy|407c#~hYh{NhIt(!Z<|1$=dA@1ebx=gWIJt!VC{eU|ao'
    'd$}xc?Xf+UlC!&cENg899?R~gxv$^yHpk$-?5?9byDx84L;rCp+c<9@6rQMfu5#up-|SUk%x!(DzQ-X?J*wvz+-<lxGYFe~^y`fW'
    '-8S<@{I*jXyXk7$_Nn@QesljFCU0TEs%UbQ{w&{AcTcBQ+8w25E00#Vr)#SXKW@S~=U6Qgk=|wAg=EyCI=*|l8b{6iUdsA(Qevmi'
    'Ss5UetqyHZ%;9&^G@AVV`1;0`?!KEGa^h`$rIC)A?~JFlN{D*X<?9n;i~3`*d^zsY<h{IE|9ZN#He@zk<tEH%EYbzbL9s{;m`n;d'
    '2ZNTWL38?fvmDWe@DH9lMqUdv>P!PxV3mgjPulhOuEpw}A8$c+$?^BE$|`;zZE1GN=Xxb!{gwC53Ha=y#&Fqo{OcX9GVS0sTVwtm'
    'b>a3AT<%@HHKQ`p67C~_=$k^uUd&xxK<JTUMqXPquW=7p*HwRGWZKTZcV&0t`|*}`7hQk<+OF#P(H3_Xy{=bk)_(KP4N~&?omIo-'
    '-UsmeeRA&L6<%{D9(9TLA!P1d<DJ1}q($C`AkjFLjJ?dezM#+~*NmjrsNI}(SV>JE#&Cx)m9@Vr8XTi9x1qYDBa_xf>czujGw$oo'
    'W3walYw6J-_w#DG(GmKz_Ux1U`L*8g<I=lk$7;dTbiSRrH63fX1N`p1YCQLapQBH;x6`LC-JMgdvSz2_=ImKk_xE$&?%0Cv882%T'
    'i}kJ^u8qkpO0j`L_2{d#p)}M|u`vq0w7rY(B!-q9{NTc8d*5mmp|zDIx`yYvx-(d8o`mo-FrzNpGGbnR$>n!v*A<_Sm1AG>xNdP='
    'b3OD10lish9x}2|MuQ$Uz?Uo;Z+O4p?t2IKvcE?f+Anxpr@*fLl1#_2er}y>sGvTvC9vAZ#SZ}twluanSTH^37e9nBobwMBOwalG'
    '4?zs)`@(?fxxV-vjNyELuwZ)5&wrp|INuirOwaY{&!7zF_^kP{(fW6Mt`oI?fL%eI>HVcGS3^<!hw%G-X#T(ptLMo7h!<Nwh|GQ0'
    'W6$C;$~D>#LZWdh(Y%VjaZYKYVQ7+TW_crubW1vgUDHiE=a3mT=^SvGV$wMWiOxw!Z}qU>q|>O~>XLM3Sy#85lbbc&lye4`VKYvF'
    '$`ljM89;Q-H(IZl^qX#)R;zT$HuFN3ZrP@=Yr5&?95Tb^n*%OWOgQHt(K+Mjy-wV3%4uAs*Cpr73;4R_oZPJGrkpdl44ZKZRHm44'
    '&H$owzR`MbOuy--X<w2q*=FinmNZK>sZrBSG>w=Hn`SaZrkG?J!O%IyXuAur?*wzY`%;(mG73meAHCk_-lu0Uim#r1z6yBkzp7>O'
    '49{ipXwPM4-s;tOx-AUf!fg`1QY+WSM4TOmd)1>G(L~%B>^GYp-H0FDjZHsz(LDFdGydB)luN0^hKEWnvyhn2{$)?IKR5K@r+;gQ'
    '_ci|uN1~}XvabkGI1-P7kU@8p=YMYz2oi^d{)-CY=rd4(bru-b5EH(tFny}`T3~9fU(x4&ctF|S$EO3g_r8r8rgw5bnwa}ntIsMD'
    'e5dZ=+^I#D&)ki+8*tM-oJ;1wQ4bsiqf27PJs_atfS~2gaz>91O-&d}E^O&fWWa%XcPg5cQ+rb#$}Yvz8mE}hRsWNpOv<TGiC3R`'
    'cj~k<RBu{Y*`?-4e}fB(f@r@{9e!G{d7v9Dj~h=0>3>mCeEiw2ynFSZBz$<zac?+(Zg~s@Cz|2B3eGPrkAdLCGn`k!$=e+Rp-E;m'
    'uR-(nwM<)}=nT{~K;52qwgqY?qs<%89*c@5=Fdd*DkycOp(&Iz3B3kNT`6b^<xD`Yfl^cYnIbup&nu7|fO@7N&BXHxkOrWgDM(`_'
    'oqiC-e6!)PzYWGJgO>X^87;I|U^QW)7lB1Hun#MZUIZ4;z&@%-dJ$JL<Eo)tdJ!@@L#Cl{dJ(dj$Udrs+6?Qcb<`d~)tbVNT2bv0'
    'RITajsI}D|LDiYMj#_2y57VJ&>!|hC{@@ylvW{AL-G<T+c=(py#xqvwwbIGSXs`W3s|j<x3@w_WeO&qVGPHPx_F)Cs%gB-$Ssf+V'
    '%b?L2G#y3Q%b?Aq_F-k%Gr*2ohwT$qz3J?zmDoOE)tkzWT8r%yR;_95sMXjWQ5}rJj#`iH5wOAN>nIf2=BF789`nui%gOIfzQqGP'
    'C`f&eRS*}?FV0OH$+LoP>-Z(Qhv(7k`8#BdX5Zu4_b0wbtGfgoGQ0ki0;8vUxSr0gzXR=Q_Wew7PJM3^+h&Gy5BIYvxj%a5*km`9'
    'KkqAxR-s#Ey_ptKZH?g19glk=h-L&kh?@5mJDU;2GlC!2FYl{sHUmgz0PiSOHe*0%4DP5tHe)bSHs0=c9(7y_FJL<UDCAfPUl)w@'
    'V09&o(2S8@i_{Gm;Ta>XR-79kA~Qty=42)B)7ks?W@9DqPlt*<#Gb@5LZjG!cyoO8Az`D~NO*I6^dVrQ*b#Vhe6%57quAPaYk2NL'
    'yhgD{@7A8b3+Wp3W;^KLItutMdfvubZn-NPIAUJa6@;F*-&IgRGYUg(#jD_eXB-CFmREs+%rFeJMXv$_onaViyIuu{nJ5jpb*};i'
    'n;sM+*~VAy;>b7i-2_d&xAZlkiDon(bbDVDns`R@F}M0Pfk|dChg3RG@SrmuL+YO=c#M<bhbo4~z*jEOQ3x%WH&Q0p9e{pC&@uvO'
    'Mqm&Dw2T3sF&IMpEJHwM2!;?o%Mj2Rf<Z*jG6pjt8cgsk!@#Bn!#KpwQU}K^b>0F=t%c48B+-oIBZ{02Na7jE2NXCPfFv`J!-$&='
    'SkM`ZVT8>FEXK*=vv=3KaO?RSAnmn}c^La17x81?0$uCms_50YZ;S35S}i!`d(fg8+DE<N`aNjz4DEy7r~MwXWJXrM+q>Tbjn1Iy'
    'cUSm(pv|QA`kO8FrnDoz!MtBs^`^5UzAwFBSoNl|Bfg!zUs$!Ku_L|<zE@NSqp%~sdA?V`2BWVdzUTfOz}$W02P%rjrN|b&nzSO@'
    '8CoqVY#mxOLpv5lwhk?xp&f}LTSu16$m*}i)<L5)X!<L%b<k!~I}%0q0PJ)X*^aR4O=qX8$aaKPZz?-oMYbcXTGQC+Dze>B9gM<G'
    'SCQ=o*kJT^x{9peVd$U!MEqk5vU#T_t;co+R!ja`0~XD|jzo;D0gGo~$05bma3wRY+6%EY$mk52_A+b@vYE(^Lxe40ovsGk4OFcu'
    '>~s~_ZlG#SU#F|Tb^}#s>N;KZwG*a8(bnl|ubto;in2~udEM}RAfCr2y%xQiwD#H=S}mDt9a=O)I~Mu14lSOc9f<&2N0!XU>Mz08'
    'L8CKh`iro2&}LFQ5*hXY>~wY5j<D)YXQ!*gc7#=LDmz^*wj-=s)7a^%vE5J|jKWS=kL?E7VDxpmifpL<*n@}0CCKKTnzSC<6<96#'
    'YYkX513MBiwgxPofgOhwTf>#ixN0xN)*z!ZWZKKHHOOWnI}Q=HfOWbWY&TG~rm)jhV7q~;HGQ3~{@M*xovG_|)z?m#4n<q1tG#xD'
    'YbeS(UF9{3x1k!B?wWRK(yD7WP_-ni6;RO(>L~Qq3aEGnbqrc-1yeF(s=3Zufs4*?X|AzW;F<~R81&T)(&?(JT>#aXs!mr~?E<LA'
    'G<CYFY8OEDrKr<YR6F1~3_YE$n%V)XVW{aSlvMTVOBI}gCHOAdZ%#23&+3J@2!_wl2fljt`AT4FE(0F>uWI>i8_H#<xLoGfU%jGR'
    '#lvsmHu$oJu5ZJ5?eQ0X^R~`gS?6X?3aWgxw!rElLQAP$)n>bUQ9-=C4_bxg<Alo(qL^<s;O=d3tLb$_EmH9^Z=sA_&-1L@r*TiV'
    'OXzi-ac8hw-VwWTPd)IoAMo&Pow)n<a}WOes=_-?yGnn?J?}0;*LC8Z0=K*;a05@ePDDAiC)lnx-u32Zrwwbm`W}b;L)IV89JT|y'
    'P{r}v_2%d24QssI?=~=gW3`SUQe54K>gl?4C4kDY{O#*|lV4%zNga58;K%AC6T3Kd*e>`11b$zx_pxWMqkR}|zwnRr=gf76?cDZN'
    'g==@a4?Zx|O6Lw7eqVMU30~Q0{g|HS>r<=!K&qXBKLMCmoKpL)E_wT(D%`g0LG`P;bYQ>RsZj7pwd_U1_jTz?ZG>O!#s_CZ-(3i{'
    '@j8k_zxA|eI^ltZ>~*GBzgt}(Ow22a1{cQb#t$0C_%V9IkZ_fh@DKPUacge;y6pGldJk1Q6gIy2Q3QizT@-!m?D7{na~anc$ZOXW'
    'nMHeLWG?`yt^aE4Eq%EyZ|2dxbs{nJJ<J}~V`+)|K{s(J+xTc76o$PYU(>EWg8vRdyBKorTU=W3yjNJO|7>Pz#G{SH6JJUtHax5f'
    '@B?|YY|6v?HG1aQWJ9|&x8h;Fd54hsjt55>Q42rjgj|Ncci5dFc+5B3FRN}rw&UiO+=%yMZX*uVL^dU30it6h=?961z|y=#q|9!|'
    ')5F7f+;=}1hFxwIQmEZA4xrK<avH(Za<i<$?T%4^w2lJ4i=Mafz&WaH$_FzQ!i2JMVKQ*Kx&%u5q(!<N4?oR96+;Vf9hVF{$x4QN'
    'aEdW(Bf}XJAj8hE3y8FzU$oot@bjy_1)hho?{N_iOcdX_r=YO%<6M%pJI0Ieko@w4=(eSxQ>hc`*t+`&;$al&J$DN$KR$P@cE@<}'
    ')p+inLw7D8FJoK$q^;Id_sow3x1YIoyJNKIYCLhf{RX?5N<I3{5BF&bZs%VoRZhEOy!dK7bvyoKmzrv=TYcKQrr>t{F$;Br$5%Ww'
    'x*AX1ZqIsFQ(3sY^aL?Yk?r<SMCG<SMvAP)Gq%ffghr`3f}`YKs4&O1c+|taCg=6f&Pc8O_{?m1i~+;@Ov4)?*me$%5x?vK0af(0'
    '1MVY_VSrd`V}|KRA2X!;OshPiW9X3i&J$4PxOo+t!v@cfU^z$71|0Q-uv0AU`b;U^r(yLOEJH`t_nvRlEv$MikMZC+Y+U^insZ=n'
    'LQ+!@ZxmXueq@+-$ZgaYF5X%^!|Fz8wSU&v#t-)2m)~u+W{1k4aJpP>cPixZHe42aZ<nw55gi|?4ZOMw1vxae{^|!U?k;;e_!zns'
    'C|LpFLA-squ`k`cyLPwRjpBEtd#&%~{m3({_49J}u)Li=yoXzF4fZ-7PY(#tE$+d-6;MsKR7LvRJig^37C+_ROrDkFi}Wjhdkf-c'
    '1+NyneW;e+HhkgnLh_g|w!!9YwfOJtLVZ_apIH70zT~D)e@kCvfpU>8*ne7-YrMraT>P=;8{f;nz3`(2cr#QHum>eqsS}<mUjcJ6'
    '2#RVEAg+v)r>w#C!JgX3Aw>S<=}N~thSSkku%H9YiIauYa+J@&fzY2}w*(Hf+eazK`SH{L1E4HR+W'
)


def _declared_canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode("utf-8")


def _declared_edited(value, edits):
    value = copy.deepcopy(value)
    for change in edits:
        path = change["path"]
        if not path:
            if change["op"] != "replace":
                raise ValueError("only replacement is defined for a fixture root")
            value = copy.deepcopy(change["value"])
            continue
        parent = value
        for key in path[:-1]:
            parent = parent[key]
        key = path[-1]
        if change["op"] == "remove":
            del parent[key]
        elif change["op"] in ("add", "replace"):
            if change["op"] == "add" and key in parent:
                raise ValueError("fixture add would replace an existing key")
            if change["op"] == "replace" and key not in parent:
                raise ValueError("fixture replacement has no existing key")
            parent[key] = copy.deepcopy(change["value"])
        else:
            raise ValueError("unknown fixture operation")
    return value


def _declared_materialize(corpus, case):
    """Return subject bytes, captured domain bytes, independent expected pin."""
    baseline = corpus["baseline"]
    domain = _declared_edited(json.loads(baseline["domain_json"]), case["domain_edits"])
    raw = _declared_canonical(domain)
    mode = case["wire_mode"]
    if mode == "no_lf":
        raw = raw[:-1]
    elif mode == "extra_lf":
        raw += b"\n"
    elif mode == "pretty":
        raw = (json.dumps(domain, sort_keys=True, indent=2) + "\n").encode()
    elif mode == "duplicate_top":
        raw = b'{"schema":' + json.dumps(domain["schema"]).encode() + b"," + raw[1:]
    elif mode == "duplicate_nested":
        raw = raw.replace(b'"core":{"commit":', b'"core":{"commit":' +
                          json.dumps(domain["source"]["core"]["commit"]).encode() + b',"commit":', 1)
    elif mode == "nonfinite":
        raw = raw.replace(b'"source_files":1234', b'"source_files":NaN', 1)
    elif mode == "invalid_utf8_surrogate":
        raw = b'{"schema":"\xed\xa0\x80"}\n'
    elif mode == "over_bound":
        raw += b" " * (65537 - len(raw))
    elif mode == "empty":
        raw = b""
    elif mode != "canonical":
        raise ValueError("unknown fixture wire mode")
    digest = hashlib.sha256(raw).hexdigest()
    expected = {
        "recomputed": digest, "baseline": baseline["domain_sha256"],
        "wrong": "f" * 64, "zero": "0" * 64, "uppercase": "A" * 64,
        "empty": "", "not_string": True,
    }[case["expected_pin"]]
    subject = json.loads(baseline["subject_json"])
    subject["evidence_domain"] = {"bytes": len(raw), "sha256": digest, "declaration": domain}
    subject = _declared_edited(subject, case["subject_edits"])
    return _declared_canonical(subject), raw, expected


def _declared_corpus():
    decoder=zlib.decompressobj()
    raw=decoder.decompress(base64.b85decode(_DECLARED_CASES_Z85),_DECLARED_CASES_BYTES+1)
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or pin(raw)!={"bytes":_DECLARED_CASES_BYTES,"sha256":_DECLARED_CASES_SHA256}:
        raise AssertionError("shared declared control bytes differ")
    return json.loads(raw)


class NativeReadDeclaredComponentEvidenceTests(unittest.TestCase):
    """Synthetic report relations. No native execution or release is claimed."""
    def setUp(self):
        corpus=_declared_corpus()
        self.domain_raw=corpus["baseline"]["domain_json"].encode()
        self.expected_domain_sha256=corpus["baseline"]["domain_sha256"]
        self.domain=json.loads(self.domain_raw)
        self.subject=json.loads(corpus["baseline"]["subject_json"])
        candidates=[original_bytes(),current_original_bytes()]
        selected=[raw for raw in candidates if frozen_fixture(raw)["installation"]["inventory"]==self.subject["installation"]["inventory"]]
        if not selected:
            raise AssertionError("shared synthetic physical inventory has no original fixture template")
        self.original=selected[0]
        self.captured={kind:self.original[kind]for kind in ("installation","capsule","ordinary_read")}
        self.reports={kind:json.loads(raw)for kind,raw in self.captured.items()}
        for kind,report in self.reports.items():
            contract=self.domain["evidence"][kind]
            report["schema"],report["profile"]=contract["schema"],contract["profile"]
            report["core"]=copy.deepcopy(self.domain["source"]["core"])
            report["complete_core_snapshot"]=copy.deepcopy(self.domain["source"]["core_snapshot"])
            report["complete_core_source_files"]=self.domain["source_files"]
            report["catalog"]=copy.deepcopy(self.domain["source"]["catalog"])
            fields=("loaded_sources","driver_sources")if kind=="capsule"else("loaded_repository_sources","author_sources")
            for field in fields:
                report[field]={path.replace("experiments/hia_native_worker_read_c245_v1/",self.domain["source_prefix"]).replace("experiments/hia_native_worker_read_82624_v1/",self.domain["source_prefix"]):value for path,value in report[field].items()}
        capsule=self.reports["capsule"]
        capsule["identity_bindings"]=copy.deepcopy(self.subject["identity"])
        capsule["products"]["native-identity.json"]={k:self.subject["native_identity"][k]for k in ("bytes","sha256")}
        for key in ("core","catalog","complete_core_source_files","profile"):
            capsule["source_import_preflight"][key]=copy.deepcopy(capsule[key])
        capsule["source_import_preflight"]["schema"]=capsule["schema"]+".preflight"
        ordinary=self.reports["ordinary_read"]
        ordinary["identity_bindings"]=copy.deepcopy(self.subject["identity"])
        ordinary["native_identity"]={k:self.subject["native_identity"][k]for k in ("bytes","sha256")}
        for local,kind in (("read_set","installation"),("capsule","capsule")):
            row=ordinary["original_components"][local]
            row.update(copy.deepcopy(self.domain["evidence"][kind]["producer"]))
            row["schema"]=self.domain["evidence"][kind]["schema"]
            row["profile"]=self.domain["evidence"][kind]["profile"]
        for index in range(7,14):
            ordinary["native_calls"][index]["terminal"].update(self.subject["identity"])
            self.bind_terminal(index)
        self.bind()

    def check(self,subject,captured):
        return evidence.check_native_read_component_evidence_in_domain(
            subject,captured,self.domain_raw,self.expected_domain_sha256)

    def refuse(self,pattern):
        self.bind()
        with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused,pattern+"|subject declared"):
            self.check(self.subject,self.captured)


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
        result = self.check(self.subject, self.captured)
        self.assertEqual(set(result), set(self.captured))
        for kind, row in result.items():
            self.assertEqual(row, {**pin(self.captured[kind]), "schema": self.reports[kind]["schema"],
                                   "producer": self.domain["evidence"][kind]["producer"]})
        self.assertNotIn("qualified", json.dumps(result))


    def test_original_false_scopes_preserved_and_inputs_not_modified(self):
        before = copy.deepcopy((self.subject, self.captured))
        result = self.check(self.subject, self.captured)
        result["capsule"]["producer"]["commit"] = "f" * 40
        self.assertEqual(before, (self.subject, self.captured))
        for report in self.reports.values():
            for key in evidence._NRE_SCOPE_FALSE:
                self.assertIs(report[key], False)


    def test_pure_function_does_not_read_paths_or_spawn(self):
        with mock.patch("builtins.open", side_effect=AssertionError("no filesystem")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("no process")):
            result = self.check(self.subject, self.captured)
        self.assertEqual(len(result), 3)


    def test_missing_extra_or_nonbytes_capture_refused(self):
        for captured in ({}, {**self.captured, "extra": b"{}"},
                         {**self.captured, "capsule": self.captured["capsule"].decode()}):
            with self.subTest(keys=list(captured)), self.assertRaises(evidence.NativeReadEvidenceRefused):
                self.check(self.subject, captured)


    def test_original_byte_change_without_repin_refused(self):
        self.captured["capsule"] += b" "
        with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, "captured report bytes"):
            self.check(self.subject, self.captured)


    def test_duplicate_nonfinite_invalid_json_and_oversize_refused(self):
        for raw in (b'{"passed":true,"passed":false}', b'{"x":NaN}', b'\xff', b'[]',
                    b'{' + b'"a":' * 70 + b'0' + b'}' * 70, b' ' * ((16 << 20) + 1)):
            with self.subTest(size=len(raw)):
                captured = {**self.captured, "capsule": raw}
                subject = copy.deepcopy(self.subject)
                subject["evidence"]["capsule"]["report"].update(pin(raw))
                with self.assertRaises(evidence.NativeReadEvidenceRefused):
                    self.check(subject, captured)


    def test_legacy_target_and_selector_refused(self):
        for field, value in (("implementation", "python"), ("target", "aarch64-linux-android"),
                             ("profile", "linux-x86_64-operator-snapshot-v1"),
                             ("selection_kind", "operator-pinned-python")):
            with self.subTest(field=field):
                candidate = copy.deepcopy(self.subject); candidate[field] = value
                with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, "frozen native subject"):
                    self.check(candidate, self.captured)


    def test_reencoded_but_fully_rebound_reports_remain_consistent(self):
        self.bind()
        result = self.check(self.subject, self.captured)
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
                    "experiments/hia_native_worker_read_declared_v1/install_word_read_set.py"]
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
                self.reports["ordinary_read"]["original_components"][local][field] = ("d" if self.reports["ordinary_read"]["original_components"][local][field] == "c" * 40 else "c") * 40
                self.refuse("component producer/report")
        self.setUp(); self.bind()
        self.reports["ordinary_read"]["original_components"]["capsule"]["report"]["sha256"] = "c" * 64
        self.captured["ordinary_read"] = wire(self.reports["ordinary_read"])
        self.subject["evidence"]["ordinary_read"]["report"].update(pin(self.captured["ordinary_read"]))
        with self.assertRaisesRegex(evidence.NativeReadEvidenceRefused, "component producer/report"):
            self.check(self.subject, self.captured)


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
                    self.check(candidate, self.captured)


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
        result = self.check(self.subject, self.captured)
        self.assertEqual(len(result), 3)


    def test_shared_335_declaration_and_subject_controls(self):
        corpus=_declared_corpus()
        self.assertEqual(len(corpus["cases"]),335)
        for case in corpus["cases"]:
            with self.subTest(case=case["name"]):
                subject_raw,domain_raw,expected=_declared_materialize(corpus,case)
                try:
                    result=evidence._nre_evidence_declared_domain(json.loads(subject_raw),domain_raw,expected)
                except (evidence.NativeReadEvidenceRefused,ValueError,TypeError,KeyError,OverflowError,RecursionError):
                    accepted=False
                else:
                    accepted=True
                    self.assertEqual(result["source_files"],1234)
                self.assertIs(accepted,case["accept"])

    def test_legacy_and_declared_entry_points_remain_separate(self):
        with self.assertRaises(evidence.NativeReadEvidenceRefused):
            evidence.check_native_read_component_evidence(self.subject,self.captured)
        for get_original,producers in ((original_bytes,_PRODUCERS),(current_original_bytes,_CURRENT_PRODUCERS)):
            raw=get_original();subject=frozen_fixture(raw)
            for kind,producer in producers.items():subject["evidence"][kind]["producer"]=copy.deepcopy(producer)
            captured={kind:raw[kind]for kind in self.captured}
            evidence.check_native_read_component_evidence(subject,captured)
            with self.assertRaises(evidence.NativeReadEvidenceRefused):
                self.check(subject,captured)
        self.check(self.subject,self.captured)

    def test_independent_file_count_survives_all_report_rebinding(self):
        for count in (1235,True,1234.0):
            with self.subTest(count=count):
                self.setUp()
                for report in self.reports.values():report["complete_core_source_files"]=count
                self.refuse("source file counts differ|bounded integer required")

    def test_all_producer_rebindings_still_need_independent_declaration(self):
        for kind in self.domain["evidence"]:
            for key in ("commit","tree"):
                with self.subTest(kind=kind,key=key):
                    self.setUp()
                    old=self.subject["evidence"][kind]["producer"][key]
                    new=("f"if old!="f"*40 else"e")*40
                    self.subject["evidence"][kind]["producer"][key]=new
                    local={"installation":"read_set","capsule":"capsule"}.get(kind)
                    if local:self.reports["ordinary_read"]["original_components"][local][key]=new
                    self.refuse("subject declared producer")

    def test_relabelled_old_reports_are_not_new_component_evidence(self):
        for get_original in (original_bytes,current_original_bytes):
            self.setUp();raw=get_original()
            for kind in self.reports:
                self.reports[kind]=json.loads(raw[kind])
                self.reports[kind]["schema"]=self.domain["evidence"][kind]["schema"]
                self.reports[kind]["profile"]=self.domain["evidence"][kind]["profile"]
            self.refuse("component Core differs")


if __name__ == "__main__":
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case)
        for case in (NativeReadComponentEvidenceTests, NativeRead82624ComponentEvidenceTests,
                     NativeReadDeclaredComponentEvidenceTests))
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"expected": expected, "tests_run": result.testsRun,
                      "failures": len(result.failures), "errors": len(result.errors),
                      "skips": len(result.skipped), "runtime_qualification_claimed": False},
                     sort_keys=True), flush=True)
    raise SystemExit(0 if expected > 0 and result.testsRun == expected
                     and result.wasSuccessful() and not result.skipped else 1)
