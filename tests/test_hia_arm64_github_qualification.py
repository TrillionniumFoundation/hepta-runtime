#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Metadata/custody controls, never MCP or native ARM qualification evidence."""
from copy import deepcopy
import importlib.util
import os
import json
import re
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

PATH = Path(__file__).with_name("hia_arm64_github_qualification.py")
SPEC = importlib.util.spec_from_file_location("arm_github_controls", PATH)
route = importlib.util.module_from_spec(SPEC)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), route.__dict__)


def pair():
    return {"schema": "hepta.runtime.arm64-github-source-pair.v1", "sources": {
        "runtime": {"commit": "a" * 40, "tree": "b" * 40},
        "hepta": {"commit": route.HEPTA_SOURCE, "tree": "c" * 40}}}


def export_metadata(manifest_sha):
    return {"schema": "hepta.runtime.arm64-six-owner-subject-export.v1", "status": "PASS",
        "subjects_published": True, "environment_profile": "github-disposable-ssh-v1",
        "limits": {"per_target_qualification_seconds": 180, "per_target_cleanup_seconds": 3,
            "context_wall_ms": 60000, "worker_wall_seconds": 120,
            "worker_memory_bytes": 1073741824, "parallel_MCP_lanes_per_target": 3},
        "sources": pair()["sources"], "subjects": {"sha256": manifest_sha, "objects": 22, "cases_per_target": 868},
        "targets": [{"target": target, "status": "PASS", "original_worker_inventory": {
            "all_original_worker_terminals_confirmed": True}} for target in route.TARGETS],
        "scope": {"ordinary_Rust_MCP_and_configured_SSH": True, "six_HIA_host_owners": True,
            "target_native_calls": 0, "machine_proof_selected": False, "target_execution_qualified": False,
            "native_worker_release_qualified": False, "production_deployed": False}}


def producer_fixture(report=None, source_map=None):
    """Complete synthetic cross-file metadata; no Worker, source or target gate."""
    report = export_metadata("0" * 64) if report is None else report
    source_map = {"docs/HIA_SELFHOST_CORE_SUPPORT.json": {"sha256": "2" * 64, "mode": "100644", "size": 7}} if source_map is None else source_map
    source_raw = route.wire(source_map)
    report["source_manifest_sha256"] = route.digest(source_raw)
    report["qualification_sources"] = dict(route.PINS["runtime"])
    report["runtime_binary_sha256"] = "3" * 64
    manifest_sources = {name: row["sha256"] for name, row in source_map.items()}
    cold = {"status": "COLD_SELFHOST_REPLAY_PASS", "qualification_wall_limit_seconds": 180,
        "cleanup_wall_limit_seconds": 3, "profile": "synthetic-cold", "source_manifest": manifest_sources,
        "generation_sha256": ["4" * 64] * 3, "nested_report_sha256": "5" * 64,
        "metadata_only_fixture": True}
    cold_binding = {"profile": cold["profile"],
        "source_manifest_sha256": route.digest(route.wire(manifest_sources)[:-1]),
        "support_contract_sha256": manifest_sources["docs/HIA_SELFHOST_CORE_SUPPORT.json"],
        "compiler_sha256": "4" * 64, "nested_report_sha256": "5" * 64}
    report["cold_source_binding"] = cold_binding
    portable = {"source-manifest.json": source_raw}
    def ref(name, raw):
        portable[name] = raw
        return {"path": name, "bytes": len(raw), "sha256": route.digest(raw)}
    manifest = {"schema": "hepta.hia.arm64-six-owner-platform-subjects.v1",
        "metadata_only_fixture": True, "subjects": [], "producer_anchors": [],
        "producer_source": {**report["sources"]["hepta"], "manifest": ref("source-manifest.json", source_raw)},
        "owner_binding": {"compiler_sha256": "4" * 64}}
    originals = {}
    for label, target, selected in zip(("macos", "android"), route.TARGETS, report["targets"]):
        profile = route.digest(("synthetic-profile-" + label).encode())
        installation = {"worker_sha256": "6" * 64, "backend_sha256": "7" * 64, "catalog_sha256": "8" * 64}
        rows = [{"name": "fixture-%02d" % index, "target": target} for index in range(11)]
        manifest["subjects"].extend(rows)
        business_rows = []
        role_indices = {}
        for index, row in enumerate(rows):
            def artifact(kind):
                return {"sha256": route.digest(("synthetic-" + kind + "-" + label + "-" + row["name"]).encode()),
                        "bytes": 1}
            business = {"name": row["name"], "target_native_calls": 0,
                "context": artifact("context"), "source": artifact("source"),
                "candidate": artifact("candidate"),
                "verification_receipt_sha256": artifact("verification")["sha256"]}
            business_rows.append(business)
            for role, offset in (("import", 0), ("core_admission", 12), ("emit", 24)):
                role_indices[index + offset] = (index, role)
        lanes = [{"status": "CAPTURED", "lane": index, "target": target,
            "controller_state_dir": "/synthetic/" + label + "/lane-%d" % index,
            "runtime_config_path": "/synthetic/" + label + "/lane-%d/config.json" % index,
            "runtime_config_sha256": "9" * 64, "subjects": rows[index::3],
            "original_business_workers": [], "calls": [], "transport": {"returncode": 0}}
            for index in range(3)]
        terminals, owners = [], {}
        for index in range(172):
            lane = index % 3
            owner_id = "fixture-%s-%03d" % (label, index)
            call = {"tool": "hia_read" if index % 2 else "hia_artifact",
                "arguments": {"artifact": "synthetic-%s-%d" % (label, index)},
                "response": {"status": "completed", "result": {"metadata_only": True}}}
            if not index % 2:
                call["arguments"]["request_key"] = "synthetic-key-%s-%d" % (label, index)
            role_entry = role_indices.get(index)
            if role_entry is not None:
                subject_index, role = role_entry
                business = business_rows[subject_index]
                receipt = {"sha256": business["verification_receipt_sha256"], "bytes": 1}
                arguments = {"catalog_sha256": installation["catalog_sha256"],
                    "request_key": "synthetic-key-%s-%d" % (label, index), "context": business["context"]}
                if role == "import":
                    arguments["change"] = {"kind": "import", "format": "core-json", "source": business["source"]}
                    response_result = {"candidate": business["candidate"]}
                elif role == "core_admission":
                    arguments.update(candidate=business["candidate"], subject={"kind": "core"}, claims=["core_admission"])
                    response_result = {"verification_receipt": receipt,
                        "hosted_scalar_object_owner_profile": "hepta.hia.program.arm64-scalar-hia-lowering-object.v3",
                        "target_triple": target, "object_format": "MACHO64" if label == "macos" else "ELF64",
                        "checks": [{"claim": "core_admission", "status": "proved"}]}
                else:
                    arguments.update(candidate=business["candidate"], output_kind="object",
                                     codegen={"kind": "canonical"}, verification_receipts=[receipt])
                    response_result = {"candidate": business["candidate"]}
                call = {"tool": {"import": "hia_candidate", "core_admission": "hia_verify", "emit": "hia_emit"}[role],
                    "arguments": arguments, "response": {"status": "completed", "result": response_result}}
            lanes[lane]["calls"].append(call)
            key = next(iter(route.original_call_owner_keys([call], profile, installation["catalog_sha256"])))
            owner = {"execution_mode": "operator", "system_jobctl": False, "id": owner_id,
                "host": "loopback", "ssh_target": "synthetic-loopback", "unit": "synthetic-" + owner_id,
                "remote_job_dir": "/synthetic/jobs/" + owner_id,
                "executable": "/synthetic/python", "args": ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"],
                "cwd": "/synthetic", "env_keys": ["HIA_TRANSPORT_ARGUMENTS_SHA256", "LC_ALL"],
                "created_unix_ms": index, "idempotency_key": key, "request_fingerprint": index,
                "request_digest": "a" * 64, "launch_state": "launched", "launch_error": None}
            raw = route.wire(owner)
            owners[index] = owner
            originals[label + "/original-owner-inventory/" + owner_id + ".json"] = raw
            terminals.append({"controller_lane": lane, "owner_id": owner_id, "owner_sha256": route.digest(raw),
                "status": {"job_id": owner_id, "state": "succeeded", "exit_code": 0,
                    "terminal_publication_confirmed": True, "timed_out": False, "cancelled": False,
                    "output_complete": True, "output_durable": True}})
            if role_entry is not None:
                subject_index, role = role_entry
                business = business_rows[subject_index]
                request = {"schema": "hia-agent-worker-request-v1", "tool": call["tool"],
                    "arguments": call["arguments"], "profile_sha256": profile,
                    "catalog_sha256": installation["catalog_sha256"]}
                request["request_sha256"] = route.digest(route.wire(request)[:-1])
                request_raw = route.wire(request)
                worker_report = {"schema": "hia-agent-worker-report-v1", "complete": True,
                    **{key: request[key] for key in ("tool", "request_sha256", "profile_sha256", "catalog_sha256")},
                    **installation, "response": call["response"]}
                worker_raw = route.wire(worker_report)
                business[role] = {"owner_id": owner["id"], "idempotency_key": owner["idempotency_key"],
                    "profile_sha256": profile, "request_sha256": request["request_sha256"],
                    "stdin_bytes": len(request_raw), "stdin_sha256": route.digest(request_raw),
                    "process_request_sha256": "a" * 64, "worker_report_sha256": route.digest(worker_raw)}
                if role in ("import", "emit"):
                    prefix = "targets/" + label + "/" + business["name"] + "/"
                    for key, name, raw_value in (
                            (("import_request" if role == "import" else "worker_request"), role + "-request.json", request_raw),
                            (("import_report" if role == "import" else "worker_report"), role + "-report.json", worker_raw)):
                        rows[subject_index][key] = ref(prefix + name, raw_value)
        for index, business in enumerate(business_rows):
            lanes[index % 3]["original_business_workers"].append(business)
        for index, lane in enumerate(lanes):
            originals[label + "/lane-%d/capture.json" % index] = route.wire(lane)
        terminal_raw = route.wire(terminals)
        inventory = {"workers": len(terminals), "original_terminals_sha256": route.digest(terminal_raw),
                     "all_original_worker_terminals_confirmed": True}
        capture = {"schema": "hepta.runtime.arm64-six-owner-producer-capture.v1", "status": "CAPTURED",
            "target": target, "sources": report["sources"], "subjects": rows, "request_sha256": "b" * 64,
            "qualification_sources": report["qualification_sources"], "installation": installation,
            "profile_sha256": profile, "cold_source_binding": cold_binding,
            "source_manifest_sha256": report["source_manifest_sha256"],
            "original_owner_inventory": inventory, "objects": 11, "cases": 868, "lanes": 3,
            "original_business_workers": [value for lane in lanes for value in lane["original_business_workers"]],
            "target_native_calls": 0, "machine_proof_selected": False, "subjects_published": False,
            "metadata_only_fixture": True}
        capture_raw = route.wire(capture)
        owned = {"status": "OWNED_PROCESS_COMPLETED", "returncode": 0, "supervisor_returncode": 0,
            "timed_out": False, "exit_observed_before_deadline": True,
            "qualification_seconds": 180, "cleanup_seconds": 3,
            "cleanup": {"complete": True, "leader_reaped": True, "observed_echild": True},
            "receipt_sha256": "c" * 64, "request_sha256": "d" * 64}
        owned_raw = route.wire(owned)
        selected.update(capture_sha256=route.digest(capture_raw), original_worker_inventory=inventory,
                        owned_return_sha256=route.digest(owned_raw), owner_receipt_sha256=owned["receipt_sha256"])
        summary = {"schema": "hepta.audit.six-owner-platform-producer.v1", "status": "PASS", "target": target,
            "source_tree": report["sources"]["hepta"]["tree"],
            "source_manifest_sha256": report["source_manifest_sha256"],
            "subject_records_sha256": route.digest(route.wire(rows)), "owned_result_sha256": route.digest(owned_raw),
            "objects": 11, "target_native_calls": 0, "installation": installation, "profile_sha256": profile,
            "original_request_sha256": capture["request_sha256"], "original_capture_sha256": route.digest(capture_raw),
            "original_owner_receipt_sha256": owned["receipt_sha256"],
            "original_supervisor_request_sha256": owned["request_sha256"],
            "original_worker_inventory": inventory, "runtime_binary_sha256": report["runtime_binary_sha256"],
            "runtime_source": report["sources"]["runtime"], "qualification_sources": report["qualification_sources"]}
        manifest["producer_anchors"].append({"target": target,
            "summary": ref("producers/" + label + "/summary.json", route.wire(summary)),
            "owner": ref("producers/" + label + "/owned-return.json", owned_raw),
            "installation": installation, "profile_sha256": profile})
        originals[label + "/capture.json"] = capture_raw
        originals[label + "/original-owner-inventory/terminals.json"] = terminal_raw
    portable["subjects.json"] = route.wire(manifest)
    report["subjects"]["sha256"] = route.digest(portable["subjects.json"])
    return report, portable, route.wire(cold), originals



class SourceControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / "source.py"
        self.path.write_bytes(b"# metadata-only source fixture\n")
        self.git("init", "-q")
        self.git("add", "source.py")
        self.git("-c", "user.name=Source control", "-c", "user.email=source@example.invalid",
                 "commit", "-qm", "metadata-only source")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.STDOUT)

    def test_complete_actual_bytes_and_modes(self):
        identity, rows = route.source_snapshot(self.root, self.commit)
        self.assertEqual(identity["files"], 1)
        self.assertEqual(rows["source.py"]["sha256"], route.digest(self.path.read_bytes()))

    def test_assume_unchanged_does_not_hide_modified_bytes(self):
        self.git("update-index", "--assume-unchanged", "source.py")
        self.path.write_bytes(b"# changed despite clean status\n")
        self.assertEqual(self.git("status", "--porcelain"), b"")
        with self.assertRaisesRegex(RuntimeError, "actual source bytes or mode"):
            route.source_snapshot(self.root, self.commit)

    def test_executable_mode_drift(self):
        self.path.chmod(0o755)
        with self.assertRaisesRegex(RuntimeError, "actual source bytes or mode"):
            route.source_snapshot(self.root, self.commit)

    def test_untracked_source_and_import_cache(self):
        for name in ("extra.py", "__pycache__/source.pyc"):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"metadata control")
            with self.assertRaisesRegex(RuntimeError, "untracked source"):
                route.source_snapshot(self.root, self.commit)
            path.unlink()

    def test_only_runtime_build_directory_excluded(self):
        target = self.root / "target"
        target.mkdir()
        (target / "output").write_bytes(b"build metadata")
        route.source_snapshot(self.root, self.commit, runtime=True)
        with self.assertRaisesRegex(RuntimeError, "untracked source"):
            route.source_snapshot(self.root, self.commit)

    def test_symlink_and_hardlink_refused(self):
        raw = self.path.read_bytes()
        self.path.unlink()
        target = self.root / "target-file"
        target.write_bytes(raw)
        self.path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "nonsymlink"):
            route.source_snapshot(self.root, self.commit)
        self.path.unlink()
        os.link(target, self.path)
        with self.assertRaisesRegex(RuntimeError, "ordinary file"):
            route.source_snapshot(self.root, self.commit)

    def test_wrong_commit_and_implicit_head(self):
        for expected in ("main", "1" * 40):
            with self.assertRaises(RuntimeError):
                route.source_snapshot(self.root, expected)


class TransferControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                         "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}
        report, portable, cold, originals = producer_fixture()
        for name, raw in originals.items():
            route.create(self.root / "producer-originals" / name, raw)
        for name, raw in portable.items():
            route.create(self.root / "subjects" / name, raw)
        manifest = portable["subjects.json"]
        export = route.wire(report)
        for name, raw in (("producer-report.json", export), ("cold-report.json", cold),
                          ("source-before.json", route.wire(pair())), ("source-after.json", route.wire(pair()))):
            route.create(self.root / name, raw)
        transfer = {"schema": "hepta.runtime.arm64-github-transfer.v1", "run": self.identity,
                    "source_pair": pair(), "files": route.file_map(self.root),
                    "producer_report_sha256": route.digest(export), "cold_report_sha256": route.digest(cold),
                    "subject_manifest_sha256": route.digest(manifest)}
        raw = route.wire(transfer)
        route.create(self.root / "transfer.json", raw)
        self.pin = route.digest(raw)

    def test_exact_metadata_transport_is_byte_bound(self):
        result = route.admit_transfer(self.root, self.pin, self.identity)
        self.assertEqual(result["run"], self.identity)
        self.assertNotIn("target_execution_qualified", result)

    def test_another_attempt_run_or_source_is_rejected(self):
        for field, value in (("run_attempt", "2"), ("run_id", "8"), ("runtime_commit", "d" * 40),
                             ("repository", "another/repository")):
            changed = dict(self.identity, **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
                route.admit_transfer(self.root, self.pin, changed)

    def test_transport_hash_is_required(self):
        for pin in ("", "0" * 64):
            with self.assertRaises(RuntimeError):
                route.admit_transfer(self.root, pin, self.identity)

    def test_added_missing_or_changed_bytes(self):
        extra = self.root / "subjects/unreferenced.json"
        route.create(extra, b"metadata control")
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, self.identity)
        extra.unlink()
        path = self.root / "cold-report.json"
        path.write_bytes(b"changed original")
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, self.identity)
        path.unlink()
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, self.identity)

    def test_duplicate_and_nonfinite_manifest_keys(self):
        for raw in (b'{"run":1,"run":2}', b'{"limit":NaN}'):
            with self.assertRaises(RuntimeError):
                route.document(raw)

    def test_github_identity_is_observed(self):
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1",
            "RUNTIME_SOURCE_SHA": "a" * 40, "HEPTA_SOURCE_SHA": route.HEPTA_SOURCE}
        self.assertEqual(route.run_identity(environment), self.identity)
        for field in environment:
            changed = dict(environment)
            changed.pop(field)
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                route.run_identity(changed)


    def retry_environment(self, consumer="2", producer="1"):
        return {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": consumer, "PRODUCER_RUN_ATTEMPT": producer,
            "RUNTIME_SOURCE_SHA": "a" * 40, "HEPTA_SOURCE_SHA": route.HEPTA_SOURCE}

    def test_consumer_retry_reads_the_exact_original_producer_artifact(self):
        original = (self.root / "transfer.json").read_bytes()
        for attempt in ("1", "2", "10"):
            environment = self.retry_environment(consumer=attempt)
            before = dict(environment)
            current = route.run_identity(environment)
            producer = route.producer_run_identity(environment)
            with self.subTest(consumer_attempt=attempt):
                self.assertEqual(current["run_attempt"], attempt)
                self.assertEqual(producer, self.identity)
                self.assertEqual(route.admit_transfer(self.root, self.pin, producer)["run"], self.identity)
                self.assertEqual(environment, before)
                self.assertEqual((self.root / "transfer.json").read_bytes(), original)
                if attempt != "1":
                    with self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
                        route.admit_transfer(self.root, self.pin, current)

    def test_explicit_producer_attempt_must_match_the_original_artifact(self):
        producer = route.producer_run_identity(self.retry_environment(producer="2"))
        with self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
            route.admit_transfer(self.root, self.pin, producer)

    def test_retry_preserves_complete_repository_run_and_source_binding(self):
        for field, value in (("GITHUB_RUN_ID", "8"), ("RUNTIME_SOURCE_SHA", "d" * 40)):
            environment = self.retry_environment()
            environment[field] = value
            producer = route.producer_run_identity(environment)
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "another source/run/attempt"):
                route.admit_transfer(self.root, self.pin, producer)
        for field, value in (("GITHUB_REPOSITORY", "another/repository"),
                             ("HEPTA_SOURCE_SHA", "d" * 40)):
            environment = self.retry_environment()
            environment[field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                route.producer_run_identity(environment)

    def test_missing_or_noncanonical_producer_attempt_is_refused(self):
        environment = self.retry_environment()
        del environment["PRODUCER_RUN_ATTEMPT"]
        with self.assertRaisesRegex(RuntimeError, "producer attempt"):
            route.producer_run_identity(environment)
        for value in (None, True, 1, 1.0, [], "", "0", "01", "-1", "+1", "1\n", " 1", "１"):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "producer attempt"):
                route.producer_run_identity(self.retry_environment(producer=value))

    def test_future_producer_attempt_is_refused_with_decimal_order(self):
        accepted = route.producer_run_identity(self.retry_environment(consumer="10", producer="9"))
        self.assertEqual(accepted["run_attempt"], "9")
        for consumer, producer in (("1", "2"), ("9", "10"), ("10", "11"),
                                  ("99999999999999999999", "100000000000000000000")):
            with self.subTest(consumer=consumer, producer=producer), self.assertRaisesRegex(
                    RuntimeError, "cannot follow"):
                route.producer_run_identity(self.retry_environment(consumer=consumer, producer=producer))

    def test_retry_keeps_hash_inventory_and_original_gate_refusals(self):
        producer = route.producer_run_identity(self.retry_environment())
        with self.assertRaisesRegex(RuntimeError, "transport manifest"):
            route.admit_transfer(self.root, "0" * 64, producer)
        (self.root / "cold-report.json").write_bytes(b"modified original")
        with self.assertRaisesRegex(RuntimeError, "inventory or original bytes"):
            route.admit_transfer(self.root, self.pin, producer)


class ProgressObservationControls(unittest.TestCase):
    def row(self, sequence=1, stage="target_started", **fields):
        return dict({"schema": "hepta.runtime.arm64-producer-progress.v1", "target": route.TARGET,
                     "stage": stage, "sequence": sequence, "elapsed_ns": str(sequence * 10)}, **fields)

    def observe(self, raw):
        return route.summarize_producer_progress(raw, route.TARGET)

    def test_actual_writer_records_remain_ordered_per_lane_observations(self):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("arm_progress_writer_controls", path)
        writer = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), writer.__dict__)
        self.assertEqual(writer.ProducerProgress.STAGES, frozenset().union(*route.PROGRESS_PHASES.values()))
        self.assertEqual(writer.ProducerProgress.MAX_EVENTS, route.PROGRESS_EVENTS)
        self.assertEqual(writer.ProducerProgress.MAX_BYTES, route.PROGRESS_BYTES)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve() / "progress.jsonl"
            with patch.object(writer.time, "monotonic_ns", side_effect=range(0, 110, 10)):
                progress = writer.ProducerProgress(output, route.TARGET)
                for stage, fields in (
                    ("target_started", {}), ("source_verified", {}), ("owners_verified", {}),
                    ("lane_started", {"lane": 0}), ("lane_started", {"lane": 1}),
                    ("discovery_complete", {"lane": 0}),
                    ("fixture_started", {"lane": 0, "fixture": "control_fixture"}),
                    ("candidate_imported", {"lane": 0, "fixture": "control_fixture"}),
                    ("discovery_complete", {"lane": 1}), ("lane_started", {"lane": 2})):
                    progress.record(stage, **fields)
            raw = output.read_bytes()
        result = self.observe(raw)
        self.assertEqual(result["state"], "observed")
        self.assertEqual(result["complete_records"], 10)
        self.assertEqual(result["source_sha256"], route.digest(raw))
        self.assertEqual(result["incomplete_trailing_bytes"], 0)
        self.assertEqual(result["last_observed"], {
            "stage": "lane_started", "sequence": 10, "elapsed_ns": "100", "lane": 2})
        self.assertEqual(result["lanes"]["0"], {"stage": "candidate_imported", "sequence": 8,
            "elapsed_ns": "80", "lane": 0, "fixture": "control_fixture"})
        self.assertEqual(result["lanes"]["1"]["stage"], "discovery_complete")
        self.assertFalse(result["producer_qualification_accepted"])

    def test_all_actual_writer_fixtures_and_final_checks_fit_original_bounds(self):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("arm_final_progress_writer_controls", path)
        writer = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), writer.__dict__)
        final_phases = (
            "complete_source_check_started", "import_source_check_started",
            "original_inputs_check_started", "complete_source_check_complete",
            "import_source_check_complete", "original_inputs_check_complete")
        self.assertEqual(route.PROGRESS_PHASES["target"], frozenset({
            "target_started", "source_verified", "owners_verified",
            "terminal_inventory_started", "terminal_inventory_complete",
            "source_rechecked", "target_complete", *final_phases}))
        self.assertEqual(writer.ProducerProgress.STAGES,
                         frozenset().union(*route.PROGRESS_PHASES.values()))
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve() / "progress.jsonl"
            progress = writer.ProducerProgress(output, route.TARGET)
            for phase in ("target_started", "source_verified", "owners_verified"):
                progress.record(phase)
            for lane in range(3):
                progress.record("lane_started", lane=lane)
                progress.record("discovery_complete", lane=lane)
            for index in range(11):
                for phase in (
                    "fixture_started", "context_created", "source_uploaded",
                    "candidate_imported", "core_admitted", "object_emitted",
                    "readback_complete", "business_workers_retained", "fixture_complete"):
                    progress.record(phase, lane=index % 3, fixture="control_" + str(index))
            for lane in range(3):
                progress.record("lane_complete", lane=lane)
            for phase in ("terminal_inventory_started", "terminal_inventory_complete",
                          *final_phases, "source_rechecked", "target_complete"):
                progress.record(phase)
            raw = output.read_bytes()
        result = self.observe(raw)
        self.assertEqual(result["state"], "observed")
        self.assertEqual(result["complete_records"], 121)
        self.assertEqual(result["source_sha256"], route.digest(raw))
        self.assertEqual(result["incomplete_trailing_bytes"], 0)
        self.assertEqual(result["last_observed"]["stage"], "target_complete")
        self.assertEqual(route.PROGRESS_EVENTS, 128)
        self.assertEqual(route.PROGRESS_BYTES, 64 << 10)
        self.assertLess(len(raw), route.PROGRESS_BYTES)
        self.assertFalse(result["producer_qualification_accepted"])
        with self.assertRaises(RuntimeError):
            route.validate_export(result, pair(), "f" * 64)

    def test_final_check_phases_do_not_accept_lane_fixture_or_unknown_extensions(self):
        phases = (
            "complete_source_check_started", "complete_source_check_complete",
            "import_source_check_started", "import_source_check_complete",
            "original_inputs_check_started", "original_inputs_check_complete")
        for phase in phases:
            with self.subTest(phase=phase):
                result = self.observe(route.wire(self.row(stage=phase)))
                self.assertEqual(result["state"], "observed")
                self.assertFalse(result["producer_qualification_accepted"])
            for extra in ({"lane": 0}, {"fixture": "control"},
                          {"private_field": "synthetic-private"}):
                with self.subTest(phase=phase, extra=extra):
                    result = self.observe(route.wire(self.row(stage=phase, **extra)))
                    self.assertEqual(result["state"], "invalid")
                    self.assertFalse(result["producer_qualification_accepted"])
                    self.assertNotIn(b"synthetic-private", route.wire(result))
        for phase in ("complete_source_check_completed", "future_source_check",
                      "original_inputs_check_complete/extra", "source_rechecked_extended"):
            with self.subTest(phase=phase):
                result = self.observe(route.wire(self.row(stage=phase)))
                self.assertEqual(result["state"], "invalid")
                self.assertFalse(result["producer_qualification_accepted"])

    def test_interrupted_last_append_retains_explicit_prefix_boundary(self):
        complete = route.wire(self.row()) + route.wire(self.row(2, "source_verified"))
        trailing = b'{"stage":"synthetic-private-truncated-value'
        result = self.observe(complete + trailing)
        self.assertEqual(result["state"], "observed")
        self.assertEqual(result["complete_records"], 2)
        self.assertEqual(result["complete_record_bytes"], len(complete))
        self.assertEqual(result["incomplete_trailing_bytes"], len(trailing))
        self.assertEqual(result["last_observed"]["stage"], "source_verified")
        self.assertNotIn(b"synthetic-private", route.wire(result))
        self.assertEqual(result["source_sha256"], route.digest(complete + trailing))
        first_interrupted = self.observe(trailing)
        self.assertEqual(first_interrupted["complete_records"], 0)
        self.assertIsNone(first_interrupted["last_observed"])

    def test_malformed_complete_record_does_not_promote_valid_prefix(self):
        prefix = route.wire(self.row())
        for malformed in (b"\xff\n", b"null\n", b"{}\n", b"not-json\n", b"\n",
                          b'{"stage":"target_started","stage":"target_complete"}\n'):
            with self.subTest(malformed=malformed):
                result = self.observe(prefix + malformed)
                self.assertEqual(result["state"], "invalid")
                self.assertNotIn("last_observed", result)
                self.assertNotIn("lanes", result)
                self.assertFalse(result["producer_qualification_accepted"])

    def test_wrong_schema_target_fields_and_clock_types_are_not_observations(self):
        for updates in (
            {"schema": "another-schema"}, {"target": "aarch64-linux-android"},
            {"stage": "unknown_stage"}, {"stage": []}, {"sequence": True},
            {"sequence": 2}, {"sequence": -1}, {"elapsed_ns": 1},
            {"elapsed_ns": "-1"}, {"elapsed_ns": "01"}, {"elapsed_ns": str(1 << 64)},
            {"private_field": "synthetic-private"}, {"lane": 0},
            {"stage": "lane_started", "lane": True}, {"stage": "lane_started", "lane": 3},
            {"stage": "candidate_imported", "lane": 0, "fixture": "private/path"},
            {"stage": "candidate_imported", "lane": 0},
            {"stage": "lane_started", "lane": 0, "fixture": "unexpected"}):
            row = self.row()
            row.update(updates)
            with self.subTest(updates=updates):
                result = self.observe(route.wire(row))
                self.assertEqual(result["state"], "invalid")
                self.assertNotIn(b"synthetic-private", route.wire(result))

    def test_clock_regression_and_missing_or_duplicate_sequence_are_invalid(self):
        prefix = route.wire(self.row())
        for second in (self.row(2, "source_verified", elapsed_ns="9"),
                       self.row(3, "source_verified"), self.row(1, "source_verified")):
            with self.subTest(second=second):
                self.assertEqual(self.observe(prefix + route.wire(second))["state"], "invalid")

    def test_byte_and_event_bounds_leave_original_identity_without_projection(self):
        too_many = b"".join(route.wire(self.row(i)) for i in range(1, route.PROGRESS_EVENTS + 2))
        for raw, reason in ((b"x" * (route.PROGRESS_BYTES + 1), "progress_byte_bound"),
                            (too_many, "progress_event_bound")):
            result = self.observe(raw)
            self.assertEqual(result["state"], "unavailable")
            self.assertEqual(result["reason"], reason)
            self.assertEqual(result["source_sha256"], route.digest(raw))
            self.assertNotIn("last_observed", result)
        bounded = b"".join(route.wire(self.row(i)) for i in range(1, route.PROGRESS_EVENTS + 1))
        self.assertEqual(self.observe(bounded)["complete_records"], route.PROGRESS_EVENTS)

    def test_empty_and_target_complete_do_not_grant_original_terminal(self):
        self.assertEqual(self.observe(b"")["state"], "empty")
        result = self.observe(route.wire(self.row()) + route.wire(self.row(2, "target_complete")))
        self.assertEqual(result["last_observed"]["stage"], "target_complete")
        self.assertFalse(result["producer_qualification_accepted"])
        with self.assertRaises(RuntimeError):
            route.validate_export(result, pair(), "f" * 64)


class ProducerTimingProjectionControls(unittest.TestCase):
    """Actual diagnostic bytes from an inert caller, not Worker qualification."""

    @classmethod
    def setUpClass(cls):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("_arm_timing_projection", path)
        cls.exporter = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), cls.exporter.__dict__)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / "timing.jsonl"
        self.now = 1000
        self.timing = self.exporter.ProducerTiming(self.path, route.TARGET, self.now, 2000,
                                                 clock=lambda: self.now)

    def capture(self):
        outer = self.timing.begin("tool", "hia_candidate", 0, 0)
        inner = self.timing.begin("rpc", "hia_candidate", 0, outer[0]["call"])
        self.now = 1100
        self.timing.end(inner, value={"structuredContent": {"status": "accepted"}})
        inner = self.timing.begin("rpc", "hia_candidate", 0, outer[0]["call"])
        self.now = 1200
        self.timing.end(inner, value={"structuredContent": {"status": "completed"}})
        self.timing.end(outer, value={"status": "completed"})
        return self.path.read_bytes()

    def project(self, raw):
        return route.summarize_producer_timing(raw, route.TARGET)

    def test_writer_and_reader_closed_domains_match_and_nested_counts_are_distinct(self):
        writer = self.exporter.ProducerTiming
        self.assertEqual((writer.MAX_EVENTS, writer.MAX_BYTES), (route.TIMING_EVENTS, route.TIMING_BYTES))
        self.assertEqual(writer.SCOPES, route.TIMING_SCOPES)
        self.assertEqual(writer.TOOLS, route.TIMING_TOOLS)
        self.assertEqual(writer.STATUSES, route.TIMING_STATUSES)
        result = self.project(self.capture())
        self.assertEqual(result["state"], "observed")
        self.assertEqual(result["stages"]["tool"]["starts"], 1)
        self.assertEqual(result["stages"]["tool"]["status_counts"]["completed"], 1)
        self.assertEqual(result["stages"]["rpc"]["starts"], 2)
        self.assertEqual(result["stages"]["rpc"]["status_counts"]["accepted"], 1)
        self.assertEqual(result["stages"]["rpc"]["status_counts"]["completed"], 1)
        self.assertEqual(result["stages"]["discovery"], {"state": "unknown"})
        self.assertEqual(result["stages"]["tool"]["observed_duration_ns"], "200")
        self.assertEqual(result["stages"]["rpc"]["observed_duration_ns"], "200")
        self.assertFalse(result["nested_durations_are_disjoint"])
        self.assertEqual(result["worker_internal_timing"], "unknown")
        self.assertEqual(result["original_worker_count"], "unknown")
        self.assertFalse(result["producer_qualification_accepted"])

    def test_killed_call_and_truncated_last_record_remain_unknown(self):
        outer = self.timing.begin("tool", "hia_emit", 2, 0)
        self.timing.begin("rpc", "hia_emit", 2, outer[0]["call"])
        raw = self.path.read_bytes() + b'{"interrupted"'
        result = self.project(raw)
        self.assertEqual(result["complete_records"], 2)
        self.assertEqual(result["incomplete_trailing_bytes"], len(b'{"interrupted"'))
        self.assertEqual(result["stages"]["tool"]["unfinished"], 1)
        self.assertEqual(result["stages"]["tool"]["unfinished_result"], "unknown")
        self.assertEqual(result["stages"]["tool"]["returns"], 0)
        self.assertEqual(len(result["open_calls"]), 2)
        self.assertEqual(self.project(b"")["state"], "unknown")
        self.assertEqual(self.project(b'{"partial"')["state"], "unknown")

    def test_exception_and_late_return_are_observations_not_qualification(self):
        token = self.timing.begin("tool", "hia_read", 0, 0)
        self.now = 2000
        self.timing.end(token, error=TimeoutError("not serialized"))
        token = self.timing.begin("rpc", "process_status", 1, 0)
        self.timing.end(token, value={"structuredContent": {"state": "succeeded"}})
        result = self.project(self.path.read_bytes())
        self.assertEqual(result["stages"]["tool"]["raises"], 1)
        self.assertEqual(result["stages"]["tool"]["status_counts"]["unknown"], 1)
        self.assertEqual(result["stages"]["rpc"]["status_counts"]["succeeded"], 1)
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertEqual(result["original_worker_count"], "unknown")

    def test_saturation_and_raw_bounds_do_not_create_missing_end_observations(self):
        self.timing.MAX_EVENTS = 4
        for _ in range(5):
            token = self.timing.begin("tool", "hia_read", 0, 0)
            self.timing.end(token, value={"status": "completed"})
        result = self.project(self.path.read_bytes())
        self.assertEqual(result["stopped_reason"], "event_bound")
        self.assertEqual(result["stages"]["tool"]["starts"], 2)
        self.assertEqual(result["stages"]["tool"]["returns"], 1)
        self.assertEqual(result["stages"]["tool"]["unfinished_result"], "unknown")
        self.assertEqual(self.project(b"x" * (route.TIMING_BYTES + 1))["reason"], "timing_byte_bound")
        self.assertEqual(self.project(b"{}\n" * (route.TIMING_EVENTS + 1))["reason"], "timing_event_bound")

    def test_complete_record_tampering_invalidates_projection_but_not_original_bytes(self):
        original = [route.document(line) for line in self.capture().splitlines()]
        changes = ((0, "arguments", {"private": "never admitted"}), (0, "sequence", True),
            (0, "call", True), (0, "lane", True), (0, "lane", 3), (0, "scope", "worker_internal"),
            (0, "tool", "private-free-form"), (0, "target", route.TARGETS[1]),
            (0, "elapsed_ns", "01"), (1, "parent", 0), (2, "duration_ns", "99"),
            (2, "status", "private-status"), (2, "error", "private-message"),
            (2, "deadline_state", "fresh-budget"), (5, "event", "start"))
        for index, field, value in changes:
            rows = deepcopy(original)
            rows[index][field] = value
            raw = b"".join(route.wire(row) for row in rows)
            with self.subTest(index=index, field=field):
                result = self.project(raw)
                self.assertEqual(result["state"], "invalid")
                self.assertEqual(result["stages"], {scope: {"state": "unknown"}
                                                   for scope in sorted(route.TIMING_SCOPES)})
                self.assertEqual(result["source_sha256"], route.digest(raw))

    def test_cross_lane_parent_and_early_parent_end_are_refused(self):
        original = [route.document(line) for line in self.capture().splitlines()]
        crossed = deepcopy(original)
        crossed[1]["lane"] = 1
        self.assertEqual(self.project(b"".join(route.wire(row) for row in crossed))["state"], "invalid")
        early = deepcopy(original[:2]) + [deepcopy(original[-1])]
        early[-1]["sequence"] = 3
        self.assertEqual(self.project(b"".join(route.wire(row) for row in early))["state"], "invalid")

    def test_failed_artifact_keeps_one_complete_raw_read_and_unknown_missing_target(self):
        raw = self.capture() + b'{"killed-tail"'
        output = self.root / "export"
        name = "targets/macos/timing.jsonl"
        route.create(output / name, raw)
        identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                    "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}
        before = (output / name).stat()
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader, \
                patch.object(route.subprocess, "run", side_effect=AssertionError("no product")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no process")):
            result = route.retain_producer_diagnostics(output, self.root / "diagnostics", identity, pair())
        self.assertEqual(sum(call.args[0] == output / name for call in reader.call_args_list), 1)
        self.assertEqual((self.root / "diagnostics" / name).read_bytes(), raw)
        observed = result["producer_timing"]["macos"]
        self.assertEqual(observed["source_sha256"], route.digest(raw))
        self.assertEqual(observed["incomplete_trailing_bytes"], len(b'{"killed-tail"'))
        self.assertEqual(result["producer_timing"]["android"]["state"], "unknown")
        self.assertEqual(result["producer_timing"]["android"]["source_state"], "missing")
        self.assertEqual(self.exporter.stamp(before), self.exporter.stamp((output / name).stat()))
        self.assertFalse(result["producer_qualification_accepted"])


class ProducerDiagnosticControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.export = self.root / "export"
        self.export.mkdir(mode=0o700)
        self.output = self.root / "diagnostics"
        self.identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                         "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}

    def retain(self, *, output=None):
        return route.retain_producer_diagnostics(self.export, output or self.output, self.identity, pair())

    def test_failed_owner_raw_bytes_and_missing_target_remain_observations(self):
        raw = b'{"status":"OWNED_PROCESS_TIMED_OUT","timed_out":true}\r\n'
        name = "targets/macos/owned-return.json"
        route.create(self.export / name, raw)
        progress_name = "targets/macos/progress.jsonl"
        progress = b'{"schema":"hepta.runtime.arm64-producer-progress.v1","stage":"candidate_imported"}\n'
        route.create(self.export / progress_name, progress)
        before = (self.export / name).stat()
        with patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no command")):
            result = self.retain()
        self.assertEqual((self.output / name).read_bytes(), raw)
        self.assertEqual((self.output / progress_name).read_bytes(), progress)
        self.assertEqual(result["files"][name], {
            "state": "retained", "bytes": len(raw), "sha256": route.digest(raw)})
        self.assertEqual(result["files"]["targets/android/owned-return.json"], {"state": "missing"})
        self.assertEqual(result["status"], "OBSERVATIONS_RETAINED")
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["target_execution_qualified"])
        self.assertFalse(result["original_qualification_or_cleanup_limits_changed"])
        self.assertEqual(result["producer_progress"]["macos"]["state"], "invalid")
        self.assertEqual(result["producer_progress"]["android"]["state"], "missing")
        self.assertEqual((self.export / name).read_bytes(), raw)
        after = (self.export / name).stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))

    def test_progress_projection_uses_the_single_retained_read(self):
        name = "targets/macos/progress.jsonl"
        row = {"schema": "hepta.runtime.arm64-producer-progress.v1", "target": route.TARGET,
               "stage": "candidate_imported", "sequence": 1, "elapsed_ns": "170000000000",
               "lane": 2, "fixture": "control_fixture"}
        raw = route.wire(row) + b'{"interrupted"'
        route.create(self.export / name, raw)
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader, \
                patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no command")):
            result = self.retain()
        self.assertEqual(sum(call.args[0] == self.export / name for call in reader.call_args_list), 1)
        observation = result["producer_progress"]["macos"]
        self.assertEqual(observation["source"], name)
        self.assertEqual(observation["source_sha256"], result["files"][name]["sha256"])
        self.assertEqual(observation["lanes"]["2"]["elapsed_ns"], "170000000000")
        self.assertEqual(observation["incomplete_trailing_bytes"], len(b'{"interrupted"'))
        self.assertEqual((self.output / name).read_bytes(), raw)
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(observation["producer_qualification_accepted"])

    def test_closed_names_exclude_private_state_requests_and_other_targets(self):
        sentinel = b"synthetic-private-request-must-not-be-copied"
        for name in (".private/ssh-private-key", "requests/macos.json",
                     "targets/macos/owner-receipt.json.request.json",
                     "targets/macos/runtime-config.json", "targets/macos/lane-0/calls.jsonl",
                     "targets/other/owned-return.json"):
            route.create(self.export / name, sentinel)
        result = self.retain()
        self.assertEqual(result["retained_files"], 0)
        self.assertEqual(route.inventory(self.output), {"diagnostics.json"})
        self.assertNotIn(sentinel, (self.output / "diagnostics.json").read_bytes())
        self.assertFalse(result["private_state_or_request_environments_read"])

    def test_empty_original_stream_is_retained_but_oversized_file_is_unavailable(self):
        empty = "targets/macos/producer.stdout.json"
        oversized = "targets/macos/producer.stderr.log"
        route.create(self.export / empty, b"")
        route.create(self.export / oversized, b"x" * (route.DIAGNOSTIC_FILE_BYTES + 1))
        result = self.retain()
        self.assertEqual(result["files"][empty], {
            "state": "retained", "bytes": 0, "sha256": route.digest(b"")})
        self.assertEqual(result["files"][oversized]["state"], "unavailable")
        self.assertFalse((self.output / oversized).exists())

    def test_symlink_and_hardlink_cannot_supply_diagnostic_bytes(self):
        secret = self.root / "unrelated-original"
        secret.write_bytes(b"synthetic-foreign-file")
        name = "targets/macos/producer.stderr.log"
        selected = self.export / name
        selected.parent.mkdir(parents=True)
        for mode in ("symlink", "hardlink"):
            if mode == "symlink":
                selected.symlink_to(secret)
            else:
                os.link(secret, selected)
            output = self.root / ("diagnostics-" + mode)
            result = self.retain(output=output)
            self.assertEqual(result["files"][name]["state"], "unavailable")
            self.assertFalse((output / name).exists())
            selected.unlink()

    def test_changed_read_is_unavailable_without_retry_or_partial_copy(self):
        name = "targets/macos/owner-receipt.json"
        route.create(self.export / name, b"original metadata")
        original = route.ordinary
        def changing(path, **kwargs):
            if path == self.export / name:
                raise RuntimeError("metadata-only changed read")
            return original(path, **kwargs)
        with patch.object(route, "ordinary", side_effect=changing) as reader:
            result = self.retain()
        self.assertEqual(sum(call.args[0] == self.export / name for call in reader.call_args_list), 1)
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertFalse((self.output / name).exists())

    def test_foreign_source_identity_is_refused_before_publication(self):
        identity = dict(self.identity, runtime_commit="d" * 40)
        with self.assertRaisesRegex(RuntimeError, "original run/source"):
            route.retain_producer_diagnostics(self.export, self.output, identity, pair())
        self.assertFalse(self.output.exists())

    def test_existing_overlapping_or_symlinked_roots_are_refused(self):
        self.output.mkdir()
        with self.assertRaisesRegex(RuntimeError, "new and disjoint"):
            self.retain()
        inside = self.export / "diagnostics"
        with self.assertRaisesRegex(RuntimeError, "new and disjoint"):
            self.retain(output=inside)
        self.assertFalse(inside.exists())
        alias = self.root / "export-link"
        alias.symlink_to(self.export, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "canonical diagnostic"):
            route.retain_producer_diagnostics(alias, self.root / "alias-output", self.identity, pair())


class OriginalGateControls(unittest.TestCase):
    def test_full_producer_workload_limits_and_terminal(self):
        report = export_metadata("f" * 64)
        route.validate_export(report, pair(), "f" * 64)
        for section, key, value in (
            ("limits", "per_target_qualification_seconds", 181),
            ("limits", "per_target_cleanup_seconds", 4), ("limits", "parallel_MCP_lanes_per_target", 2),
            ("subjects", "objects", 21), ("subjects", "cases_per_target", 867),
            ("scope", "native_worker_release_qualified", True), ("scope", "target_native_calls", 1)):
            changed = deepcopy(report)
            changed[section][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                route.validate_export(changed, pair(), "f" * 64)
        changed = deepcopy(report)
        changed["targets"][0]["original_worker_inventory"]["all_original_worker_terminals_confirmed"] = False
        with self.assertRaisesRegex(RuntimeError, "all Worker terminals"):
            route.validate_export(changed, pair(), "f" * 64)

    def test_native_workload_and_loaded_observations_are_mandatory(self):
        report = {"schema": "hepta.hia.macos-arm64-scalar-native-qualification.v2", "status": "PASS",
            "mode": route.MODE, "whole_timeout_seconds": 90, "target_object_reemitted": False,
            "native_owner_images_mapped_on_target": False, "source_files_stable": True,
            "source_before": {"synthetic": True}, "source_after": {"synthetic": True},
            "retained_subjects_before": {"synthetic": True}, "retained_subjects_after": {"synthetic": True},
            "artifact_before": {"synthetic": True}, "artifact_after": {"synthetic": True},
            "whole_release_qualified": False, "proof_claim": False, "builds": [{} for _ in range(11)],
            "mac_object_final_loaded_text_bound": True,
            "observation": {"cases": 868, "programs": 11, "all_expected_results": True,
                "mac_integer_abi_observed": True, "mac_actual_loaded_bytes_equal_before_after": True,
                "mac_loaded_mapping_permissions_observed": True}}
        route.validate_native(report)
        for key, value in (("cases", 867), ("programs", 10), ("mac_integer_abi_observed", False),
                           ("mac_actual_loaded_bytes_equal_before_after", False),
                           ("mac_loaded_mapping_permissions_observed", False)):
            changed = deepcopy(report)
            changed["observation"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                route.validate_native(changed)
        for key, value in (("whole_timeout_seconds", 91), ("target_object_reemitted", True),
                           ("source_after", {}), ("whole_release_qualified", True)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                route.validate_native(dict(report, **{key: value}))

    def terminal(self, capture, times):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        report = {}
        clock = Mock(side_effect=times)
        return root, report, lambda: route.capture_consumer(
            ["metadata-control"], root, root, capture, report, lambda: None, clock=clock)

    def test_external_original_deadline_and_return(self):
        capture = Mock(return_value=SimpleNamespace(returncode=0, raw_stdout=b"original\r\n",
            raw_stderr=b"", stdout="original\n", stderr=""))
        root, report, invoke = self.terminal(capture, [100.0, 101.0])
        invoke()
        capture.assert_called_once()
        self.assertEqual(capture.call_args.kwargs["timeout"], 90)
        self.assertEqual(capture.call_args.kwargs["_deadline"], 190.0)
        self.assertTrue(report["original_external_terminal_accepted"])
        self.assertEqual((root / "consumer.stdout").read_bytes(), b"original\r\n")

    def test_late_success_and_nonzero_terminal_are_not_retried(self):
        for returncode, elapsed in ((0, 90.01), (1, 1.0)):
            capture = Mock(return_value=SimpleNamespace(returncode=returncode, raw_stdout=b"partial",
                raw_stderr=b"diagnostic", stdout="partial", stderr="diagnostic"))
            root, report, invoke = self.terminal(capture, [100.0, 100.0 + elapsed, 100.1 + elapsed])
            with self.subTest(returncode=returncode), self.assertRaisesRegex(RuntimeError, "terminal failed or exceeded"):
                invoke()
            capture.assert_called_once()
            self.assertFalse(report["original_external_terminal_accepted"])
            self.assertEqual((root / "consumer.stderr").read_bytes(), b"diagnostic")

    def test_capture_failure_preserves_bytes_without_relaunch(self):
        error = RuntimeError("metadata-only timeout control")
        error.code = "E_CAPTURE_TIMEOUT"
        error.capture = SimpleNamespace(returncode=-9, stdout=b"original partial", stderr=b"original error")
        error.capture_error = "metadata-only cleanup refusal"
        capture = Mock(side_effect=error)
        root, report, invoke = self.terminal(capture, [100.0, 193.0])
        with self.assertRaisesRegex(RuntimeError, "timeout control"):
            invoke()
        capture.assert_called_once()
        self.assertFalse(report["original_external_terminal_accepted"])
        self.assertEqual(report["capture_code"], "E_CAPTURE_TIMEOUT")
        self.assertEqual(report["returncode"], -9)
        self.assertEqual((root / "consumer.stdout").read_bytes(), b"original partial")


class RuntimeSourcePinControls(unittest.TestCase):
    def test_runtime_contract_pins_match_actual_checkout_bytes(self):
        self.assertEqual(set(route.PINS["runtime"]), {
            route.EXPORTER, "tests/hia_native_helper_mcp_integration.py",
            "tests/hia_complete_pipeline_mcp_integration.py"})
        for path, expected in route.PINS["runtime"].items():
            with self.subTest(path=path):
                self.assertEqual(route.digest(route.ordinary(route.ROOT / path)), expected,
                                 "ARM qualification source pin must match its actual committed dependency")


class CurrentSourcePairControls(unittest.TestCase):
    def original_pair(self):
        return json.loads((route.ROOT / "config/hia-source-pair.json").read_bytes())

    def environment(self):
        return {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": "1", "RUNTIME_SOURCE_SHA": "a" * 40,
            "HEPTA_SOURCE_SHA": route.HEPTA_SOURCE}

    def write_pair(self, root, value):
        path = root / "config/hia-source-pair.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        return path

    def test_actual_current_pair_workflow_and_route_select_one_core(self):
        selected = self.original_pair()["hepta_source_sha"]
        workflow = (route.ROOT / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        refs = re.findall(r"(?m)^  HEPTA_SOURCE_SHA: '([0-9a-f]{40})'$", workflow)
        self.assertEqual(refs, [selected])
        self.assertEqual(route.HEPTA_SOURCE, selected)

    def test_source_selection_requires_exact_pair_identity_and_original_scope(self):
        original = self.original_pair()
        mutations = (("schema", "unknown"), ("hepta_repository", "another/Core"),
            ("hepta_source_sha", "main"), ("hepta_source_sha", "A" * 40),
            ("hepta_source_sha", True), ("hepta_source_sha", None),
            ("production_activated", True), ("production_activated", 0))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.write_pair(root, original)
            self.assertEqual(route.selected_hepta_source(root), original["hepta_source_sha"])
            for field, value in mutations:
                changed = dict(original, **{field: value})
                self.write_pair(root, changed)
                with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                    route.selected_hepta_source(root)
            for field in ("schema", "hepta_repository", "hepta_source_sha", "production_activated"):
                changed = dict(original)
                changed.pop(field)
                self.write_pair(root, changed)
                with self.subTest(missing=field), self.assertRaises(RuntimeError):
                    route.selected_hepta_source(root)
            path = self.write_pair(root, original)
            path.write_bytes(b'{"schema":"one","schema":"two"}')
            with self.assertRaisesRegex(RuntimeError, "duplicate"):
                route.selected_hepta_source(root)
            path.write_bytes(b" " * 65537)
            with self.assertRaisesRegex(RuntimeError, "bounded ordinary"):
                route.selected_hepta_source(root)

    def test_explicit_workflow_source_must_match_the_current_declaration(self):
        environment = self.environment()
        self.assertEqual(route.run_identity(environment)["hepta_commit"], route.HEPTA_SOURCE)
        for value in (None, "main", "0" * 40, "82624c4070a947982595e49b49d1a428675f6dd0"):
            changed = dict(environment)
            if value is None:
                changed.pop("HEPTA_SOURCE_SHA")
            else:
                changed["HEPTA_SOURCE_SHA"] = value
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "selected source pair"):
                route.run_identity(changed)

    def test_changed_declaration_refuses_before_any_checkout_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.write_pair(root, dict(self.original_pair(), hepta_source_sha="0" * 40))
            with patch.object(route, "source_snapshot") as capture:
                with self.assertRaisesRegex(RuntimeError, "selected source pair"):
                    route.source_pair(root, root / "unused-core", "a" * 40)
                capture.assert_not_called()
            with patch.object(route, "ROOT", root):
                with self.assertRaisesRegex(RuntimeError, "selected source pair"):
                    route.run_identity(self.environment())

    def test_declared_pair_cannot_silently_reload_a_different_core(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.write_pair(root, self.original_pair())
            with patch.object(route, "ROOT", root):
                self.assertEqual(route.run_identity(self.environment())["hepta_commit"], route.HEPTA_SOURCE)
                self.write_pair(root, dict(self.original_pair(), hepta_source_sha="0" * 40))
                with self.assertRaisesRegex(RuntimeError, "selected source pair"):
                    route.run_identity(self.environment())

    def test_reviewed_new_sources_preserve_closed_export_selection_and_checkout_identity(self):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("arm_current_pair_export_controls", path)
        exporter = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), exporter.__dict__)
        current = ("cd85c33a962808363a094ab2e7e6b353e2db8b6d", "03cb33b5ed079fc55fe0238a878557bfc2c5793f", "b0a7ad3ff2c01f1f68e4b03461c470bca355343b", "c55348220e0195db2ba6c14cf171e3a92dbe392d", "d94d3978bdfc7f20b91c9731b7a57807fd0179bd")
        for selected in current:
            self.assertEqual(exporter.selected_hepta_source(selected), selected)
            for actual in current + ("82624c4070a947982595e49b49d1a428675f6dd0",):
                if actual == selected:
                    continue
                with self.subTest(selected=selected, actual=actual), patch.object(
                        exporter.subprocess, "check_output", return_value=actual + "\n") as git:
                    with self.assertRaisesRegex(RuntimeError, "source commit differs"):
                        exporter.full_source_manifest(Path("/unused-source-pair-control"), selected)
                    git.assert_called_once()
        for value in ("main", "HEAD", "03cb33b", current[1].upper(), "1" * 40, None, True, []):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "exact reviewed Hepta"):
                exporter.selected_hepta_source(value)


class OriginalProducerEvidenceControls(unittest.TestCase):
    """Real file custody of synthetic records, never actual Worker results."""

    def setUp(self):
        TransferControls.setUp(self)
        self.original_files = {name: (self.root / name).read_bytes() for name in route.inventory(self.root)}
        self.original_pin = self.pin

    def restore(self):
        for name, raw in self.original_files.items():
            (self.root / name).write_bytes(raw)
        self.pin = self.original_pin

    def repin_transfer(self):
        path = self.root / "transfer.json"
        value = route.document(path.read_bytes())
        value["files"] = route.file_map(self.root)
        del value["files"]["transfer.json"]
        value["producer_report_sha256"] = route.digest((self.root / "producer-report.json").read_bytes())
        raw = route.wire(value)
        path.write_bytes(raw)
        self.pin = route.digest(raw)

    def change_capture(self, mutate):
        report_path = self.root / "producer-report.json"
        report = route.document(report_path.read_bytes())
        path = self.root / "producer-originals/macos/capture.json"
        capture = route.document(path.read_bytes())
        mutate(capture)
        raw = route.wire(capture)
        path.write_bytes(raw)
        report["targets"][0]["capture_sha256"] = route.digest(raw)
        report_path.write_bytes(route.wire(report))
        self.repin_transfer()

    def change_terminals(self, mutate):
        report_path = self.root / "producer-report.json"
        report = route.document(report_path.read_bytes())
        path = self.root / "producer-originals/macos/original-owner-inventory/terminals.json"
        terminals = route.document(path.read_bytes())
        mutate(terminals)
        raw = route.wire(terminals)
        path.write_bytes(raw)
        report["targets"][0]["original_worker_inventory"]["original_terminals_sha256"] = route.digest(raw)
        capture_path = self.root / "producer-originals/macos/capture.json"
        capture = route.document(capture_path.read_bytes())
        capture["original_owner_inventory"] = report["targets"][0]["original_worker_inventory"]
        capture_raw = route.wire(capture)
        capture_path.write_bytes(capture_raw)
        report["targets"][0]["capture_sha256"] = route.digest(capture_raw)
        report_path.write_bytes(route.wire(report))
        self.repin_transfer()

    def admit(self):
        return route.admit_transfer(self.root, self.pin, self.identity)

    def export_fixture(self):
        self.export = self.root / "export"
        self.output = self.root / "publication"
        report, portable, cold, self.export_originals = producer_fixture()
        report["subjects"]["manifest"] = str(self.export / "subjects/subjects.json")
        for name, raw in self.export_originals.items():
            route.create(self.export / "targets" / name, raw)
        for name, raw in portable.items():
            route.create(self.export / "subjects" / name, raw)
        for name, raw in (("report.json", route.wire(report)), ("original-cold-report.json", cold)):
            route.create(self.export / name, raw)
        self.args = SimpleNamespace(hepta=self.root / "unused-core", export_output=self.export,
            output=self.output, source_before=self.root / "source-before.json",
            cold_report=self.export / "original-cold-report.json")
        self.maps = {"hepta": route.document(portable["source-manifest.json"]), "runtime": {}}

    def publish_fixture(self):
        with patch.object(route, "run_identity", return_value=self.identity), \
                patch.object(route, "source_pair", return_value=(pair(), self.maps)), \
                patch.object(route.sys, "platform", "linux"), \
                patch.object(route.platform, "machine", return_value="x86_64"):
            return route.publish(self.args)

    def test_two_complete_172_record_originals_remain_byte_exact(self):
        before = dict(self.original_files)
        result = self.admit()
        self.assertEqual(result["run"], self.identity)
        report = route.document((self.root / "producer-report.json").read_bytes())
        originals = route.producer_originals(self.root / "producer-originals", report,
            self.root / "subjects", (self.root / "cold-report.json").read_bytes())
        self.assertEqual(len(originals), 2 * (172 + 5))
        for label in ("macos", "android"):
            self.assertEqual(len(route.document(originals[label + "/original-owner-inventory/terminals.json"])), 172)
        self.assertEqual({name: (self.root / name).read_bytes() for name in before}, before)
        self.assertNotIn("target_execution_qualified", result)

    def test_summary_and_rehashed_transfer_cannot_replace_any_missing_original(self):
        for name in sorted(name for name in self.original_files if name.startswith("producer-originals/")
                           and name.endswith(("/capture.json", "/terminals.json"))):
            with self.subTest(name=name):
                self.restore()
                (self.root / name).unlink()
                self.repin_transfer()
                with self.assertRaises(FileNotFoundError):
                    self.admit()

    def test_changed_or_reserialized_bytes_do_not_inherit_original_hashes(self):
        for name in ("macos/capture.json", "macos/original-owner-inventory/terminals.json"):
            for raw in (b'{"changed":true}\n', None):
                with self.subTest(name=name, form=raw is None):
                    self.restore()
                    path = self.root / "producer-originals" / name
                    changed = raw if raw is not None else json.dumps(route.document(path.read_bytes()), indent=2).encode()
                    path.write_bytes(changed)
                    self.repin_transfer()
                    with self.assertRaisesRegex(RuntimeError, "bytes differ"):
                        self.admit()

    def test_noncanonical_original_whitespace_is_preserved_when_actually_bound(self):
        self.export_fixture()
        path = self.export / "targets/macos/capture.json"
        raw = json.dumps(route.document(path.read_bytes()), indent=2).encode() + b"\r\n"
        path.write_bytes(raw)
        report = route.document((self.export / "report.json").read_bytes())
        report["targets"][0]["capture_sha256"] = route.digest(raw)
        subject_path = self.export / "subjects/subjects.json"
        manifest = route.document(subject_path.read_bytes())
        summary_path = self.export / "subjects/producers/macos/summary.json"
        summary = route.document(summary_path.read_bytes())
        summary["original_capture_sha256"] = route.digest(raw)
        summary_raw = route.wire(summary)
        summary_path.write_bytes(summary_raw)
        manifest["producer_anchors"][0]["summary"].update(bytes=len(summary_raw), sha256=route.digest(summary_raw))
        subject_raw = route.wire(manifest)
        subject_path.write_bytes(subject_raw)
        report["subjects"]["sha256"] = route.digest(subject_raw)
        (self.export / "report.json").write_bytes(route.wire(report))
        result = self.publish_fixture()
        self.assertEqual((self.output / "producer-originals/macos/capture.json").read_bytes(), raw)
        route.admit_transfer(self.output, result["transfer_sha256"], self.identity)

    def test_truncated_duplicate_nonfinite_or_wrong_type_capture_is_rejected(self):
        for raw in (b'{"unfinished":', b'{"status":1,"status":2}', b'{"value":NaN}', b'[]'):
            with self.subTest(raw=raw):
                self.restore()
                (self.root / "producer-originals/macos/capture.json").write_bytes(raw)
                path = self.root / "producer-report.json"
                report = route.document(path.read_bytes())
                report["targets"][0]["capture_sha256"] = route.digest(raw)
                path.write_bytes(route.wire(report))
                self.repin_transfer()
                with self.assertRaises((RuntimeError, ValueError)):
                    self.admit()

    def test_rehashed_capture_cannot_change_target_source_scope_or_workload(self):
        original = route.document((self.root / "producer-originals/macos/capture.json").read_bytes())
        mutations = (("target", route.TARGETS[1]), ("sources", {}), ("qualification_sources", {}),
            ("source_manifest_sha256", "f" * 64), ("original_owner_inventory", {}),
            ("schema", "another"), ("status", "HOLD"), ("objects", 10), ("cases", 867),
            ("lanes", 2), ("target_native_calls", 1), ("target_native_calls", False),
            ("machine_proof_selected", True), ("subjects_published", True))
        for key, value in mutations:
            with self.subTest(key=key, value=value):
                self.restore()
                self.change_capture(lambda capture: capture.__setitem__(key, value))
                with self.assertRaisesRegex(RuntimeError, "source and workload"):
                    self.admit()
        self.assertEqual(original["target_native_calls"], 0)

    def test_report_source_pins_cannot_disappear_or_change(self):
        for key, value in (("qualification_sources", {}), ("source_manifest_sha256", None),
                           ("source_manifest_sha256", "not-a-digest")):
            with self.subTest(key=key, value=value):
                self.restore()
                path = self.root / "producer-report.json"
                report = route.document(path.read_bytes())
                report[key] = value
                path.write_bytes(route.wire(report))
                self.repin_transfer()
                with self.assertRaisesRegex(RuntimeError, "source and qualification pins"):
                    self.admit()

    def test_failed_unknown_or_unconfirmed_worker_never_becomes_complete(self):
        for key, value in (("state", "failed"), ("state", "unknown"), ("state", "running"),
                           ("exit_code", 1), ("exit_code", False), ("exit_code", None),
                           ("terminal_publication_confirmed", False),
                           ("terminal_publication_confirmed", 1), ("job_id", "other-owner")):
            with self.subTest(key=key, value=value):
                self.restore()
                self.change_terminals(lambda rows: rows[-1]["status"].__setitem__(key, value))
                with self.assertRaisesRegex(RuntimeError, "confirmed successful terminal"):
                    self.admit()

    def test_rehashed_worker_identity_cannot_duplicate_rebind_or_extend_fields(self):
        mutations = (lambda rows: rows.__setitem__(-1, deepcopy(rows[0])),
            lambda rows: rows[0].__setitem__("controller_lane", True),
            lambda rows: rows[0].__setitem__("controller_lane", 3),
            lambda rows: rows[0].__setitem__("owner_id", ""),
            lambda rows: rows[0].__setitem__("owner_sha256", "invalid"),
            lambda rows: rows[0].__setitem__("private_state", "forbidden"))
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                self.restore()
                self.change_terminals(mutate)
                with self.assertRaisesRegex(RuntimeError, "identity is missing, duplicated or rebound"):
                    self.admit()

    def test_terminal_count_and_all_original_lanes_are_mandatory(self):
        for mutate in (lambda rows: rows.pop(), lambda rows: rows.append(deepcopy(rows[-1]))):
            self.restore()
            self.change_terminals(mutate)
            with self.assertRaisesRegex(RuntimeError, "terminal count differs"):
                self.admit()
        self.restore()
        self.change_terminals(lambda rows: [row.__setitem__("controller_lane", 0) for row in rows])
        with self.assertRaisesRegex(RuntimeError, "controller lanes required"):
            self.admit()

    def test_extra_original_namespace_member_is_refused_even_when_rehashed(self):
        route.create(self.root / "producer-originals/macos/owner-receipt.json.request.json", b"synthetic-private")
        self.repin_transfer()
        with self.assertRaisesRegex(RuntimeError, "only the original producer"):
            self.admit()

    def test_original_aliases_do_not_gain_custody_from_matching_bytes(self):
        path = self.root / "producer-originals/macos/capture.json"
        raw = path.read_bytes()
        foreign = self.root / "foreign-original"
        foreign.write_bytes(raw)
        path.unlink()
        for link in ("symlink", "hardlink"):
            with self.subTest(link=link):
                if link == "symlink":
                    path.symlink_to(foreign)
                else:
                    os.link(foreign, path)
                with self.assertRaises(RuntimeError):
                    route.producer_originals(self.root / "producer-originals",
                        route.document((self.root / "producer-report.json").read_bytes()),
                        self.root / "subjects", (self.root / "cold-report.json").read_bytes())
                path.unlink()

    def test_publish_copies_four_originals_and_never_private_siblings(self):
        self.export_fixture()
        sentinel = b"synthetic-private-key-and-request-environment"
        for name in (".private/ssh-key", "targets/macos/runtime-config.json", "requests/macos.json",
                     "targets/macos/original-owner-inventory/worker-owner.json",
                     "targets/macos/owner-receipt.json.request.json"):
            route.create(self.export / name, sentinel)
        before = {name: route.ordinary(self.export / "targets" / name) for name in self.export_originals}
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.publish_fixture()
        self.assertEqual(route.inventory(self.output / "producer-originals"), set(before))
        for name, raw in before.items():
            self.assertEqual((self.output / "producer-originals" / name).read_bytes(), raw)
            self.assertEqual((self.export / "targets" / name).read_bytes(), raw)
        self.assertFalse(any("ssh-key" in str(call.args[0]) or ".request.json" in str(call.args[0])
                             or "runtime-config" in str(call.args[0]) for call in reader.call_args_list))
        route.admit_transfer(self.output, result["transfer_sha256"], self.identity)
        self.assertFalse(any(sentinel in (self.output / name).read_bytes() for name in route.inventory(self.output)))

    def test_missing_original_prevents_any_successful_publication(self):
        self.export_fixture()
        (self.export / "targets/android/original-owner-inventory/terminals.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.publish_fixture()
        self.assertFalse(self.output.exists())

    def test_copy_corruption_is_refused_before_transfer_receipt(self):
        self.export_fixture()
        original = route.create
        def corrupt(path, raw):
            original(path, raw)
            if path == self.output / "producer-originals/macos/capture.json":
                path.write_bytes(raw + b"changed")
        with patch.object(route, "create", side_effect=corrupt):
            with self.assertRaisesRegex(RuntimeError, "changed during publication"):
                self.publish_fixture()
        self.assertFalse((self.output / "transfer.json").exists())

    def test_original_change_during_copy_refuses_return_without_retry(self):
        self.export_fixture()
        original = route.create
        selected = self.export / "targets/macos/capture.json"
        def corrupt_source(path, raw):
            original(path, raw)
            if path == self.output / "producer-originals/macos/capture.json":
                selected.write_bytes(raw + b"changed")
        with patch.object(route, "create", side_effect=corrupt_source):
            with self.assertRaisesRegex(RuntimeError, "bytes differ"):
                self.publish_fixture()
        self.assertTrue(selected.read_bytes().endswith(b"changed"))
        self.assertFalse((self.output / "transfer.json").exists())

    def test_failed_diagnostics_keep_full_or_partial_originals_without_qualification(self):
        self.export_fixture()
        name = "targets/macos/capture.json"
        raw = b'{"interrupted":' + b" " * route.DIAGNOSTIC_FILE_BYTES
        (self.export / name).write_bytes(raw)
        output = self.root / "diagnostic-originals"
        result = route.retain_producer_diagnostics(self.export, output, self.identity, pair())
        self.assertEqual((output / name).read_bytes(), raw)
        self.assertEqual(result["files"][name], {"state": "retained", "bytes": len(raw), "sha256": route.digest(raw)})
        self.assertEqual(result["producer_original_file_limit_bytes"], route.MAX_FILE)
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["private_state_or_request_environments_read"])
        for name in route.PRODUCER_ORIGINAL_FILES:
            self.assertEqual((output / name).read_bytes(), (self.export / name).read_bytes())

    def test_oversized_original_is_unavailable_without_copy_or_limit_fallback(self):
        self.export_fixture()
        name = "targets/android/original-owner-inventory/terminals.json"
        (self.export / name).write_bytes(b"x" * (route.MAX_FILE + 1))
        output = self.root / "oversized-originals"
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = route.retain_producer_diagnostics(self.export, output, self.identity, pair())
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertFalse((output / name).exists())
        self.assertEqual(sum(call.args[0] == self.export / name for call in reader.call_args_list), 1)
        self.assertFalse(result["producer_qualification_accepted"])

    def test_alias_original_diagnostics_remain_unavailable(self):
        self.export_fixture()
        name = "targets/macos/capture.json"
        path = self.export / name
        foreign = self.root / "foreign-capture"
        foreign.write_bytes(path.read_bytes())
        path.unlink()
        for link in ("symlink", "hardlink"):
            with self.subTest(link=link):
                if link == "symlink":
                    path.symlink_to(foreign)
                else:
                    os.link(foreign, path)
                output = self.root / ("alias-originals-" + link)
                result = route.retain_producer_diagnostics(self.export, output, self.identity, pair())
                self.assertEqual(result["files"][name]["state"], "unavailable")
                self.assertFalse((output / name).exists())
                path.unlink()



class ProducerCrossBindingControls(unittest.TestCase):
    """Cross-file synthetic tampering; no original Worker or native execution."""
    setUp = OriginalProducerEvidenceControls.setUp
    restore = OriginalProducerEvidenceControls.restore
    admit = OriginalProducerEvidenceControls.admit
    change_capture = OriginalProducerEvidenceControls.change_capture
    change_terminals = OriginalProducerEvidenceControls.change_terminals
    export_fixture = OriginalProducerEvidenceControls.export_fixture
    publish_fixture = OriginalProducerEvidenceControls.publish_fixture

    def repin_transfer(self):
        path = self.root / "transfer.json"
        value = route.document(path.read_bytes())
        value["files"] = route.file_map(self.root)
        del value["files"]["transfer.json"]
        for key, name in (("producer_report_sha256", "producer-report.json"),
                          ("cold_report_sha256", "cold-report.json"),
                          ("subject_manifest_sha256", "subjects/subjects.json")):
            value[key] = route.digest((self.root / name).read_bytes())
        raw = route.wire(value)
        path.write_bytes(raw)
        self.pin = route.digest(raw)

    def sync_anchor(self, label="macos"):
        report_path = self.root / "producer-report.json"
        report = route.document(report_path.read_bytes())
        index = ("macos", "android").index(label)
        selected = report["targets"][index]
        capture_path = self.root / "producer-originals" / label / "capture.json"
        capture = route.document(capture_path.read_bytes())
        selected["capture_sha256"] = route.digest(capture_path.read_bytes())
        summary_path = self.root / "subjects/producers" / label / "summary.json"
        summary = route.document(summary_path.read_bytes())
        summary["original_capture_sha256"] = selected["capture_sha256"]
        summary["original_worker_inventory"] = selected["original_worker_inventory"]
        raw = route.wire(summary)
        summary_path.write_bytes(raw)
        manifest_path = self.root / "subjects/subjects.json"
        manifest = route.document(manifest_path.read_bytes())
        manifest["producer_anchors"][index]["summary"].update(bytes=len(raw), sha256=route.digest(raw))
        raw = route.wire(manifest)
        manifest_path.write_bytes(raw)
        report["subjects"]["sha256"] = route.digest(raw)
        report_path.write_bytes(route.wire(report))
        self.repin_transfer()

    def change_owner(self, mutate, index=0):
        name = "fixture-macos-%03d" % index
        path = self.root / "producer-originals/macos/original-owner-inventory" / (name + ".json")
        owner = route.document(path.read_bytes())
        mutate(owner)
        raw = route.wire(owner)
        path.write_bytes(raw)
        self.change_terminals(lambda rows: next(row for row in rows if row["owner_id"] == name)
                              .__setitem__("owner_sha256", route.digest(raw)))
        self.sync_anchor()

    def change_lane(self, mutate, index=0):
        path = self.root / ("producer-originals/macos/lane-%d/capture.json" % index)
        value = route.document(path.read_bytes())
        mutate(value)
        path.write_bytes(route.wire(value))
        self.repin_transfer()

    def test_complete_owner_raw_bytes_and_three_lane_calls_are_preserved(self):
        report = route.document((self.root / "producer-report.json").read_bytes())
        originals = route.producer_originals(self.root / "producer-originals", report,
            self.root / "subjects", (self.root / "cold-report.json").read_bytes())
        self.assertEqual(len(originals), 354)
        self.assertEqual({name: (self.root / "producer-originals" / name).read_bytes()
                          for name in originals}, originals)
        self.admit()
        self.assertNotIn("request.stdin.bin", "\n".join(originals))

    def test_each_target_owner_and_each_lane_capture_is_required(self):
        names = [label + "/" + name for label in ("macos", "android")
                 for name in ("original-owner-inventory/fixture-%s-000.json" % label,
                              "lane-0/capture.json", "lane-1/capture.json", "lane-2/capture.json")]
        for name in names:
            with self.subTest(name=name):
                self.restore()
                (self.root / "producer-originals" / name).unlink()
                self.repin_transfer()
                with self.assertRaises(FileNotFoundError):
                    self.admit()

    def test_capture_subject_rows_cannot_change_reorder_or_omit(self):
        for mutate in (lambda rows: rows.pop(), lambda rows: rows.reverse(),
                       lambda rows: rows[0].__setitem__("name", "substituted"),
                       lambda rows: rows[0].__setitem__("target", route.TARGETS[1])):
            self.restore()
            self.change_capture(lambda value: mutate(value["subjects"]))
            with self.assertRaisesRegex(RuntimeError, "capture subjects differ"):
                self.admit()

    def test_capture_installation_profile_and_cold_must_equal_anchor(self):
        for field, value in (("installation", {}), ("profile_sha256", "e" * 64),
                             ("cold_source_binding", {})):
            with self.subTest(field=field):
                self.restore()
                self.change_capture(lambda capture: capture.__setitem__(field, value))
                with self.assertRaisesRegex(RuntimeError, "capture installation"):
                    self.admit()

    def test_rehashed_summary_cannot_rebind_capture_request_or_runtime(self):
        for field, value in (("original_request_sha256", "e" * 64),
            ("original_capture_sha256", "e" * 64), ("runtime_source", {}),
            ("runtime_binary_sha256", "e" * 64), ("original_worker_inventory", {}),
            ("original_owner_receipt_sha256", "e" * 64), ("original_supervisor_request_sha256", "e" * 64)):
            with self.subTest(field=field):
                self.restore()
                path = self.root / "subjects/producers/macos/summary.json"
                summary = route.document(path.read_bytes())
                summary[field] = value
                raw = route.wire(summary)
                path.write_bytes(raw)
                manifest_path = self.root / "subjects/subjects.json"
                manifest = route.document(manifest_path.read_bytes())
                manifest["producer_anchors"][0]["summary"].update(bytes=len(raw), sha256=route.digest(raw))
                raw = route.wire(manifest)
                manifest_path.write_bytes(raw)
                report_path = self.root / "producer-report.json"
                report = route.document(report_path.read_bytes())
                report["subjects"]["sha256"] = route.digest(raw)
                report_path.write_bytes(route.wire(report))
                self.repin_transfer()
                with self.assertRaisesRegex(RuntimeError, "summary and original owner"):
                    self.admit()

    def test_cold_source_generation_and_whole_binding_are_required(self):
        mutations = (lambda value: value["source_manifest"].__setitem__(
                         "docs/HIA_SELFHOST_CORE_SUPPORT.json", "e" * 64),
                     lambda value: value["generation_sha256"].__setitem__(1, "e" * 64),
                     lambda value: value.__setitem__("profile", "another-profile"),
                     lambda value: value.__setitem__("nested_report_sha256", "e" * 64),
                     lambda value: value.__setitem__("qualification_wall_limit_seconds", 181))
        for mutate in mutations:
            self.restore()
            path = self.root / "cold-report.json"
            value = route.document(path.read_bytes())
            mutate(value)
            path.write_bytes(route.wire(value))
            self.repin_transfer()
            with self.assertRaisesRegex(RuntimeError, "cold source"):
                self.admit()

    def test_source_manifest_and_producer_commit_are_bound(self):
        for field in ("commit", "tree"):
            self.restore()
            path = self.root / "subjects/subjects.json"
            value = route.document(path.read_bytes())
            value["producer_source"][field] = "e" * 40
            raw = route.wire(value)
            path.write_bytes(raw)
            report_path = self.root / "producer-report.json"
            report = route.document(report_path.read_bytes())
            report["subjects"]["sha256"] = route.digest(raw)
            report_path.write_bytes(route.wire(report))
            self.repin_transfer()
            with self.assertRaisesRegex(RuntimeError, "subject source differs"):
                self.admit()

    def test_terminal_contradictions_and_missing_completeness_are_rejected(self):
        for field, bad in (("timed_out", True), ("cancelled", True), ("output_complete", False),
                           ("output_durable", False), ("effect_outcome", "unknown")):
            for value in (bad, None, 1) if field != "effect_outcome" else (bad,):
                with self.subTest(field=field, value=value):
                    self.restore()
                    self.change_terminals(lambda rows: rows[0]["status"].__setitem__(field, value))
                    with self.assertRaisesRegex(RuntimeError, "confirmed successful terminal"):
                        self.admit()
        for field in ("timed_out", "cancelled", "output_complete", "output_durable"):
            self.restore()
            self.change_terminals(lambda rows: rows[0]["status"].pop(field))
            with self.assertRaisesRegex(RuntimeError, "confirmed successful terminal"):
                self.admit()

    def test_owner_original_hash_cannot_be_replaced_by_a_matching_summary(self):
        path = self.root / "producer-originals/macos/original-owner-inventory/fixture-macos-000.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.repin_transfer()
        with self.assertRaisesRegex(RuntimeError, "owner metadata SHA differs"):
            self.admit()

    def test_owner_private_environment_or_foreign_identity_is_refused(self):
        for field, value in (("id", "different-owner"), ("host", "another-host"),
            ("execution_mode", "controller"), ("launch_state", "unknown"),
            ("env", {"synthetic_secret": "must-not-copy"}), ("request_digest", "bad"),
            ("env_keys", ["ANOTHER_KEY"])):
            with self.subTest(field=field):
                self.restore()
                self.change_owner(lambda owner: owner.__setitem__(field, value))
                with self.assertRaisesRegex(RuntimeError, "closed original Worker owner"):
                    self.admit()

    def test_owner_key_must_come_from_the_same_original_lane_calls(self):
        self.change_owner(lambda owner: owner.__setitem__("idempotency_key", "hia-agent-" + "f" * 64))
        with self.assertRaisesRegex(RuntimeError, "exact completed MCP calls"):
            self.admit()

    def test_owner_filename_allowlist_rejects_traversal_duplicate_and_excess(self):
        for name in ("../outside", "/outside", ".", "..", "with/slash", "bad\nname", ""):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                route.original_owner_references([{"owner_id": name, "owner_sha256": "a" * 64}])
        one = {"owner_id": "ordinary-owner", "owner_sha256": "a" * 64}
        for values in ([one, one], [one] * 513, []):
            with self.assertRaises(RuntimeError):
                route.original_owner_references(values)

    def test_lane_owner_call_omission_substitution_and_extra_are_refused(self):
        mutations = (lambda lane: lane["calls"].pop(),
            lambda lane: lane["calls"][0]["arguments"].__setitem__("request_key", "another-key"),
            lambda lane: lane["calls"].append({"tool": "hia_read", "arguments": {"ref": "other"},
                "response": {"status": "completed"}}))
        for mutate in mutations:
            self.restore()
            self.change_lane(mutate)
            with self.assertRaisesRegex(RuntimeError, "exact completed MCP calls"):
                self.admit()

    def test_readonly_request_key_uses_complete_arguments_and_pins(self):
        calls = [{"tool": "hia_read", "arguments": {"ref": "a", "offset": 0},
                  "response": {"status": "completed"}}]
        actual = route.original_call_owner_keys(calls, "1" * 64, "2" * 64)
        for changed, profile, catalog in (([dict(calls[0], arguments={"ref": "a", "offset": 1})],
                                          "1" * 64, "2" * 64),
                                         (calls, "3" * 64, "2" * 64),
                                         (calls, "1" * 64, "3" * 64)):
            self.assertNotEqual(actual, route.original_call_owner_keys(changed, profile, catalog))

    def test_original_algorithm_matches_exporter_without_retaining_fake_stdin(self):
        path = PATH.with_name("hia_arm64_subject_export.py")
        spec = importlib.util.spec_from_file_location("_arm_original_key_relation", path)
        exporter = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), exporter.__dict__)
        profile = {"metadata_only": True, "worker_sha256": "1" * 64}
        pins = {"catalog_sha256": "2" * 64}
        calls = [{"tool": "hia_artifact", "arguments": {"request_key": "original-key", "x": 1},
                  "response": {"status": "completed"}},
                 {"tool": "hia_read", "arguments": {"ref": "r", "offset": 7},
                  "response": {"status": "completed"}}]
        self.assertEqual(route.original_call_owner_keys(calls, route.digest(exporter.encoded(profile)),
                         pins["catalog_sha256"]),
                         exporter.expected_owner_keys(calls, {"hia_worker": profile}, pins))

    def test_lane_nonterminal_calls_and_nonzero_runtime_are_refused(self):
        for field, value in (("status", "HOLD"), ("lane", True), ("target", route.TARGETS[1]),
                             ("controller_state_dir", "relative"), ("runtime_config_sha256", None)):
            self.restore()
            self.change_lane(lambda lane: lane.__setitem__(field, value))
            with self.assertRaisesRegex(RuntimeError, "lane capture differs"):
                self.admit()
        self.restore()
        self.change_lane(lambda lane: lane["transport"].__setitem__("returncode", 1))
        with self.assertRaisesRegex(RuntimeError, "lane capture differs"):
            self.admit()
        for status in ("accepted", "unknown", "rejected"):
            self.restore()
            self.change_lane(lambda lane: lane["calls"][0]["response"].__setitem__("status", status))
            with self.assertRaisesRegex(RuntimeError, "no completed response"):
                self.admit()

    def test_three_lane_subjects_and_business_owners_cannot_move(self):
        mutations = (lambda lane: lane["subjects"].pop(),
            lambda lane: lane["original_business_workers"][0]["emit"].__setitem__(
                "owner_id", "fixture-macos-001"),
            lambda lane: lane["original_business_workers"][0]["import"].__setitem__(
                "profile_sha256", "f" * 64),
            lambda lane: lane["subjects"][0].__setitem__("name", "not-in-capture"))
        for mutate in mutations:
            self.restore()
            self.change_lane(mutate)
            with self.assertRaises(RuntimeError):
                self.admit()

    def test_diagnostics_copy_only_terminal_sha_whitelist_and_fixed_lane_names(self):
        self.export_fixture()
        sentinel = b"synthetic-private-not-authorized"
        for name in ("targets/macos/original-owner-inventory/unlisted-owner.json",
                     "targets/macos/lane-0/runtime-config.json",
                     "targets/macos/lane-3/capture.json", ".private/ssh-key"):
            route.create(self.export / name, sentinel)
        output = self.root / "closed-diagnostics"
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = route.retain_producer_diagnostics(self.export, output, self.identity, pair())
        for label in ("macos", "android"):
            for index in range(172):
                name = "targets/" + label + "/original-owner-inventory/fixture-%s-%03d.json" % (label, index)
                self.assertEqual((output / name).read_bytes(), (self.export / name).read_bytes())
        self.assertFalse(any(sentinel in (output / name).read_bytes() for name in route.inventory(output)))
        self.assertFalse(any("unlisted-owner" in str(call.args[0]) or "runtime-config" in str(call.args[0])
                             or "/lane-3/" in str(call.args[0]) or "ssh-key" in str(call.args[0])
                             for call in reader.call_args_list))
        self.assertFalse(result["producer_qualification_accepted"])

    def test_malformed_terminal_allowlist_cannot_select_private_or_partial_owner(self):
        self.export_fixture()
        path = self.export / "targets/macos/original-owner-inventory/terminals.json"
        value = route.document(path.read_bytes())
        value[0]["owner_id"] = "../../.private/ssh-key"
        path.write_bytes(route.wire(value))
        output = self.root / "malformed-owner-diagnostics"
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = route.retain_producer_diagnostics(self.export, output, self.identity, pair())
        self.assertEqual(result["owner_allowlist_errors"]["macos"], "RuntimeError")
        self.assertFalse(any("ssh-key" in str(call.args[0]) for call in reader.call_args_list))
        self.assertFalse((output / "targets/macos/original-owner-inventory/fixture-macos-000.json").exists())

    def test_diagnostic_owner_hash_alias_and_environment_fail_closed(self):
        for mode in ("hash", "alias", "environment"):
            with self.subTest(mode=mode):
                self.export_fixture()
                name = "targets/macos/original-owner-inventory/fixture-macos-000.json"
                path = self.export / name
                if mode == "hash":
                    path.write_bytes(path.read_bytes() + b" ")
                elif mode == "alias":
                    raw = path.read_bytes()
                    path.unlink()
                    other = self.root / "aliased-owner"
                    other.write_bytes(raw)
                    os.link(other, path)
                else:
                    owner = route.document(path.read_bytes())
                    owner["env"] = {"synthetic_secret": "must-not-retain"}
                    raw = route.wire(owner)
                    path.write_bytes(raw)
                    terminal_path = self.export / "targets/macos/original-owner-inventory/terminals.json"
                    terminals = route.document(terminal_path.read_bytes())
                    terminals[0]["owner_sha256"] = route.digest(raw)
                    terminal_path.write_bytes(route.wire(terminals))
                output = self.root / ("owner-diagnostic-" + mode)
                result = route.retain_producer_diagnostics(self.export, output, self.identity, pair())
                self.assertEqual(result["files"][name]["state"], "unavailable")
                self.assertFalse((output / name).exists())
                # The fixture itself is independent per case, as are real create-only publications.
                import shutil
                shutil.rmtree(self.export)
                if mode == "alias":
                    (self.root / "aliased-owner").unlink()



class ProducerBusinessRoleControls(unittest.TestCase):
    """Role/call/retained-byte controls only; no Worker or target process."""
    setUp = ProducerCrossBindingControls.setUp
    restore = ProducerCrossBindingControls.restore
    admit = ProducerCrossBindingControls.admit
    repin_transfer = ProducerCrossBindingControls.repin_transfer
    sync_anchor = ProducerCrossBindingControls.sync_anchor
    change_lane = ProducerCrossBindingControls.change_lane

    def business_change(self, mutate):
        lane_path = self.root / "producer-originals/macos/lane-0/capture.json"
        capture_path = self.root / "producer-originals/macos/capture.json"
        lane, capture = map(lambda path: route.document(path.read_bytes()), (lane_path, capture_path))
        first = lane["original_business_workers"][0]
        mutate(first)
        capture["original_business_workers"] = [
            deepcopy(first) if row["name"] == first["name"] else row
            for row in capture["original_business_workers"]]
        lane_path.write_bytes(route.wire(lane))
        capture_path.write_bytes(route.wire(capture))
        self.sync_anchor()

    def selected(self, role="import"):
        lane = route.document((self.root / "producer-originals/macos/lane-0/capture.json").read_bytes())
        capture = route.document((self.root / "producer-originals/macos/capture.json").read_bytes())
        business = lane["original_business_workers"][0]
        row = next(row for row in capture["subjects"] if row["name"] == business["name"])
        binding = business[role]
        call = route.original_business_call(lane["calls"], binding, role,
                                           capture["profile_sha256"], capture["installation"]["catalog_sha256"])
        return row, binding, call, capture

    def portable(self, role="import", row=None, binding=None, call=None):
        original_row, original_binding, original_call, capture = self.selected(role)
        return route.original_portable_worker(self.root / "subjects", "macos",
            original_row if row is None else row, original_binding if binding is None else binding,
            original_call if call is None else call, role, capture["profile_sha256"], capture["installation"])

    def test_swapped_complete_import_and_emit_roles_are_refused_after_full_rehash(self):
        def swap(business):
            business["import"], business["emit"] = business["emit"], business["import"]
        self.business_change(swap)
        with self.assertRaisesRegex(RuntimeError, "business role differs.*MCP call"):
            self.admit()

    def test_three_roles_require_distinct_original_owner_ids(self):
        self.business_change(lambda value: value.__setitem__("core_admission", deepcopy(value["import"])))
        with self.assertRaisesRegex(RuntimeError, "three distinct"):
            self.admit()

    def test_role_cannot_rebind_to_another_same_lane_business(self):
        lane = route.document((self.root / "producer-originals/macos/lane-0/capture.json").read_bytes())
        self.business_change(lambda value: value.__setitem__("import", deepcopy(lane["original_business_workers"][1]["import"])))
        with self.assertRaisesRegex(RuntimeError, "source, context or candidate"):
            self.admit()

    def test_portable_request_is_bound_to_actual_call_arguments_and_body(self):
        for change in ("arguments", "tool", "request_digest", "profile"):
            with self.subTest(change=change):
                self.restore()
                row, binding, call, capture = self.selected()
                row, binding = deepcopy(row), deepcopy(binding)
                path = self.root / "subjects" / row["import_request"]["path"]
                value = route.document(path.read_bytes())
                if change == "arguments":
                    value["arguments"]["change"]["format"] = "different"
                elif change == "tool":
                    value["tool"] = "hia_emit"
                elif change == "profile":
                    value["profile_sha256"] = "f" * 64
                value["request_sha256"] = route.digest(route.wire({k: v for k, v in value.items()
                                                                 if k != "request_sha256"})[:-1])
                if change == "request_digest":
                    value["request_sha256"] = "f" * 64
                raw = route.wire(value)
                path.write_bytes(raw)
                row["import_request"].update(bytes=len(raw), sha256=route.digest(raw))
                binding.update(stdin_bytes=len(raw), stdin_sha256=route.digest(raw),
                               request_sha256=value["request_sha256"])
                with self.assertRaisesRegex(RuntimeError, "original worker request bytes"):
                    self.portable(row=row, binding=binding, call=call)

    def test_portable_report_is_bound_to_original_response_and_installation(self):
        for key, value in (("response", {"status": "completed", "result": {"changed": True}}),
                           ("complete", False), ("worker_sha256", "f" * 64),
                           ("backend_sha256", "f" * 64), ("catalog_sha256", "f" * 64),
                           ("tool", "hia_verify"), ("request_sha256", "f" * 64)):
            with self.subTest(key=key):
                self.restore()
                row, binding, call, capture = self.selected("emit")
                row, binding = deepcopy(row), deepcopy(binding)
                path = self.root / "subjects" / row["worker_report"]["path"]
                report = route.document(path.read_bytes())
                report[key] = value
                raw = route.wire(report)
                path.write_bytes(raw)
                row["worker_report"].update(bytes=len(raw), sha256=route.digest(raw))
                binding["worker_report_sha256"] = route.digest(raw)
                with self.assertRaisesRegex(RuntimeError, "original worker report bytes"):
                    self.portable("emit", row=row, binding=binding, call=call)

    def test_retained_binding_byte_counts_and_digests_are_checked(self):
        for key, value in (("stdin_bytes", 1), ("stdin_sha256", "f" * 64),
                           ("worker_report_sha256", "f" * 64), ("request_sha256", "f" * 64)):
            with self.subTest(key=key):
                row, binding, call, capture = self.selected()
                binding = deepcopy(binding)
                binding[key] = value
                with self.assertRaisesRegex(RuntimeError, "original worker (request|report) bytes"):
                    self.portable(row=row, binding=binding, call=call)

    def test_core_only_admission_and_its_exact_emit_receipt_are_required(self):
        mutations = (lambda call: call["arguments"].__setitem__("claims", ["encoding_check"]),
                     lambda call: call["arguments"].__setitem__("subject", {"kind": "native_artifact"}),
                     lambda call: call["response"]["result"]["checks"][0].__setitem__("status", "unknown"),
                     lambda call: call["response"]["result"]["verification_receipt"].__setitem__("sha256", "f" * 64),
                     lambda call: call["response"]["result"].__setitem__("hosted_scalar_object_proof_profile", "forbidden"))
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                self.restore()
                def change(lane):
                    binding = lane["original_business_workers"][0]["core_admission"]
                    for call in lane["calls"]:
                        if call["tool"] == "hia_verify" and route.original_call_owner_keys([call],
                                binding["profile_sha256"], "8" * 64) == {binding["idempotency_key"]}:
                            mutate(call)
                            break
                self.change_lane(change)
                with self.assertRaisesRegex(RuntimeError, "business role call|Core-admission call"):
                    self.admit()

    def test_duplicate_same_key_business_call_is_not_a_single_original(self):
        def change(lane):
            call = next(value for value in lane["calls"] if value["tool"] == "hia_candidate")
            lane["calls"].append(deepcopy(call))
        self.change_lane(change)
        with self.assertRaisesRegex(RuntimeError, "business role differs.*MCP call"):
            self.admit()

    def test_binding_requires_all_original_role_metadata_fields(self):
        self.business_change(lambda value: value["import"].pop("stdin_sha256"))
        with self.assertRaisesRegex(RuntimeError, "complete original business binding fields"):
            self.admit()

    def test_complete_original_request_report_and_three_roles_are_accepted(self):
        before = dict(self.original_files)
        for role in ("import", "emit"):
            request, report = self.portable(role)
            self.assertEqual(report["request_sha256"], request["request_sha256"])
        self.admit()
        self.assertEqual({name: (self.root / name).read_bytes() for name in before}, before)


    def test_anchor_list_rejects_every_trailing_nondict_or_extra_target(self):
        for tail in (None, False, 0, "", [], {"target": route.TARGETS[-1]}):
            with self.subTest(tail=tail):
                self.restore()
                path = self.root / "subjects/subjects.json"
                manifest = route.document(path.read_bytes())
                manifest["producer_anchors"].append(tail)
                raw = route.wire(manifest)
                path.write_bytes(raw)
                report_path = self.root / "producer-report.json"
                report = route.document(report_path.read_bytes())
                report["subjects"]["sha256"] = route.digest(raw)
                report_path.write_bytes(route.wire(report))
                self.repin_transfer()
                with self.assertRaisesRegex(RuntimeError, "complete original subjects and producer anchors"):
                    self.admit()


if __name__ == "__main__":
    unittest.main()
