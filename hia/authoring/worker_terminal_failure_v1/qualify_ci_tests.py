#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Refusal controls for hosted Worker qualification admission.

Report dictionaries are deliberately hosted accounting fixtures. These tests
execute no native HIA image, systemd service, sealed Worker, or lease release.
"""
from copy import deepcopy
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "worker_hosted_qualification", Path(__file__).with_name("qualify_ci.py"))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def report_fixture():
    rows = []
    for index, case in enumerate(gate.CASES):
        row = {
            "case": case, "status": "PASS", "actual_production_start_source": True,
            "actual_sealed_entry_capture": True, "actual_sealed_worker_exec": True,
            "fixture_worker_business_program": True,
            "entry": {"image_seals": 15, "stdin_seals": 15},
            "unit_after": {
                "NoNewPrivileges": "yes", "ProtectControlGroups": "yes",
                "Delegate": "no", "KillMode": "control-group",
                "Restart": "no", "RemainAfterExit": "yes",
            },
            "recovery_transport": {"fresh_process": True, "exit": 0 if index < 3 else 1},
        }
        job = "fixture-" + case
        origin = {"job_id": job, "request_digest": "b" * 64,
                  "subject_sha256": "c" * 64, "unit": "hepta-runtime-job-" + job + ".service",
                  "invocation_id": "d" * 32, "launch_nonce": "e" * 32}
        row["origin"] = origin
        row["unit"] = origin["unit"]
        row["entry"].update({name: origin[name] for name in (
            "job_id", "request_digest", "subject_sha256")})
        row["unit_after"].update({"LoadState": "loaded", "InvocationID": origin["invocation_id"],
                                  "Description": "Hepta Runtime job " + job + " " + origin["launch_nonce"]})
        row["unit_loaded"] = {"schema": "hepta.runtime.original-loaded-worker-unit.v1",
                              "origin": deepcopy(origin), "properties": deepcopy(row["unit_after"]),
                              "original_binding_rechecked": True, "lease_release_authorized": False}
        if index < 3:
            row["release"] = {
                "changed": True, "proof_sha256": "a" * 64,
                "retained_lease": {"state": 3}, "terminal_decision": {"outcome": index + 1},
            }
            row["same_owner_readback"] = {"changed": False, "proof_sha256": "a" * 64}
        else:
            row["original_bound_state_unchanged"] = True
        rows.append(row)
    return {
        "status": "PASS", "cases": rows, "expected_exec_refusal_cases": [],
        "full_hia_business_worker_qualified": False, "cold_qualified": False,
        "default_route_enabled": False,
    }


def manager_report_fixture(scope="system-manager-owned-parent-sudo-n-v1"):
    """Accounting fixture only; never an execution or descriptor receipt."""
    value = report_fixture()
    value.update(manager_scope=scope,source_sha256={"manager":"1"*64},source_closure_sha256="2"*64)
    for row in value["cases"]:
        parent = "hiaworker" + "3" * 32 + ".slice"
        invocation = "4" * 32
        initial = {"directory":{"device":1,"inode":2,"mode":0o40755,"mount_id":5,
            "link":"/sys/fs/cgroup/"+parent},
            "events_fd":{"device":1,"inode":3,"mode":0o100444,"mount_id":5,
                "link":"/sys/fs/cgroup/"+parent+"/cgroup.events"},
            "events":{"populated":"0"}}
        row["origin"]["supervisor_uid"] = 1001
        row["unit_loaded"]["origin"] = deepcopy(row["origin"])
        row["manager_scope"] = scope
        row["manager_owner"] = {"scope":scope,"uid":1001,"gid":1002,"parent_unit":parent,
            "authority":{"schema":"hepta.hia.worker-existing-sudo-authority.v1",
                "manager_source_sha256":"1"*64,"source_closure_sha256":"2"*64,
                "sudo":{"path":"/usr/bin/sudo","uid":0,"gid":0,"mode":0o4755,"bytes":17}}}
        row["original_parent_created"] = {"manager":{"Id":parent,"InvocationID":invocation},
            "initial":deepcopy(initial)}
        row["cleanup"] = {"lease_release_authorized":False,"test_teardown_performed":False}
        if row["case"] in gate.CASES[:3]:
            observed = {"manager":{"InvocationID":invocation},
                "kernel":{**deepcopy(initial),"state":"retained_empty_original"}}
            removed = {**deepcopy(initial),"state":"removed_original_kernel_object",
                "events_read_errno":19,"original_path_errno":2}
            removed["directory"]["link"] += " (deleted)"
            cleanup = {"schema":"hepta.hia.worker-owned-parent-cleanup.v1","manager_scope":scope,
                "cleanup_complete":True,"cleanup_errors":[],"parent_unit":parent,
                "parent_invocation":invocation,"unit_invocation":row["origin"]["invocation_id"],
                "initial":initial,"terminal_zero":[deepcopy(observed),deepcopy(observed)],
                "before_cleanup_zero":deepcopy(observed),"removed":{"kernel":removed}}
            proof = {"manager_scope":scope,"owned_parent_cleanup":cleanup}
            raw = json.dumps(proof,sort_keys=True,separators=(",",":"))+"\n"
            row["release"].update(manager_scope=scope,proof_json=raw,proof_sha256=gate.digest(raw.encode()),
                owned_parent_cleanup=deepcopy(cleanup))
            row["same_owner_readback"] = deepcopy(row["release"])
            row["same_owner_readback"]["changed"] = False
        else:
            row["retained_after_test_teardown"] = True
            row["cleanup"].update(test_teardown_performed=True,test_teardown_confirmed=True,
                held_descriptor_removal_proved=False)
    return value


def git_fixture(root):
    repository = root / "source"
    repository.mkdir()
    def run(*args):
        return subprocess.run(["git", "-C", str(repository), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    run("init", "--initial-branch=main")
    (repository / "input.txt").write_text("original source\n")
    run("add", "--", "input.txt")
    run("-c", "user.name=Qualification Fixture", "-c",
        "user.email=qualification-fixture@example.invalid", "commit", "-m", "fixture")
    identity = run("rev-parse", "HEAD").stdout.decode().strip()
    return repository, identity


def loaded_unit_wait_fixture(directory):
    spec = importlib.util.spec_from_file_location(
        "original_loaded_worker_wait_fixture", Path(__file__).with_name("qualify_worker.py"))
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    bindings = {"job_id": "fixture-delayed-unit", "request_digest": "a" * 64,
                "subject_sha256": "b" * 64, "unit": "hepta-runtime-job-fixture-delayed-unit"}
    origin = {**bindings, "unit": bindings["unit"] + ".service",
              "schema": "hepta.hia.worker-cgroup-origin.v1",
              "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
              "supervisor_uid": os.geteuid(), "supervisor_pid": 123,
              "supervisor_start_ticks": "42", "launch_nonce": "c" * 32,
              "invocation_id": "d" * 32}
    request = {"job_id": bindings["job_id"], "request_digest": bindings["request_digest"],
               "launch_nonce": origin["launch_nonce"]}
    properties = {"LoadState": "loaded", "InvocationID": origin["invocation_id"],
                  "Description": "Hepta Runtime job " + bindings["job_id"] + " " + origin["launch_nonce"],
                  "NoNewPrivileges": "yes", "ProtectControlGroups": "yes", "Delegate": "no",
                  "KillMode": "control-group", "Restart": "no", "RemainAfterExit": "yes"}
    worker.p.publish(directory / "request.json", worker.p.canonical(request))
    return worker, bindings, origin, properties


class HostedWorkerQualificationTests(unittest.TestCase):
    def test_source_profiles_keep_historical_and_current_compilers_explicit(self):
        profiles = gate.source_profiles
        current = profiles.selected(profiles.CURRENT)
        historical = profiles.selected(profiles.HISTORICAL)
        self.assertNotEqual(current["core"], historical["core"])
        self.assertNotEqual(current["terminal_profile"], historical["terminal_profile"])
        self.assertNotEqual(current["compiler_image_sha256"], historical["compiler_image_sha256"])
        for name in (profiles.CURRENT, profiles.HISTORICAL):
            selected = profiles.selected(name)
            self.assertEqual(profiles.compiler_profile(selected["compiler_image_sha256"]),
                             (name, selected))
            selected["core"] = "mutated accounting fixture"
            self.assertNotEqual(profiles.selected(name)["core"], selected["core"])
        for unknown in ("main", "", None, [], "same-boot-native-terminal-production-v1"):
            with self.subTest(unknown=unknown), self.assertRaises(ValueError):
                profiles.selected(unknown)
        with self.assertRaises(ValueError):
            profiles.compiler_profile("a" * 64)

    def test_bridge_capture_refuses_changed_original_helper_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rows = {}
            for index, relative in enumerate(gate.source_profiles.BRIDGE_PATHS):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                raw = ("inert bridge capture fixture " + str(index)).encode()
                path.write_bytes(raw)
                rows[relative] = {"bytes": len(raw), "sha256": gate.digest(raw)}
            manifest = root / "docs/HIA_INSTALLED_RELEASE_SOURCE_RESTORATION_A205.json"
            manifest.parent.mkdir()
            manifest.write_text(json.dumps({"files": rows}))
            captured = gate.bridge_sources(root)
            self.assertEqual(captured["files"], rows)
            self.assertFalse(captured["execution_qualified"])
            for relative in gate.source_profiles.BRIDGE_PATHS:
                path = root / relative
                original = path.read_bytes()
                path.write_bytes(b"x" + original[1:])
                with self.subTest(relative=relative), self.assertRaisesRegex(
                        ValueError, "complete restored capture closure differs"):
                    gate.bridge_sources(root)
                path.write_bytes(original)
            self.assertEqual(gate.bridge_sources(root), captured)

    def test_native_image_receipt_is_bound_to_the_selected_compiler(self):
        runtime = Path(__file__).resolve().parents[3]
        spec = importlib.util.spec_from_file_location(
            "versioned_native_terminal_fixture",
            runtime / "src/mcp/runtime/hia_worker_terminal_native.py")
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        source, image = b"inert policy source fixture", b"inert image fixture"
        output = image + bytes((1 << 20) - len(image))
        row = {"source": "source", "source_sha256": gate.digest(source),
               "image": "image", "image_sha256": gate.digest(image),
               "compile_receipt": "receipt", "compile_input": "input",
               "compile_output": "output"}
        for compiler in native.COMPILER_PROFILES.values():
            receipt = {
                "input_sha256": gate.digest(source), "produced_sha256": gate.digest(image),
                "status": "returned", "abi_status": 0, "artifact_sha256": compiler,
                "image_sha256": compiler, "core_u32": len(image), "result_u64": len(image),
                "produced_bytes": len(image), "source_unchanged": True,
                "forbidden_compiler_modules_loaded": [],
                "limits": {"output_capacity": 1 << 20, "workspace_bytes": 1 << 20},
                "output_sha256": gate.digest(output),
            }
            files = {"source": source, "image": image, "receipt": json.dumps(receipt).encode(),
                     "input": source, "output": output}
            inputs = types.SimpleNamespace(read=lambda path: files[str(path)])
            with patch.object(native.os, "memfd_create",
                              side_effect=RuntimeError("admitted image reached sealing")) as create:
                with self.assertRaisesRegex(RuntimeError, "admitted image reached sealing"):
                    native.Image(row, inputs, compiler)
                create.assert_called_once()
                create.reset_mock()
                for other in native.COMPILER_PROFILES.values():
                    if other == compiler:
                        continue
                    with self.assertRaises(AssertionError):
                        native.Image(row, inputs, other)
                with self.assertRaisesRegex(ValueError, "unsupported fixed compiler"):
                    native.Image(row, inputs, "a" * 64)
                create.assert_not_called()

    def test_failed_loaded_unit_retains_original_files_without_granting_qualification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "job"
            directory.mkdir()
            worker, _, origin, _ = loaded_unit_wait_fixture(directory)
            originals = {
                "worker-release-cgroup.json": worker.p.canonical(origin),
                "worker-release-entry.json": b'{"image_seals":15,"stdin_seals":15}\n',
                "worker-release-launch-diagnostic.json": b'{"errno":13,"execution_proved":false}\n',
                "exit.json": b'{"exit_code":127,"launch_error":"fixture refusal"}\n',
            }
            for name, raw in originals.items():
                worker.p.publish(directory / name, raw)
            originals["request.json"] = (directory / "request.json").read_bytes()
            report = {"status": "FAIL", "error": "original loaded unit invocation was not observed",
                      "actual_sealed_entry_capture": False, "actual_sealed_worker_exec": False}
            before = deepcopy(report)
            with patch.object(worker.subprocess, "run") as run:
                worker.observe_failed_case(report, root, directory, False)
            run.assert_not_called()
            self.assertEqual({key: report[key] for key in before}, before)
            observation = report["failure_observations"]
            self.assertTrue(observation["diagnostic_only"])
            self.assertFalse(observation["execution_proved"])
            self.assertFalse(observation["lease_release_authorized"])
            for name, raw in originals.items():
                row = observation["files"][name]
                self.assertEqual(row["status"], "retained")
                self.assertEqual(worker.p.capture(root / row["path"]), raw)
                self.assertEqual((directory / name).read_bytes(), raw)
                self.assertEqual(row["bytes"], len(raw))
                self.assertEqual(row["sha256"], gate.digest(raw))
            for name in ("child.json", "exit.witness.json"):
                self.assertEqual(observation["files"][name]["status"], "unavailable")
                self.assertFalse((root / ("failed-original-" + name)).exists())

    def test_failed_observation_rejects_unsafe_or_oversized_original_custody(self):
        for kind in ("symlink", "hardlink", "fifo", "oversized", "changed_during_read"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                directory = root / "job"
                directory.mkdir()
                worker, _, _, _ = loaded_unit_wait_fixture(directory)
                source = directory / "exit.json"
                if kind in ("symlink", "hardlink"):
                    target = root / "original-target"
                    worker.p.publish(target, b'{}\n')
                    if kind == "symlink":
                        source.symlink_to(target)
                    else:
                        os.link(target, source)
                elif kind == "fifo":
                    os.mkfifo(source, 0o600)
                else:
                    worker.p.publish(source, b'x' * ((1 << 20) + 1) if kind == "oversized" else b'{}\n')
                capture = worker.p.capture
                def observed(path, limit=1 << 20):
                    if kind == "changed_during_read" and Path(path) == source:
                        raise ValueError("private observation changed during capture")
                    return capture(path, limit)
                with patch.object(worker.p, "capture", side_effect=observed):
                    report = {"status": "FAIL", "error": "original failure"}
                    worker.observe_failed_case(report, root, directory, False)
                self.assertEqual(report["failure_observations"]["files"]["exit.json"]["status"], "unavailable")
                self.assertFalse((root / "failed-original-exit.json").exists())
                self.assertEqual(report["error"], "original failure")

    def test_malformed_observation_keeps_exact_raw_bytes_and_decode_failure(self):
        for raw in (b'{"duplicate":1,"duplicate":2}\n', b'\xff\xfe'):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                directory = root / "job"
                directory.mkdir()
                worker, _, _, _ = loaded_unit_wait_fixture(directory)
                worker.p.publish(directory / "exit.json", raw)
                report = {"status": "FAIL", "error": "original failure"}
                worker.observe_failed_case(report, root, directory, False)
                row = report["failure_observations"]["files"]["exit.json"]
                self.assertEqual(row["status"], "retained")
                self.assertIn("decode_error", row)
                self.assertNotIn("value", row)
                self.assertEqual(worker.p.capture(root / row["path"]), raw)

    def test_failed_observation_storage_and_journal_errors_preserve_first_exception(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "job"
            directory.mkdir()
            worker, _, _, _ = loaded_unit_wait_fixture(directory)
            report = {"status": "FAIL", "error": "original failure", "unit": "fixture.service"}
            first = ValueError("original qualification failure")
            with patch.object(worker.p, "publish", side_effect=OSError("fixture storage failure")), \
                    patch.object(worker.subprocess, "run", side_effect=subprocess.TimeoutExpired("journalctl", 5)):
                with self.assertRaises(ValueError) as raised:
                    try:
                        raise first
                    except ValueError:
                        worker.observe_failed_case(report, root, directory, True)
                        raise
            self.assertIs(raised.exception, first)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["error"], "original failure")
            self.assertEqual(report["failure_observations"]["files"]["request.json"]["status"], "unavailable")
            self.assertIn("TimeoutExpired", report["unit_journal_observation_error"])
            self.assertNotIn("unit_journal_transport", report)

    def test_complete_original_transport_bytes_survive_bounded_error_summaries(self):
        spec = importlib.util.spec_from_file_location(
            "worker_original_transport_qualification", Path(__file__).with_name("qualify_worker.py"))
        worker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(worker)
        stdout = b"original-output\x00\xff" * 900
        stderr = b"original-error\x00\xfe" * 1200
        done = subprocess.CompletedProcess(["fixed-source-accounting-fixture"], 127, stdout, stderr)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            row = worker.retain_transport(root, "launcher", done)
            self.assertEqual(row["exit"], 127)
            for name, original in (("stdout", stdout), ("stderr", stderr)):
                record = row["original_streams"][name]
                self.assertEqual(worker.p.capture(root / record["path"]), original)
                self.assertEqual(record["bytes"], len(original))
                self.assertEqual(record["sha256"], gate.digest(original))
            with self.assertRaises(FileExistsError):
                worker.retain_transport(root, "launcher", done)
            empty = subprocess.CompletedProcess(["fixed-source-accounting-fixture"], 0, b"", b"")
            repeated = worker.retain_transport(root, "repeat", empty)
            self.assertEqual((root / repeated["original_streams"]["stdout"]["path"]).read_bytes(), b"")
            with self.assertRaises(ValueError):
                worker.retain_transport(root, "unselected-label", done)
            self.assertEqual(len(list(root.iterdir())), 4)

    def reject(self, report):
        with self.assertRaises((ValueError, KeyError, TypeError)):
            gate.assess_formal(report)

    def test_complete_hosted_report_fixture_keeps_development_scope(self):
        original = report_fixture()
        before = deepcopy(original)
        value = gate.assess_formal(original)
        self.assertEqual(original, before)
        self.assertEqual(value["actual_sealed_fixture_worker_exec_cases"], 8)
        self.assertEqual(value["same_original_keeper_terminal_releases"], 3)
        self.assertEqual(value["retained_negative_leases"], 5)
        self.assertIs(value["full_hia_business_worker_qualified"], False)

    def test_empty_incomplete_duplicate_and_reordered_controls_refuse(self):
        for mode in ("empty", "incomplete", "duplicate", "reordered"):
            with self.subTest(mode=mode):
                value = report_fixture()
                if mode == "empty":
                    value["cases"] = []
                elif mode == "incomplete":
                    value["cases"].pop()
                elif mode == "duplicate":
                    value["cases"][-1] = deepcopy(value["cases"][0])
                else:
                    value["cases"].reverse()
                self.reject(value)

    def test_entry_capture_and_expected_refusal_cannot_replace_actual_exec(self):
        for mutation in ("capture_only", "exec_refusal", "wrong_source", "not_fixture"):
            with self.subTest(mutation=mutation):
                value = report_fixture()
                if mutation == "capture_only":
                    value["cases"][0]["actual_sealed_worker_exec"] = False
                elif mutation == "exec_refusal":
                    value["expected_exec_refusal_cases"] = ["exec_refused"]
                elif mutation == "wrong_source":
                    value["cases"][0]["actual_production_start_source"] = False
                else:
                    value["cases"][0]["fixture_worker_business_program"] = False
                self.reject(value)

    def test_original_unit_security_and_cleanup_properties_remain_required(self):
        for name, weakened in (
            ("NoNewPrivileges", "no"), ("ProtectControlGroups", "no"),
            ("Delegate", "yes"), ("KillMode", "process"),
            ("Restart", "always"), ("RemainAfterExit", "no"),
        ):
            with self.subTest(property=name):
                value = report_fixture()
                value["cases"][0]["unit_after"][name] = weakened
                self.reject(value)

    def test_original_loaded_unit_is_required_before_deleted_unit_control(self):
        value = report_fixture()
        row = value["cases"][4]
        row["unit_after"] = {"LoadState": "not-found", "MainPID": "0", "InvocationID": "",
                             "ActiveState": "inactive", "NoNewPrivileges": "no",
                             "ProtectControlGroups": "no", "RemainAfterExit": "no"}
        row["terminal"] = {"child_spawned": True, "output_complete": False,
                           "status_authoritative": False}
        row["cleanup"] = {"unit_absent": True, "no_replacement_cleanup": True}
        self.assertEqual(gate.assess_formal(value)["retained_negative_leases"], 5)
        for field, weakened in (("NoNewPrivileges", "no"), ("ProtectControlGroups", "no"),
                                ("Delegate", "yes"), ("KillMode", "process"),
                                ("Restart", "always"), ("RemainAfterExit", "no")):
            with self.subTest(property=field):
                changed = deepcopy(value)
                changed["cases"][4]["unit_loaded"]["properties"][field] = weakened
                self.reject(changed)
        missing = deepcopy(value)
        del missing["cases"][4]["unit_loaded"]
        self.reject(missing)

    def test_missing_unit_is_not_general_permission_to_skip_constraints(self):
        for index in range(8):
            value = report_fixture()
            row = value["cases"][index]
            row["unit_after"] = {"LoadState": "not-found", "MainPID": "0", "InvocationID": "",
                                 "ActiveState": "inactive"}
            row["terminal"] = {"child_spawned": True, "output_complete": False,
                               "status_authoritative": False}
            row["cleanup"] = {"unit_absent": True, "no_replacement_cleanup": True}
            if index != 4:
                with self.subTest(case=gate.CASES[index]):
                    self.reject(value)
            else:
                for mutate in (lambda x: x["terminal"].update(output_complete=True),
                               lambda x: x["terminal"].update(status_authoritative=True),
                               lambda x: x["terminal"].update(child_spawned=False),
                               lambda x: x["cleanup"].update(no_replacement_cleanup=False),
                               lambda x: x["cleanup"].update(unit_absent=False),
                               lambda x: x["unit_after"].update(MainPID="123"),
                               lambda x: x["unit_after"].update(InvocationID="f" * 32)):
                    changed = deepcopy(value)
                    mutate(changed["cases"][index])
                    self.reject(changed)

    def test_foreign_or_unbound_loaded_unit_cannot_supply_security_properties(self):
        for mutation in ("invocation", "description", "origin", "entry", "not_loaded", "not_rechecked"):
            with self.subTest(mutation=mutation):
                value = report_fixture()
                row = value["cases"][0]
                if mutation == "invocation":
                    row["unit_loaded"]["properties"]["InvocationID"] = "f" * 32
                elif mutation == "description":
                    row["unit_loaded"]["properties"]["Description"] += " other"
                elif mutation == "origin":
                    row["unit_loaded"]["origin"]["request_digest"] = "f" * 64
                elif mutation == "entry":
                    row["entry"]["subject_sha256"] = "f" * 64
                elif mutation == "not_loaded":
                    row["unit_loaded"]["properties"]["LoadState"] = "not-found"
                else:
                    row["unit_loaded"]["original_binding_rechecked"] = False
                self.reject(value)

    def test_old_reports_without_loaded_observation_are_not_requalified(self):
        value = report_fixture()
        for row in value["cases"]:
            del row["unit_loaded"]
        self.reject(value)

    def test_loaded_unit_capture_binds_the_original_files_and_invocation(self):
        spec = importlib.util.spec_from_file_location(
            "original_loaded_worker_fixture", Path(__file__).with_name("qualify_worker.py"))
        worker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(worker)
        bindings = {"job_id": "fixture-loaded-unit", "request_digest": "a" * 64,
                    "subject_sha256": "b" * 64, "unit": "hepta-runtime-job-fixture-loaded-unit"}
        origin = {**bindings, "unit": bindings["unit"] + ".service",
                  "schema": "hepta.hia.worker-cgroup-origin.v1",
                  "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  "supervisor_uid": os.geteuid(), "supervisor_pid": 123,
                  "supervisor_start_ticks": "42", "launch_nonce": "c" * 32,
                  "invocation_id": "d" * 32}
        request = {"job_id": bindings["job_id"], "request_digest": bindings["request_digest"],
                   "launch_nonce": origin["launch_nonce"]}
        properties = {"LoadState": "loaded", "InvocationID": origin["invocation_id"],
                      "Description": "Hepta Runtime job " + bindings["job_id"] + " " + origin["launch_nonce"],
                      "NoNewPrivileges": "yes", "ProtectControlGroups": "yes", "Delegate": "no",
                      "KillMode": "control-group", "Restart": "no", "RemainAfterExit": "yes"}
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            worker.p.publish(directory / "worker-release-cgroup.json", worker.p.canonical(origin))
            worker.p.publish(directory / "request.json", worker.p.canonical(request))
            with patch.object(worker.p, "show", return_value=properties):
                observed = worker.loaded_original_unit(directory, bindings)
            self.assertEqual(observed["origin"], origin)
            self.assertEqual(observed["properties"], properties)
            self.assertTrue(observed["original_binding_rechecked"])
            self.assertFalse(observed["lease_release_authorized"])
            for field, changed in (("LoadState", "not-found"), ("InvocationID", "e" * 32),
                                   ("NoNewPrivileges", "no"), ("ProtectControlGroups", "no")):
                with self.subTest(field=field), patch.object(worker.p, "show",
                        return_value={**properties, field: changed}):
                    with self.assertRaises(ValueError):
                        worker.loaded_original_unit(directory, bindings)
            def changed_during_show(unit):
                self.assertEqual(unit, origin["unit"])
                (directory / "request.json").write_bytes(worker.p.canonical({**request, "launch_nonce": "f" * 32}))
                return properties
            with patch.object(worker.p, "show", side_effect=changed_during_show):
                with self.assertRaisesRegex(ValueError, "changed during capture"):
                    worker.loaded_original_unit(directory, bindings)

    def test_delayed_original_origin_is_observed_after_actual_atomic_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            worker, bindings, origin, properties = loaded_unit_wait_fixture(directory)
            path = directory / "worker-release-cgroup.json"
            errors = []
            def publish_later():
                try:
                    time.sleep(0.08)
                    worker.p.publish(path, worker.p.canonical(origin))
                except BaseException as error:
                    errors.append(error)
            self.assertFalse(path.exists())
            publisher = threading.Thread(target=publish_later)
            publisher.start()
            try:
                finish = time.monotonic() + 2
                with patch.object(worker.p, "show", return_value=properties) as show:
                    observed = worker.wait_loaded_original_unit(directory, bindings, finish)
                self.assertLess(time.monotonic(), finish)
                self.assertEqual(observed["origin"], origin)
                self.assertEqual(observed["properties"], properties)
                self.assertEqual(observed["origin_sha256"], worker.sha(path.read_bytes()))
                self.assertTrue(observed["original_binding_rechecked"])
                self.assertFalse(observed["lease_release_authorized"])
                show.assert_called_once_with(origin["unit"])
            finally:
                publisher.join(2)
            self.assertFalse(publisher.is_alive())
            self.assertEqual(errors, [])

    def test_missing_origin_exhausts_only_the_existing_wait_deadline(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            worker, bindings, _, _ = loaded_unit_wait_fixture(directory)
            begin = time.monotonic()
            with patch.object(worker.p, "show") as show:
                with self.assertRaisesRegex(TimeoutError, "original wait budget"):
                    worker.wait_loaded_original_unit(directory, bindings, begin + 0.03)
            self.assertLess(time.monotonic() - begin, 1)
            show.assert_not_called()
            self.assertFalse((directory / "worker-release-cgroup.json").exists())

    def test_published_origin_still_requires_original_request_and_loaded_constraints(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            worker, bindings, origin, properties = loaded_unit_wait_fixture(directory)
            worker.p.publish(directory / "worker-release-cgroup.json", worker.p.canonical(origin))
            with patch.object(worker.p, "show", return_value={**properties, "NoNewPrivileges": "no"}):
                with self.assertRaisesRegex(ValueError, "constraint differs"):
                    worker.wait_loaded_original_unit(directory, bindings, time.monotonic() + 2)
            (directory / "request.json").unlink()
            with patch.object(worker.p, "show") as show:
                with self.assertRaises(FileNotFoundError):
                    worker.wait_loaded_original_unit(directory, bindings, time.monotonic() + 2)
            show.assert_not_called()

    def test_image_and_stdin_require_exact_complete_integer_seals(self):
        for name in ("image_seals", "stdin_seals"):
            for seals in (0, 1, 7, 14, 15.0, "15", True, None):
                with self.subTest(name=name, seals=seals):
                    value = report_fixture()
                    value["cases"][0]["entry"][name] = seals
                    self.reject(value)

    def test_recovery_requires_a_fresh_successful_client_and_exact_lease_state(self):
        for mutation in ("same_process", "failed_client", "boolean_exit", "float_state"):
            with self.subTest(mutation=mutation):
                value = report_fixture()
                row = value["cases"][0]
                if mutation == "same_process":
                    row["recovery_transport"]["fresh_process"] = False
                elif mutation == "failed_client":
                    row["recovery_transport"]["exit"] = 1
                elif mutation == "boolean_exit":
                    row["recovery_transport"]["exit"] = False
                else:
                    row["release"]["retained_lease"]["state"] = 3.0
                self.reject(value)

    def test_recovery_proof_and_repeat_must_bind_the_same_release(self):
        for mutation in ("empty_proof", "nonhex_proof", "other_proof", "second_release"):
            with self.subTest(mutation=mutation):
                value = report_fixture()
                row = value["cases"][0]
                if mutation == "empty_proof":
                    row["release"]["proof_sha256"] = ""
                    row["same_owner_readback"]["proof_sha256"] = ""
                elif mutation == "nonhex_proof":
                    row["release"]["proof_sha256"] = "z" * 64
                    row["same_owner_readback"]["proof_sha256"] = "z" * 64
                elif mutation == "other_proof":
                    row["same_owner_readback"]["proof_sha256"] = "b" * 64
                else:
                    row["same_owner_readback"]["changed"] = True
                self.reject(value)

    def test_terminal_outcome_is_not_reassigned_between_failure_modes(self):
        for index in range(3):
            for outcome in (0, 4, True, 1.0, "1"):
                with self.subTest(case=gate.CASES[index], outcome=outcome):
                    value = report_fixture()
                    value["cases"][index]["release"]["terminal_decision"]["outcome"] = outcome
                    self.reject(value)

    def test_negative_controls_require_the_original_bound_lease_and_refusal(self):
        for index in range(3, 8):
            for mutation in ("changed", "successful_client", "same_process"):
                with self.subTest(case=gate.CASES[index], mutation=mutation):
                    value = report_fixture()
                    row = value["cases"][index]
                    if mutation == "changed":
                        row["original_bound_state_unchanged"] = False
                    elif mutation == "successful_client":
                        row["recovery_transport"]["exit"] = 0
                    else:
                        row["recovery_transport"]["fresh_process"] = False
                    self.reject(value)

    def test_a_development_report_cannot_claim_cold_or_default_worker_qualification(self):
        for field in ("full_hia_business_worker_qualified", "cold_qualified",
                      "default_route_enabled"):
            with self.subTest(field=field):
                value = report_fixture()
                value[field] = True
                self.reject(value)

    def test_existing_manager_query_rejects_failure_duplicates_and_wrong_properties(self):
        valid = b"Version=255\nSystemState=running\n"
        self.assertEqual(gate.manager_properties(0, valid)["SystemState"], "running")
        self.assertEqual(gate.manager_properties(0, valid.replace(
            b"running", b"degraded"))["SystemState"], "degraded")
        for code, raw in (
            (1, valid), (False, valid), (0.0, valid), (0, b""),
            (0, valid + b"Version=255\n"),
            (0, valid.replace(b"running", b"starting")),
            (0, valid + b"Other=unadmitted\n"),
            (0, b"Version=\nSystemState=running\n"),
            (0, b"Version=255\nSystemState\n"),
        ):
            with self.subTest(code=code, raw=raw):
                with self.assertRaises(ValueError):
                    gate.manager_properties(code, raw)

    def test_root_identity_refuses_before_querying_or_starting_a_manager(self):
        with patch.object(gate.os, "getuid", return_value=0), patch.object(
            gate.os, "geteuid", return_value=0
        ), patch.object(gate.subprocess, "run",
                        side_effect=AssertionError("manager must not be called")) as run:
            observed = gate.environment_probe()
        run.assert_not_called()
        self.assertEqual(observed["status"], "ENVIRONMENT_UNAVAILABLE")
        self.assertEqual(observed["commands"], [])
        for name in ("security_policy_changed", "user_manager_started",
                     "other_identity_selected", "sealed_worker_execution_proved"):
            self.assertIs(observed[name], False)

    def test_older_interpreter_refuses_before_manager_or_native_execution(self):
        with patch.object(gate.sys, "version_info", (3, 10, 99)), patch.object(
            gate.subprocess, "run", side_effect=AssertionError("manager must not be called")
        ) as run:
            observed = gate.environment_probe()
        run.assert_not_called()
        self.assertEqual(observed["status"], "ENVIRONMENT_UNAVAILABLE")
        self.assertEqual(observed["commands"], [])
        self.assertIn("Python 3.11", observed["error"])

    def test_actual_git_identity_rejects_tracked_staged_and_untracked_changes(self):
        for mutation in ("tracked", "staged", "untracked", "ignored", "different_commit",
                         "assume_unchanged", "skip_worktree"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                repository, identity = git_fixture(Path(temporary))
                self.assertEqual(gate.checkout(repository, identity)["commit"], identity)
                if mutation == "different_commit":
                    identity = "0" * 40
                elif mutation in ("untracked", "ignored"):
                    (repository / "extra.py").write_text("unexpected input\n")
                    if mutation == "ignored":
                        (repository / ".git/info/exclude").write_text("extra.py\n")
                elif mutation in ("assume_unchanged", "skip_worktree"):
                    flag = "--assume-unchanged" if mutation == "assume_unchanged" else "--skip-worktree"
                    subprocess.run(["git", "-C", str(repository), "update-index", flag, "input.txt"],
                                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    original_size = (repository / "input.txt").stat().st_size
                    (repository / "input.txt").write_text("modified source\n")
                    self.assertEqual((repository / "input.txt").stat().st_size, original_size)
                    hidden = subprocess.run(["git", "-C", str(repository), "diff", "--exit-code", "HEAD"],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual(hidden.returncode, 0)
                else:
                    (repository / "input.txt").write_text("changed source\n")
                    if mutation == "staged":
                        subprocess.run(["git", "-C", str(repository), "add", "input.txt"],
                                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    gate.checkout(repository, identity)

    def test_actual_git_blob_capture_refuses_a_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository, identity = git_fixture(Path(temporary))
            subprocess.run(["git", "-C", str(repository), "update-index", "--assume-unchanged", "input.txt"],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            (repository / "input.txt").unlink()
            gate.os.mkfifo(repository / "input.txt", 0o600)
            program = """import importlib.util,pathlib,subprocess,sys
spec=importlib.util.spec_from_file_location('gate',sys.argv[1])
gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
try:gate.checkout(pathlib.Path(sys.argv[2]),sys.argv[3])
except (OSError,ValueError,subprocess.CalledProcessError):raise SystemExit(0)
raise SystemExit(1)
"""
            child = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", program,
                str(Path(gate.__file__)), str(repository), identity],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
            self.assertEqual(child.returncode, 0, child.stderr.decode(errors="replace"))

    def test_actual_original_blob_modes_and_complete_read_chunks_are_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository, _ = git_fixture(Path(temporary))
            (repository / "empty.bin").write_bytes(b"")
            (repository / "chunked.bin").write_bytes(b"a" * 65536 + b"b")
            executable = repository / "inert-script"
            executable.write_bytes(b"#!inert qualification fixture; never executed\n")
            executable.chmod(0o700)
            subprocess.run(["git", "-C", str(repository), "add", "--", "."],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            subprocess.run(["git", "-C", str(repository), "-c", "user.name=Qualification Fixture",
                "-c", "user.email=qualification-fixture@example.invalid", "commit", "-m", "blob shapes"],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            identity = subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"],
                                               text=True).strip()
            observed = gate.checkout(repository, identity)
            self.assertEqual(observed["actual_git_blobs_checked"], 4)
            self.assertEqual(observed["actual_source_bytes_checked"],
                len(b"original source\n") + 65537 + executable.stat().st_size)
            subprocess.run(["git", "-C", str(repository), "update-index", "--assume-unchanged", "chunked.bin"],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            (repository / "chunked.bin").write_bytes(b"a" * 65536 + b"c")
            with self.assertRaisesRegex(ValueError, "original Git blob"):
                gate.checkout(repository, identity)

    def test_actual_probe_cli_records_environment_gap_without_native_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository, identity = git_fixture(root)
            output = root / "result"
            argv = [str(Path(gate.__file__)), "--runtime", str(repository),
                    "--expected-runtime", identity, "--output", str(output), "--probe-only"]
            with patch.object(sys, "argv", argv), patch.object(gate.os, "getuid", return_value=0), \
                 patch.object(gate.os, "geteuid", return_value=0), \
                 patch.object(gate, "development_bootstrap",
                              side_effect=AssertionError("native work must not start")) as native, \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(), 78)
            native.assert_not_called()
            report = json.loads((output / "REPORT.json").read_bytes())
            environment = json.loads((output / "ENVIRONMENT.json").read_bytes())
            self.assertEqual(report["status"], "ENVIRONMENT_UNAVAILABLE")
            self.assertEqual(report["steps"], [])
            self.assertEqual(environment["commands"], [])
            self.assertFalse(report["full_hia_business_worker_qualified"])

    def test_actual_failed_and_timed_out_hosted_children_keep_their_original_logs(self):
        cases = (("failed", "print('original failure',flush=True);raise SystemExit(7)",
                  5, ValueError, "FAILED", 7),
                 ("timed", "import time;print('before timeout',flush=True);time.sleep(10)",
                  2, subprocess.TimeoutExpired, "TIMED_OUT", None))
        for name, program, limit, error, status, code in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary)
                report = {"steps": [], "status": "RUNNING"}
                with self.assertRaises(error):
                    gate.execute_stage(output, report, name,
                        [sys.executable, "-I", "-S", "-B", "-c", program], timeout=limit)
                row = json.loads((output / "REPORT.json").read_bytes())["steps"][0]
                raw = (output / (name + ".log")).read_bytes()
                self.assertTrue(raw)
                self.assertEqual(row["status"], status)
                self.assertEqual(row["exit"], code)
                self.assertEqual(row["log_sha256"], gate.digest(raw))
                if status == "TIMED_OUT":
                    self.assertFalse(row["cleanup_qualified"])


    def failed_index_fixture(self, root, *, formal=True, error="original loaded unit invocation was not observed"):
        evidence = gate.failure_evidence
        output = root / "formal" if formal else root
        output.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = output / "failed"
        directory.mkdir(mode=0o700)
        value = {
            "case": "failed", "status": "FAIL", "error": "ValueError: " + error,
            "actual_sealed_worker_exec": False,
            "failure_observations": {"files": {
                "exit.json": {"status": "retained", "value": {
                    "exit_code": 127, "launch_error": "[Errno 13] Permission denied: '/proc/self/fd/20'"}},
                "worker-release-launch-diagnostic.json": {"status": "retained", "value": {
                    "errno": 13, "permission_cause_determined": False}},
            }},
            "kernel_audit_window": {"status": "RAW_WINDOW_RETAINED",
                                    "kernel_events_attributed_to_worker": False},
        }
        raw = evidence.p.canonical(value)
        evidence.p.publish(directory / "CASE.json", raw)
        index = evidence.case_index(output, "failed")
        if formal:
            report = {"schema": "hepta.runtime.worker-terminal-formal-development.v1",
                      "status": "FAIL", "cases": [], "error": value["error"], "failed_case": index,
                      "full_hia_business_worker_qualified": False}
            evidence.p.publish(output / "REPORT.json", evidence.p.canonical(report))
        return output, raw, index

    def test_evidence_index_keeps_original_case_and_marks_long_error_excerpt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            output, raw, index = self.failed_index_fixture(root, error="x" * 5000)
            self.assertEqual(index["status"], "RETAINED")
            self.assertEqual(index["reported_status"], "FAIL")
            self.assertEqual(index["path"], "failed/CASE.json")
            self.assertEqual(index["bytes"], len(raw))
            self.assertEqual(index["sha256"], gate.digest(raw))
            self.assertEqual(len(index["reported_error"]), 4096)
            self.assertTrue(index["reported_error_truncated"])
            self.assertEqual(index["observed_launch_errno"], 13)
            self.assertEqual(index["kernel_window_status"], "RAW_WINDOW_RETAINED")
            self.assertFalse(index["execution_proved"])
            self.assertFalse(index["lease_release_authorized"])
            self.assertEqual((output / "failed/CASE.json").read_bytes(), raw)

    def test_evidence_index_actual_failed_stage_preserves_exit_and_original_logs(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            formal, raw, index = self.failed_index_fixture(output)
            report = {"steps": [], "status": "RUNNING",
                      "full_hia_business_worker_qualified": False}
            with self.assertRaisesRegex(ValueError, "actual qualification step failed: formal-worker"):
                gate.execute_stage(output, report, "formal-worker",
                    [sys.executable, "-I", "-S", "-B", "-c",
                     "print('original formal failure',flush=True);raise SystemExit(7)"], timeout=5)
            retained = json.loads((output / "REPORT.json").read_bytes())
            row = retained["steps"][0]
            self.assertEqual(row["status"], "FAILED")
            self.assertEqual(row["exit"], 7)
            self.assertEqual(row["failure_evidence"]["status"], "RETAINED")
            self.assertEqual(row["failure_evidence"]["failed_case"], index)
            self.assertEqual(row["log_sha256"], gate.digest((output / "formal-worker.log").read_bytes()))
            self.assertEqual((output / "formal-worker.log").read_bytes(), b"original formal failure\n")
            self.assertEqual((formal / "failed/CASE.json").read_bytes(), raw)
            self.assertFalse(retained["full_hia_business_worker_qualified"])
            self.assertNotIn("qualification", retained)

    def test_evidence_index_missing_malformed_and_nonfailure_cases_stay_unavailable(self):
        for case_data in (None, b'{"unfinished":', {"case": "failed", "status": "PASS", "error": "wrong"},
                          {"case": "cancelled", "status": "FAIL", "error": "wrong"}):
            with self.subTest(value=case_data), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                directory = root / "failed"; directory.mkdir()
                raw = None
                if case_data is not None:
                    raw = case_data if type(case_data) is bytes else gate.failure_evidence.p.canonical(case_data)
                    gate.failure_evidence.p.publish(directory / "CASE.json", raw)
                indexed = gate.failure_evidence.case_index(root, "failed")
                self.assertEqual(indexed["status"], "UNAVAILABLE")
                self.assertFalse(indexed["execution_proved"])
                self.assertFalse(indexed["lease_release_authorized"])
                self.assertIn("observation_error", indexed)
                if raw is not None:
                    self.assertEqual((directory / "CASE.json").read_bytes(), raw)
                    self.assertEqual(indexed["sha256"], gate.digest(raw))

    def test_evidence_index_uses_original_private_capture_bounds(self):
        for mutation in ("mode", "size"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                _, raw, _ = self.failed_index_fixture(root, formal=False)
                path = root / "failed/CASE.json"
                if mutation == "mode":
                    path.chmod(0o644)
                else:
                    with path.open("wb") as stream:
                        stream.write(b"x" * (gate.failure_evidence.LIMIT + 1))
                before = path.read_bytes()
                indexed = gate.failure_evidence.case_index(root, "failed")
                self.assertEqual(indexed["status"], "UNAVAILABLE")
                self.assertNotIn("sha256", indexed)
                self.assertEqual(path.read_bytes(), before)

    def test_evidence_index_changed_case_cannot_match_retained_formal_reference(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            output, raw, _ = self.failed_index_fixture(root)
            report_before = (output / "REPORT.json").read_bytes()
            value = json.loads(raw)
            value["error"] = "different later failure"
            (output / "failed/CASE.json").write_bytes(gate.failure_evidence.p.canonical(value))
            indexed = gate.failure_evidence.formal_index(root)
            self.assertEqual(indexed["status"], "RETAINED")
            self.assertEqual(indexed["failed_case"]["status"], "UNAVAILABLE")
            self.assertNotIn("observed_launch_errno", indexed["failed_case"])
            self.assertEqual((output / "REPORT.json").read_bytes(), report_before)

    def test_evidence_index_does_not_promote_an_unavailable_original_case_reference(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            output, _, _ = self.failed_index_fixture(root)
            path = output / "REPORT.json"
            value = json.loads(path.read_bytes())
            value["failed_case"]["status"] = "UNAVAILABLE"
            value["failed_case"]["observation_error"] = "original observation was unavailable"
            path.write_bytes(gate.failure_evidence.p.canonical(value))
            before = path.read_bytes()
            indexed = gate.failure_evidence.formal_index(root)
            self.assertEqual(indexed["status"], "RETAINED")
            self.assertEqual(indexed["failed_case"]["status"], "UNAVAILABLE")
            self.assertNotIn("observed_launch_errno", indexed["failed_case"])
            self.assertEqual(path.read_bytes(), before)

    def test_evidence_index_original_exception_survives_absent_or_published_case(self):
        spec = importlib.util.spec_from_file_location(
            "recorded_worker_failure_fixture", Path(__file__).with_name("qualify_worker.py"))
        worker = importlib.util.module_from_spec(spec); spec.loader.exec_module(worker)
        for published in (False, True):
            with self.subTest(published=published), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                original = ValueError("original case failed")
                raw = None
                if published:
                    _, raw, _ = self.failed_index_fixture(root, formal=False)
                report = {"cases": []}
                with patch.object(worker, "run_case", side_effect=original):
                    with self.assertRaises(ValueError) as caught:
                        worker.run_recorded_case("failed", types.SimpleNamespace(output=root),
                                                 {}, "", {}, report)
                self.assertIs(caught.exception, original)
                self.assertEqual(report["cases"], [])
                self.assertEqual(report["failed_case"]["status"],
                                 "RETAINED" if published else "UNAVAILABLE")
                self.assertFalse(report["failed_case"]["execution_proved"])
                if published:
                    self.assertEqual((root / "failed/CASE.json").read_bytes(), raw)

    def test_evidence_index_successful_case_preserves_original_accounting(self):
        spec = importlib.util.spec_from_file_location(
            "recorded_worker_success_fixture", Path(__file__).with_name("qualify_worker.py"))
        worker = importlib.util.module_from_spec(spec); spec.loader.exec_module(worker)
        original = {"case": "failed", "status": "PASS"}
        report = {"cases": []}
        with patch.object(worker, "run_case", return_value=original), \
             patch.object(worker.failure_evidence, "case_index") as index:
            result = worker.run_recorded_case("failed", None, {}, "", {}, report)
        self.assertIs(result, original)
        self.assertIs(report["cases"][0], original)
        self.assertNotIn("failed_case", report)
        index.assert_not_called()

    def test_evidence_index_missing_formal_report_keeps_original_failed_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            report = {"steps": []}
            with self.assertRaisesRegex(ValueError, "actual qualification step failed: formal-worker"):
                gate.execute_stage(output, report, "formal-worker",
                    [sys.executable, "-I", "-S", "-B", "-c", "raise SystemExit(9)"], timeout=5)
            row = report["steps"][0]
            self.assertEqual(row["exit"], 9)
            self.assertEqual(row["status"], "FAILED")
            self.assertEqual(row["failure_evidence"]["status"], "UNAVAILABLE")
            self.assertNotIn("failed_case", row["failure_evidence"])

    def test_evidence_index_formal_timeout_keeps_original_timeout_and_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            report = {"steps": []}
            with self.assertRaises(subprocess.TimeoutExpired):
                gate.execute_stage(output, report, "formal-worker",
                    [sys.executable, "-I", "-S", "-B", "-c",
                     "import time;print('original timeout',flush=True);time.sleep(10)"], timeout=0.5)
            row = report["steps"][0]
            self.assertEqual(row["status"], "TIMED_OUT")
            self.assertIsNone(row["exit"])
            self.assertFalse(row["cleanup_qualified"])
            self.assertEqual(row["failure_evidence"]["status"], "UNAVAILABLE")
            self.assertEqual((output / "formal-worker.log").read_bytes(), b"original timeout\n")


class ManagerQualificationTests(unittest.TestCase):
    def manager_cleanup(self, unit, *, must_not_stop=False):
        import qualify_worker as worker
        runtime = Path(__file__).resolve().parents[3]
        manager = worker.manager_namespace(
            (runtime/"src/mcp/runtime/hia_worker_system_manager.py").read_text())
        parent = "hiaworker" + "3" * 32 + ".slice"
        request = {"system_manager_owner":{"parent_unit":parent},
            "unit":"hepta-runtime-job-fixture-incomplete_cleanup",
            "job_id":"fixture-incomplete_cleanup","launch_nonce":"e"*32}
        before = {"Id":parent,"LoadState":"loaded","ActiveState":"active",
            "SubState":"active","ControlGroup":"/"+parent,"InvocationID":"4"*32,
            "StopWhenUnneeded":"no","FragmentPath":"","SourcePath":"",
            "DropInPaths":"","Transient":"no"}
        after = {**before,"ActiveState":"inactive","SubState":"dead",
            "ControlGroup":"","InvocationID":""}
        stopped = []
        def stop(operation, name, deadline, *, request):
            self.assertFalse(must_not_stop,"unbound observation reached a management command")
            self.assertEqual(operation,"stop")
            stopped.append(name)
        with patch.object(manager,"show",side_effect=[before,unit,before,after]) as show, \
            patch.object(manager,"control",side_effect=stop), \
            patch.object(manager,"open_cgroup",side_effect=FileNotFoundError(2,"absent fixture")):
            result = worker.cleanup_manager_fixture(manager,request,{"manager":before},
                {"invocation_id":"d"*32},None)
        self.assertEqual([call.args[0] for call in show.call_args_list],
            [parent,request["unit"]+".service",parent,parent])
        self.assertTrue(all(call.kwargs["request"] is request for call in show.call_args_list))
        return result,stopped

    def test_absent_service_teardown_supplies_original_incomplete_cleanup_evidence(self):
        for scope in ("system-manager-owned-parent-v1","system-manager-owned-parent-sudo-n-v1"):
            value = manager_report_fixture(scope)
            row = value["cases"][4]
            absent = {**row["unit_after"],"LoadState":"not-found","InvocationID":"",
                "ActiveState":"inactive","MainPID":"0","ControlGroup":""}
            cleanup,stopped = self.manager_cleanup(absent)
            self.assertEqual(stopped,["hiaworker"+"3"*32+".slice"])
            self.assertTrue(cleanup["unit_absent"])
            self.assertTrue(cleanup["no_replacement_cleanup"])
            self.assertFalse(cleanup["service_stopped"])
            self.assertEqual(cleanup["service_before"],absent)
            self.assertFalse(cleanup["lease_release_authorized"])
            self.assertFalse(cleanup["held_descriptor_removal_proved"])
            row.update(unit_after=deepcopy(absent),cleanup=cleanup,
                terminal={"child_spawned":True,"output_complete":False,"status_authoritative":False})
            self.assertEqual(gate.assess_formal(value)["retained_negative_leases"],5)
            self.assertEqual(gate.assess_manager_formal(value,scope)["retained_negative_leases"],5)

    def test_loaded_service_teardown_cannot_claim_absence_from_missing_cgroup_paths(self):
        row = manager_report_fixture()["cases"][4]
        for original_invocation in (True,False):
            unit = {**row["unit_after"],"MainPID":"0","ActiveState":"inactive","ControlGroup":""}
            if not original_invocation:unit["InvocationID"] = ""
            cleanup,stopped = self.manager_cleanup(unit)
            expected = ([row["unit"]] if original_invocation else [])+["hiaworker"+"3"*32+".slice"]
            self.assertEqual(stopped,expected)
            self.assertFalse(cleanup["unit_absent"])
            self.assertFalse(cleanup["no_replacement_cleanup"])
            self.assertEqual(cleanup["service_before"],unit)
            self.assertEqual(cleanup["service_stopped"],original_invocation)
            self.assertFalse(cleanup["lease_release_authorized"])
            self.assertFalse(cleanup["held_descriptor_removal_proved"])

    def test_absent_service_teardown_rejects_foreign_or_live_unit_observations(self):
        row = manager_report_fixture()["cases"][4]
        absent = {**row["unit_after"],"LoadState":"not-found","InvocationID":"",
            "ActiveState":"inactive","MainPID":"0","ControlGroup":""}
        for field,changed in (("InvocationID","f"*32),("ActiveState","active"),
            ("MainPID","123"),("ControlGroup","/replacement")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.manager_cleanup({**absent,field:changed},must_not_stop=True)

    def test_same_original_eight_controls_are_required_for_each_explicit_manager(self):
        for scope in ("system-manager-owned-parent-v1","system-manager-owned-parent-sudo-n-v1"):
            value = manager_report_fixture(scope)
            original = deepcopy(value)
            result = gate.assess_manager_formal(value,scope)
            self.assertEqual(value,original)
            self.assertEqual(result["actual_sealed_fixture_worker_exec_cases"],8)
            self.assertEqual(result["same_original_keeper_terminal_releases"],3)
            self.assertEqual(result["retained_negative_leases"],5)
            self.assertEqual(result["owned_parent_cleanup_before_release_cases"],3)
            self.assertFalse(result["full_hia_business_worker_qualified"])
            for changed in (dict(value,cases=value["cases"][:-1]),
                dict(value,cases=list(reversed(value["cases"]))),
                dict(value,expected_exec_refusal_cases=["exec_refused"])):
                with self.assertRaises(ValueError):gate.assess_manager_formal(changed,scope)

    def test_held_descriptor_and_three_zero_boundaries_survive_self_consistent_proof_bytes(self):
        changes = (
            lambda x:x.update(cleanup_complete=False),
            lambda x:x["cleanup_errors"].append("stop failed"),
            lambda x:x["terminal_zero"].pop(),
            lambda x:x["terminal_zero"][0]["kernel"]["events"].update(populated="1"),
            lambda x:x["before_cleanup_zero"]["kernel"]["events"].update(populated="1"),
            lambda x:x["terminal_zero"][1]["kernel"]["events_fd"].update(inode=99),
            lambda x:x["removed"]["kernel"].update(events_read_errno=13),
            lambda x:x["removed"]["kernel"].update(original_path_errno=13),
            lambda x:x["removed"]["kernel"]["directory"].update(inode=99),
            lambda x:x.update(parent_invocation="5"*32),
        )
        for change in changes:
            value = manager_report_fixture()
            row = value["cases"][0]
            cleanup = deepcopy(row["release"]["owned_parent_cleanup"])
            change(cleanup)
            proof = {"manager_scope":value["manager_scope"],"owned_parent_cleanup":cleanup}
            raw = json.dumps(proof,sort_keys=True,separators=(",",":"))+"\n"
            for name in ("release","same_owner_readback"):
                row[name].update(owned_parent_cleanup=deepcopy(cleanup),proof_json=raw,
                    proof_sha256=gate.digest(raw.encode()))
            with self.subTest(change=change), self.assertRaises(ValueError):
                gate.assess_manager_formal(value,value["manager_scope"])

    def test_scope_source_executable_and_worker_identity_cannot_drift(self):
        for target,field,changed in (("row","manager_scope","system-manager-owned-parent-v1"),
            ("owner","uid",0),("owner","scope","system-manager-owned-parent-v1"),
            ("authority","manager_source_sha256","7"*64),
            ("authority","source_closure_sha256","8"*64),
            ("sudo","uid",1001),("sudo","mode",0o4777),("sudo","path","/other/sudo")):
            value = manager_report_fixture()
            row = value["cases"][0]
            targets = {"row":row,"owner":row["manager_owner"],
                "authority":row["manager_owner"]["authority"],"sudo":row["manager_owner"]["authority"]["sudo"]}
            targets[target][field] = changed
            with self.subTest(target=target,field=field), self.assertRaises(ValueError):
                gate.assess_manager_formal(value,value["manager_scope"])

    def test_test_teardown_never_substitutes_for_positive_release_or_retained_negative(self):
        for positive in (True,False):
            value = manager_report_fixture()
            row = value["cases"][0 if positive else 3]
            if positive:row["cleanup"]["test_teardown_performed"] = True
            else:row["retained_after_test_teardown"] = False
            with self.assertRaises(ValueError):gate.assess_manager_formal(value,value["manager_scope"])
        value = manager_report_fixture()
        value["cases"][3]["cleanup"]["held_descriptor_removal_proved"] = True
        with self.assertRaises(ValueError):gate.assess_manager_formal(value,value["manager_scope"])

    def test_root_environment_refuses_before_source_or_manager_probe(self):
        with patch.object(gate.os,"getuid",return_value=0), patch.object(gate.os,"geteuid",return_value=0), \
            patch.object(gate.subprocess,"run") as run:
            value = gate.manager_environment_probe(Path("/never-read"),gate.source_profiles.SYSTEM_MANAGER_SUDO_N)
        self.assertEqual(value["status"],"ENVIRONMENT_UNAVAILABLE")
        self.assertFalse(value["management_authority_verified"])
        self.assertFalse(value["security_policy_changed"])
        run.assert_not_called()

    def test_source_closure_keeps_original_six_and_bounds_new_actual_launcher(self):
        import qualify_worker as worker
        runtime = Path(__file__).resolve().parents[3]
        original,old_launcher = worker.source_closure(runtime)
        self.assertEqual(len(original),6)
        for profile in (gate.source_profiles.SYSTEM_MANAGER,gate.source_profiles.SYSTEM_MANAGER_SUDO_N):
            sources,launcher = worker.source_closure(runtime,profile)
            self.assertEqual(len(sources),7)
            self.assertLessEqual(len(launcher.encode())+1,128*1024)
            self.assertNotEqual(launcher,old_launcher)
            for name in ("native","protocol","directory","capture","terminal"):
                self.assertEqual(sources[name],original[name])
            manager = worker.manager_namespace(sources["manager"])
            self.assertEqual(manager.SOURCE_SHA256,gate.digest(sources["manager"].encode()))
            self.assertEqual(manager.PROFILE_SCOPES[gate.source_profiles.selected(profile)["terminal_profile"]],
                gate.source_profiles.manager_scope(profile))
        self.assertEqual(worker.source_closure(runtime),(original,old_launcher))

    def test_workflow_selects_new_scope_separately_and_keeps_both_original_os_routes(self):
        runtime = Path(__file__).resolve().parents[3]
        workflow = (runtime/".github/workflows/hia-worker-terminal-native.yml").read_text()
        original,selected = workflow.split("  owned-parent-system-manager:\n")
        self.assertIn("runner: ubuntu-24.04",original)
        self.assertIn("runner: ubuntu-22.04",original)
        self.assertIn("--source-profile current \\",original)
        self.assertIn("--source-profile current-system-manager-owned-parent-sudo-n \\",selected)
        pair = json.loads((runtime/"config/hia-source-pair.json").read_bytes())
        release = json.loads((runtime/"deploy/contracts/hia-release-pair.json").read_bytes())
        core = pair["hepta_source_sha"]
        self.assertRegex(core,r"^[0-9a-f]{40}$")
        self.assertEqual(release["core"]["commit"],core)
        self.assertEqual(gate.source_profiles.selected()["core"],core)
        for profile in (gate.source_profiles.SYSTEM_MANAGER,gate.source_profiles.SYSTEM_MANAGER_SUDO_N,
                        gate.source_profiles.SYSTEM_MANAGER_INSTALLED):
            self.assertEqual(gate.source_profiles.selected(profile)["core"],core)
        installed = (runtime/".github/workflows/hia-worker-installed-manager.yml").read_text()
        self.assertIn("ref: "+core,installed)
        self.assertIn("EXPECTED_CORE: "+core,installed)
        self.assertIn("runtime/deploy/worker-manager-gateway/qualify_installation.py",installed)
        self.assertIn("ref: "+core,original)
        self.assertIn("ref: "+core,selected)
        self.assertIn("Execute all eight original Worker cases",selected)
        self.assertNotIn("--case ",selected)
        self.assertNotIn("sudoers",selected)
        self.assertNotIn("polkit",selected)


    def readiness_observation(self, code, stdout, stderr=b""):
        report = {"commands": [], "management_authority_verified": False}
        environment = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
        done = subprocess.CompletedProcess([], code, stdout, stderr)
        with patch.object(gate.subprocess, "run", return_value=done) as query:
            try:
                gate.wait_existing_system_manager(environment, report)
            finally:
                query.assert_called_once_with(
                    ["/usr/bin/systemctl", "--system", "--no-ask-password", "is-system-running", "--wait"],
                    env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=60)
        return report

    def test_readiness_keeps_original_closed_ready_states_and_no_authority(self):
        for code, stdout in ((0, b"running\n"), (1, b"degraded\n"), (255, b"degraded\n")):
            with self.subTest(code=code, stdout=stdout):
                report = self.readiness_observation(code, stdout)
                record = report["system_manager_readiness"]
                self.assertEqual(record["status"], "READY_FOR_ORIGINAL_QUALIFICATION")
                self.assertEqual(record["observed_state"], stdout.decode().strip())
                self.assertEqual(record["observation_limit_seconds"], 60)
                self.assertEqual(len(report["commands"]), 1)
                self.assertEqual(record["stdout_hex"], stdout.hex())
                self.assertIs(report["management_authority_verified"], False)
                for key in ("automatic_retry", "manager_started", "security_policy_changed", "worker_execution_qualified"):
                    self.assertIs(record[key], False)

    def test_readiness_refuses_booting_shutdown_and_ambiguous_results(self):
        cases = [(1, value + b"\n", b"") for value in
                 (b"starting", b"initializing", b"stopping", b"maintenance", b"offline", b"unknown")]
        cases += [(1, b"running\n", b""), (0, b"degraded\n", b""),
                  (-9, b"degraded\n", b""), (256, b"degraded\n", b""),
                  (True, b"degraded\n", b""), (0.0, b"running\n", b""),
                  (0, b"running\nstarting\n", b""), (0, b"running\n", b"warning"),
                  (0, b"running", b""), (0, b"\xff\n", b"")]
        for code, stdout, stderr in cases:
            with self.subTest(code=code, stdout=stdout, stderr=stderr), self.assertRaisesRegex(
                    ValueError, "original ready state"):
                self.readiness_observation(code, stdout, stderr)

    def test_readiness_deadline_and_query_error_are_retained_without_retry(self):
        for error in (subprocess.TimeoutExpired(["/usr/bin/systemctl"], 60),
                      PermissionError("original manager query denied")):
            report = {"commands": []}
            with self.subTest(error=type(error).__name__), patch.object(
                    gate.subprocess, "run", side_effect=error) as query, self.assertRaises(type(error)) as found:
                gate.wait_existing_system_manager({}, report)
            self.assertIs(found.exception, error)
            query.assert_called_once()
            record = report["system_manager_readiness"]
            self.assertEqual(record["status"], "UNAVAILABLE")
            self.assertEqual(record["error"], type(error).__name__ + ": " + str(error))
            self.assertNotIn("observed_state", record)
            self.assertIs(record["automatic_retry"], False)
            self.assertIs(record["worker_execution_qualified"], False)

    def test_readiness_rejects_oversize_streams_before_decoding(self):
        for stdout, stderr in ((b"x" * 16385, b""), (b"running\n", b"x" * 4097)):
            report = {"commands": []}
            done = subprocess.CompletedProcess([], 0, stdout, stderr)
            with self.subTest(stdout=len(stdout), stderr=len(stderr)), patch.object(
                    gate.subprocess, "run", return_value=done) as query, self.assertRaisesRegex(
                    ValueError, "exceeds its bound"):
                gate.wait_existing_system_manager({}, report)
            query.assert_called_once()
            record = report["system_manager_readiness"]
            self.assertEqual(record["status"], "UNAVAILABLE")
            self.assertNotIn("observed_state", record)
            self.assertNotIn("stdout_hex", record)

    def readiness_probe_fixture(self, results, *, sudo_error=None):
        environment = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
        sudo_calls = []
        def sudo_identity(deadline):
            sudo_calls.append(deadline)
            if sudo_error is not None:
                raise sudo_error
            return {"source_only_fixture": True}
        manager = types.SimpleNamespace(
            SUDO_SCOPE="system-manager-owned-parent-sudo-n-v1",
            INSTALLED_SCOPE="system-manager-installed-gateway-v1",
            canonical=lambda value: json.dumps(value, sort_keys=True).encode(),
            environment=lambda: environment, sudo_identity=sudo_identity)
        worker = types.SimpleNamespace(
            source_closure=lambda root, profile: ({"manager": "source-only accounted fixture"}, "unused"),
            manager_namespace=lambda raw: manager)
        with patch.dict(sys.modules, {"qualify_worker": worker}), \
                patch.object(gate.os, "getuid", return_value=1001), \
                patch.object(gate.os, "geteuid", return_value=1001), \
                patch.object(gate.os, "getgid", return_value=1002), \
                patch.object(gate.os, "getegid", return_value=1002), \
                patch.object(gate.os, "uname", return_value=types.SimpleNamespace(release="fixture", machine="x86_64")), \
                patch.object(gate.sys, "platform", "linux"), \
                patch.object(gate.sys, "version_info", (3, 12, 0)), \
                patch.object(gate.os, "memfd_create", create=True), \
                patch.object(gate.os, "pidfd_open", create=True), \
                patch.object(gate.Path, "is_file", return_value=True), \
                patch.object(gate.Path, "read_bytes", side_effect=PermissionError("source-only kernel observation")), \
                patch.object(gate.subprocess, "run", side_effect=results) as query:
            report = gate.manager_environment_probe(
                Path("/unexecuted-source-fixture"), gate.source_profiles.SYSTEM_MANAGER_SUDO_N)
        return report, query, sudo_calls

    def test_system_probe_waits_once_then_keeps_original_property_query(self):
        for code, state in ((0, b"running"), (1, b"degraded")):
            with self.subTest(state=state):
                report, query, sudo_calls = self.readiness_probe_fixture([
                    subprocess.CompletedProcess([], code, state + b"\n", b""),
                    subprocess.CompletedProcess([], 0, b"Version=255\nSystemState=" + state + b"\n", b"")])
                self.assertEqual(report["status"], "EXISTING_SYSTEM_MANAGER_OBSERVATION_READY")
                self.assertEqual(report["manager"], {"Version": "255", "SystemState": state.decode()})
                self.assertEqual(len(sudo_calls), 1)
                self.assertEqual(query.call_count, 2)
                self.assertEqual(query.call_args_list[0].args[0],
                    ["/usr/bin/systemctl", "--system", "--no-ask-password", "is-system-running", "--wait"])
                self.assertEqual(query.call_args_list[0].kwargs["timeout"], 60)
                self.assertEqual(query.call_args_list[1].args[0],
                    ["/usr/bin/systemctl", "--system", "--no-ask-password", "show", "--no-pager", "--property=Version,SystemState"])
                self.assertEqual(query.call_args_list[1].kwargs["timeout"], 5)
                self.assertEqual(len(report["commands"]), 2)
                for key in ("management_authority_verified", "security_policy_changed", "user_manager_started", "other_identity_selected", "sealed_worker_execution_proved"):
                    self.assertIs(report[key], False)

    def test_system_probe_unready_manager_refuses_before_show_or_native_stage(self):
        for result in (subprocess.CompletedProcess([], 1, b"starting\n", b""),
                       subprocess.TimeoutExpired(["/usr/bin/systemctl"], 60)):
            with self.subTest(result=repr(result)):
                report, query, sudo_calls = self.readiness_probe_fixture([result])
                self.assertEqual(report["status"], "ENVIRONMENT_UNAVAILABLE")
                self.assertEqual(query.call_count, 1)
                self.assertEqual(len(sudo_calls), 1)
                self.assertNotIn("manager", report)
                self.assertEqual(report["system_manager_readiness"]["status"], "UNAVAILABLE")
                self.assertIs(report["management_authority_verified"], False)

    def test_system_probe_original_show_still_rejects_state_change(self):
        report, query, _ = self.readiness_probe_fixture([
            subprocess.CompletedProcess([], 0, b"running\n", b""),
            subprocess.CompletedProcess([], 0, b"Version=255\nSystemState=starting\n", b"")])
        self.assertEqual(query.call_count, 2)
        self.assertEqual(report["status"], "ENVIRONMENT_UNAVAILABLE")
        self.assertEqual(report["system_manager_readiness"]["status"], "READY_FOR_ORIGINAL_QUALIFICATION")
        self.assertNotIn("manager", report)
        self.assertIs(report["management_authority_verified"], False)

    def test_system_probe_authority_refusal_still_precedes_readiness(self):
        report, query, sudo_calls = self.readiness_probe_fixture(
            [], sudo_error=PermissionError("existing sudo identity refused"))
        self.assertEqual(len(sudo_calls), 1)
        query.assert_not_called()
        self.assertEqual(report["status"], "ENVIRONMENT_UNAVAILABLE")
        self.assertEqual(report["commands"], [])
        self.assertNotIn("system_manager_readiness", report)
        self.assertIs(report["management_authority_verified"], False)


class InstalledManagerQualificationTests(unittest.TestCase):
    def fixture(self):
        scope="system-manager-installed-gateway-v1"
        value=manager_report_fixture(scope)
        configuration={"schema":"hepta.hia.worker-manager-installation.v1",
            "profile":"same-boot-system-manager-installed-gateway-development-v1",
            "operator_uid":1001,"operator_gid":1002}
        raw=(json.dumps(configuration,sort_keys=True,separators=(",",":"))+"\n").encode()
        pin={"path":"/usr/local/libexec/hepta-worker-manager/u1001/"+"f"*64+"/INSTALLATION.json",
            "sha256":gate.digest(raw)}
        value["manager_installation"]=pin
        for row in value["cases"]:
            row["manager_owner"]["authority"].update(schema="hepta.hia.worker-installed-manager-authority.v1",
                installation=deepcopy(pin),configuration=deepcopy(configuration))
        return value

    def test_exact_explicit_installation_keeps_all_original_eight_case_requirements(self):
        value=self.fixture()
        result=gate.assess_manager_formal(value,value["manager_scope"])
        self.assertEqual(result["actual_sealed_fixture_worker_exec_cases"],8)
        for field in ("actual_sealed_worker_exec","actual_sealed_entry_capture","actual_production_start_source"):
            changed=deepcopy(value);changed["cases"][0][field]=False
            with self.subTest(field=field),self.assertRaises(ValueError):
                gate.assess_manager_formal(changed,changed["manager_scope"])

    def test_installed_scope_pin_account_and_configuration_cannot_be_substituted(self):
        for mutation in ("scope","schema","path","pin","uid","gid","configuration","profile"):
            value=self.fixture();row=value["cases"][0];authority=row["manager_owner"]["authority"]
            if mutation=="scope":row["manager_owner"]["scope"]="system-manager-owned-parent-sudo-n-v1"
            elif mutation=="schema":authority["schema"]="hepta.hia.worker-existing-sudo-authority.v1"
            elif mutation=="path":authority["installation"]["path"]+=".replacement"
            elif mutation=="pin":authority["installation"]["sha256"]="0"*64
            elif mutation in ("uid","gid"):authority["configuration"]["operator_"+mutation]=0
            elif mutation=="configuration":authority["configuration"]["extra"]="unbound change"
            else:authority["configuration"]["profile"]="same-boot-system-manager-owned-parent-sudo-n-development-v1"
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                gate.assess_manager_formal(value,value["manager_scope"])

    def test_profile_and_both_cli_pins_are_required_before_any_source_or_probe(self):
        base=["qualify_ci.py","--runtime","/must-not-read","--expected-runtime","0"*40,"--output","/must-not-create"]
        path=["--manager-installation","/exact/INSTALLATION.json"]
        digest=["--manager-installation-sha256","a"*64]
        for selected,pins in ((gate.source_profiles.SYSTEM_MANAGER_INSTALLED,[]),
            (gate.source_profiles.SYSTEM_MANAGER_INSTALLED,path),(gate.source_profiles.SYSTEM_MANAGER_INSTALLED,digest),
            (gate.source_profiles.CURRENT,path+digest),(gate.source_profiles.SYSTEM_MANAGER_SUDO_N,path+digest)):
            with self.subTest(selected=selected,pins=pins),patch.object(sys,"argv",base+["--source-profile",selected]+pins),\
                patch.object(gate,"checkout") as checkout,patch.object(gate,"manager_environment_probe") as probe:
                with self.assertRaisesRegex(ValueError,"explicit profile"):gate.main()
                checkout.assert_not_called();probe.assert_not_called()



class SealedAppArmorQualificationTests(unittest.TestCase):
    """Hosted admission fixtures only; no policy installation or native execution."""

    def fixture(self, runtime):
        suffix = ["0"] * 20
        suffix[0], suffix[1], suffix[2], suffix[19] = "S", "1", "123", "456"
        profile = "hepta-sealed-test-qualification"
        return {
            "schema": "hepta.worker.sealed-apparmor-preflight.v1",
            "status": "PASS_EXPLICIT_INSTALLATION_PREFLIGHT",
            "selection": "administrator-installed-sealed-user-manager-v1",
            "manifest_sha256": "a"*64,
            "runtime": {"root": str(runtime), "commit": "b"*40, "tree": "c"*40},
            "profile_name": profile, "closure_errors": [], "preflight_seconds": 20,
            "elapsed_seconds": 0.01, "native_execution_performed": False,
            "original_eight_cases_qualified": False, "whole_worker_qualified": False,
            "policy_changes_performed": False,
            "inputs_before": {"fixture": "complete captured input fixture"},
            "os_before": {"boot_id": "fixture-boot"},
            "installed_before": {"fixture": "root-owned installed input fixture"},
            "package_observation": {"stdout": "original package fixture"},
            "manager": {"pid": 123, "profile": profile + " (enforce)",
                        "proc_stat": "123 (systemd) " + " ".join(suffix)},
        }

    def test_explicit_profile_and_both_pins_cannot_select_a_different_protocol(self):
        profiles = gate.source_profiles
        name = profiles.SEALED_APPARMOR
        self.assertEqual(profiles.selected(name), profiles.selected(profiles.CURRENT))
        self.assertIsNone(profiles.manager_scope(name))
        self.assertEqual(profiles.compiler_profile(profiles.selected(name)["compiler_image_sha256"]),
                         (profiles.CURRENT, profiles.selected(profiles.CURRENT)))
        manifest = Path("/opt/qualification-fixture/MANIFEST.json")
        expected = {"path": str(manifest), "sha256": "a"*64}
        self.assertEqual(gate.sealed_apparmor_selection(name, "sealed-v1", manifest, "a"*64),
                         expected)
        self.assertIsNone(gate.sealed_apparmor_selection(
            profiles.CURRENT, "sealed-v1", None, None))
        for selected, protocol, path, digest in (
            (name, "sealed-v1", None, None),
            (name, "sealed-v1", manifest, None),
            (name, "sealed-v1", None, "a"*64),
            (name, "sealed-v1", Path("relative.json"), "a"*64),
            (name, "sealed-v1", manifest, "a"*63),
            (name, "connected-exec-v2", manifest, "a"*64),
            (profiles.CURRENT, "sealed-v1", manifest, "a"*64),
            (profiles.SYSTEM_MANAGER_INSTALLED, "sealed-v1", manifest, "a"*64),
        ):
            with self.subTest(selection=selected, protocol=protocol, path=path, digest=digest):
                with self.assertRaises(ValueError):
                    gate.sealed_apparmor_selection(selected, protocol, path, digest)

    def test_preflight_binds_runtime_manifest_manager_birth_and_nonexecution_scope(self):
        runtime = Path("/normal/Runtime")
        installation = {"path": "/opt/fixture/MANIFEST.json", "sha256": "a"*64}
        original = self.fixture(runtime)
        observed = gate.assess_sealed_apparmor_preflight(
            original, runtime, "b"*40, "c"*40, installation)
        self.assertEqual(observed["manager_identity"],
            {"pid": 123, "ppid": "1", "pgid": "123", "start_ticks": "456",
             "profile": original["profile_name"] + " (enforce)"})
        mutations = [
            lambda value: value.update(status="PASS"),
            lambda value: value.update(manifest_sha256="d"*64),
            lambda value: value["runtime"].update(commit="d"*40),
            lambda value: value["runtime"].update(root="/different/Runtime"),
            lambda value: value.update(closure_errors=[{"error": "changed"}]),
            lambda value: value.update(elapsed_seconds=21),
            lambda value: value.update(inputs_before={}),
            lambda value: value["manager"].update(pid=True),
            lambda value: value["manager"].update(profile="unconfined"),
            lambda value: value["manager"].update(proc_stat="124 (systemd) invalid"),
        ]
        for field in ("native_execution_performed", "original_eight_cases_qualified",
                      "whole_worker_qualified", "policy_changes_performed"):
            mutations.append(lambda value, field=field: value.update({field: True}))
            mutations.append(lambda value, field=field: value.update({field: 0}))
        for index, change in enumerate(mutations):
            value = deepcopy(original)
            change(value)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                gate.assess_sealed_apparmor_preflight(
                    value, runtime, "b"*40, "c"*40, installation)
        self.assertEqual(original, self.fixture(runtime))

    def test_final_preflight_change_refuses_without_masking_an_original_failure(self):
        for first_error in (None, ValueError("original environment failure")):
            with self.subTest(original_error=first_error), tempfile.TemporaryDirectory() as temporary:
                runtime = Path(temporary).resolve()
                output = runtime / "qualification"
                argv = [str(Path(gate.__file__)), "--runtime", str(runtime),
                    "--expected-runtime", "b"*40, "--output", str(output), "--probe-only",
                    "--source-profile", gate.source_profiles.SEALED_APPARMOR,
                    "--sealed-apparmor-installation", "/opt/fixture/MANIFEST.json",
                    "--sealed-apparmor-installation-sha256", "a"*64]
                before = {"manager_identity": {"start_ticks": "456"}}
                after = {"manager_identity": {"start_ticks": "457"}}
                with patch.object(sys, "argv", argv), \
                     patch.object(gate, "checkout", return_value={"tree": "c"*40}), \
                     patch.object(gate, "sealed_apparmor_preflight",
                                  side_effect=[before, after]) as preflight, \
                     patch.object(gate, "environment_probe",
                                  return_value={"status": "ENVIRONMENT_UNAVAILABLE"},
                                  side_effect=first_error), \
                     patch.object(gate, "development_bootstrap") as native, \
                     redirect_stdout(io.StringIO()):
                    expected = ("original environment failure" if first_error is not None
                                else "installation, inputs or manager birth changed")
                    with self.assertRaisesRegex(ValueError, expected) as caught:
                        gate.main()
                if first_error is not None:
                    self.assertIs(caught.exception, first_error)
                native.assert_not_called()
                self.assertEqual([call.args[-1] for call in preflight.call_args_list],
                                 ["before", "after"])
                report = json.loads((output / "REPORT.json").read_bytes())
                self.assertEqual(report["status"], "FAILED")
                self.assertEqual(report["steps"], [])
                self.assertEqual(len(report["closure_errors"]), 1)
                self.assertFalse(report["full_hia_business_worker_qualified"])


if __name__ == "__main__":
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(cls)
        for cls in (HostedWorkerQualificationTests,ManagerQualificationTests,InstalledManagerQualificationTests,
                    SealedAppArmorQualificationTests))
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected > 0 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
