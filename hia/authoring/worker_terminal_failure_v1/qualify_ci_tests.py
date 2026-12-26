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

    def test_systemd_255_user_controls_are_not_qualified_by_manager_readiness(self):
        for version in ("255", "255.4-1ubuntu8.16", "255 (255.4-1ubuntu8.16)"):
            for state in ("running", "degraded"):
                with self.subTest(version=version, state=state):
                    manager = gate.manager_properties(0,
                        ("Version=" + version + "\nSystemState=" + state + "\n").encode())
                    result = gate.user_manager_control_capabilities(manager)
                    self.assertEqual(result["manager_scope"], "user")
                    self.assertEqual(result["manager_version"], version)
                    self.assertEqual(result["status"], "REQUIRED_CONTROL_UNSUPPORTED")
                    self.assertEqual(result["ProtectControlGroups"]["requested_value"], "yes")
                    self.assertEqual(result["ProtectControlGroups"]["support"],
                                     "UNSUPPORTED_FOR_USER_MANAGER")
                    self.assertEqual(result["ProtectControlGroups"]["effective_kernel_observation"],
                                     "NOT_PERFORMED")
                    self.assertIs(result["AppArmorProfile"]["requested"], False)
                    self.assertIs(result["required_controls_qualified"], False)
                    self.assertIs(result["declared_properties_prove_enforcement"], False)
                    self.assertIs(result["sealed_worker_execution_proved"], False)

    def test_unreviewed_user_manager_versions_remain_unqualified(self):
        for version in ("254", "256", "259.1", "unknown", "255patched"):
            with self.subTest(version=version):
                result = gate.user_manager_control_capabilities({"Version": version,
                                                                "SystemState": "running"})
                self.assertEqual(result["status"], "REQUIRED_CONTROL_NOT_QUALIFIED")
                self.assertEqual(result["ProtectControlGroups"]["support"], "NOT_QUALIFIED")
                self.assertIsNone(result["documented_version"])
                self.assertIsNone(result["documentation"])
                self.assertIs(result["required_controls_qualified"], False)
                self.assertIs(result["sealed_worker_execution_proved"], False)

    def test_capability_input_cannot_substitute_configured_properties_for_observation(self):
        for manager in (None, {}, {"Version": "255", "SystemState": "running",
                                  "ProtectControlGroups": "yes"},
                        {"Version": "", "SystemState": "running"},
                        {"Version": 255, "SystemState": "running"},
                        {"Version": "255", "SystemState": "starting"}):
            with self.subTest(manager=manager), self.assertRaises(ValueError):
                gate.user_manager_control_capabilities(manager)

    def test_known_user_control_gap_preserves_readonly_probe_and_refuses_native_stages(self):
        uid = 1234
        runtime = Path("/run/user/1234")
        expected_command = ["/usr/bin/systemctl", "--user", "show", "--no-pager",
                            "--property=Version,SystemState"]
        import stat
        def fake_lstat(path):
            if path == runtime:
                return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700,
                    st_uid=uid, st_dev=1, st_ino=2)
            if path == runtime / "bus":
                return types.SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600,
                    st_uid=uid, st_dev=1, st_ino=3)
            raise AssertionError("unexpected metadata read")
        kernel = {"/proc/self/attr/current": b"unconfined\n",
                  "/proc/sys/vm/memfd_noexec": b"0\n",
                  "/proc/self/cgroup": b"0::/user.slice/fixture.scope\n"}
        observed = types.SimpleNamespace(returncode=0,
            stdout=b"Version=255.4-1ubuntu8.16\nSystemState=running\n", stderr=b"")
        with patch.object(gate.os, "getuid", return_value=uid), \
             patch.object(gate.os, "geteuid", return_value=uid), \
             patch.object(gate.os, "uname", return_value=types.SimpleNamespace(
                 release="synthetic-kernel", machine="x86_64")), \
             patch.object(gate.sys, "platform", "linux"), \
             patch.object(gate.sys, "version_info", (3, 11, 0)), \
             patch.object(gate.os, "memfd_create", create=True) as memfd, \
             patch.object(gate.os, "pidfd_open", create=True) as pidfd, \
             patch.object(gate.Path, "lstat", fake_lstat), \
             patch.object(gate.Path, "resolve", lambda path, strict=False: path), \
             patch.object(gate.Path, "is_file", lambda path:
                          str(path) == "/sys/fs/cgroup/cgroup.controllers"), \
             patch.object(gate.Path, "read_bytes", lambda path: kernel[str(path)]), \
             patch.object(gate.subprocess, "run", return_value=observed) as run:
            probe = gate.environment_probe()
        memfd.assert_not_called()
        pidfd.assert_not_called()
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], expected_command)
        self.assertEqual(run.call_args.kwargs["timeout"], 5)
        self.assertEqual(probe["status"], "ENVIRONMENT_UNAVAILABLE")
        self.assertEqual(probe["apparmor"]["text"], "unconfined\n")
        self.assertEqual(probe["memfd_noexec"]["text"], "0\n")
        self.assertIs(probe["unit_control_capabilities"]["required_controls_qualified"], False)
        for field in ("security_policy_changed", "user_manager_started",
                      "other_identity_selected", "sealed_worker_execution_proved"):
            self.assertIs(probe[field], False)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"; source.mkdir()
            output = root / "result"
            argv = [str(Path(gate.__file__)), "--runtime", str(source),
                    "--expected-runtime", "a" * 40, "--output", str(output)]
            with patch.object(sys, "argv", argv), \
                 patch.object(gate, "checkout", return_value={"commit": "a" * 40}), \
                 patch.object(gate, "environment_probe", return_value=probe), \
                 patch.object(gate, "development_bootstrap",
                              side_effect=AssertionError("native work must not start")) as native, \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(), 78)
            native.assert_not_called()
            report = json.loads((output / "REPORT.json").read_bytes())
            self.assertEqual(report["status"], "ENVIRONMENT_UNAVAILABLE")
            self.assertEqual(report["steps"], [])
            self.assertNotIn("qualification", report)
            self.assertEqual(json.loads((output / "ENVIRONMENT.json").read_bytes()), probe)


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


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HostedWorkerQualificationTests)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected > 0 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
