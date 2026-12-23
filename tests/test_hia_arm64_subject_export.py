#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source/metadata controls, never an MCP, native-owner or device qualification.

The worker and supervisor records below are deliberately synthetic metadata.
They test refusal of broken bindings; no object, successful producer anchor,
native execution observation or portable subjects manifest is manufactured.
"""
from __future__ import annotations

from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1
import importlib.util
from pathlib import Path
import tempfile
from threading import Barrier, Event, Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch


PATH = Path(__file__).with_name("hia_arm64_subject_export.py")
SPEC = importlib.util.spec_from_file_location("hia_arm_subject_export_control", PATH)
export = importlib.util.module_from_spec(SPEC)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), export.__dict__)


class DiscoverySchedulingControls(unittest.TestCase):
    def test_first_session_finishes_before_independent_followers_overlap(self):
        gate = export.DiscoveryGate()
        entered, release = Event(), Event()
        followers_ready = Barrier(3)
        followers_overlap = Barrier(2)
        calls, calls_lock = [], Lock()

        def factory(client, *, prefix):
            with calls_lock:
                calls.append(client)
            if client == 0:
                entered.set()
                self.assertTrue(release.wait(5))
            else:
                followers_overlap.wait(5)
            return SimpleNamespace(client=client, prefix=prefix)

        def follower(index):
            followers_ready.wait(5)
            return gate.session(factory, index, prefix="original/lane-%d" % index)

        with ThreadPoolExecutor(max_workers=export.LANES) as executor:
            first = executor.submit(gate.session, factory, 0, prefix="original/lane-0")
            try:
                self.assertTrue(entered.wait(5))
                remaining = [executor.submit(follower, index) for index in (1, 2)]
                followers_ready.wait(5)
                with calls_lock:
                    self.assertEqual(calls, [0])
            finally:
                release.set()
            sessions = [first.result(timeout=5), *(future.result(timeout=5) for future in remaining)]
        self.assertEqual(sorted(calls), [0, 1, 2])
        self.assertEqual(len({id(session) for session in sessions}), export.LANES)
        for index, session in enumerate(sessions):
            self.assertEqual((session.client, session.prefix), (index, "original/lane-%d" % index))

    def test_failed_first_session_prevents_every_replacement_attempt(self):
        gate = export.DiscoveryGate()
        entered, release = Event(), Event()
        attempted = []

        def factory(client, *, prefix):
            attempted.append((client, prefix))
            entered.set()
            self.assertTrue(release.wait(5))
            raise ValueError("original initialization failed")

        with ThreadPoolExecutor(max_workers=export.LANES) as executor:
            first = executor.submit(gate.session, factory, 0, prefix="original/lane-0")
            try:
                self.assertTrue(entered.wait(5))
                remaining = [executor.submit(gate.session, factory, index,
                    prefix="original/lane-%d" % index) for index in (1, 2)]
            finally:
                release.set()
            with self.assertRaisesRegex(ValueError, "original initialization failed"):
                first.result(timeout=5)
            for future in remaining:
                with self.assertRaisesRegex(RuntimeError, "no replacement initialization"):
                    future.result(timeout=5)
        self.assertEqual(attempted, [(0, "original/lane-0")])
        with self.assertRaisesRegex(RuntimeError, "no replacement initialization"):
            gate.session(factory, 0, prefix="retry-is-not-authorized")


class ProducerProgressControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "progress.jsonl"
        self.progress = export.ProducerProgress(self.path, "arm64-apple-macos13")

    def test_parallel_lanes_keep_complete_ordered_observations(self):
        def lane(index):
            for stage in ("fixture_started", "candidate_imported", "object_emitted", "fixture_complete"):
                self.progress.record(stage, lane=index, fixture="fixed_fixture")
        with ThreadPoolExecutor(max_workers=export.LANES) as executor:
            list(executor.map(lane, range(export.LANES)))
        rows = [export.document(raw) for raw in self.path.read_bytes().splitlines()]
        self.assertEqual([row["sequence"] for row in rows], list(range(1, 13)))
        times = [int(row["elapsed_ns"]) for row in rows]
        self.assertEqual(times, sorted(times))
        self.assertGreaterEqual(times[0], 0)
        for row in rows:
            self.assertEqual(set(row), {"schema", "target", "stage", "sequence",
                                        "elapsed_ns", "lane", "fixture"})
            self.assertEqual(row["schema"], "hepta.runtime.arm64-producer-progress.v1")
            self.assertEqual(row["target"], "arm64-apple-macos13")
        self.assertEqual(self.progress.bytes, self.path.stat().st_size)

    def test_free_form_data_and_other_lanes_are_refused_before_write(self):
        for stage, fields in (("/private/request", {}), ([], {}),
                              ("fixture_started", {"lane": True}),
                              ("fixture_started", {"lane": export.LANES}),
                              ("fixture_started", {"fixture": "/private/token"}),
                              ("fixture_started", {"fixture": "x" * 65})):
            with self.subTest(stage=stage, fields=fields), self.assertRaisesRegex(RuntimeError, "closed progress"):
                self.progress.record(stage, **fields)
        self.assertEqual(self.path.read_bytes(), b"")

    def test_event_bound_preserves_the_existing_observations(self):
        for _ in range(export.ProducerProgress.MAX_EVENTS):
            self.progress.record("lane_started", lane=0)
        original = self.path.read_bytes()
        self.assertLessEqual(len(original), export.ProducerProgress.MAX_BYTES)
        with self.assertRaisesRegex(RuntimeError, "event bound"):
            self.progress.record("target_complete")
        self.assertEqual(self.path.read_bytes(), original)

    def test_changed_progress_is_not_appended_or_replaced(self):
        self.progress.record("target_started")
        self.path.write_bytes(b"changed observation\n")
        with self.assertRaisesRegex(RuntimeError, "progress file changed"):
            self.progress.record("source_verified")
        self.assertEqual(self.path.read_bytes(), b"changed observation\n")


def worker_metadata():
    pins = {"worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64}
    selection = {"label": "macos", "profile": "hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
                 "target": "arm64-apple-macos13", "format": "MACHO64"}
    operators = {"hosted_scalar_object_owner_profile": export.PROFILE}
    for index, role in enumerate(("core_admission", "lowering", "container", "json_decode", "json_canonical", "packet")):
        operators["hosted_scalar_object_" + role + "_manifest"] = "/qualification/owners/" + role + "/manifest.json"
        operators["hosted_scalar_object_" + role + "_manifest_sha256"] = str(index + 4) * 64
    config = export.runtime_configuration(hepta=Path("/qualification/hepta"),
        runtime_source=Path("/qualification/runtime"), output=Path("/qualification/output"),
        private=Path("/qualification/private"), inputs=Path("/qualification/inputs"),
        ssh_target="ssh://operator@127.0.0.1:22", pins=pins, selection=selection,
        operator_fields=operators, python="/usr/bin/python3.14")
    original = {"tool": "hia_emit", "arguments": {"request_key": "metadata-control/original-emit",
        "catalog_sha256": pins["catalog_sha256"], "context": {"id": "original-context", "sha256": "a" * 64},
        "candidate": {"id": "original-candidate", "sha256": "b" * 64}, "output_kind": "object",
        "codegen": {"kind": "canonical", "lowering_profile": {"id": "lowering", "sha256": "c" * 64}},
        "verification_receipts": []}, "response": {"status": "completed", "result": {"metadata_only": True}}}
    request = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
        "arguments": deepcopy(original["arguments"]), "profile_sha256": export.digest(export.encoded(config["hia_worker"])),
        "catalog_sha256": pins["catalog_sha256"]}
    request["request_sha256"] = export.digest(export.encoded(request))
    request_raw = export.wire(request)
    args = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
        "--state-root", "/qualification/private/worker-state",
        "--expected-worker-sha256", pins["worker_sha256"],
        "--expected-backend-sha256", pins["backend_sha256"],
        "--expected-catalog-sha256", pins["catalog_sha256"],
        "--artifact-root", "/qualification/inputs",
        "--hosted-scalar-object-profile", selection["profile"]]
    for key, value in operators.items():
        args.extend(["--" + key.replace("_", "-"), value])
    args.append("--request-json-stdin")
    job = "/qualification/private/owner-state/jobs/original-worker"
    process = {"job_id": "original-worker", "job_dir": job, "unit": "hepta-runtime-job-original-worker",
        "platform": "linux", "execution_mode": "operator", "executable": "/usr/bin/python3.14",
        "args": args, "cwd": "/qualification/hepta", "stdin_path": job + "/stdin.bin",
        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": export.digest(export.encoded(original["arguments"]))},
        "timeout_seconds": 120, "memory_max_bytes": 1073741824, "cpu_quota_percent": 100, "nice": 0}
    owner = {"id": "original-worker", "host": "loopback", "execution_mode": "operator",
        "unit": process["unit"], "remote_job_dir": job, "executable": process["executable"],
        "args": deepcopy(args), "cwd": process["cwd"], "env_keys": sorted(process["env"]),
        "idempotency_key": "hia-agent-" + export.digest(export.encoded({"tool": original["tool"],
                                                                      "key": original["arguments"]["request_key"]}))}
    bind_process(process, owner, request_raw)
    report = {"schema": "hia-agent-worker-report-v1", "complete": True, "tool": original["tool"],
        "request_sha256": request["request_sha256"], "profile_sha256": request["profile_sha256"],
        **pins, "response": deepcopy(original["response"])}
    return original, config, pins, owner, request_raw, process, report


def bind_process(process, owner, request_raw):
    binding = {key: process[key] for key in ("args", "cpu_quota_percent", "cwd", "env", "executable",
                                           "memory_max_bytes", "nice", "timeout_seconds")}
    binding.update(host="loopback", stdin=request_raw.decode())
    process["request_digest"] = owner["request_digest"] = export.digest(export.encoded(binding))


def check_worker(data):
    original, config, pins, owner, request_raw, process, report = data
    return export.validate_worker_binding(original, config, pins, owner, request_raw,
                                          export.wire(process), export.wire(report))


def owner_metadata():
    command = ["/usr/bin/python3.14", "-I", "-B", "/qualification/producer.py", "--produce-target"]
    arguments = {"command": command, "cwd": Path("/qualification"), "environment": {"LANG": "C.UTF-8"},
        "stdout_path": Path("/qualification/stdout.json"), "stderr_path": Path("/qualification/stderr.log"),
        "receipt_path": Path("/qualification/owner.json"), "implementation_sha256": "a" * 64}
    request = {"schema": "hepta.hia.selfhost-process-owner.v1", "command": command,
        "cwd": str(arguments["cwd"]), "env": arguments["environment"],
        "stdout_path": str(arguments["stdout_path"]), "stderr_path": str(arguments["stderr_path"]),
        "receipt_path": str(arguments["receipt_path"]), "implementation_sha256": "a" * 64,
        "qualification_seconds": 180, "cleanup_seconds": 3, "started_ns": 1000000000,
        "deadline_ns": 181000000000, "parent_pid": 123}
    request_raw = export.wire(request)
    receipt = {"schema": request["schema"], "status": "OWNED_PROCESS_COMPLETED", "returncode": 0,
        "timed_out": False, "exit_observed_before_deadline": True, "qualification_seconds": 180,
        "cleanup_seconds": 3, "supervisor_pid": 456, "request_sha256": export.digest(request_raw),
        "implementation_sha256": "a" * 64,
        "cleanup": {"complete": True, "leader_reaped": True, "observed_echild": True}}
    return request, receipt, arguments


def check_owner(request, receipt, arguments, *, supervisor_returncode=0):
    raw = export.wire(receipt)
    result = {**receipt, "supervisor_returncode": supervisor_returncode, "receipt_sha256": export.digest(raw)}
    export.accept_owned_result(result, raw, export.wire(request), **arguments)
    return result


class OriginalWorkerMetadataControls(unittest.TestCase):
    def test_original_byte_and_process_bindings(self):
        data = worker_metadata()
        checked = check_worker(data)
        self.assertEqual(checked["stdin_sha256"], export.digest(data[4]))
        self.assertEqual(checked["owner_id"], "original-worker")
        self.assertEqual(checked["worker_report_sha256"], export.digest(export.wire(data[6])))

    def test_reserialized_stdin_is_not_an_original_request(self):
        data = list(worker_metadata())
        data[4] += b" "
        with self.assertRaisesRegex(RuntimeError, "actual worker stdin"):
            check_worker(data)

    def test_rehashed_request_cannot_replace_original_mcp_arguments(self):
        data = list(worker_metadata())
        request = export.document(data[4])
        request["arguments"]["candidate"]["sha256"] = "f" * 64
        request["request_sha256"] = export.digest(export.encoded({key: value for key, value in request.items()
                                                                 if key != "request_sha256"}))
        data[4] = export.wire(request)
        with self.assertRaisesRegex(RuntimeError, "actual worker stdin"):
            check_worker(data)

    def test_different_original_owner_is_rejected(self):
        data = worker_metadata()
        data[3]["idempotency_key"] = "hia-agent-" + "0" * 64
        with self.assertRaisesRegex(RuntimeError, "original ordinary Runtime owner"):
            check_worker(data)

    def test_matching_forged_process_hashes_do_not_bind_actual_stdin(self):
        data = worker_metadata()
        data[3]["request_digest"] = data[5]["request_digest"] = "0" * 64
        with self.assertRaisesRegex(RuntimeError, "original Rust process request binding"):
            check_worker(data)

    def test_alternate_report_installation_or_helper_is_rejected(self):
        for field in ("backend_sha256", "native_helpers_sha256", "complete"):
            with self.subTest(field=field):
                data = worker_metadata()
                data[6][field] = False if field == "complete" else "f" * 64
                with self.assertRaisesRegex(RuntimeError, "original complete worker stdout"):
                    check_worker(data)

    def test_cli_substitution_is_not_ordinary_mcp_worker(self):
        data = worker_metadata()
        data[5]["args"][4] = "hepta.cli"
        data[3]["args"] = deepcopy(data[5]["args"])
        bind_process(data[5], data[3], data[4])
        with self.assertRaisesRegex(RuntimeError, "ordinary hosted Worker entry"):
            check_worker(data)

    def test_rehashed_larger_worker_limits_are_rejected(self):
        for field, value in (("timeout_seconds", 121), ("memory_max_bytes", 2147483648),
                             ("cpu_quota_percent", 200), ("nice", 1)):
            with self.subTest(field=field):
                data = worker_metadata()
                data[5][field] = value
                bind_process(data[5], data[3], data[4])
                with self.assertRaisesRegex(RuntimeError, "original resource limits"):
                    check_worker(data)

    def test_stdin_must_be_the_actual_owner_file(self):
        data = worker_metadata()
        data[5]["stdin_path"] = "/qualification/retained-copy/stdin.bin"
        with self.assertRaisesRegex(RuntimeError, "same-host worker directory"):
            check_worker(data)

    def test_different_selected_manifest_is_rejected(self):
        data = worker_metadata()
        args = data[5]["args"]
        args[args.index("--hosted-scalar-object-packet-manifest") + 1] = "/qualification/replacement/manifest.json"
        data[3]["args"] = deepcopy(args)
        bind_process(data[5], data[3], data[4])
        with self.assertRaisesRegex(RuntimeError, "six-owner Core-only selection"):
            check_worker(data)


class OriginalSupervisorMetadataControls(unittest.TestCase):
    def test_return_object_and_original_receipt_must_agree(self):
        request, receipt, arguments = owner_metadata()
        result = check_owner(request, receipt, arguments)
        result["supervisor_pid"] += 1
        with self.assertRaisesRegex(RuntimeError, "original supervisor receipt"):
            export.accept_owned_result(result, export.wire(receipt), export.wire(request), **arguments)

    def test_original_180_3_terminal_and_echild_are_mandatory(self):
        changes = [("status", "OWNER_FAILED"), ("returncode", 1), ("returncode", False),
            ("timed_out", True), ("exit_observed_before_deadline", False),
            ("qualification_seconds", 181), ("cleanup_seconds", 4),
            ("cleanup.complete", False), ("cleanup.leader_reaped", False), ("cleanup.observed_echild", False)]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                request, receipt, arguments = owner_metadata()
                if field.startswith("cleanup."):
                    receipt["cleanup"][field.split(".")[1]] = value
                else:
                    receipt[field] = value
                with self.assertRaisesRegex(RuntimeError, "original 180/3 producer owner"):
                    check_owner(request, receipt, arguments)

    def test_actual_supervisor_exit_is_mandatory(self):
        for code in (1, False, None):
            with self.subTest(code=code):
                with self.assertRaisesRegex(RuntimeError, "original 180/3 producer owner"):
                    check_owner(*owner_metadata(), supervisor_returncode=code)

    def test_rehashed_other_command_or_deadline_cannot_supply_an_anchor(self):
        for field, value in (("command", ["/usr/bin/true"]), ("deadline_ns", 182000000000)):
            with self.subTest(field=field):
                request, receipt, arguments = owner_metadata()
                request[field] = value
                receipt["request_sha256"] = export.digest(export.wire(request))
                with self.assertRaisesRegex(RuntimeError, "original producer command"):
                    check_owner(request, receipt, arguments)


class OriginalControllerLaneControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        # macOS temporary directories may be reached through the /var alias.
        # Resolve the fixture root; original-input path and link guards stay exact.
        self.root = Path(temporary.name).resolve(strict=True)
        self.output = self.root / "retained"
        self.output.mkdir()
        _, self.config, self.pins, *_rest = worker_metadata()
        self.config["state_dir"] = str(self.root / "controller-state")
        self.lanes, self.expected_ids, self.observed = [], {}, []
        for index in range(export.LANES):
            config = export.controller_lane_configuration(self.config, index)
            calls = [{"tool": "hia_describe", "arguments": {}, "response": {"status": "completed"}},
                {"tool": "hia_emit", "arguments": {"request_key": "metadata/lane-%d" % index},
                 "response": {"status": "completed"}}]
            jobs = Path(config["state_dir"]) / "jobs"
            jobs.mkdir(parents=True)
            self.expected_ids[index] = set()
            for number, key in enumerate(sorted(export.expected_owner_keys(calls, config, self.pins))):
                owner = {"id": "metadata-lane-%d-worker-%d" % (index, number), "idempotency_key": key}
                export.create_file(jobs / (owner["id"] + ".json"), export.wire(owner))
                self.expected_ids[index].add(owner["id"])
            self.lanes.append({"index": index, "config": config, "calls": calls})

    def open_transport(self, index):
        owner = self
        class MetadataTransport:
            def __init__(self):
                self.lane = index
                self.process = SimpleNamespace(returncode=None)
            def __enter__(self):
                owner.observed.append(index)
                return self
            def __exit__(self, *_args):
                self.process.returncode = 0
        return MetadataTransport()

    def status(self, transport, tool, arguments, _journal):
        self.assertEqual(tool, "process_status")
        self.assertEqual(arguments["host"], "loopback")
        self.assertIn(arguments["job_id"], self.expected_ids[transport.lane],
                      "recovery used a different controller's original job")
        return {"job_id": arguments["job_id"], "state": "succeeded", "exit_code": 0,
                "terminal_publication_confirmed": True}

    def observe(self, callback=None):
        return export.retain_terminal_inventory(SimpleNamespace(generic_call=callback or self.status),
            self.open_transport, self.lanes, self.pins, self.output)

    def test_only_controller_namespace_changes_across_lanes(self):
        original = export.wire(self.config)
        states = set()
        for index in range(export.LANES):
            selected = export.controller_lane_configuration(self.config, index)
            states.add(selected["state_dir"])
            selected["state_dir"] = self.config["state_dir"]
            self.assertEqual(export.wire(selected), original)
        self.assertEqual(len(states), export.LANES)
        self.assertEqual(export.wire(self.config), original)

    def test_invalid_lane_never_selects_a_different_owner(self):
        for index in (-1, export.LANES, True, "0"):
            with self.subTest(index=index), self.assertRaisesRegex(RuntimeError, "closed original controller lane"):
                export.controller_lane_configuration(self.config, index)

    def test_each_original_controller_is_reopened_for_its_own_complete_inventory(self):
        result = self.observe()
        self.assertEqual(sorted(self.observed), list(range(export.LANES)))
        self.assertEqual(result["workers"], 6)
        self.assertIs(result["all_original_worker_terminals_confirmed"], True)
        raw = export.read_original(self.output / "original-owner-inventory/terminals.json")
        self.assertEqual(result["original_terminals_sha256"], export.digest(raw))
        for owner in export.document(raw):
            self.assertIn(owner["owner_id"], self.expected_ids[owner["controller_lane"]])

    def test_dynamic_claims_preserve_each_chain_and_complete_original_owner_inventory(self):
        fixtures = [{"name": "metadata-fixture-%d" % index} for index in range(11)]
        pending = export.FixtureQueue(fixtures)
        first_claims = Barrier(export.LANES)
        stages = ("hia_artifact", "hia_candidate", "hia_verify", "hia_emit", "hia_read")

        def lane(index):
            selected = self.lanes[index]
            selected["calls"] = []
            claimed = []
            while True:
                fixture = pending.take()
                if fixture is None:
                    break
                if not claimed:
                    first_claims.wait(5)
                claimed.append(fixture)
                for stage in stages:
                    sequence = len(selected["calls"]) + 1
                    selected["calls"].append({"tool": stage, "arguments": {
                        "request_key": "metadata/lane-%d/%d" % (index, sequence),
                        "fixture": fixture["name"]}, "response": {"status": "completed"}})
            return claimed

        with ThreadPoolExecutor(max_workers=export.LANES) as executor:
            groups = list(executor.map(lane, range(export.LANES)))
        claimed = [fixture for group in groups for fixture in group]
        self.assertEqual(sorted(map(id, claimed)), sorted(map(id, fixtures)))
        self.assertEqual(len(claimed), 11)
        self.assertIsNone(pending.take())
        original_configs = [export.wire(item["config"]) for item in self.lanes]
        for selected, group in zip(self.lanes, groups):
            self.assertTrue(group)
            calls = selected["calls"]
            self.assertEqual([call["tool"] for call in calls], list(stages) * len(group))
            self.assertEqual([call["arguments"]["fixture"] for call in calls],
                [fixture["name"] for fixture in group for _ in stages])
            jobs = Path(selected["config"]["state_dir"]) / "jobs"
            for old in jobs.glob("*.json"):
                old.unlink()
            index = selected["index"]
            self.expected_ids[index] = set()
            for number, key in enumerate(sorted(export.expected_owner_keys(calls, selected["config"], self.pins))):
                owner = {"id": "metadata-lane-%d-worker-%d" % (index, number), "idempotency_key": key}
                export.create_file(jobs / (owner["id"] + ".json"), export.wire(owner))
                self.expected_ids[index].add(owner["id"])
        result = self.observe()
        self.assertEqual(result["workers"], 11 * len(stages))
        self.assertEqual([export.wire(item["config"]) for item in self.lanes], original_configs)
        self.assertEqual(sorted(self.observed), list(range(export.LANES)))
        terminals = export.document(export.read_original(self.output / "original-owner-inventory/terminals.json"))
        for owner in terminals:
            self.assertIn(owner["owner_id"], self.expected_ids[owner["controller_lane"]])

    def test_shared_controller_is_rejected_before_any_recovery(self):
        self.lanes[1]["config"]["state_dir"] = self.lanes[0]["config"]["state_dir"]
        with self.assertRaisesRegex(RuntimeError, "distinct original controllers"):
            self.observe()
        self.assertEqual(self.observed, [])

    def test_changed_worker_profile_is_rejected_before_any_recovery(self):
        self.lanes[1]["config"]["hia_worker"]["timeout_seconds"] += 1
        with self.assertRaisesRegex(RuntimeError, "unchanged Worker profile"):
            self.observe()
        self.assertEqual(self.observed, [])

    def test_owner_records_cannot_be_moved_between_controller_states(self):
        source = next((Path(self.lanes[0]["config"]["state_dir"]) / "jobs").glob("*.json"))
        source.rename(Path(self.lanes[1]["config"]["state_dir"]) / "jobs" / source.name)
        with self.assertRaisesRegex(RuntimeError, "original lane worker inventory"):
            self.observe()

    def test_one_missing_original_terminal_prevents_success(self):
        def missing(transport, tool, arguments, journal):
            result = self.status(transport, tool, arguments, journal)
            if transport.lane == 1:
                result["terminal_publication_confirmed"] = False
            return result
        with self.assertRaisesRegex(RuntimeError, "no confirmed successful terminal"):
            self.observe(missing)
        self.assertFalse((self.output / "original-owner-inventory/terminals.json").exists())


class IncrementalTerminalControls(unittest.TestCase):
    # Reuse only the explicitly synthetic owner fixture, not its test methods.
    setUp = OriginalControllerLaneControls.setUp
    open_transport = OriginalControllerLaneControls.open_transport
    status = OriginalControllerLaneControls.status

    def begin(self):
        self.directory = self.output / "original-owner-inventory"
        self.directory.mkdir()
        self.trackers = [export.LaneTerminalInventory(lane, self.pins, self.directory)
                         for lane in self.lanes]
        self.status_calls = []
        self.journals = 0

    def observe_lane(self, index, callback=None):
        def observed(transport, tool, arguments, journal):
            self.status_calls.append((index, arguments["job_id"]))
            return (callback or self.status)(transport, tool, arguments, journal)
        self.journals += 1
        with self.open_transport(index) as transport:
            with (self.directory / ("fixture-%d.jsonl" % self.journals)).open("xb") as journal:
                self.trackers[index].observe(SimpleNamespace(generic_call=observed), transport,
                    self.lanes[index]["calls"], journal)

    def observe_all(self):
        for index in range(export.LANES):
            self.observe_lane(index)

    def append_owner(self, index, name="next-fixture"):
        lane = self.lanes[index]
        call = {"tool": "hia_emit", "arguments": {"request_key": name},
                "response": {"status": "completed"}}
        key = next(iter(export.expected_owner_keys([call], lane["config"], self.pins)))
        ident = "metadata-lane-%d-%s" % (index, name)
        owner = {"id": ident, "idempotency_key": key}
        export.create_file(Path(lane["config"]["state_dir"]) / "jobs" / (ident + ".json"), export.wire(owner))
        lane["calls"].append(call)
        self.expected_ids[index].add(ident)
        return ident

    def finish(self):
        return export.finish_terminal_inventory(self.trackers, self.lanes, self.output)

    def test_all_new_originals_are_observed_once_and_final_inventory_is_complete(self):
        self.begin()
        self.observe_all()
        added = self.append_owner(0)
        self.observe_lane(0)
        self.observe_lane(0)
        result = self.finish()
        expected = {(index, ident) for index, ids in self.expected_ids.items() for ident in ids}
        self.assertEqual(set(self.status_calls), expected)
        self.assertEqual(len(self.status_calls), len(expected))
        self.assertIn((0, added), self.status_calls)
        self.assertEqual(result["workers"], 7)
        rows = export.document(export.read_original(self.directory / "terminals.json"))
        self.assertEqual({(row["controller_lane"], row["owner_id"]) for row in rows}, expected)

    def test_prior_owner_bytes_are_reread_even_without_new_requests(self):
        self.begin()
        self.observe_lane(0)
        source = Path(self.lanes[0]["config"]["state_dir"]) / "jobs"
        with patch.object(export, "read_original", wraps=export.read_original) as read:
            self.observe_lane(0)
        reread = {call.args[0] for call in read.call_args_list}
        self.assertTrue(set(source.glob("*.json")) <= reread)
        self.assertEqual(len(self.status_calls), 2)

    def test_appended_original_cannot_finish_without_its_own_terminal(self):
        self.begin()
        self.observe_all()
        self.append_owner(0)
        with self.assertRaisesRegex(RuntimeError, "no retained terminal observation"):
            self.finish()
        self.assertFalse((self.directory / "terminals.json").exists())

    def test_previous_fixture_terminal_cannot_supply_the_next_owner(self):
        self.begin()
        self.observe_lane(0)
        previous = self.status_calls[0][1]
        self.append_owner(0)
        def stale(transport, tool, arguments, journal):
            return {**self.status(transport, tool, arguments, journal), "job_id": previous}
        with self.assertRaisesRegex(RuntimeError, "no confirmed successful terminal"):
            self.observe_lane(0, stale)

    def test_replaced_original_bytes_are_rejected_after_successful_observation(self):
        self.begin()
        self.observe_all()
        path = next((Path(self.lanes[0]["config"]["state_dir"]) / "jobs").glob("*.json"))
        changed = export.document(export.read_original(path))
        changed["unexpected_replacement"] = True
        path.write_bytes(export.wire(changed))
        with self.assertRaisesRegex(RuntimeError, "identity changed after terminal observation"):
            self.finish()

    def test_retained_original_copy_mutation_is_rejected(self):
        self.begin()
        self.observe_all()
        ident = self.status_calls[0][1]
        (self.directory / (ident + ".json")).write_bytes(b'{"changed":true}\n')
        with self.assertRaisesRegex(RuntimeError, "identity changed after terminal observation"):
            self.finish()

    def test_removed_observed_owner_and_matching_request_cannot_shrink_inventory(self):
        self.begin()
        self.observe_all()
        lane = self.lanes[0]
        removed = lane["calls"].pop()
        key = next(iter(export.expected_owner_keys([removed], lane["config"], self.pins)))
        for path in (Path(lane["config"]["state_dir"]) / "jobs").glob("*.json"):
            if export.document(export.read_original(path))["idempotency_key"] == key:
                path.unlink()
        with self.assertRaisesRegex(RuntimeError, "observed original worker disappeared"):
            self.finish()

    def test_unrecorded_appended_job_cannot_enter_final_inventory(self):
        self.begin()
        self.observe_all()
        self.append_owner(1)
        self.lanes[1]["calls"].pop()
        with self.assertRaisesRegex(RuntimeError, "original lane worker inventory"):
            self.finish()

    def test_running_bad_exit_or_unconfirmed_status_never_becomes_an_observation(self):
        self.begin()
        for changes in ({"state": "running"}, {"exit_code": True}, {"exit_code": 1},
                        {"terminal_publication_confirmed": 1}, {"terminal_publication_confirmed": False}):
            def bad(transport, tool, arguments, journal):
                return {**self.status(transport, tool, arguments, journal), **changes}
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "no confirmed successful terminal"):
                self.observe_lane(0, bad)
            self.assertEqual(self.trackers[0].retained, {})

    def test_original_profile_drift_and_tracker_swap_refuse_finalization(self):
        self.begin()
        self.observe_all()
        self.trackers[0], self.trackers[1] = self.trackers[1], self.trackers[0]
        with self.assertRaisesRegex(RuntimeError, "lost their original lane binding"):
            self.finish()
        self.trackers[0], self.trackers[1] = self.trackers[1], self.trackers[0]
        self.lanes[0]["config"]["hia_worker"]["timeout_seconds"] += 1
        with self.assertRaisesRegex(RuntimeError, "unchanged Worker profile"):
            self.finish()

    def test_complete_eleven_fixture_trace_stays_within_original_128_event_cap(self):
        path = self.root / "progress.jsonl"
        progress = export.ProducerProgress(path, "arm64-apple-macos13")
        for stage in ("target_started", "source_verified", "owners_verified"):
            progress.record(stage)
        for lane in range(export.LANES):
            for stage in ("lane_started", "discovery_complete"):
                progress.record(stage, lane=lane)
        for index in range(11):
            for stage in ("fixture_started", "context_created", "source_uploaded", "candidate_imported",
                          "core_admitted", "object_emitted", "readback_complete", "business_workers_retained",
                          "fixture_complete", "fixture_terminals_confirmed"):
                progress.record(stage, lane=index % export.LANES, fixture="fixture_%d" % index)
        for lane in range(export.LANES):
            progress.record("lane_complete", lane=lane)
        for stage in ("terminal_inventory_started", "terminal_inventory_complete", "source_rechecked", "target_complete"):
            progress.record(stage)
        self.assertEqual(len(path.read_bytes().splitlines()), 126)
        self.assertEqual(export.ProducerProgress.MAX_EVENTS, 128)
        self.assertEqual((export.QUALIFICATION_SECONDS, export.CLEANUP_SECONDS, export.LANES), (180, 3, 3))


class BusinessTerminalAdoptionControls(unittest.TestCase):
    # These are synthetic metadata controls, not reusable terminal evidence.
    setUp = OriginalControllerLaneControls.setUp
    open_transport = OriginalControllerLaneControls.open_transport
    status = OriginalControllerLaneControls.status
    begin = IncrementalTerminalControls.begin
    observe_lane = IncrementalTerminalControls.observe_lane
    observe_all = IncrementalTerminalControls.observe_all
    finish = IncrementalTerminalControls.finish

    def capture(self, index):
        lane = self.lanes[index]
        original = deepcopy(lane["calls"][1])
        key = next(iter(export.expected_owner_keys([original], lane["config"], self.pins)))
        owners = self.trackers[index].snapshot(lane["calls"])
        ident, (path, raw, _owner) = next((ident, row) for ident, row in owners.items()
                                        if row[2]["idempotency_key"] == key)
        status = self.status(SimpleNamespace(lane=index), "process_status",
                             {"host": "loopback", "job_id": ident}, None)
        return [lane["config"], self.pins, lane["calls"], original, path, raw, status]

    def test_adopted_business_status_is_not_redispatched_and_inventory_stays_complete(self):
        self.begin()
        originals = {}
        for index in range(export.LANES):
            capture = self.capture(index)
            originals[capture[-1]["job_id"]] = deepcopy(capture[-1])
            self.trackers[index].adopt_business_capture(*capture)
            # The retained value cannot change with its caller's dictionary.
            capture[-1]["state"] = "changed-after-capture"
        self.observe_all()
        self.observe_all()
        result = self.finish()
        self.assertEqual(len(self.status_calls), export.LANES)
        self.assertTrue(all(ident not in originals for _, ident in self.status_calls))
        self.assertEqual(result["workers"], 6)
        rows = export.document(export.read_original(self.directory / "terminals.json"))
        self.assertEqual(len(rows), 6)
        for row in rows:
            if row["owner_id"] in originals:
                self.assertEqual(row["status"], originals[row["owner_id"]])

    def test_unconfirmed_unknown_wrong_job_or_forged_terminal_is_not_adopted(self):
        self.begin()
        capture = self.capture(0)
        bad = [None, {}, *({**capture[-1], **change} for change in (
            {"state": "running"}, {"state": "unknown"}, {"exit_code": True},
            {"exit_code": 1}, {"terminal_publication_confirmed": False},
            {"terminal_publication_confirmed": 1}, {"job_id": "another-original"}))]
        for status in bad:
            with self.subTest(status=status), self.assertRaisesRegex(RuntimeError, "no confirmed successful terminal"):
                self.trackers[0].adopt_business_capture(*capture[:-1], status)
            self.assertEqual(self.trackers[0].retained, {})
            self.assertEqual(list(self.directory.iterdir()), [])

    def test_other_lane_run_profile_or_installation_is_not_adopted(self):
        self.begin()
        capture = self.capture(0)
        alternatives = []
        other_run = deepcopy(capture[0])
        other_run["state_dir"] += "/another-run"
        alternatives.append((other_run, capture[1]))
        other_profile = deepcopy(capture[0])
        other_profile["hia_worker"]["timeout_seconds"] += 1
        alternatives.append((other_profile, capture[1]))
        alternatives.append((self.lanes[1]["config"], capture[1]))
        alternatives.append((capture[0], {**capture[1], "worker_sha256": "f" * 64}))
        for config, pins in alternatives:
            with self.subTest(config=config["state_dir"], pins=pins), self.assertRaisesRegex(
                    RuntimeError, "original lane or installation binding"):
                self.trackers[0].adopt_business_capture(config, pins, *capture[2:])
        with self.assertRaisesRegex(RuntimeError, "original lane or installation binding"):
            self.trackers[1].adopt_business_capture(*capture)
        self.assertTrue(all(not tracker.retained for tracker in self.trackers))

    def test_changed_request_owner_path_and_owner_bytes_are_not_adopted(self):
        self.begin()
        capture = self.capture(0)
        changed_call = deepcopy(capture[3])
        changed_call["response"]["unexpected"] = True
        with self.assertRaisesRegex(RuntimeError, "exact completed original lane request"):
            self.trackers[0].adopt_business_capture(*capture[:3], changed_call, *capture[4:])
        other_capture = self.capture(1)
        with self.assertRaisesRegex(RuntimeError, "exact original lane owner and request"):
            self.trackers[0].adopt_business_capture(*capture[:4], other_capture[4], *capture[5:])
        changed_owner = export.document(capture[5])
        changed_owner["other_observation"] = True
        with self.assertRaisesRegex(RuntimeError, "exact original lane owner and request"):
            self.trackers[0].adopt_business_capture(*capture[:5], export.wire(changed_owner), capture[6])
        self.assertEqual(self.trackers[0].retained, {})

    def test_original_and_retained_owner_changes_remain_rejected_after_adoption(self):
        self.begin()
        capture = self.capture(0)
        self.trackers[0].adopt_business_capture(*capture)
        for path in (capture[4], self.directory / (capture[-1]["job_id"] + ".json")):
            with self.subTest(path=path):
                changed = {**export.document(capture[5]), "replacement": True}
                path.write_bytes(export.wire(changed))
                try:
                    with self.assertRaisesRegex(RuntimeError, "identity changed after terminal observation"):
                        self.observe_lane(0)
                    with self.assertRaisesRegex(RuntimeError, "identity changed after terminal observation"):
                        self.trackers[0].finish(capture[2])
                finally:
                    path.write_bytes(capture[5])

    def test_adoption_cannot_shrink_original_inventory_or_supply_missing_workers(self):
        self.begin()
        capture = self.capture(0)
        self.trackers[0].adopt_business_capture(*capture)
        with self.assertRaisesRegex(RuntimeError, "no retained terminal observation"):
            self.trackers[0].finish(capture[2])
        capture[4].unlink()
        capture[2].remove(capture[3])
        with self.assertRaisesRegex(RuntimeError, "observed original worker disappeared"):
            self.trackers[0].finish(capture[2])

    def test_second_capture_cannot_replace_an_already_retained_terminal(self):
        self.begin()
        capture = self.capture(0)
        self.trackers[0].adopt_business_capture(*capture)
        with self.assertRaisesRegex(RuntimeError, "terminal was already retained"):
            self.trackers[0].adopt_business_capture(*capture)
        self.assertEqual(len(self.trackers[0].retained), 1)

    def test_real_retention_entry_adopts_only_after_original_byte_binding_checks(self):
        for valid_report in (True, False):
            with self.subTest(valid_report=valid_report), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(strict=True)
                original, config, pins, owner, request_raw, process, report = worker_metadata()
                config["state_dir"] = str(root / "controller")
                config["hosts"]["loopback"]["remote_state_dir"] = str(root / "remote")
                remote = root / "remote/jobs" / owner["id"]
                remote.mkdir(parents=True)
                owner["remote_job_dir"] = process["job_dir"] = str(remote)
                process["stdin_path"] = str(remote / "stdin.bin")
                jobs = Path(config["state_dir"]) / "jobs"
                jobs.mkdir(parents=True)
                export.create_file(jobs / (owner["id"] + ".json"), export.wire(owner))
                export.create_file(remote / "stdin.bin", request_raw)
                export.create_file(remote / "request.json", export.wire(process))
                retained = root / "inventory"
                retained.mkdir()
                tracker = export.LaneTerminalInventory({"index": 0, "config": config}, pins, retained)
                output = root / "fixture"
                output.mkdir()
                status = {"job_id": owner["id"], "state": "succeeded", "exit_code": 0,
                          "terminal_publication_confirmed": True}
                calls = [original]
                def selected(_transport, actual_config, actual_call, actual_pins, actual_output,
                             _journal, *, directory_name):
                    self.assertEqual((actual_config, actual_call, actual_pins), (config, original, pins))
                    directory = actual_output / directory_name
                    directory.mkdir()
                    if not valid_report:
                        report["worker_sha256"] = "f" * 64
                    export.create_file(directory / "stdout", export.wire(report))
                    return {"owner": owner, "status": status,
                            "capture": {"streams": {"stdout": {"path": "stdout"}}}}
                with (root / "journal").open("xb") as journal:
                    arguments = (SimpleNamespace(retain_selected_worker_report=selected), None,
                                 config, original, pins, output, journal, "business-worker")
                    if not valid_report:
                        with self.assertRaisesRegex(RuntimeError, "installation binding"):
                            export.retain_original_worker(*arguments, terminal_tracker=tracker, calls=calls)
                        self.assertEqual(tracker.retained, {})
                        continue
                    stdin, stdout, binding = export.retain_original_worker(
                        *arguments, terminal_tracker=tracker, calls=calls)
                self.assertEqual(stdin, request_raw)
                self.assertEqual(stdout, export.wire(report))
                self.assertEqual(binding["owner_id"], owner["id"])
                self.assertEqual(tracker.finish(calls)[0]["status"], status)


class RetainedByteControls(unittest.TestCase):
    def test_actual_equal_canonical_readbacks_share_one_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            raw = b'{"metadata_only":1}\n'
            first = export.retain_canonical(root, raw)
            inode = (root / first["path"]).stat().st_ino
            second = export.retain_canonical(root, bytes(bytearray(raw)))
            self.assertEqual(first, second)
            self.assertEqual((root / second["path"]).stat().st_ino, inode)
            different = export.retain_canonical(root, b'{"metadata_only":2}\n')
            self.assertNotEqual(first["path"], different["path"])
            self.assertEqual(len(list((root / "canonical").iterdir())), 2)

    def test_changed_original_canonical_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            row = export.retain_canonical(root, b"original\n")
            (root / row["path"]).write_bytes(b"changed!\n")
            with self.assertRaisesRegex(RuntimeError, "fixed portable input bytes changed"):
                export.retain_canonical(root, b"original\n")

    def test_symlink_and_hardlink_cannot_be_retained_originals(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            original, link = root / "original", root / "link"
            export.create_file(original, b"original\n")
            link.symlink_to(original)
            with self.assertRaisesRegex(RuntimeError, "canonical nonsymlink"):
                export.read_original(link)
            link.unlink()
            link.hardlink_to(original)
            with self.assertRaisesRegex(RuntimeError, "owned bounded ordinary"):
                export.read_original(original)

    def test_runtime_build_alias_keeps_complete_original_byte_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            original, alias = root / "runtime-build", root / "build-alias"
            raw = b"metadata-only build output\n"
            export.create_file(original, raw)
            alias.hardlink_to(original)
            self.assertEqual(export.runtime_binary_digest(original), export.digest(raw))
            alias.write_bytes(b"changed build output\n")
            self.assertNotEqual(export.runtime_binary_digest(original), export.digest(raw))
            with self.assertRaisesRegex(RuntimeError, "owned bounded ordinary"):
                export.read_original(original)

    def test_bundle_paths_and_original_size_bound_are_fixed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            for name, raw in (("../elsewhere", b"x"), ("/absolute", b"x"), ("member", b""),
                              ("too-large", b"x" * ((8 << 20) + 1))):
                with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "closed bounded portable"):
                    export.put_bundle(root, name, raw)
            self.assertEqual(list(root.iterdir()), [])

    def test_duplicate_json_never_disappears_during_parsing(self):
        with self.assertRaisesRegex(RuntimeError, "duplicate JSON key"):
            export.document(b'{"request_sha256":"first","request_sha256":"second"}')


class FullSourceControls(unittest.TestCase):
    REVIEWED_SOURCES = (
        "e271a4c6190bb50e8fc072303a56ba2090f61fbc",
        "3ddbff7718f24c51c1a7e6d506d8ba01b6b6880f",
        "6062ee0fff7d8d53db0021c006360c89d2f9debc",
        "2d69147fba56a459417a461ac4fb9e2bdcd40bf3",
        "647eb99e022723310a6fecd8cb4f3cb135ace266",
        "78dc7aff54ffa76d677ab5e316795b448fb1d78f",
    )

    def test_source_pair_selection_preserves_each_exact_revision(self):
        self.assertEqual(export.HEPTA_SOURCES, frozenset(self.REVIEWED_SOURCES))
        for commit in self.REVIEWED_SOURCES:
            self.assertEqual(export.selected_hepta_source(commit), commit)

    def test_unreviewed_or_implicit_source_cannot_select_a_pair(self):
        refused = (None, True, [], {}, "main", "HEAD", "1" * 40,
                   "refs/heads/work/hia-arm64", "647eb99e022723310a6fecd8cb4f3cb135ace267",
                   "78dc7aff54ffa76d677ab5e316795b448fb1d78e",
                   "1c85f6154f774ded300f8bdedad584b4d26944ae",
                   "96cf8b3f1d0a24d6eb5bc63300ad2d38eed0f043")
        refused += tuple(value for commit in self.REVIEWED_SOURCES
                         for value in (commit[:8], commit.upper(), commit + "\n"))
        for commit in refused:
            with self.subTest(commit=commit):
                with self.assertRaisesRegex(RuntimeError, "exact reviewed Hepta"):
                    export.selected_hepta_source(commit)

    def test_one_reviewed_pair_cannot_use_another_checkout(self):
        for selected, actual in ((selected, actual) for selected in self.REVIEWED_SOURCES
                                 for actual in self.REVIEWED_SOURCES if selected != actual):
            with self.subTest(selected=selected, actual=actual):
                with patch.object(export.subprocess, "check_output", return_value=actual + "\n") as git:
                    with self.assertRaisesRegex(RuntimeError, "source commit differs"):
                        export.full_source_manifest(Path("/metadata-only-unused-source"),
                                                    export.selected_hepta_source(selected))
                    git.assert_called_once()

    def check_snapshot(self, root, content):
        commit, tree = "1" * 40, "2" * 40
        blob = sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
        entries = ("100644 blob " + blob + "\ttracked.py\0").encode()
        def git(argv, **_kwargs):
            if "ls-tree" in argv:
                return entries
            return (tree if argv[-1] == "HEAD^{tree}" else commit) + "\n"
        with patch.object(export.subprocess, "check_output", side_effect=git):
            return export.full_source_manifest(root, commit)

    def test_full_source_records_actual_file_denominator_and_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, raw = Path(temporary).resolve(strict=True), b"VALUE = 1\n"
            export.create_file(root / "tracked.py", raw)
            identity, records = self.check_snapshot(root, raw)
            self.assertEqual(identity["files"], 1)
            self.assertEqual(identity["bytes"], len(raw))
            self.assertEqual(records["tracked.py"]["sha256"], export.digest(raw))

    def test_unchanged_git_metadata_does_not_hide_actual_source_edits(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, raw = Path(temporary).resolve(strict=True), b"VALUE = 1\n"
            export.create_file(root / "tracked.py", b"VALUE = 2\n")
            with self.assertRaisesRegex(RuntimeError, "actual source differs from Git"):
                self.check_snapshot(root, raw)

    def test_unchanged_bytes_do_not_hide_source_mode_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, raw = Path(temporary).resolve(strict=True), b"VALUE = 1\n"
            export.create_file(root / "tracked.py", raw)
            (root / "tracked.py").chmod(0o700)
            with self.assertRaisesRegex(RuntimeError, "actual source differs from Git"):
                self.check_snapshot(root, raw)

    def test_empty_tracked_sources_are_included_in_full_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            export.create_file(root / "tracked.py", b"")
            identity, records = self.check_snapshot(root, b"")
            self.assertEqual(identity["files"], 1)
            self.assertEqual(records["tracked.py"]["size"], 0)


class ExplicitCurrentPairControls(unittest.TestCase):
    """A separate reviewed exact source, without inheriting any producer result."""

    def test_current_selection_is_separate_from_the_six_legacy_sources(self):
        self.assertEqual(export.HEPTA_SOURCES, frozenset(FullSourceControls.REVIEWED_SOURCES))
        self.assertEqual(len(export.CURRENT_PAIR_HEPTA_SOURCES), 1)
        self.assertFalse(export.CURRENT_PAIR_HEPTA_SOURCES & export.HEPTA_SOURCES)
        selected = next(iter(export.CURRENT_PAIR_HEPTA_SOURCES))
        self.assertEqual(export.selected_hepta_source(selected), selected)

    def test_current_selection_rejects_implicit_and_nearby_revisions(self):
        selected = next(iter(export.CURRENT_PAIR_HEPTA_SOURCES))
        neighbour = selected[:-1] + ("1" if selected[-1] != "1" else "2")
        for value in (None, True, selected[:8], selected.upper(), selected + "\n", neighbour,
                      "current-source-pair-v1", "HEAD", "main", "refs/heads/main"):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "exact reviewed Hepta"):
                export.selected_hepta_source(value)

    def test_current_and_each_legacy_checkout_cannot_substitute_one_another(self):
        current = next(iter(export.CURRENT_PAIR_HEPTA_SOURCES))
        for legacy in FullSourceControls.REVIEWED_SOURCES:
            for selected, actual in ((current, legacy), (legacy, current)):
                with self.subTest(selected=selected, actual=actual), \
                        patch.object(export.subprocess, "check_output", return_value=actual + "\n") as git:
                    with self.assertRaisesRegex(RuntimeError, "source commit differs"):
                        export.full_source_manifest(Path("/metadata-only-unused-source"),
                                                    export.selected_hepta_source(selected))
                    git.assert_called_once()

    def test_current_selection_agrees_with_the_actual_tracked_runtime_pair(self):
        pair = export.document((PATH.resolve().parents[1] / "config/hia-source-pair.json").read_bytes())
        self.assertEqual(export.CURRENT_PAIR_HEPTA_SOURCES, frozenset({pair["hepta_source_sha"]}))
        self.assertIs(pair["production_activated"], False)


if __name__ == "__main__":
    unittest.main()
