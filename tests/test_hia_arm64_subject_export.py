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
import ast
import importlib.util
import os
from pathlib import Path
import pwd
import socket
import sys
import tempfile
from threading import Barrier, Event, Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch


PATH = Path(__file__).with_name("hia_arm64_subject_export.py")
SPEC = importlib.util.spec_from_file_location("hia_arm_subject_export_control", PATH)
export = importlib.util.module_from_spec(SPEC)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), export.__dict__)


class ExplicitObservationTransportControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        self.socket_root = self.root / "sockets"
        self.socket_root.mkdir(mode=0o700)
        self.agent = socket.socket(socket.AF_UNIX)
        self.agent_path = self.private / "agent.sock"
        self.agent.bind(str(self.agent_path))
        self.agent_path.chmod(0o600)
        export.create_file(self.private / "host_key.pub", b"ssh-ed25519 AAAATEST metadata-only-control\n")
        known = self.private / "original-known-hosts"
        export.create_file(known, b"[127.0.0.1]:54321 ssh-ed25519 AAAATEST\n")
        user = pwd.getpwuid(os.geteuid()).pw_name
        self.ssh = SimpleNamespace(private=self.private, known=known, port=54321,
            target="ssh://" + user + "@127.0.0.1:54321",
            env={"PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": str(self.agent_path)})

    def tearDown(self):
        self.agent.close()
        self.temporary.cleanup()

    def prepare(self):
        return export.prepare_observation_transport(self.ssh, self.private, export.OBSERVATION_POOL,
            socket_root=self.socket_root)

    def invocation(self, selection):
        config = {"hosts": {"loopback": {"ssh_target": selection["ssh_target"]}}}
        return export.runtime_invocation(Path("/original/runtime"), self.root,
            self.root / "runtime-config.json", config, self.ssh.env, selection)

    def test_default_direct_keeps_original_command_and_environment(self):
        before = sorted(self.private.iterdir())
        self.assertIsNone(export.prepare_observation_transport(None, self.private, "direct"))
        arguments, environment = export.runtime_invocation(Path("/original/runtime"), self.root,
            self.root / "runtime-config.json", None, self.ssh.env)
        self.assertEqual(arguments, ["/original/runtime", "mcp", "--path", str(self.root),
                                    "--runtime-config", str(self.root / "runtime-config.json")])
        self.assertEqual(environment, self.ssh.env)
        self.assertEqual(sorted(self.private.iterdir()), before)

    def test_closed_mode_and_owned_disposable_fixture_are_required(self):
        for mode in (None, True, "auto", "pool", "file-observation-pool"):
            with self.subTest(mode=mode), self.assertRaisesRegex(RuntimeError, "closed observation transport"):
                export.prepare_observation_transport(self.ssh, self.private, mode)
        with self.assertRaisesRegex(RuntimeError, "owned disposable SSH"):
            export.prepare_observation_transport(SimpleNamespace(), self.private, export.OBSERVATION_POOL)
        self.assertFalse((self.private / "observation-pool").exists())

    def test_three_original_lanes_explicitly_select_only_job_observations(self):
        selection = self.prepare()
        original_environment = dict(self.ssh.env)
        with ThreadPoolExecutor(max_workers=export.LANES) as executor:
            observed = list(executor.map(lambda _: self.invocation(selection), range(export.LANES)))
        self.assertEqual(len(observed), 3)
        for command, environment in observed:
            self.assertEqual(command[-2:], ["--runtime-observation-pool-profile", selection["profile"]])
            self.assertNotIn("--runtime-file-observation-pool", command)
            self.assertEqual(environment["SSH_AUTH_SOCK"], original_environment["SSH_AUTH_SOCK"])
            self.assertEqual(environment["PATH"], selection["wrapper_directory"] + ":" + original_environment["PATH"])
        self.assertEqual(self.ssh.env, original_environment)
        self.assertEqual(export.QUALIFICATION_SECONDS, 180)
        self.assertEqual(export.CLEANUP_SECONDS, 3)
        export.close_observation_transport(selection, self.ssh.env)
        self.assertFalse(Path(selection["socket_parent"]["path"]).exists())

    def test_profile_drift_refuses_open_and_recovery(self):
        selection = self.prepare()
        self.invocation(selection)
        profile = Path(selection["profile"])
        original = profile.read_bytes()
        profile.write_bytes(original.replace(b'"allow_bounded_cached_authentication":true',
                                             b'"allow_bounded_cached_authentication":false'))
        with self.assertRaisesRegex(RuntimeError, "observation input changed"):
            self.invocation(selection)
        self.assertNotEqual(profile.read_bytes(), original)

    def test_changed_input_mode_is_not_hidden_by_equal_bytes(self):
        selection = self.prepare()
        config = Path(selection["files"][1]["path"])
        original = config.read_bytes()
        config.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "observation input changed"):
            self.invocation(selection)
        self.assertEqual(config.read_bytes(), original)

    def test_rehashed_alias_cannot_change_original_loopback_identity(self):
        selection = self.prepare()
        config = Path(selection["files"][1]["path"])
        config.write_bytes(config.read_bytes().replace(b"HostName 127.0.0.1", b"HostName 192.0.2.1"))
        selection["files"][1] = export.observation_file(config)
        with self.assertRaisesRegex(RuntimeError, "alias or fixed direct wrapper"):
            self.invocation(selection)

    def test_rehashed_wrapper_cannot_add_commands_or_fallback(self):
        selection = self.prepare()
        wrapper = Path(selection["files"][3]["path"])
        wrapper.write_bytes(wrapper.read_bytes() + b"/usr/bin/true\n")
        selection["files"][3] = export.observation_file(wrapper)
        with self.assertRaisesRegex(RuntimeError, "alias or fixed direct wrapper"):
            self.invocation(selection)

    def test_rehashed_known_host_cannot_replace_original_host_key(self):
        selection = self.prepare()
        known = Path(selection["files"][2]["path"])
        known.write_bytes(known.read_bytes().replace(b"AAAATEST", b"AAAACHANGED"))
        selection["files"][2] = export.observation_file(known)
        with self.assertRaisesRegex(RuntimeError, "alias or fixed direct wrapper"):
            self.invocation(selection)

    def test_agent_path_environment_and_identity_remain_original(self):
        selection = self.prepare()
        environment = {**self.ssh.env, "SSH_AUTH_SOCK": str(self.private / "another-agent")}
        with self.assertRaisesRegex(RuntimeError, "agent, host key or socket owner changed"):
            export.check_observation_transport(selection, environment, selection["ssh_target"])
        self.agent_path.unlink()
        with socket.socket(socket.AF_UNIX) as replacement:
            replacement.bind(str(self.agent_path))
            self.agent_path.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, "agent, host key or socket owner changed"):
                self.invocation(selection)

    def test_nonempty_socket_parent_is_retained_without_recursive_cleanup(self):
        selection = self.prepare()
        parent = Path(selection["socket_parent"]["path"])
        marker = parent / "still-owned"
        export.create_file(marker, b"metadata-only-live-owner\n")
        with self.assertRaisesRegex(RuntimeError, "not empty after Runtime shutdown"):
            export.close_observation_transport(selection, self.ssh.env)
        self.assertEqual(marker.read_bytes(), b"metadata-only-live-owner\n")

    def test_replaced_socket_parent_is_never_removed(self):
        selection = self.prepare()
        parent = Path(selection["socket_parent"]["path"])
        original = parent.with_name(parent.name + "-original")
        parent.rename(original)
        parent.mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError, "agent, host key or socket owner changed"):
            export.close_observation_transport(selection, self.ssh.env)
        self.assertTrue(parent.is_dir())
        self.assertTrue(original.is_dir())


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

    def test_all_original_fixture_events_and_final_reader_events_fit_original_bound(self):
        for stage in ("target_started", "source_verified", "owners_verified"):
            self.progress.record(stage)
        for lane in range(export.LANES):
            for stage in ("lane_started", "discovery_complete", "lane_complete"):
                self.progress.record(stage, lane=lane)
        for fixture in range(11):
            for stage in ("fixture_started", "context_created", "source_uploaded", "candidate_imported",
                          "core_admitted", "object_emitted", "readback_complete", "business_workers_retained",
                          "fixture_complete"):
                self.progress.record(stage, lane=fixture % export.LANES, fixture="fixed_%d" % fixture)
        for stage in ("terminal_inventory_started", "terminal_inventory_complete",
                      "complete_source_check_started", "complete_source_check_complete",
                      "import_source_check_started", "import_source_check_complete",
                      "original_inputs_check_started", "original_inputs_check_complete",
                      "source_rechecked", "target_complete"):
            self.progress.record(stage)
        self.assertEqual(self.progress.events, 121)
        self.assertEqual(self.progress.MAX_EVENTS, 128)
        self.assertEqual(self.progress.MAX_BYTES, 64 << 10)


class ProducerTimingControls(unittest.TestCase):
    """Inert transport and real bounded files; no Worker is started."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / "timing.jsonl"
        self.now = 1000000000
        self.timing = export.ProducerTiming(self.path, "arm64-apple-macos13", self.now,
            self.now + 180000000000, clock=lambda: self.now)

    def records(self):
        return [export.document(raw) for raw in self.path.read_bytes().splitlines()]

    def transport(self, lane=0, *, timing=None):
        control = self
        class Base:
            def __init__(self, command, *, env, timeout):
                self.command, self.env, self.timeout = command, env, timeout
                self.effects, self.requests = [], []
                self.response = {"status": "completed", "result": {"opaque": object()}}
                self.failure = None
                self.initialized = self.rpc("initialize", {}, deadline=timeout)

            def rpc(self, method, params, *, deadline=None):
                self.requests.append((method, params, deadline))
                control.now += 5
                if self.failure is not None:
                    raise self.failure
                if method == "tools/list":
                    return {"tools": []}
                return {"structuredContent": self.response}

            def call(self, tool, arguments):
                self.effects.append((tool, arguments, self.timeout))
                return self.rpc("tools/call", {"name": tool, "arguments": arguments},
                                deadline=self.timeout)["structuredContent"]

            def list_tools(self):
                return self.rpc("tools/list", {}, deadline=self.timeout)["tools"]

            def close(self):
                self.closed = True

        command = ["inert-never-executed"]
        environment = {"PRIVATE_SENTINEL": "not-a-real-credential"}
        cls = export.observed_transport(Base, timing or self.timing, lane)
        return cls(command, env=environment, timeout=180), command, environment

    def test_exact_parameters_results_deadlines_and_original_exception_are_preserved(self):
        transport, command, environment = self.transport()
        self.assertIs(transport.command, command)
        self.assertIs(transport.env, environment)
        self.assertEqual(transport.list_tools(), [])
        arguments = {"request_key": "private-key-not-to-be-recorded", "source": object()}
        response = transport.call("hia_candidate", arguments)
        self.assertIs(response, transport.response)
        self.assertIs(transport.effects[0][1], arguments)
        self.assertIs(transport.requests[-1][1]["arguments"], arguments)
        self.assertEqual([row[2] for row in transport.requests], [180, 180, 180])
        failure = TimeoutError("private-message-not-to-be-recorded")
        transport.failure = failure
        with self.assertRaises(TimeoutError) as raised:
            transport.call("hia_emit", arguments)
        self.assertIs(raised.exception, failure)
        self.assertEqual(len(transport.effects), 2)
        self.assertEqual(len(transport.requests), 4)
        transport.close()
        self.assertTrue(transport.closed)
        rows = self.records()
        self.assertEqual([row["sequence"] for row in rows], list(range(1, len(rows) + 1)))
        end = [row for row in rows if row["event"] == "raise"]
        self.assertEqual([(row["scope"], row["error"], row["status"]) for row in end],
                         [("rpc", "timeout", "unknown"), ("tool", "timeout", "unknown")])
        raw = self.path.read_bytes()
        for sentinel in (b"PRIVATE_SENTINEL", b"private-key", b"private-message", b"opaque",
                         b"inert-never-executed", b"not-a-real-credential"):
            self.assertNotIn(sentinel, raw)

    def test_observed_deadline_is_not_renewed_or_used_as_an_alternate_gate(self):
        transport, _, _ = self.transport()
        deadline = self.timing.deadline_ns
        for now, expected in ((deadline - 20, "before"), (deadline, "at_or_after")):
            self.now = now
            result = transport.call("hia_read", {})
            self.assertIs(result, transport.response)
            self.assertEqual(self.records()[-1]["deadline_state"], expected)
            self.assertEqual(self.timing.deadline_ns, deadline)
            self.assertEqual(transport.requests[-1][2], 180)
        transport.failure = TimeoutError("original deadline")
        with self.assertRaises(TimeoutError):
            transport.call("hia_read", {})
        self.assertEqual(self.records()[-1]["deadline_state"], "at_or_after")

    def test_three_lanes_and_original_172_call_shape_fit_without_an_observation_limit(self):
        fixture_tools = (["hia_artifact"] * 3 + ["hia_context", "hia_artifact", "hia_candidate",
                         "hia_verify", "hia_emit"] + ["hia_read"] * 6)
        def run(lane):
            transport = transports[lane]
            for tool in ["hia_describe"] + ["hia_read"] * 5:
                transport.call(tool, {})
            for _ in range(lane, 11, 3):
                for tool in fixture_tools:
                    transport.call(tool, {})
            # Observe, never launch, the corresponding original terminals.
            for _ in transport.effects:
                transport.rpc("tools/call", {"name": "process_status", "arguments": {}}, deadline=180)
            transport.close()
        # A real monotonic clock is shared under the writer lock in this case.
        started = export.time.monotonic_ns()
        other = self.root / "parallel.jsonl"
        self.timing = export.ProducerTiming(other, "arm64-apple-macos13", started, started + 180000000000)
        transports = [self.transport(lane)[0] for lane in range(export.LANES)]
        with ThreadPoolExecutor(max_workers=3) as executor:
            list(executor.map(run, range(3)))
        rows = [export.document(raw) for raw in other.read_bytes().splitlines()]
        self.assertEqual(sum(len(transport.effects) for transport in transports), 172)
        self.assertEqual(sum(row["scope"] == "tool" and row["event"] == "start" for row in rows), 172)
        self.assertEqual(sum(row["scope"] == "tool" and row["event"] == "return"
                             and row["status"] == "completed" for row in rows), 172)
        self.assertEqual([row["sequence"] for row in rows], list(range(1, len(rows) + 1)))
        self.assertTrue(self.timing.enabled)
        self.assertLess(len(other.read_bytes()), self.timing.MAX_BYTES)
        self.assertEqual((export.QUALIFICATION_SECONDS, export.CLEANUP_SECONDS, export.LANES), (180, 3, 3))

    def test_saturation_records_a_fixed_stop_without_suppressing_original_calls(self):
        for bound in ("MAX_EVENTS", "MAX_BYTES"):
            path = self.root / (bound + ".jsonl")
            timing = export.ProducerTiming(path, "arm64-apple-macos13", self.now, None,
                                           clock=lambda: self.now)
            setattr(timing, bound, 7 if bound == "MAX_EVENTS" else 1600)
            transport, _, _ = self.transport(timing=timing)
            for _ in range(12):
                self.assertIs(transport.call("hia_emit", {}), transport.response)
            self.assertEqual(len(transport.effects), 12)
            self.assertEqual(len(transport.requests), 13)
            self.assertFalse(timing.enabled)
            rows = [export.document(raw) for raw in path.read_bytes().splitlines()]
            self.assertEqual(rows[-1]["event"], "stopped")
            self.assertEqual(rows[-1]["reason"], "event_bound" if bound == "MAX_EVENTS" else "byte_bound")
            self.assertLessEqual(len(rows), timing.MAX_EVENTS)
            self.assertLessEqual(path.stat().st_size, timing.MAX_BYTES)

    def test_unsafe_output_and_clock_failures_disable_only_the_observer(self):
        for tamper in ("replace", "truncate", "hardlink", "symlink", "fifo", "mode", "clock"):
            path = self.root / (tamper + ".jsonl")
            timing = export.ProducerTiming(path, "arm64-apple-macos13", self.now, None,
                                           clock=lambda: self.now)
            transport, _, _ = self.transport(timing=timing)
            if tamper == "replace":
                path.rename(path.with_suffix(".original")); path.write_bytes(b"changed")
            elif tamper == "truncate":
                path.write_bytes(b"")
            elif tamper == "hardlink":
                os.link(path, path.with_suffix(".alias"))
            elif tamper == "symlink":
                path.rename(path.with_suffix(".original")); path.symlink_to(path.with_suffix(".original"))
            elif tamper == "fifo":
                path.unlink(); os.mkfifo(path, 0o600)
            elif tamper == "mode":
                path.chmod(0o666)
            else:
                timing.clock = lambda: (_ for _ in ()).throw(ValueError("inert clock refusal"))
            before = path.lstat()
            self.assertIs(transport.call("hia_candidate", {}), transport.response)
            self.assertFalse(timing.enabled)
            self.assertEqual(len(transport.effects), 1)
            after = path.lstat()
            self.assertEqual(export.stamp(before), export.stamp(after))
            # The FIFO is only created, lstat-observed, and unlinked; never opened.

    def test_incomplete_write_is_not_retried_and_never_changes_original_exception(self):
        transport, _, _ = self.transport()
        original_write = export.os.write
        written = []
        def short_write(fd, raw):
            written.append(raw)
            return original_write(fd, raw[:-1])
        failure = ValueError("original inert refusal")
        transport.failure = failure
        with patch.object(export.os, "write", side_effect=short_write):
            with self.assertRaises(ValueError) as raised:
                transport.call("hia_emit", {})
        self.assertIs(raised.exception, failure)
        self.assertEqual(len(written), 1)
        self.assertFalse(self.timing.enabled)
        self.assertFalse(self.path.read_bytes().endswith(b"\n"))

    def test_unrecognized_tool_and_response_fields_are_unknown_without_serializing_them(self):
        transport, _, _ = self.transport()
        for value in ({"status": "PRIVATE_STATUS"}, {"status": True}, {"content": "PRIVATE_BODY"}):
            transport.response = value
            self.assertIs(transport.call("PRIVATE_TOOL", {"PRIVATE_ARG": "PRIVATE_VALUE"}), value)
            self.assertEqual(self.records()[-1]["tool"], "other")
            self.assertEqual(self.records()[-1]["status"], "unknown")
        self.assertNotIn(b"PRIVATE_", self.path.read_bytes())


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


class OriginalReadAllocationControls(unittest.TestCase):
    """Read the complete admitted file while retaining every original guard."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.path = self.root / "original"
        self.raw = b"original owner metadata\n"
        export.create_file(self.path, self.raw)

    def observed_read(self, *, before=None, after=None, error=None, **options):
        original_fdopen = export.os.fdopen
        descriptors = []
        self.read_requests = []
        control = self

        def fdopen(descriptor, *args, **kwargs):
            stream = original_fdopen(descriptor, *args, **kwargs)
            descriptors.append(descriptor)

            class ObservedStream:
                def __enter__(self):
                    stream.__enter__()
                    return self

                def __exit__(self, *arguments):
                    return stream.__exit__(*arguments)

                def read(self, requested):
                    control.read_requests.append(requested)
                    if before is not None:
                        before()
                    if error is not None:
                        raise error
                    raw = stream.read(requested)
                    if after is not None:
                        after()
                    return raw

            return ObservedStream()

        try:
            with patch.object(export.os, "fdopen", side_effect=fdopen):
                return export.read_original(self.path, **options)
        finally:
            for descriptor in descriptors:
                with self.assertRaises(OSError):
                    os.fstat(descriptor)

    def test_default_limit_reads_the_complete_admitted_size_and_one_extra_byte(self):
        self.assertEqual(self.observed_read(), self.raw)
        self.assertEqual(self.read_requests, [len(self.raw) + 1])
        self.assertEqual(export.MAX_FILE, 8 << 20)

    def test_large_build_limit_keeps_the_original_hardlink_custody(self):
        (self.root / "build-alias").hardlink_to(self.path)
        self.assertEqual(self.observed_read(limit=512 << 20, single_link=False), self.raw)
        self.assertEqual(self.read_requests, [len(self.raw) + 1])
        self.assertEqual(self.path.stat().st_nlink, 2)

    def test_empty_file_still_requires_explicit_empty_admission(self):
        self.path.write_bytes(b"")
        with self.assertRaisesRegex(RuntimeError, "owned bounded ordinary"):
            self.observed_read()
        self.assertEqual(self.read_requests, [])
        self.assertEqual(self.observed_read(empty=True), b"")
        self.assertEqual(self.read_requests, [1])

    def test_inclusive_size_limit_and_oversize_rejection_remain_exact(self):
        self.assertEqual(self.observed_read(limit=len(self.raw)), self.raw)
        self.assertEqual(self.read_requests, [len(self.raw) + 1])
        with patch.object(export.os, "open", side_effect=AssertionError("oversize opened")):
            with self.assertRaisesRegex(RuntimeError, "owned bounded ordinary"):
                export.read_original(self.path, limit=len(self.raw) - 1)

    def test_growth_after_descriptor_open_is_rejected(self):
        def grow():
            with self.path.open("ab") as stream:
                stream.write(b"additional bytes")
        with self.assertRaisesRegex(RuntimeError, "changed during read"):
            self.observed_read(before=grow)
        self.assertEqual(self.read_requests, [len(self.raw) + 1])

    def test_shrink_after_descriptor_open_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "changed during read"):
            self.observed_read(before=lambda: self.path.write_bytes(self.raw[:-1]))

    def test_same_size_changed_bytes_after_read_are_rejected(self):
        def change():
            stamp = self.path.stat()
            self.path.write_bytes(b"X" + self.raw[1:])
            os.utime(self.path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1))
        with self.assertRaisesRegex(RuntimeError, "changed during read"):
            self.observed_read(after=change)

    def test_equal_byte_path_replacement_is_rejected(self):
        replacement = self.root / "replacement"
        export.create_file(replacement, self.raw)
        with self.assertRaisesRegex(RuntimeError, "changed during read"):
            self.observed_read(before=lambda: replacement.replace(self.path))
        self.assertEqual(self.path.read_bytes(), self.raw)

    def test_changed_metadata_with_equal_bytes_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "changed during read"):
            self.observed_read(after=lambda: self.path.chmod(0o400))
        self.assertEqual(self.path.read_bytes(), self.raw)

    def test_new_build_alias_after_open_is_rejected(self):
        (self.root / "build-alias").hardlink_to(self.path)
        with self.assertRaisesRegex(RuntimeError, "changed during read"):
            self.observed_read(single_link=False,
                before=lambda: (self.root / "later-alias").hardlink_to(self.path))

    def test_read_exception_still_closes_the_original_descriptor(self):
        with self.assertRaisesRegex(OSError, "original read refused"):
            self.observed_read(error=OSError("original read refused"))


class FinalSourceRecheckControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.core = self.root / "Core"
        self.runtime_source = self.root / "Runtime"
        self.core.mkdir(); self.runtime_source.mkdir()
        self.core_file = self.core / "source.py"
        export.create_file(self.core_file, b"SOURCE = 1\n")
        self.source_map = {"source.py": {"sha256": export.digest(self.core_file.read_bytes())}}
        self.source_identity = {"commit": "1" * 40, "tree": "2" * 40, "files": 1, "bytes": 11}
        self.sources = {"hepta": {"commit": "1" * 40, "tree": "2" * 40},
                        "runtime": {"commit": "3" * 40, "tree": "4" * 40}}
        self.imports = [{"files": 1, "source_sha256": "5" * 64},
                        {"files": 2, "source_sha256": "6" * 64}]
        self.raw = {"runtime": b"inert original runtime", "config": b"original config",
                    "cold": b"original cold record", "prepared": b"original preparation"}
        for name, raw in self.raw.items():
            export.create_file(self.root / name, raw)
        self.lanes = []
        for index in range(export.LANES):
            path = self.root / ("lane-%d" % index)
            raw = ("original lane %d" % index).encode()
            export.create_file(path, raw)
            self.lanes.append({"config_path": path, "config_raw": raw})
        self.request = {"runtime": str(self.root / "runtime"), "runtime_source": str(self.runtime_source),
            "hepta": str(self.core), "runtime_binary_sha256": export.digest(self.raw["runtime"]),
            "config_path": str(self.root / "config"), "cold_report": str(self.root / "cold"),
            "preparation_path": str(self.root / "prepared"), "preparation_sha256": export.digest(self.raw["prepared"])}
        self.prepared = {"test_fixture": True}
        self.inventory = {"all_original_worker_terminals_confirmed": True}
        self.calls = []; self.events = []; self.lock = Lock()
        self.progress = SimpleNamespace(record=self.events.append)
        self.support = SimpleNamespace(source_identity=self.identity, source_import_inventory=self.import_inventory)

    def note(self, name, path):
        with self.lock:
            self.calls.append((name, path))

    def manifest(self, root, expected):
        self.note("manifest", root)
        self.assertEqual((root, expected), (self.core, self.sources["hepta"]["commit"]))
        return deepcopy(self.source_identity), {"source.py": {"sha256": export.digest(self.core_file.read_bytes())}}

    def identity(self, root, expected):
        self.note("identity", root)
        self.assertEqual((root, expected), (self.runtime_source, self.sources["runtime"]["commit"]))
        # Preserve the real helper's internal inventory as well as its caller's
        # separate later inventory; this test does not authorize source reuse.
        self.support.source_import_inventory(root)
        return deepcopy(self.sources["runtime"])

    def import_inventory(self, root):
        self.note("imports", root)
        return deepcopy(self.imports[0 if root == self.core else 1])

    def preparation(self, support, path, expected):
        self.note("preparation", path)
        self.assertIs(support, self.support)
        export.require(expected == export.digest(export.read_original(path)), "original fixture preparation changed")
        return deepcopy(self.prepared)

    def recheck(self):
        with patch.object(export, "full_source_manifest", self.manifest), \
                patch.object(export, "inspect_preparation", self.preparation):
            export.recheck_target_inputs(self.support, self.request, inventory=self.inventory,
                source_identity=self.source_identity, source_map=self.source_map, sources=self.sources,
                imports=self.imports, config_raw=self.raw["config"], lanes=self.lanes,
                cold_raw=self.raw["cold"], prepared=self.prepared, progress=self.progress)

    def test_all_three_fresh_groups_run_concurrently_after_terminal_confirmation(self):
        barrier = Barrier(3)
        def progress(stage):
            with self.lock:
                self.events.append(stage)
            if stage.endswith("_started"):
                barrier.wait(5)
        self.progress = SimpleNamespace(record=progress)
        self.recheck()
        self.assertEqual(len(self.events), 6)
        self.assertEqual({stage[:-8] for stage in self.events if stage.endswith("_started")},
                         {"complete_source_check", "import_source_check", "original_inputs_check"})
        self.assertEqual(self.calls.count(("manifest", self.core)), 1)
        self.assertEqual(self.calls.count(("identity", self.runtime_source)), 1)
        self.assertEqual(self.calls.count(("imports", self.core)), 1)
        self.assertEqual(self.calls.count(("imports", self.runtime_source)), 2)
        self.assertEqual(self.calls.count(("preparation", self.root / "prepared")), 1)
        self.assertEqual((export.QUALIFICATION_SECONDS, export.CLEANUP_SECONDS, export.LANES), (180, 3, 3))

    def test_unknown_terminal_starts_no_final_reader(self):
        for value in (False, None, "true", 1):
            self.inventory["all_original_worker_terminals_confirmed"] = value
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "terminals must be confirmed"):
                self.recheck()
        self.assertEqual(self.calls, []); self.assertEqual(self.events, [])

    def test_later_core_byte_change_cannot_reuse_the_previous_manifest(self):
        self.recheck()
        self.core_file.write_bytes(b"SOURCE = 2\n")
        with self.assertRaisesRegex(RuntimeError, "complete Core source changed"):
            self.recheck()
        self.assertEqual(self.calls.count(("manifest", self.core)), 2)

    def test_changed_runtime_identity_or_either_import_inventory_is_refused(self):
        changed = {**self.sources["runtime"], "tree": "0" * 40}
        with patch.object(self.support, "source_identity", return_value=changed), \
                self.assertRaisesRegex(RuntimeError, "Runtime source or import inventory changed"):
            self.recheck()
        original = self.support.source_import_inventory
        for selected in (self.core, self.runtime_source):
            def changed_inventory(root):
                observed = original(root)
                if root == selected:
                    observed["source_sha256"] = "0" * 64
                return observed
            with self.subTest(root=selected), patch.object(self.support, "source_import_inventory", changed_inventory), \
                    self.assertRaisesRegex(RuntimeError, "Runtime source or import inventory changed"):
                self.recheck()

    def test_every_original_byte_and_preparation_check_remains_fresh(self):
        paths = [self.root / name for name in ("runtime", "config", "cold", "prepared")]
        paths += [row["config_path"] for row in self.lanes]
        for path in paths:
            before = path.read_bytes()
            path.write_bytes(before + b"changed")
            try:
                with self.subTest(path=path.name), self.assertRaises(RuntimeError):
                    self.recheck()
            finally:
                path.write_bytes(before)
        with patch.object(self, "preparation", return_value={"test_fixture": "changed"}), \
                self.assertRaisesRegex(RuntimeError, "six-owner inputs changed"):
            self.recheck()

    def test_failure_still_joins_other_original_readers_before_returning(self):
        entered, release_reader = Event(), Event()
        original = self.preparation
        def preparation(*args):
            entered.set()
            self.assertTrue(release_reader.wait(5))
            return original(*args)
        def failed_manifest(*args):
            raise RuntimeError("original manifest read failed")
        with patch.object(self, "preparation", preparation), patch.object(self, "manifest", failed_manifest), \
                ThreadPoolExecutor(max_workers=1) as caller:
            future = caller.submit(self.recheck)
            try:
                self.assertTrue(entered.wait(5))
                self.assertFalse(future.done(), "a failed reader must not abandon another active reader")
            finally:
                release_reader.set()
            with self.assertRaisesRegex(RuntimeError, "original manifest read failed"):
                future.result(5)


class FullSourceControls(unittest.TestCase):
    def test_source_pair_selection_preserves_each_exact_revision(self):
        for commit in ("e271a4c6190bb50e8fc072303a56ba2090f61fbc",
                       "3ddbff7718f24c51c1a7e6d506d8ba01b6b6880f",
                       "6062ee0fff7d8d53db0021c006360c89d2f9debc",
                       "2d69147fba56a459417a461ac4fb9e2bdcd40bf3",
                       "e3ff51605c1bb3cdfce11f734d9b73096b1fa20b",
                       "efbeb39027b18b8ac28270306b69e5f94f89b881",
                       "f066ca67032d79335116abbe2d049a420a5e37f8",
                       "7404591ae8cbc57ea5bbdc1e36bd3aca1ff4a631",
                       "33b52a51611db690e2693d859ec829313391d093",
                       "8ca044b89c74940a01f1d90cbb596bc2f302e01b",
                       "4d0d1523979203aec9e073302ca46d5bcdb7c10b"):
            self.assertEqual(export.selected_hepta_source(commit), commit)

    def test_unreviewed_or_implicit_source_cannot_select_a_pair(self):
        for commit in (None, True, [], {}, "main", "HEAD", "3ddbff77", "6062ee0", "1" * 40,
                       "3DDBFF7718F24C51C1A7E6D506D8BA01B6B6880F",
                       "6062EE0FFF7D8D53DB0021C006360C89D2F9DEBC",
                       "2d69147", "2D69147FBA56A459417A461AC4FB9E2BDCD40BF3",
                       "e3ff516", "E3FF51605C1BB3CDFCE11F734D9B73096B1FA20B",
                       "efbeb390", "EFBEB39027B18B8AC28270306B69E5F94F89B881",
                       "f066ca67", "F066CA67032D79335116ABBE2D049A420A5E37F8",
                       "7404591a", "7404591AE8CBC57EA5BBDC1E36BD3ACA1FF4A631",
                       "33b52a51", "33B52A51611DB690E2693D859EC829313391D093",
                       "8ca044b8", "8CA044B89C74940A01F1D90CBB596BC2F302E01B",
                       "4d0d1523", "4D0D1523979203AEC9E073302CA46D5BCDB7C10B",
                       "96cf8b3f1d0a24d6eb5bc63300ad2d38eed0f043"):
            with self.subTest(commit=commit):
                with self.assertRaisesRegex(RuntimeError, "exact reviewed Hepta"):
                    export.selected_hepta_source(commit)

    def test_one_reviewed_pair_cannot_use_another_checkout(self):
        reviewed = ("e271a4c6190bb50e8fc072303a56ba2090f61fbc",
                    "3ddbff7718f24c51c1a7e6d506d8ba01b6b6880f",
                    "6062ee0fff7d8d53db0021c006360c89d2f9debc",
                    "2d69147fba56a459417a461ac4fb9e2bdcd40bf3",
                       "e3ff51605c1bb3cdfce11f734d9b73096b1fa20b",
                       "efbeb39027b18b8ac28270306b69e5f94f89b881",
                       "f066ca67032d79335116abbe2d049a420a5e37f8",
                       "7404591ae8cbc57ea5bbdc1e36bd3aca1ff4a631",
                       "33b52a51611db690e2693d859ec829313391d093",
                       "8ca044b89c74940a01f1d90cbb596bc2f302e01b",
                       "4d0d1523979203aec9e073302ca46d5bcdb7c10b")
        for selected, actual in ((selected, actual) for selected in reviewed
                                 for actual in reviewed if selected != actual):
            with self.subTest(selected=selected, actual=actual):
                with patch.object(export.subprocess, "check_output", return_value=actual + "\n") as git:
                    with self.assertRaisesRegex(RuntimeError, "source commit differs"):
                        export.full_source_manifest(Path("/metadata-only-unused-source"),
                                                    export.selected_hepta_source(selected))
                    git.assert_called_once()

    def test_current_runtime_manifest_selects_an_explicit_reviewed_core(self):
        runtime = Path(__file__).resolve().parents[1]
        pair = export.document((runtime / "config/hia-source-pair.json").read_bytes())
        selected = pair["hepta_source_sha"]
        self.assertEqual(export.selected_hepta_source(selected), selected)
        self.assertEqual(export.selected_hepta_source(
            "b0a7ad3ff2c01f1f68e4b03461c470bca355343b"),
            "b0a7ad3ff2c01f1f68e4b03461c470bca355343b")

    def test_current_c553_cannot_consume_another_reviewed_checkout(self):
        current = "c55348220e0195db2ba6c14cf171e3a92dbe392d"
        previous = "b0a7ad3ff2c01f1f68e4b03461c470bca355343b"
        for selected, actual in ((current, previous), (previous, current)):
            with self.subTest(selected=selected, actual=actual):
                self.assertEqual(export.selected_hepta_source(selected), selected)
                with patch.object(export.subprocess, "check_output",
                                  return_value=actual + "\n") as git:
                    with self.assertRaisesRegex(RuntimeError, "source commit differs"):
                        export.full_source_manifest(Path("/metadata-only-unused-source"), selected)
                    git.assert_called_once()

    def test_current_c553_requires_its_complete_canonical_identity(self):
        current = "c55348220e0195db2ba6c14cf171e3a92dbe392d"
        self.assertEqual(export.selected_hepta_source(current), current)
        for value in (current[:8], current.upper(), " " + current, current + "\n",
                      current.encode("ascii"), current[:-1] + "0"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(RuntimeError, "exact reviewed Hepta"):
                    export.selected_hepta_source(value)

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




class OriginalOperationObservationControls(unittest.TestCase):
    """Synthetic transport controls; they do not qualify an actual Worker."""

    def setUp(self):
        self.now = 1000000000000
        self.wall = 2000000000000
        self.profile = {"catalog_sha256": "a" * 64, "state_root": "/inert-original-state"}
        self.arguments = {"catalog_sha256": "a" * 64, "request_key": "original/call",
                          "change": {"kind": "import", "format": "core-json",
                                     "source": {"id": "inert-source", "sha256": "b" * 64,
                                                "uri": "hia://inert"}}}
        self.effects, self.rpcs, self.journal = [], [], []
        self.domain = {"contract_version": "hepta.hia.agent-native.v1",
                       "request_id": "inert-original-result", "status": "completed", "result": {}}
        self.status = {"job_id": "original-worker", "launch_nonce": "c" * 32,
                       "state": "succeeded", "exit_code": 0, "cancelled": False, "timed_out": False,
                       "output_complete": True, "output_durable": True,
                       "terminal_publication_confirmed": True,
                       "log_synced": {"stdout": True, "stderr": True},
                       "log_truncated": {"stdout": False, "stderr": False},
                       "log_errors": {"stdout": None, "stderr": None}}
        self.delays = {}
        self.initial_override = None
        self.observed_changes = {}
        self.rpc_error = None
        self.transport = SimpleNamespace(timeout=180, call=self.call, rpc=self.rpc)

    def unknown(self, tool, arguments):
        body = {"schema": "hia-agent-worker-request-v1", "tool": tool,
                "arguments": arguments, "profile_sha256": export.digest(export.encoded(self.profile)),
                "catalog_sha256": self.profile["catalog_sha256"]}
        sha = export.digest(export.encoded(body))
        return {"contract_version": "hepta.hia.agent-native.v1", "request_id": "hia_" + sha,
                "status": "unknown", "error": {"code": "HIA_OBSERVATION_UNAVAILABLE",
                    "phase": "runtime_observation", "retry_action": "observe_original"},
                "operation": {"host": "loopback", "job_id": "original-worker",
                              "request_sha256": sha, "report_artifact": None}}

    def call(self, tool, arguments):
        self.effects.append((tool, deepcopy(arguments), self.transport.timeout))
        self.now += self.delays.get("original", 0)
        if isinstance(self.initial_override, BaseException):
            raise self.initial_override
        return deepcopy(self.initial_override if self.initial_override is not None
                        else self.unknown(tool, arguments))

    def rpc(self, method, params, *, deadline):
        self.rpcs.append((method, deepcopy(params), deadline))
        self.now += self.delays.get(params["name"], 0)
        if self.rpc_error is not None:
            raise self.rpc_error
        if params["name"] == "process_status":
            value = self.status
        else:
            self.assertEqual(params["name"], "process_observe_hia")
            value = {"schema": "hepta.hia.original-observation.v1", "observation_only": True,
                     "tool": params["arguments"]["tool"], "original": params["arguments"]["original"],
                     "status": self.domain["status"], "response": self.domain, **self.observed_changes}
        return {"isError": False, "structuredContent": deepcopy(value)}

    def observer(self, seconds=180):
        return export.OriginalOperationObserver(self.transport, self.profile,
            self.now + seconds * 1000000000, self.journal.append,
            clock=lambda: self.now, wall_clock=lambda: self.wall)

    def budget(self, age_seconds=0):
        return {"context": {"id": "original-context", "sha256": "d" * 64},
                "budget_ms": 60000, "context_dispatch_unix_ns": str(self.wall - 60000000000),
                "context_created_unix_ns": str(self.wall - age_seconds * 1000000000),
                "context_observed_unix_ns": str(self.wall)}

    def test_recovery_uses_one_original_call_and_two_readonly_tools(self):
        original = deepcopy(self.arguments)
        observer = self.observer()
        result = observer("hia_candidate", self.arguments)
        self.assertEqual(result, self.domain)
        self.assertEqual(self.arguments, original)
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(self.effects[0][:2], ("hia_candidate", original))
        self.assertEqual([x[1]["name"] for x in self.rpcs],
                         ["process_status", "process_observe_hia"])
        observed = self.rpcs[1][1]["arguments"]
        self.assertEqual(observed["arguments"], original)
        self.assertEqual(observed["original"]["job_id"], "original-worker")
        self.assertEqual(observed["original"]["launch_nonce"], "c" * 32)
        self.assertEqual(observed["timeout_seconds"], 30)
        self.assertEqual(self.transport.timeout, 180)
        self.assertEqual(observer.records, self.journal)
        self.assertEqual(observer.records[0]["response"]["status"], "unknown")
        self.assertEqual(observer.records[-1]["response"], result)
        result["status"] = "changed-after-return"
        self.assertEqual(observer.records[-1]["response"]["status"], "completed")

    def test_timing_preserves_original_recovery_and_late_refusal_without_extra_dispatch(self):
        control = self
        class Base:
            def __init__(self):
                self.timeout = 180
            def call(self, tool, arguments):
                return control.call(tool, arguments)
            def rpc(self, method, params, *, deadline=None):
                return control.rpc(method, params, deadline=deadline)
        with tempfile.TemporaryDirectory() as directory:
            for late in (False, True):
                self.effects.clear(); self.rpcs.clear(); self.journal.clear()
                self.delays["process_observe_hia"] = 180000000000 if late else 0
                path = Path(directory) / ("late.jsonl" if late else "complete.jsonl")
                timing = export.ProducerTiming(path, "arm64-apple-macos13", self.now,
                    self.now + 180000000000, clock=lambda: self.now)
                self.transport = export.observed_transport(Base, timing, 0)()
                observer = self.observer()
                if late:
                    with self.assertRaisesRegex(RuntimeError, "original observation deadline expired"):
                        observer("hia_candidate", self.arguments)
                else:
                    self.assertEqual(observer("hia_candidate", self.arguments), self.domain)
                self.assertEqual(len(self.effects), 1)
                self.assertEqual([row[1]["name"] for row in self.rpcs],
                                 ["process_status", "process_observe_hia"])
                self.assertEqual(self.transport.timeout, 180)
                rows = [export.document(line) for line in path.read_bytes().splitlines()]
                self.assertEqual([row["status"] for row in rows
                                  if row["scope"] == "tool" and row["event"] == "return"], ["unknown"])
                self.assertNotIn(b"request_key", path.read_bytes())

    def test_original_success_and_domain_rejection_do_not_trigger_observation(self):
        for status in ("completed", "rejected"):
            with self.subTest(status=status):
                self.setUp()
                self.initial_override = {**self.domain, "status": status}
                self.assertEqual(self.observer()("hia_candidate", self.arguments), self.initial_override)
                self.assertEqual(len(self.effects), 1)
                self.assertEqual(self.rpcs, [])
                self.assertEqual(self.journal, [])

    def test_unrelated_unknown_and_keyless_read_are_not_automatically_retried(self):
        for change in ("code", "phase", "retry_action", "request_key"):
            with self.subTest(change=change):
                self.setUp()
                response = self.unknown("hia_candidate", self.arguments)
                if change == "request_key":
                    del self.arguments["request_key"]
                else:
                    response["error"][change] = "unrelated"
                self.initial_override = response
                self.assertEqual(self.observer()("hia_candidate", self.arguments), response)
                self.assertEqual(len(self.effects), 1)
                self.assertEqual(self.rpcs, [])

    def test_changed_original_request_and_operation_refuse_before_lookup(self):
        for change in ("contract", "request_id", "digest", "host", "job_id", "arguments"):
            with self.subTest(change=change):
                self.setUp()
                self.initial_override = self.unknown("hia_candidate", self.arguments)
                if change == "contract":
                    self.initial_override["contract_version"] = "another-contract"
                elif change == "request_id":
                    self.initial_override["request_id"] = "another-request"
                elif change == "arguments":
                    self.arguments["request_key"] = "replacement/key"
                else:
                    key = {"digest": "request_sha256", "host": "host", "job_id": "job_id"}[change]
                    self.initial_override["operation"][key] = {"digest": "0" * 64,
                        "host": "another-host", "job_id": "../another-job"}[change]
                with self.assertRaisesRegex(RuntimeError, "original request or Worker"):
                    self.observer()("hia_candidate", self.arguments)
                self.assertEqual(len(self.effects), 1)
                self.assertEqual(self.rpcs, [])
                self.assertEqual(self.journal[0]["phase"], "original_unknown")

    def test_incomplete_or_failed_original_terminal_never_reaches_observer(self):
        changes = (("job_id", "other"), ("launch_nonce", "c" * 31), ("state", "running"),
                   ("exit_code", False), ("exit_code", 1), ("cancelled", True), ("timed_out", True),
                   ("output_complete", False), ("output_durable", False),
                   ("terminal_publication_confirmed", False),
                   ("log_synced", {"stdout": 1, "stderr": True}),
                   ("log_truncated", {"stdout": True, "stderr": False}),
                   ("log_errors", {"stdout": "lost", "stderr": None}))
        for key, value in changes:
            with self.subTest(key=key, value=value):
                self.setUp()
                self.status[key] = value
                with self.assertRaisesRegex(RuntimeError, "successful authoritative terminal"):
                    self.observer()("hia_candidate", self.arguments)
                self.assertEqual(len(self.effects), 1)
                self.assertEqual([row[1]["name"] for row in self.rpcs], ["process_status"])

    def test_rebound_or_inconsistent_observation_is_not_completion(self):
        changes = (("schema", "other"), ("observation_only", 1), ("tool", "hia_adopt"),
                   ("original", {"job_id": "another-job"}), ("status", "rejected"),
                   ("response", {"contract_version": "another-contract", "status": "completed"}))
        for key, value in changes:
            with self.subTest(key=key):
                self.setUp()
                self.observed_changes[key] = value
                with self.assertRaisesRegex(RuntimeError, "original bound response"):
                    self.observer()("hia_candidate", self.arguments)
                self.assertEqual(len(self.effects), 1)
                self.assertEqual(len(self.rpcs), 2)
                self.assertNotIn("original_observed", [row["phase"] for row in self.journal])

    def test_observed_domain_rejection_stays_rejected(self):
        self.domain["status"] = "rejected"
        result = self.observer()("hia_candidate", self.arguments)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(len(self.rpcs), 2)

    def test_original_exception_is_retained_and_transport_budget_restored(self):
        failure = ValueError("original transport failure")
        self.initial_override = failure
        observer = self.observer(12)
        with self.assertRaises(ValueError) as observed:
            observer("hia_candidate", self.arguments)
        self.assertIs(observed.exception, failure)
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(self.effects[0][2], 12)
        self.assertEqual(self.transport.timeout, 180)
        self.assertEqual(self.rpcs, [])

    def test_readonly_transport_exception_does_not_replay_effect(self):
        failure = ValueError("original status transport failure")
        self.rpc_error = failure
        with self.assertRaises(ValueError) as observed:
            self.observer()("hia_candidate", self.arguments)
        self.assertIs(observed.exception, failure)
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(len(self.rpcs), 1)
        self.assertEqual(self.journal[-1]["phase"], "error")

    def test_status_cost_is_subtracted_from_the_same_deadline(self):
        self.delays["process_status"] = 4250000000
        before = self.now
        self.observer(12)("hia_candidate", self.arguments)
        self.assertEqual(self.effects[0][2], 12)
        self.assertEqual(self.rpcs[1][1]["arguments"]["timeout_seconds"], 7)
        self.assertTrue(all(row[2] == (before + 12000000000) / 1000000000 for row in self.rpcs))

    def test_context_age_is_subtracted_before_both_original_call_and_observation(self):
        budget = self.budget(54)
        self.arguments["context"] = budget["context"]
        self.delays["process_status"] = 4250000000
        observer = self.observer()
        observer.bind_context(budget)
        observer("hia_candidate", self.arguments)
        self.assertEqual(self.effects[0][2], 6)
        self.assertEqual(self.rpcs[1][1]["arguments"]["timeout_seconds"], 1)

    def test_insufficient_remaining_time_never_launches_an_observation(self):
        for elapsed in (1, 1000000000):
            with self.subTest(elapsed=elapsed):
                self.setUp()
                self.delays["original"] = elapsed
                with self.assertRaisesRegex(RuntimeError, "remaining|deadline"):
                    self.observer(1)("hia_candidate", self.arguments)
                self.assertEqual(len(self.effects), 1)
                self.assertEqual(self.rpcs, [])

    def test_expired_and_unbound_contexts_refuse_before_original_dispatch(self):
        observer = self.observer(1)
        self.now += 1000000000
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            observer("hia_candidate", self.arguments)
        self.assertEqual(self.effects, [])
        self.setUp()
        observer = self.observer()
        budget = self.budget()
        observer.bind_context(budget)
        self.arguments["context"] = {**budget["context"], "id": "another-context"}
        with self.assertRaisesRegex(RuntimeError, "original bound context"):
            observer("hia_candidate", self.arguments)
        self.assertEqual(self.effects, [])

    def test_rebinding_same_context_cannot_renew_its_clock(self):
        observer = self.observer()
        budget = self.budget(54)
        observer.bind_context(budget)
        original_deadline = observer.context_deadline_ns
        self.now += 3000000000
        self.wall += 3000000000
        observer.bind_context(self.budget(54))
        self.assertEqual(observer.context_deadline_ns, original_deadline)

    def test_a_late_observer_response_cannot_become_success(self):
        self.delays["process_observe_hia"] = 12000000000
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            self.observer(12)("hia_candidate", self.arguments)
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(len(self.rpcs), 2)
        self.assertNotIn("original_observed", [row["phase"] for row in self.journal])

    def test_last_journal_cannot_return_success_after_original_deadline(self):
        observer = self.observer(12)
        deadline = observer.deadline_ns
        def journal(event):
            self.journal.append(deepcopy(event))
            if event["phase"] == "original_observed":
                self.now = deadline
        observer.journal = journal
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            observer("hia_candidate", self.arguments)
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(len(self.rpcs), 2)
        self.assertEqual(self.journal[-1]["phase"], "original_observed")
        self.assertEqual(self.journal[-1]["response"], self.domain)

    def test_owner_rpc_rejects_tool_errors_and_ambiguous_json(self):
        for raw in ({"isError": True, "structuredContent": self.status},
                    {"content": [{"type": "text", "text": "not-json"}]},
                    {"structuredContent": self.status, "content": [
                        {"type": "text", "text": '{"job_id":"another-job"}'}]}):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                export.OriginalOperationObserver._json_result(raw)
        raw = {"structuredContent": self.status, "content": [
            {"type": "text", "text": export.encoded(self.status).decode("utf-8")}]}
        self.assertEqual(export.OriginalOperationObserver._json_result(raw), self.status)

    def test_explicit_parent_deadline_is_canonical_bounded_and_not_renewed(self):
        with patch.object(export.time, "monotonic_ns", return_value=self.now):
            self.assertIsNone(export.producer_deadline({}))
            value = str(self.now + 12000000000)
            self.assertEqual(export.producer_deadline(
                {"qualification_deadline_monotonic_ns": value}), int(value))
            for invalid in (None, True, int(value), "0" + value, "+" + value,
                            value + "\n", str(self.now), str(self.now + 180000000001)):
                with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                    export.producer_deadline({"qualification_deadline_monotonic_ns": invalid})

    def test_d94_preserves_complete_identity_and_rejects_cross_source_checkout(self):
        current = "d94d3978bdfc7f20b91c9731b7a57807fd0179bd"
        previous = "c55348220e0195db2ba6c14cf171e3a92dbe392d"
        self.assertEqual(export.selected_hepta_source(current), current)
        for value in (current[:8], current.upper(), " " + current, current + "\n",
                      current.encode("ascii"), current[:-1] + "0"):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "exact reviewed Hepta"):
                export.selected_hepta_source(value)
        for selected, actual in ((current, previous), (previous, current)):
            with self.subTest(selected=selected), patch.object(export.subprocess, "check_output",
                                                              return_value=actual + "\n") as git:
                with self.assertRaisesRegex(RuntimeError, "source commit differs"):
                    export.full_source_manifest(Path("/metadata-only-unused-source"), selected)
                git.assert_called_once()



class OriginalToolDiscoveryShapeControls(unittest.TestCase):
    """Exercise the unmodified nested discovery body with inert transport data."""

    @classmethod
    def setUpClass(cls):
        deploy = PATH.parents[1] / "deploy"
        contract_spec = importlib.util.spec_from_file_location(
            "mcp_tool_contract", deploy / "mcp_tool_contract.py")
        contract = importlib.util.module_from_spec(contract_spec)
        with patch.dict(sys.modules, {"mcp_tool_contract": contract}):
            contract_spec.loader.exec_module(contract)
            catalog_spec = importlib.util.spec_from_file_location(
                "_arm_discovery_catalog_control", deploy / "hia_mcp_catalog.py")
            cls.catalog = importlib.util.module_from_spec(catalog_spec)
            catalog_spec.loader.exec_module(cls.catalog)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.counter = 0
        self.opened = []

    def tearDown(self):
        self.temporary.cleanup()

    def listing(self, *, observer=True):
        tools = self.catalog.registered_tools()
        if observer:
            tools.append({"name": "process_observe_hia"})
        return tools

    def transport(self, listing):
        selected = SimpleNamespace(initialized={}, protocol_records=[], closed=False,
            process=SimpleNamespace(returncode=0))
        selected.list_tools = lambda: listing
        selected.call = lambda *args, **kwargs: self.fail("discovery control dispatched a tool")
        selected.stderr = lambda: ""
        selected.close = lambda: setattr(selected, "closed", True)
        self.opened.append(selected)
        return selected

    def run_lane(self, listing, *, deadline=True):
        # Compile the complete original nested lane; no statement is removed,
        # rewritten, or replaced by a separately reimplemented guard.
        tree = ast.parse(PATH.read_bytes(), filename=str(PATH))
        producer = [node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "produce_target"]
        self.assertEqual(len(producer), 1)
        lanes = [node for node in producer[0].body
                 if isinstance(node, ast.FunctionDef) and node.name == "lane"]
        self.assertEqual(len(lanes), 1)
        selected = self.transport(listing)
        self.counter += 1
        output = self.root / ("lane-%d" % self.counter)
        output.mkdir(mode=0o700)
        events = []
        deadline_ns = export.time.monotonic_ns() + 180 * 1000000000 if deadline else None
        scope = dict(export.__dict__)
        scope.update(
            progress=SimpleNamespace(record=lambda *args, **kwargs: events.append((args, kwargs))),
            lanes=[{"output": output, "config": {
                "state_dir": str(output / "inert-controller"),
                "hia_worker": {"control": "no-worker-operation"}},
                "config_path": output / "inert-config.json", "config_raw": b"{}\n"}],
            selection={"target": "arm64-apple-macos13", "label": "macos"}, deadline_ns=deadline_ns,
            open_transport=lambda index: selected,
            verify_native=self.catalog.verify_native,
            support=SimpleNamespace(record=lambda stream, event: stream.write(export.wire(event))),
            ToolClient=lambda call, **kwargs: SimpleNamespace(records=[]),
            discovery=SimpleNamespace(session=lambda *args, **kwargs: object()),
            Session=object(), validate_discovery=lambda *args: None, pins={},
            pending_fixtures=SimpleNamespace(take=lambda: None), fixture_bytes={},
            bundle=output / "unused-bundle", hepta=output / "unused-core")
        exec(compile(ast.Module(body=[deepcopy(lanes[0])], type_ignores=[]),
                     str(PATH), "exec"), scope)
        try:
            result = scope["lane"](0)
        finally:
            self.last_capture = export.document((output / "capture.json").read_bytes())
        return result, selected, events

    def test_complete_flat_tool_list_reaches_original_observer_and_discovery(self):
        listing = self.listing()
        result, transport, events = self.run_lane(listing)
        self.assertEqual(result, ([], [], []))
        self.assertTrue(transport.closed)
        self.assertEqual(self.last_capture["status"], "CAPTURED")
        self.assertEqual(self.last_capture["tools_list"], listing)
        self.assertEqual(self.last_capture["original_observations"], [])
        self.assertIsNotNone(self.last_capture["qualification_deadline_monotonic_ns"])
        self.assertEqual([event[0][0] for event in events],
                         ["lane_started", "discovery_complete", "lane_complete"])

    def test_complete_flat_list_without_original_observer_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "explicit original-operation observer"):
            self.run_lane(self.listing(observer=False))
        self.assertTrue(self.opened[-1].closed)
        self.assertEqual(self.last_capture["status"], "HOLD")
        self.assertEqual(self.last_capture["subjects"], [])
        self.assertEqual(self.last_capture["original_business_workers"], [])

    def test_native_catalog_drift_remains_refused_before_original_observer(self):
        listing = self.listing()
        listing[0]["title"] += " changed"
        with self.assertRaisesRegex(ValueError, "reviewed definition"):
            self.run_lane(listing)
        self.assertTrue(self.opened[-1].closed)
        self.assertEqual(self.last_capture["status"], "HOLD")
        self.assertEqual(self.last_capture["original_observations"], [])

    def test_absent_parent_deadline_keeps_existing_flat_discovery_contract(self):
        listing = self.listing(observer=False)
        result, transport, _ = self.run_lane(listing, deadline=False)
        self.assertEqual(result, ([], [], []))
        self.assertTrue(transport.closed)
        self.assertIsNone(self.last_capture["qualification_deadline_monotonic_ns"])


class ExplicitExistingSSHConfigControls(unittest.TestCase):
    """Real fixed-policy admission with inert key bytes and no SSH process."""

    @classmethod
    def setUpClass(cls):
        cls.modules = {}
        for name in ("hia_native_helper_mcp_integration", "hia_private_local_ssh"):
            path = PATH.with_name(name + ".py")
            spec = importlib.util.spec_from_file_location("_arm_explicit_" + name, path)
            module = importlib.util.module_from_spec(spec)
            with patch.dict(sys.modules, {spec.name: module}):
                spec.loader.exec_module(module)
            cls.modules[name] = module

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.inputs = self.root / "ssh-inputs"
        self.inputs.mkdir(mode=0o700)
        self.private, self.output = self.root / "private", self.root / "output"
        self.private.mkdir(mode=0o700)
        self.output.mkdir(mode=0o700)
        self.user = pwd.getpwuid(os.geteuid()).pw_name
        self.target = "ssh://" + self.user + "@127.0.0.1:54321"
        self.config = self.inputs / "ssh_config"
        self.key = self.inputs / "client_key"
        self.known = self.inputs / "known_hosts"
        self.environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        fixture = self.modules["hia_private_local_ssh"]
        self.raw = fixture.client_config(self.inputs, self.user, 54321).encode()
        export.create_file(self.config, self.raw)
        export.create_file(self.key, b"synthetic-key-unit-test-only\n")
        export.create_file(self.known, b"[127.0.0.1]:54321 ssh-ed25519 AAAATEST\n")
        self.support = self.modules["hia_native_helper_mcp_integration"]

    def tearDown(self):
        self.temporary.cleanup()

    def selected(self, **kwargs):
        return export.existing_dev_ssh(self.support, self.private, self.output, self.environment,
            target=self.target, ssh_config_file=kwargs.get("config", self.config))

    def runtime(self, configured):
        return export.runtime_configuration(hepta=self.root / "Core", runtime_source=self.root / "Runtime",
            output=self.output, private=self.private, inputs=self.root / "programs",
            ssh_target=self.target, pins={"worker_sha256": "a" * 64},
            selection={"profile": "inert-selected-profile"},
            operator_fields={"control": "unchanged"}, python="/original/python",
            ssh_config_file=self.config if configured else None)

    def test_absent_option_keeps_the_original_observer_and_command(self):
        selected = self.selected(config=None)
        self.assertIs(type(selected), self.support.ExistingDevSSH)
        self.assertNotIn("-F", selected.argv())
        self.assertFalse(hasattr(selected, "ssh_config_inputs"))
        self.assertNotIn("ssh_config_file", self.runtime(False)["hosts"]["loopback"])

    def test_option_requires_explicit_existing_dev_direct_selection(self):
        argv = []
        for name in ("runtime", "runtime-source", "hepta", "cold-report", "output"):
            argv += ["--" + name, "/inert/" + name]
        for name in ("runtime-source", "runtime-binary-sha256", "hepta-source", "cold-report-sha256"):
            argv += ["--expected-" + name, "inert"]
        args = export.argument_parser().parse_args(argv)
        self.assertIsNone(export.selected_existing_ssh_config(args))
        args.existing_dev_ssh_config_file = self.config
        with self.assertRaisesRegex(RuntimeError, "existing-dev direct"):
            export.selected_existing_ssh_config(args)
        args.environment_profile = export.EXISTING_DEV_ENVIRONMENT
        self.assertEqual(export.selected_existing_ssh_config(args), self.config)
        args.observation_transport = export.OBSERVATION_POOL
        with self.assertRaisesRegex(RuntimeError, "existing-dev direct"):
            export.selected_existing_ssh_config(args)

    def test_fixed_existing_inputs_are_read_only_and_do_not_expose_key_bytes(self):
        before = {p.name: p.read_bytes() for p in self.inputs.iterdir()}
        with patch.object(self.support, "retained_selfhost_command",
                          side_effect=AssertionError("no process permitted")):
            selected = self.selected()
            selected.check_selection(observe_policy=False)
            evidence = selected.ssh_config_inputs.evidence()
            self.assertEqual(selected.close(), [])
        self.assertEqual({p.name: p.read_bytes() for p in self.inputs.iterdir()}, before)
        self.assertEqual(len(evidence["files"]), 3)
        self.assertFalse(evidence["authentication_created"])
        self.assertFalse(evidence["system_configuration_changed"])
        self.assertNotIn("synthetic-key", export.wire(evidence).decode())

    def test_original_probe_argv_and_runtime_select_the_same_explicit_file(self):
        original, selected = self.selected(config=None), self.selected()
        for describe in (False, True):
            before = original.argv(describe=describe)
            self.assertEqual(selected.argv(describe=describe),
                             [before[0], "-F", str(self.config), *before[1:]])
        ordinary, configured = self.runtime(False), self.runtime(True)
        self.assertEqual(configured["hosts"]["loopback"].pop("ssh_config_file"), str(self.config))
        self.assertEqual(configured, ordinary)
        self.assertEqual(self.environment, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})

    def test_dynamic_duplicate_and_extra_directives_refuse_before_a_probe(self):
        for suffix in (
            "Include /tmp/other", "Match exec /usr/bin/true", "ProxyCommand /usr/bin/true",
            "ProxyJump other", "LocalCommand /usr/bin/true", "KnownHostsCommand /usr/bin/true",
            "RemoteCommand /usr/bin/true", "IdentityFile /tmp/other",
            "LocalForward 9000:127.0.0.1:9000", "Host other", "SetEnv OTHER=yes"):
            with self.subTest(suffix=suffix):
                self.config.write_bytes(self.raw + suffix.encode() + b"\n")
                with patch.object(self.support, "retained_selfhost_command",
                                  side_effect=AssertionError("must refuse before SSH")):
                    with self.assertRaises(RuntimeError):
                        self.selected()

    def test_rebound_identity_or_weakened_policy_is_rejected(self):
        for old, new in (
            ("StrictHostKeyChecking yes", "StrictHostKeyChecking no"),
            ("IdentityAgent none", "IdentityAgent /tmp/agent.sock"),
            ("HostName 127.0.0.1", "HostName example.invalid"),
            ("User " + self.user, "User root"), ("Port 54321", "Port 054321"),
            ("Port 54321", "Port 22"), ("Port 54321", "Port 54322"),
            ("ControlMaster no", "ControlMaster auto"), ("Host *", "Host 127.0.0.1")):
            with self.subTest(change=(old, new)):
                self.config.write_bytes(self.raw.replace(old.encode(), new.encode()))
                with self.assertRaises(RuntimeError):
                    self.selected()
        self.config.write_bytes(self.raw)
        with self.assertRaisesRegex(RuntimeError, "canonical high-port"):
            export.ExistingSSHConfig(self.config, "existing-alias")

    def test_only_one_exact_ed25519_known_host_is_admitted(self):
        for raw in (
            b"[127.0.0.1]:54322 ssh-ed25519 AAAATEST\n",
            b"[127.0.0.1]:54321 ssh-rsa AAAATEST\n",
            b"[127.0.0.1]:54321 ssh-ed25519 AAAATEST\nanother ssh-ed25519 BBBB\n",
            b"[127.0.0.1]:54321 ssh-ed25519 !invalid\n"):
            with self.subTest(raw=raw):
                self.known.write_bytes(raw)
                with self.assertRaisesRegex(RuntimeError, "selected Ed25519"):
                    self.selected()

    def test_private_input_modes_aliases_and_bounds_are_enforced(self):
        original = self.key.read_bytes()
        for mode in ("symlink", "hardlink", "public", "oversized"):
            with self.subTest(mode=mode):
                if mode == "symlink":
                    self.key.rename(self.inputs / "saved")
                    self.key.symlink_to(self.inputs / "saved")
                elif mode == "hardlink":
                    os.link(self.key, self.inputs / "alias")
                elif mode == "public":
                    self.key.chmod(0o644)
                else:
                    self.key.write_bytes(b"x" * ((16 << 10) + 1))
                with self.assertRaises(RuntimeError):
                    self.selected()
                if mode == "symlink":
                    self.key.unlink()
                    (self.inputs / "saved").rename(self.key)
                elif mode == "hardlink":
                    (self.inputs / "alias").unlink()
                elif mode == "public":
                    self.key.chmod(0o600)
                else:
                    self.key.write_bytes(original)

    def test_credential_paths_cannot_escape_or_alias_each_other(self):
        for name in (self.key, self.known, self.config):
            changed = self.raw.replace(str(self.key).encode(), str(name).encode())
            if name == self.key:
                changed = self.raw.replace(str(self.key).encode(), b"/tmp/foreign-key")
            self.config.write_bytes(changed)
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                self.selected()

    def test_each_selected_file_remains_rejected_after_restoring_its_bytes(self):
        for path in (self.config, self.key, self.known):
            with self.subTest(path=path):
                selected = self.selected()
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(RuntimeError, "input changed"):
                    selected.check_selection(observe_policy=False)
                path.write_bytes(original)
                with self.assertRaisesRegex(RuntimeError, "input changed"):
                    selected.check_selection(observe_policy=False)

    def test_private_directory_and_original_inode_are_retained(self):
        self.inputs.chmod(0o755)
        with self.assertRaisesRegex(RuntimeError, "private and owned"):
            self.selected()
        self.inputs.chmod(0o700)
        selected = self.selected()
        old = self.root / "old-inputs"
        self.inputs.rename(old)
        self.inputs.mkdir(mode=0o700)
        for path in old.iterdir():
            export.create_file(self.inputs / path.name, path.read_bytes())
        with self.assertRaisesRegex(RuntimeError, "directory changed"):
            selected.check_selection(observe_policy=False)

    def test_policy_recheck_cannot_hide_a_changed_original_known_host(self):
        selected = self.selected()
        selected.policy_raw = b"unchanged-observed-policy"
        def changed(*args, **kwargs):
            self.known.write_bytes(b"[127.0.0.1]:54321 ssh-ed25519 BBBB\n")
            return SimpleNamespace(stdout=selected.policy_raw, returncode=0)
        with patch.object(self.support.ExistingDevSSH, "run", side_effect=changed):
            with self.assertRaisesRegex(RuntimeError, "input changed"):
                selected.check_selection()

    def test_close_reports_changed_inputs_without_repair_or_deletion(self):
        selected = self.selected()
        changed = b"changed-original-key\n"
        self.key.write_bytes(changed)
        errors = selected.close()
        self.assertEqual(len(errors), 1)
        self.assertIn("input changed", errors[0])
        self.assertEqual(self.key.read_bytes(), changed)
        self.assertTrue(self.config.exists())
        self.assertTrue(self.known.exists())


if __name__ == "__main__":
    unittest.main()
