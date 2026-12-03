#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real Linux pipe, Unix socket, pidfd and EOF controls for the fresh owner.

The subprocess below is explicitly a transport fixture, never an HIA service,
installation, proof, adoption result or product qualification.
"""
from __future__ import annotations
import argparse
import copy
from contextlib import contextmanager
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

SELF = Path(__file__).absolute()
OBSERVER = SELF.with_name("hia_fresh_agent_owner.py")
SPEC = importlib.util.spec_from_file_location("fresh_owner_test_subject", OBSERVER)
SUBJECT = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SUBJECT
SPEC.loader.exec_module(SUBJECT)
RUNTIME = None
PIN = None
ECHO = "import os\nwhile True:\n b=os.read(0,65536)\n if not b:break\n while b:\n  n=os.write(1,b);b=b[n:]\nos.write(2,b'fixture-stderr')"


def owner():
    return SUBJECT.module(RUNTIME, PIN, ".github/scripts/hia_native_prepare.py").Owner()


def wait_until(predicate, seconds=10):
    end = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= end:
            raise AssertionError("bounded fixture wait expired")
        time.sleep(.01)


def fixture_owner(output, service):
    os.umask(0o077)
    private = output / "private"
    private.mkdir(mode=0o700)
    ownership = owner()
    sockets = []
    report = {"status": "READY", "sessions": [], "cleanup_errors": [],
              "test_transport_fixture": True, "native_product_qualification": False}
    try:
        for name in ("data.sock", "control.sock"):
            listener, identity = SUBJECT.bind_socket(private / name)
            sockets.append((private / name, listener, identity))
        ready = {"schema": SUBJECT.READY, "owner_pid": os.getpid(),
            "owner_start_ticks": SUBJECT.ticks(os.getpid()), "uid": os.geteuid(),
            "boot_sha256": sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest(),
            "data_socket": str(sockets[0][0]), "control_socket": str(sockets[1][0]),
            "output": str(output), "installation_ready": True,
            "test_transport_fixture": True, "native_product_qualification": False}
        report["ready"] = SUBJECT.save(output / "ready.json", ready)
        SUBJECT.serve(sockets[0][1], sockets[1][1], ownership, report,
            lambda: SUBJECT.save(output / "fixture-result.json", report),
            [sys.executable, "-I", "-B", "-c", service],
            {"PATH": "/usr/bin:/bin", "LANG": "C"}, output, output,
            lambda: None, lambda: None, time.monotonic() + 30)
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        for path, listener, identity in sockets:
            listener.close()
            SUBJECT.remove_socket(path, identity)
        report["cleanup"] = ownership.cleanup()
        ownership.close()
        SUBJECT.save(output / "fixture-result.json", report)


@contextmanager
def endpoint(service=ECHO):
    with tempfile.TemporaryDirectory(prefix="hia-fo-") as temporary:
        output = Path(temporary)
        process = subprocess.Popen([sys.executable, "-I", "-B", SELF, "--runtime-source", RUNTIME,
            "--expected-runtime-source", PIN,
            "--fixture-owner", output, "--service", service],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            wait_until(lambda: (output / "ready.json").is_file() or process.poll() is not None)
            if process.poll() is not None:
                raise AssertionError(process.communicate())
            raw = (output / "ready.json").read_bytes()
            expected = sha256(raw).hexdigest()
            ready = SUBJECT.read_ready(output / "ready.json", expected)
            yield output, ready, expected
        finally:
            if process.poll() is None:
                try:
                    SUBJECT.control_request(ready, {"op": "shutdown"})
                except (Exception, UnboundLocalError):
                    process.terminate()
            try:
                stdout, stderr = process.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate(timeout=5)
                raise AssertionError("fixture owner did not terminate")
            if process.returncode != 0:
                raise AssertionError((process.returncode, stdout, stderr))
            result = json.loads((output / "fixture-result.json").read_bytes())
            if not result["cleanup"]["complete"] or result["cleanup_errors"]:
                raise AssertionError(result)


def attachment(output, expected):
    return subprocess.Popen([sys.executable, "-I", "-B", OBSERVER, "attach",
        "--ready", output / "ready.json", "--ready-sha256", expected],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)


def active_for(ready, process):
    state = SUBJECT.control_request(ready, {"op": "status"})
    active = state.get("active")
    return active if active and active["peer_pid"] == process.pid else None


class OwnerControls(unittest.TestCase):
    def test_fixture_rejects_foreign_commit_before_starting_an_owner(self):
        with tempfile.TemporaryDirectory(prefix="hia-fo-source-") as temporary:
            output = Path(temporary)
            result = subprocess.run([sys.executable, "-I", "-B", SELF,
                "--runtime-source", RUNTIME, "--expected-runtime-source", "0" * 40,
                "--fixture-owner", output, "--service", ECHO],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"fixture Runtime source changed", result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(list(output.iterdir()), [])

    def physical_parent_fixture(self):
        # Explicitly synthetic report-binding control; no product executes.
        parent_path = Path("/original/campaign/acceptance/report.json")
        lifecycle_path = Path("/original/campaign/lifecycle/report.json")
        admission = {"runtime_source": {"commit": "a" * 40},
                     "hepta_source": {"commit": "b" * 40}}
        parent = {"sources": {"runtime": {"commit": "a" * 40},
                              "hepta": {"commit": "b" * 40}},
                  "installed_binding": {"worker_entry_sha256": "c" * 64},
                  "distribution_inputs": [{"package_sha256": "d" * 64}]}
        parent_raw, lifecycle_raw = SUBJECT.encoded(parent), b'{"synthetic_lifecycle":true}'
        report = {"schema": "hepta.runtime.physical-current-native-campaign.v1",
                  "status": "PASS", "cleanup_errors": [], "sources": copy.deepcopy(parent["sources"]),
                  "source_admission": copy.deepcopy(admission),
                  "result": {"acceptance": {"path": str(parent_path), **SUBJECT.pin(parent_raw)},
                             "lifecycle": {"path": str(lifecycle_path), **SUBJECT.pin(lifecycle_raw)},
                             "installed_binding": copy.deepcopy(parent["installed_binding"]),
                             "distribution": copy.deepcopy(parent["distribution_inputs"][0])}}
        return report, (admission, parent, parent_raw, parent_path, lifecycle_raw, lifecycle_path)

    def test_physical_cleanup_requires_the_exact_original_qualified_parent(self):
        report, arguments = self.physical_parent_fixture()
        SUBJECT.validate_physical_parent(report, *arguments)
        mutations = (
            ("schema",), ("status",), ("sources", "hepta", "commit"),
            ("source_admission", "runtime_source", "commit"),
            ("result", "acceptance", "path"), ("result", "acceptance", "sha256"),
            ("result", "acceptance", "bytes"), ("result", "lifecycle", "path"),
            ("result", "lifecycle", "sha256"), ("result", "lifecycle", "bytes"),
            ("result", "installed_binding", "worker_entry_sha256"),
            ("result", "distribution", "package_sha256"),
        )
        for path in mutations:
            altered = copy.deepcopy(report)
            selected = altered
            for key in path[:-1]:
                selected = selected[key]
            selected[path[-1]] = "other-original"
            with self.subTest(path=path), self.assertRaises(ValueError):
                SUBJECT.validate_physical_parent(altered, *arguments)
        for missing in ("schema", "sources", "source_admission", "result", "cleanup_errors"):
            altered = copy.deepcopy(report)
            del altered[missing]
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                SUBJECT.validate_physical_parent(altered, *arguments)

    def test_physical_parent_error_or_incomplete_cleanup_cannot_start_another_owner(self):
        report, arguments = self.physical_parent_fixture()
        for delta in ({"error": {}}, {"cleanup_errors": None}, {"cleanup_errors": ["unreaped"]}):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                SUBJECT.validate_physical_parent({**report, **delta}, *arguments)

    def job_clock_fixture(self, temporary, advance):
        """Exercise real inventory reads with controlled role replies, never HIA evidence."""
        root = Path(temporary)
        folder = root / "state/jobs"
        folder.mkdir(parents=True)
        clock = [100.0]
        queries = {}
        for name in ("first", "second"):
            remote = root / name
            remote.mkdir()
            query = {"job_id": name, "job_dir": str(remote)}
            queries[name] = query
            for path, value in ((folder / (name + ".json"), {"id": name}),
                                (remote / "request.json", query),
                                (remote / "exit.json", {"exit_code": 0}),
                                (remote / "exit.witness.json", {})):
                path.write_text(json.dumps(value))
                path.chmod(0o600)
        def witness(request, raw, proof, identifier):
            if identifier == "first":
                clock[0] = advance
            return {"exit_code": 0}
        public = SimpleNamespace(ordinary=SUBJECT.ordinary,
            validate_observation=lambda observed, identifier: None, validate_witness=witness)
        consumer = SimpleNamespace(job_query=lambda record, *args: queries[record["id"]])
        actual = SUBJECT.NativeJobs(consumer, public, {"state_dir": str(root / "state")},
            root / "installation", "fixture-only", {}, {}, root)
        calls = []
        def control(role, query, cancel=False):
            self.assertGreaterEqual(actual.deadline - clock[0], 15)
            calls.append((query["job_id"], role, actual.deadline))
            if query["job_id"] == "first" and len(calls) == 1:
                return {"terminal_publication_confirmed": False}
            if cancel:
                clock[0] = 125.0
            return {"terminal_publication_confirmed": True, "exit_code": 0}
        actual.control = control
        return actual, clock, calls

    def test_second_job_keeps_the_whole_cleanup_deadline(self):
        with tempfile.TemporaryDirectory(prefix="hia-fo-") as temporary:
            actual, clock, calls = self.job_clock_fixture(temporary, 160.0)
            with patch.object(SUBJECT.time, "monotonic", side_effect=lambda: clock[0]):
                records = actual.reconcile(280.0)
            self.assertEqual(set(records), {"first.json", "second.json"})
            self.assertTrue(any(row[0] == "second" for row in calls))
            self.assertTrue(all(row[2] == 280.0 for row in calls))
            self.assertEqual(actual.deadline, 280.0)

    def test_whole_cleanup_deadline_forbids_another_control_window(self):
        with tempfile.TemporaryDirectory(prefix="hia-fo-") as temporary:
            actual, clock, calls = self.job_clock_fixture(temporary, 275.0)
            with patch.object(SUBJECT.time, "monotonic", side_effect=lambda: clock[0]):
                with self.assertRaisesRegex(ValueError, "cleanup envelope"):
                    actual.reconcile(280.0)
            self.assertFalse(any(row[0] == "second" for row in calls))
            self.assertEqual(actual.deadline, 280.0)

    def test_exact_product_dependencies_load_without_running_installers(self):
        for name in ("hia_current_native_campaign.py", "hia_native_helper_mcp_integration.py",
                     "hia_installed_public_jobs_integration.py", "hia_current_native_acceptance.py",
                     "hia_current_native_lifecycle.py", "hia_current_native_physical.py"):
            loaded = SUBJECT.module(RUNTIME, PIN, "tests/" + name)
            self.assertTrue(hasattr(loaded, "require"))

    def test_envelope_interrupts_original_blocking_capture_and_reaps(self):
        original = SUBJECT.module(RUNTIME, PIN, "tests/hia_current_native_acceptance.py")
        with tempfile.TemporaryDirectory(prefix="hia-fo-") as temporary:
            output = Path(temporary)
            ownership = owner()
            guard = SUBJECT.Envelope(ownership, time.monotonic() + .2, "fixture-work")
            try:
                with self.assertRaisesRegex(TimeoutError, "envelope expired"):
                    original.capture_owned([sys.executable, "-I", "-B", "-c",
                        "import time; time.sleep(60)"], output, "blocked", cwd=output,
                        env={"PATH": "/usr/bin:/bin"}, timeout=60)
            finally:
                guard.close()
                cleanup = ownership.cleanup()
                ownership.close()
            self.assertTrue(cleanup["complete"])
            row = json.loads((output / "blocked.command.json").read_bytes())
            self.assertEqual(row["exit_code"], -signal.SIGTERM)
            self.assertLess(row["elapsed_ns"], 5_000_000_000)
            self.assertEqual(row["timeout_seconds"], 60)

    def test_sigterm_interrupts_original_blocking_capture_and_reaps(self):
        original = SUBJECT.module(RUNTIME, PIN, "tests/hia_current_native_acceptance.py")
        with tempfile.TemporaryDirectory(prefix="hia-fo-") as temporary:
            output = Path(temporary)
            ownership = owner()
            guard = SUBJECT.Envelope(ownership, time.monotonic() + 20, "fixture-work")
            timer = threading.Timer(.2, lambda: os.kill(os.getpid(), signal.SIGTERM))
            timer.start()
            try:
                with self.assertRaisesRegex(InterruptedError, "interrupted"):
                    original.capture_owned([sys.executable, "-I", "-B", "-c",
                        "import time; time.sleep(60)"], output, "blocked", cwd=output,
                        env={"PATH": "/usr/bin:/bin"}, timeout=60)
            finally:
                timer.join(timeout=1)
                guard.close()
                cleanup = ownership.cleanup()
                ownership.close()
            self.assertTrue(cleanup["complete"])
            self.assertEqual(ownership.interrupted, signal.SIGTERM)
            row = json.loads((output / "blocked.command.json").read_bytes())
            self.assertEqual(row["exit_code"], -signal.SIGTERM)
            self.assertLess(row["elapsed_ns"], 5_000_000_000)

    def test_uncheckpointed_actual_eof_is_unknown(self):
        with endpoint() as (output, ready, expected):
            child = attachment(output, expected)
            stdout, stderr = child.communicate(b'{"id":1,"fixture":true}\n', timeout=10)
            self.assertEqual(stdout, b'{"id":1,"fixture":true}\n')
            self.assertEqual(child.returncode, 74)
            state = SUBJECT.control_request(ready, {"op": "status"})
            row = state["sessions"][0]
            self.assertEqual(row["state"], "DISCONNECTED_UNKNOWN")
            self.assertFalse(row["application_completion_inferred"])
            self.assertTrue(row["native_stdout_complete"])
            self.assertTrue(row["output_eof"])
            self.assertIn(b"outcome remains unknown", stderr)

    def test_checkpoint_preserves_large_complete_actual_stream(self):
        with endpoint() as (output, ready, expected):
            child = attachment(output, expected)
            wait_until(lambda: active_for(ready, child))
            original = active_for(ready, child)
            state = SUBJECT.control_request(ready, {"op": "checkpoint", "session": original["session"]})
            self.assertTrue(state["active"]["checkpoint_authorized"])
            for key in ("session", "peer_pid", "service_pid", "started_at_ns"):
                self.assertEqual(state["active"][key], original[key])
            payload = bytes(range(256)) * 8192
            stdout, stderr = child.communicate(payload, timeout=15)
            self.assertEqual((child.returncode, stderr), (0, b""))
            self.assertEqual(stdout, payload)
            row = SUBJECT.control_request(ready, {"op": "status"})["sessions"][0]
            self.assertEqual(row["state"], "CHECKPOINT_CLOSED")
            self.assertEqual((output / "session-1/stdin").read_bytes(), payload)
            self.assertEqual((output / "session-1/stdout").read_bytes(), payload)
            self.assertEqual((output / "session-1/stderr").read_bytes(), b"fixture-stderr")
            self.assertEqual(row["input_bytes"], row["input_to_service_bytes"])
            self.assertEqual(row["output_bytes"], row["output_to_client_bytes"])
            self.assertEqual(row["undelivered_output_bytes"], 0)
            self.assertFalse(row["application_completion_inferred"])

    def test_wrong_session_cannot_checkpoint_and_owner_survives(self):
        with endpoint() as (output, ready, expected):
            child = attachment(output, expected)
            try:
                wait_until(lambda: active_for(ready, child))
                row = active_for(ready, child)
                with self.assertRaisesRegex(ValueError, "rejected operation"):
                    SUBJECT.control_request(ready, {"op": "checkpoint", "session": row["session"] + 1})
                self.assertFalse(SUBJECT.control_request(ready, {"op": "status"})["active"]["checkpoint_authorized"])
                stdout, stderr = child.communicate(b"wrong-session-control", timeout=10)
                self.assertEqual(child.returncode, 74)
                self.assertEqual(stdout, b"wrong-session-control")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=5)

    def test_owner_pidfd_crash_preserves_unknown_and_all_observed_bytes(self):
        service = "import os,time\nos.write(1,b'before-crash')\ntime.sleep(60)"
        with endpoint(service) as (output, ready, expected):
            child = attachment(output, expected)
            try:
                wait_until(lambda: active_for(ready, child))
                row = active_for(ready, child)
                wait_until(lambda: active_for(ready, child)["output_bytes"] == 12)
                SUBJECT.control_request(ready, {"op": "crash", "session": row["session"]})
                stdout, stderr = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 74)
                self.assertEqual(stdout, b"before-crash")
                row = SUBJECT.control_request(ready, {"op": "status"})["sessions"][0]
                self.assertEqual(row["state"], "OWNER_REQUESTED_CRASH")
                self.assertEqual(row["returncode"], -signal.SIGKILL)
                self.assertTrue(row["native_stdout_complete"])
                self.assertEqual((output / "session-1/stdout").read_bytes(), b"before-crash")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=5)

    def test_reconnect_uses_new_service_same_owned_endpoint(self):
        with endpoint() as (output, ready, expected):
            pids = []
            for index in (1, 2):
                child = attachment(output, expected)
                wait_until(lambda: active_for(ready, child))
                row = active_for(ready, child)
                self.assertEqual(row["session"], index)
                pids.append(row["service_pid"])
                SUBJECT.control_request(ready, {"op": "checkpoint", "session": index})
                stdout, stderr = child.communicate(str(index).encode(), timeout=10)
                self.assertEqual((child.returncode, stdout, stderr), (0, str(index).encode(), b""))
            self.assertEqual(len(set(pids)), 2)
            self.assertEqual(len(SUBJECT.control_request(ready, {"op": "status"})["sessions"]), 2)

    def test_checkpoint_exit_zero_with_unread_stdout_is_unknown(self):
        with tempfile.TemporaryDirectory(prefix="hia-fo-") as temporary:
            output = Path(temporary)
            left, right = socket.socketpair()
            ownership = owner()
            relay = None
            try:
                service = ("import os,sys\nfrom pathlib import Path\nsys.stdin.buffer.read()\n"
                    "os.write(1,b'x'*4096)\nPath('finished').write_text('yes')")
                relay = SUBJECT.Relay(left, [sys.executable, "-I", "-B", "-c", service],
                    {"PATH": "/usr/bin:/bin"}, output, output, 1, ownership)
                relay.planned_eof = True
                relay.record["checkpoint_authorized"] = True
                right.shutdown(socket.SHUT_WR)
                relay.step()
                self.assertTrue(relay.input_eof)
                wait_until(lambda: (output / "finished").exists())
                wait_until(lambda: (ownership.tick() or relay.process.returncode is not None))
                self.assertEqual(relay.process.returncode, 0)
                self.assertFalse(relay.output_eof)
                row = relay.finish()
                self.assertEqual(row["state"], "DISCONNECTED_UNKNOWN")
                self.assertTrue(row["native_stdout_complete"])
                self.assertEqual(row["undelivered_output_bytes"], 4096)
                self.assertEqual((output / "session-1/stdout").read_bytes(), b"x" * 4096)
                relay = None
            finally:
                if relay is not None:
                    relay.force_reason = "TEST_CLEANUP"
                    relay.finish()
                right.close()
                result = ownership.cleanup()
                ownership.close()
                self.assertTrue(result["complete"])

    def test_manager_finally_drains_actual_stdout_before_unknown(self):
        with tempfile.TemporaryDirectory(prefix="hia-fo-") as temporary:
            output = Path(temporary)
            left, right = socket.socketpair()
            ownership = owner()
            relay = None
            try:
                service = ("import os,time\nfrom pathlib import Path\nos.write(1,b'y'*4096)\n"
                           "Path('ready').write_text('yes')\ntime.sleep(60)")
                relay = SUBJECT.Relay(left, [sys.executable, "-I", "-B", "-c", service],
                    {"PATH": "/usr/bin:/bin"}, output, output, 1, ownership)
                wait_until(lambda: (output / "ready").exists())
                relay.planned_eof = True
                relay.force_reason = "OWNER_FAILURE"
                row = relay.finish()
                self.assertEqual(row["state"], "OWNER_FAILURE")
                self.assertEqual((output / "session-1/stdout").read_bytes(), b"y" * 4096)
                self.assertEqual(row["undelivered_output_bytes"], 4096)
                self.assertTrue(row["native_stdout_complete"])
                relay = None
            finally:
                if relay is not None:
                    relay.force_reason = "TEST_CLEANUP"
                    relay.finish()
                right.close()
                result = ownership.cleanup()
                ownership.close()
                self.assertTrue(result["complete"])

    def test_ready_pin_and_boot_are_bound_to_actual_owner(self):
        with endpoint() as (output, ready, expected):
            with self.assertRaisesRegex(ValueError, "administrator pin"):
                SUBJECT.read_ready(output / "ready.json", "0" * 64)
            value = dict(ready)
            value.pop("_ready_sha256")
            value["boot_sha256"] = "0" * 64
            altered = SUBJECT.save(output / "wrong-ready.json", value)
            # Exercise file custody and owner identity independently of the
            # test runner's umask; the fixture child uses its own private mask.
            (output / "wrong-ready.json").chmod(0o644)
            with self.assertRaisesRegex(ValueError, "custody mode differs"):
                SUBJECT.read_ready(output / "wrong-ready.json", altered["sha256"])
            (output / "wrong-ready.json").chmod(0o600)
            with self.assertRaisesRegex(ValueError, "original live process"):
                SUBJECT.read_ready(output / "wrong-ready.json", altered["sha256"])
            value = dict(ready)
            value["_ready_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "another owner"):
                SUBJECT.control_request(value, {"op": "status"})

    def test_private_socket_path_cannot_escape_even_to_same_uid(self):
        with endpoint() as (output, ready, expected):
            changed = dict(ready)
            changed["control_socket"] = str(output / "private/../private/control.sock")
            with self.assertRaisesRegex(ValueError, "escaped"):
                SUBJECT.connect_ready(changed, "control_socket")

    def test_fresh_config_has_no_parent_state_or_activation(self):
        private = Path("/separate/fresh/private")
        config = SUBJECT.fresh_base(private, private / "native-installation", Path("/exact/hepta"), "own-loopback")
        self.assertEqual(config["state_dir"], str(private / "controller-state"))
        self.assertEqual(config["hosts"][SUBJECT.HOST]["remote_state_dir"], str(private / "owner-state"))
        self.assertEqual(config["hia_worker"]["state_root"], str(private / "worker-state"))
        self.assertEqual(config["hia_worker"]["timeout_seconds"], 120)
        self.assertFalse(config["hosts"][SUBJECT.HOST]["allow_detached_fallback"])

    def test_duplicate_json_control_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            SUBJECT.strict(b'{"op":"status","op":"shutdown"}')


def main():
    global RUNTIME, PIN
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime-source", type=Path, default=SELF.parents[1])
    parser.add_argument("--expected-runtime-source")
    parser.add_argument("--fixture-owner", type=Path)
    parser.add_argument("--service", default=ECHO)
    args, rest = parser.parse_known_args()
    RUNTIME = args.runtime_source.absolute()
    # A shallow CI checkout has the exact tested head, not an unrelated older
    # candidate. Child fixtures carry this identity instead of selecting a new
    # head after the parent has started. module() still checks every physical
    # dependency against the corresponding committed Git blob.
    actual = SUBJECT.git(RUNTIME, "rev-parse", "HEAD").decode("ascii").strip()
    PIN = args.expected_runtime_source or actual
    SUBJECT.require(re.fullmatch(r"[0-9a-f]{40}", PIN) is not None and PIN == actual,
                    "fixture Runtime source changed from its selected commit")
    if args.fixture_owner is not None:
        fixture_owner(args.fixture_owner.absolute(), args.service)
        return 0
    unittest.main(argv=[str(SELF), *rest], verbosity=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

