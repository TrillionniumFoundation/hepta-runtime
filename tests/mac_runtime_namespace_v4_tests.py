#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Owned-filesystem v4 protocol controls, not live installation qualification."""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "deploy/mac_runtime_namespace_v4.py"
spec = importlib.util.spec_from_file_location("namespace_v4_controls", MODULE)
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)


class FixtureAuthority:
    """An inert test oracle; deliberately not a production legacy-key producer."""
    def __init__(self):
        self.keys = set()
        self.observed = []

    def admit_new_key(self, **binding):
        self.observed.append(copy.deepcopy(binding))
        if binding["key"] in self.keys:
            raise ValueError("fixture already owns this original key")
        self.keys.add(binding["key"])


class Backend:
    def __init__(self, root):
        self.root = root
        self.starts, self.reconciles, self.observations = [], [], []
        self.failure = None

    def response(self, original):
        result = {"job_id": "fixture-" + original["key"], "host": original["endpoint"]["host"],
                  "generation": original["endpoint"]["generation"],
                  "request_sha256": original["request_sha256"]}
        arguments = N.U.P.decode(base64.b64decode(original["request_base64"]))
        raw = N.encode({"schema":"hepta.operator.bound-receipt.v4", "job": {"id": result["job_id"], "host": result["host"],
            "ssh_target": original["endpoint"]["ssh_target"],
            "remote_job_dir": original["endpoint"]["remote_job_root"] + "/" + result["job_id"],
            "idempotency_key": original["key"], "request_digest": N.native_request_digest(arguments)},
            "native_result_sha256":"a"*64, "binding_only":True,"execution_state_included":False,
            "observation_only":False,"reused":False,"retried_launch":False,"launch":None})
        return {**result, "response_base64": base64.b64encode(raw).decode(), "response_sha256": N.U.sha(raw)}

    def dispatch_original(self, original):
        self.starts.append(copy.deepcopy(original))
        if self.failure == "before":
            raise TimeoutError("fixture loses acceptance before the effect")
        result = self.response(original)
        with (self.root / (original["key"] + ".json")).open("xb") as stream:
            stream.write(N.encode(result))
            stream.flush()
            os.fsync(stream.fileno())
        if self.failure == "after":
            raise TimeoutError("fixture loses reply after the effect")
        return result

    def reconcile_original(self, original):
        self.reconciles.append(copy.deepcopy(original))
        path = self.root / (original["key"] + ".json")
        return json.loads(path.read_bytes()) if path.exists() else None

    def observe_original(self, method, original):
        self.observations.append((method, copy.deepcopy(original)))
        return {"method": method, "job_id": original["response"]["job_id"]}


class Controls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="namespace-v4-", dir=ROOT / "tests")
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.effects = self.root / "inert-effects"
        self.effects.mkdir(mode=0o700)
        self.backend, self.authority = Backend(self.effects), FixtureAuthority()
        self.endpoints = []
        for name in ("old", "new"):
            state = self.root / (name + "-state")
            state.mkdir(mode=0o700)
            self.endpoints.append({
                "generation": name, "controller_state": {"path": str(state), **N.directory_identity(state)},
                "host": "fixture-host", "ssh_target": "fixture-ssh",
                "remote_job_root": "/fixture/" + name + "/jobs",
                "binary_sha256": ("a" if name == "old" else "b") * 64,
                "config_sha256": ("c" if name == "old" else "d") * 64,
                "remote_namespace": {"schema": "hepta.operator.remote-namespace.v4", "platform": "linux",
                    "boot_session": "00000000-0000-0000-0000-000000000001", "path": "/fixture/" + name + "/jobs",
                    "device": 17, "inode": 100 if name == "old" else 200, "uid": os.geteuid(), "mode": 0o700,
                    "ancestors": [{"device":17,"inode":1}, {"device":17,"inode":100 if name == "old" else 200}]}})
        self.receipt = N.RouteJournal.create(self.root / "routes", self.endpoints)
        self.handles = []
        self.children = []

    def tearDown(self):
        for handle in reversed(self.handles):
            handle.close()
        for child in self.children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            for stream in (child.stdin, child.stdout, child.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
        self.temp.cleanup()

    def opened(self, receipt=None):
        receipt = receipt or self.receipt
        result = N.RouteJournal(receipt["path"], receipt["manifest_sha256"])
        self.handles.append(result)
        return result

    def gate(self, *, role="production", authority=True, receipt=None):
        return N.DispatchGate(self.opened(receipt), self.backend,
                              authority=self.authority if authority else None, role=role)

    def args(self, key="key", **extra):
        return {"host": "fixture-host", "idempotency_key": key,
                "executable": "inert-fixture", "args": [], **extra}

    def snapshot(self):
        result = {}
        for path in sorted(Path(self.receipt["path"]).iterdir()):
            info = path.lstat()
            result[path.name] = (info.st_dev, info.st_ino, info.st_mode, path.read_bytes())
        return result

    def test_empty_ledger_does_not_prove_legacy_key_absence(self):
        gate = self.gate(authority=False)
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "legacy key ownership"):
            gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual(before, self.snapshot())
        self.assertEqual([], self.backend.starts)

    def sixteen_bounded_endpoints(self, extra=0):
        values = []
        for index in range(16):
            state = self.root / ("bounded-state-%02d" % index)
            state.mkdir(mode=0o700, exist_ok=True)
            value = copy.deepcopy(self.endpoints[1])
            value["generation"] = "bounded-%02d" % index
            value["controller_state"] = {"path":str(state), **N.directory_identity(state)}
            value["remote_job_root"] = "/fixture/bounded-%02d/" % index + ("x" * extra + "/" if extra else "") + "jobs"
            value["remote_namespace"]["path"] = value["remote_job_root"]
            value["remote_namespace"]["inode"] = 1000 + index
            value["remote_namespace"]["ancestors"] = [{"device":17,"inode":1}, {"device":17,"inode":1000+index}]
            self.assertEqual(value, N._endpoint(value))
            values.append(value)
        return values

    def test_aggregate_manifest_overflow_refuses_and_removes_only_new_directory(self):
        endpoints = self.sixteen_bounded_endpoints(extra=1800)
        before = self.snapshot()
        destination = self.root / "manifest-overflow"
        with self.assertRaisesRegex(ValueError, "manifest.*bounded"):
            N.RouteJournal.create(destination, endpoints)
        self.assertFalse(destination.exists())
        self.assertEqual(before, self.snapshot())
        self.assertEqual([], self.backend.starts)
        self.assertEqual(set(), self.authority.keys)

    def test_successful_manifest_near_original_limit_reopens_and_has_no_authority(self):
        endpoints = self.sixteen_bounded_endpoints()
        calibration = N.RouteJournal.create(self.root / "manifest-calibration", endpoints)
        self.opened(calibration).close()
        baseline = len((Path(calibration["path"]) / "manifest.json").read_bytes())
        extra = (N.MAX_REQUEST - baseline - 512) // 32
        endpoints = self.sixteen_bounded_endpoints(extra=extra)
        receipt = N.RouteJournal.create(self.root / "manifest-near-limit", endpoints)
        raw = (Path(receipt["path"]) / "manifest.json").read_bytes()
        self.assertLessEqual(len(raw), N.MAX_REQUEST)
        self.assertGreaterEqual(len(raw), N.MAX_REQUEST - 600)
        journal = self.opened(receipt)
        before = {path.name:path.read_bytes() for path in Path(receipt["path"]).iterdir()}
        gate = N.DispatchGate(journal, self.backend)
        with self.assertRaisesRegex(ValueError, "legacy key ownership"):
            gate.submit("process_start", "not-new-authority", self.args("not-new-authority"), endpoints[0]["generation"])
        self.assertEqual(before, {path.name:path.read_bytes() for path in Path(receipt["path"]).iterdir()})
        self.assertEqual([], self.backend.starts)
        print(json.dumps({"scope":"bounded real manifest reopen", "bytes":len(raw), "limit":N.MAX_REQUEST,
                          "endpoints":len(endpoints), "authority_granted":False}, sort_keys=True))

    def test_create_requires_successful_reopen_before_returning_a_manifest_pin(self):
        destination = self.root / "manifest-reopen-refused"
        before = self.snapshot()
        with patch.object(N.RouteJournal, "__init__", side_effect=ValueError("fixture reopen refused")):
            with self.assertRaisesRegex(ValueError, "fixture reopen refused"):
                N.RouteJournal.create(destination, self.endpoints)
        self.assertFalse(destination.exists())
        self.assertEqual(before, self.snapshot())
        self.assertEqual([], self.backend.starts)

    def test_partial_manifest_publication_refuses_and_cleans_owned_inodes(self):
        destination = self.root / "manifest-publication-refused"
        original = N.U.guard
        def failed_guard(path, *args, **kwargs):
            if Path(path) == destination / "manifest.json":
                raise OSError("fixture publication verification failed")
            return original(path, *args, **kwargs)
        before = self.snapshot()
        with patch.object(N.U, "guard", side_effect=failed_guard):
            with self.assertRaisesRegex(OSError, "fixture publication verification failed"):
                N.RouteJournal.create(destination, self.endpoints)
        self.assertFalse(destination.exists())
        self.assertEqual(before, self.snapshot())
        self.assertEqual([], self.backend.starts)

    def test_intent_is_durable_before_the_fixture_dispatch(self):
        gate = self.gate()
        original = self.backend.dispatch_original
        def inspect(entry):
            rows = gate.journal.rows
            self.assertEqual("intent", rows[-1]["kind"])
            self.assertEqual(entry["request_sha256"], rows[-1]["data"]["request_sha256"])
            self.assertEqual(entry["endpoint"], rows[-1]["data"]["endpoint"])
            self.assertTrue((Path(self.receipt["path"]) / "event-00000000.json").exists())
            return original(entry)
        with patch.object(self.backend, "dispatch_original", side_effect=inspect):
            result = gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual("fixture-key", result["job_id"])
        self.assertEqual("accepted", gate.journal.original("key")["state"])

    def test_lost_reply_reconciles_only_the_original_route_without_replay(self):
        gate = self.gate()
        self.backend.failure = "after"
        with self.assertRaises(N.UnknownOriginal):
            gate.submit("process_start", "key", self.args(), "new")
        gate.close()
        self.backend.failure = None
        recovered = self.gate()
        result = recovered.submit("process_start", "key", self.args(), "new")
        self.assertEqual("fixture-key", result["job_id"])
        self.assertEqual(1, len(self.backend.starts))
        self.assertEqual(1, len(self.backend.reconciles))
        self.assertEqual(self.endpoints[1], self.backend.reconciles[0]["endpoint"])

    def test_unknown_before_effect_never_falls_back_or_replays(self):
        gate = self.gate()
        self.backend.failure = "before"
        with self.assertRaises(N.UnknownOriginal):
            gate.submit("process_start", "key", self.args(), "new")
        self.backend.failure = None
        with self.assertRaises(N.UnknownOriginal):
            gate.submit("process_start", "key", self.args(), "new")
        with self.assertRaisesRegex(ValueError, "cross-generation"):
            gate.submit("process_start", "key", self.args(), "old")
        self.assertEqual(1, len(self.backend.starts))
        self.assertEqual([], list(self.effects.iterdir()))

    def test_dispatch_termination_is_never_demoted_to_a_recoverable_rpc_error(self):
        class StopSignal(BaseException):
            pass
        gate = self.gate()
        for index, kind in enumerate((StopSignal, KeyboardInterrupt, SystemExit, GeneratorExit)):
            with self.subTest(kind=kind.__name__):
                key = "stop-" + str(index)
                interrupted = kind("original termination")
                with patch.object(self.backend, "dispatch_original", side_effect=interrupted) as dispatch:
                    with self.assertRaises(kind) as raised:
                        gate.submit("process_start", key, self.args(key), "new")
                self.assertIs(interrupted, raised.exception)
                dispatch.assert_called_once()
                self.assertEqual("uncertain", gate.journal.original(key)["state"])
                self.assertTrue(any(row["kind"] == "unknown" and row["data"]["key"] == key
                                    for row in gate.journal.rows))
        self.assertEqual([], list(self.effects.iterdir()))

    def test_unknown_journal_write_failure_cannot_replace_original_termination(self):
        gate = self.gate()
        for index, kind in enumerate((KeyboardInterrupt, SystemExit, GeneratorExit)):
            with self.subTest(kind=kind.__name__):
                key = "write-failed-stop-" + str(index)
                interrupted = kind("original termination")
                journal_error = OSError("fixture unknown event publication failed")
                with patch.object(self.backend, "dispatch_original", side_effect=interrupted), \
                     patch.object(gate.journal, "unknown", side_effect=journal_error):
                    with self.assertRaises(kind) as raised:
                        gate.submit("process_start", key, self.args(key), "new")
                self.assertIs(interrupted, raised.exception)
                self.assertIs(journal_error, raised.exception.__cause__)
                gate.journal.reload()
                original = gate.journal.original(key)
                self.assertEqual("uncertain", original["state"])
                self.assertEqual(["intent"], [row["kind"] for row in gate.journal.rows
                                              if row["data"]["key"] == key])
        self.assertEqual([], list(self.effects.iterdir()))

    def test_same_key_replays_original_response_bytes_without_a_new_effect(self):
        gate = self.gate()
        first = gate.submit("process_start", "key", self.args(), "new")
        before = self.snapshot()
        second = gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual(first, second)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(1, len(self.backend.starts))
        self.assertEqual([], self.backend.reconciles)

    def test_changed_arguments_operation_or_generation_refuse_before_effects(self):
        gate = self.gate()
        gate.submit("process_start", "key", self.args(), "new")
        before = self.snapshot()
        for operation, arguments, generation in (
                ("process_start", self.args(args=["different"]), "new"),
                ("shell_start", self.args(), "new"),
                ("process_start", self.args(), "old")):
            with self.subTest(operation=operation, arguments=arguments, generation=generation):
                with self.assertRaises(ValueError):
                    gate.submit(operation, "key", arguments, generation)
                self.assertEqual(before, self.snapshot())
        self.assertEqual(1, len(self.backend.starts))

    def test_shared_fixture_legacy_owner_refuses_cross_namespace_same_key(self):
        gate = self.gate()
        gate.submit("process_start", "key", self.args(), "new")
        second = N.RouteJournal.create(self.root / "other-routes", self.endpoints)
        other = self.gate(receipt=second)
        with self.assertRaisesRegex(ValueError, "already owns"):
            other.submit("process_start", "key", self.args(), "old")
        self.assertEqual(1, len(self.backend.starts))
        self.assertEqual({}, other.journal.entries)

    def test_cross_route_response_refuses_without_changing_original_intent(self):
        gate = self.gate()
        original = self.backend.dispatch_original
        def wrong(entry):
            result = original(entry)
            result["generation"] = "old"
            return result
        with patch.object(self.backend, "dispatch_original", side_effect=wrong):
            with self.assertRaisesRegex(ValueError, "cross-route"):
                gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual("uncertain", gate.journal.original("key")["state"])
        self.assertEqual(1, len(self.backend.starts))

    def test_missing_or_corrupt_history_refuses_instead_of_reinitializing(self):
        gate = self.gate()
        gate.submit("process_start", "key", self.args(), "new")
        gate.close()
        path = Path(self.receipt["path"]) / "event-00000000.json"
        raw = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "history"):
            self.opened()
        self.assertFalse(path.exists())
        path.write_bytes(raw)
        path.chmod(0o600)
        path.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.opened()
        self.assertEqual(1, len(self.backend.starts))

    def test_missing_owner_lock_refuses_without_creating_a_replacement(self):
        path = Path(self.receipt["path"]) / "owner.lock"
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.opened()
        self.assertFalse(path.exists())

    def test_partial_cursor_publication_is_retained_and_closed(self):
        gate = self.gate()
        with patch.object(N.os, "replace", side_effect=OSError("fixture crash at cursor publication")):
            with self.assertRaises(OSError):
                gate.submit("process_start", "key", self.args(), "new")
        gate.close()
        self.assertTrue((Path(self.receipt["path"]) / "cursor.pending").exists())
        with self.assertRaisesRegex(ValueError, "partial"):
            self.opened()
        self.assertEqual([], self.backend.starts)

    def test_recovery_dispatch_allowlist_rejects_every_new_effect_class(self):
        gate = self.gate()
        result = gate.submit("process_start", "key", self.args(), "new")
        gate.close()
        recovery = self.gate(role="recovery")
        with self.assertRaisesRegex(ValueError, "cannot allocate"):
            recovery.submit("process_start", "another", self.args("another"), "new")
        for method in ("process_start", "shell_start", "pty_start", "pty_write", "create_file",
                       "write_file", "edit", "shell", "hia_candidate", "hia_emit", "hia_adopt",
                       "process_cancel", "process_retire_unobserved", "view", "unknown"):
            with self.subTest(method=method):
                with self.assertRaisesRegex(ValueError, "allowlist"):
                    recovery.manage(method, "key", "fixture-host", result["job_id"])
        self.assertEqual([], self.backend.observations)
        for method in sorted(N.RECOVERY_METHODS):
            self.assertEqual(method, recovery.manage(method, "key", "fixture-host", result["job_id"])["method"])
        self.assertEqual(3, len(self.backend.observations))
        self.assertEqual(1, len(self.backend.starts))

    def test_management_host_job_and_original_key_bindings_are_required(self):
        gate = self.gate()
        result = gate.submit("process_start", "key", self.args(), "new")
        for key, host, job in (("missing", "fixture-host", result["job_id"]),
                               ("key", "other-host", result["job_id"]),
                               ("key", "fixture-host", "different-job")):
            with self.assertRaises(ValueError):
                gate.manage("process_status", key, host, job)
        self.assertEqual([], self.backend.observations)

    def test_namespace_replacement_and_overlap_refuse(self):
        with self.assertRaises(ValueError):
            N.RouteJournal.create(self.root / "overlap", [self.endpoints[0], {
                **self.endpoints[1], "controller_state": self.endpoints[0]["controller_state"]}])
        state = Path(self.endpoints[1]["controller_state"]["path"])
        state.rename(self.root / "retained-state")
        state.mkdir(mode=0o700)
        gate = self.gate()
        with self.assertRaisesRegex(ValueError, "namespace"):
            gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual([], self.backend.starts)

    def child_owner(self, mode):
        source = """import importlib.util,json,os,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location("owned_child_namespace",sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class FixtureAuthority:
 def admit_new_key(self, **unused): pass
receipt=json.loads(sys.argv[2])
journal=module.RouteJournal(receipt["path"],receipt["manifest_sha256"])
args={"host":"fixture-host","idempotency_key":"key","executable":"inert-fixture","args":[]}
journal.reserve(module._request("process_start","key",args),journal.manifest["endpoints"][1],authority=FixtureAuthority())
print("READY",flush=True)
if sys.argv[3]=="crash":os._exit(23)
sys.stdin.buffer.read()
journal.close()
print("CLOSED",flush=True)
"""
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", source, str(MODULE),
                                  json.dumps(self.receipt), mode],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.children.append(child)
        return child

    def test_crashed_authority_retains_intent_and_never_reissues_new_effect(self):
        child = self.child_owner("crash")
        out, err = child.communicate(timeout=10)
        self.assertEqual(23, child.returncode, err.decode())
        self.assertEqual(b"READY\n", out)
        self.assertEqual(b"", err)
        with self.opened() as journal:
            original = journal.original("key")
            self.assertEqual("uncertain", original["state"])
            gate = N.DispatchGate(journal, self.backend, role="recovery")
            with self.assertRaises(N.UnknownOriginal):
                gate.recover_original("key")
        self.assertEqual([], self.backend.starts)
        self.assertEqual([], list(self.effects.iterdir()))

    def test_live_owner_exclusion_then_eof_handoff_preserves_original_route(self):
        import selectors
        child = self.child_owner("eof")
        selector = selectors.DefaultSelector()
        selector.register(child.stdout, selectors.EVENT_READ)
        try:
            self.assertTrue(selector.select(timeout=10), "owned child failed to enter its bounded fixture")
            self.assertEqual(b"READY\n", child.stdout.readline())
        finally:
            selector.close()
        before = self.snapshot()
        with self.assertRaises(BlockingIOError):
            self.opened()
        self.assertEqual(before, self.snapshot())
        child.stdin.close()
        child.stdin = None
        out, err = child.communicate(timeout=10)
        self.assertEqual(0, child.returncode, err.decode())
        self.assertEqual(b"CLOSED\n", out)
        self.assertEqual(b"", err)
        with self.opened() as journal:
            self.assertEqual("new", journal.original("key")["endpoint"]["generation"])
            self.assertEqual("uncertain", journal.original("key")["state"])
        self.assertEqual(before, self.snapshot())
        self.assertEqual([], self.backend.starts)

    def test_closed_gateway_and_substituted_owner_file_refuse(self):
        gate = self.gate()
        gate.close()
        with self.assertRaisesRegex(ValueError, "closed"):
            gate.submit("process_start", "key", self.args(), "new")
        path = Path(self.receipt["path"]) / "owner.lock"
        path.rename(self.root / "retained-lock")
        path.write_bytes(b"")
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "lock"):
            self.opened()
        self.assertEqual([], self.backend.starts)

    def test_symlink_route_directory_and_unbounded_request_refuse(self):
        alias = self.root / "alias"
        alias.symlink_to(self.receipt["path"], target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.opened({"path": str(alias), "manifest_sha256": self.receipt["manifest_sha256"]})
        gate = self.gate()
        with self.assertRaisesRegex(ValueError, "bounded"):
            gate.submit("process_start", "key", self.args(args=["x" * N.MAX_REQUEST]), "new")
        self.assertEqual([], self.backend.starts)
        self.assertEqual({}, gate.journal.entries)

    def test_corrupt_original_response_refuses_before_acceptance(self):
        gate = self.gate()
        original = self.backend.dispatch_original
        def corrupt(entry):
            result = original(entry)
            result["response_sha256"] = "0" * 64
            return result
        with patch.object(self.backend, "dispatch_original", side_effect=corrupt):
            with self.assertRaisesRegex(ValueError, "response bytes"):
                gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual("uncertain", gate.journal.original("key")["state"])

    def test_host_change_refuses_before_legacy_admission_or_dispatch(self):
        gate = self.gate()
        with self.assertRaisesRegex(ValueError, "host"):
            gate.submit("process_start", "key", self.args(host="wrong-host"), "new")
        self.assertEqual([], self.authority.observed)
        self.assertEqual([], self.backend.starts)
        self.assertEqual({}, gate.journal.entries)

    def test_matching_outer_receipt_cannot_hide_a_different_native_job_or_host(self):
        gate = self.gate()
        entry = gate.journal.reserve(N._request("process_start", "key", self.args()),
                                     self.endpoints[1], authority=self.authority)
        good = self.backend.response(entry)
        before = self.snapshot()
        for field, replacement in (("id", "other-job"), ("host", "other-host"),
                ("ssh_target", "other-alias"), ("remote_job_dir", "/other/jobs/fixture-key"),
                ("idempotency_key", "other-key"), ("request_digest", "0" * 64),
                ("args", ["different"]), ("env_keys", ["OTHER"]), ("cwd", "/different")):
            with self.subTest(field=field):
                changed = copy.deepcopy(good)
                raw = json.loads(base64.b64decode(changed["response_base64"]))
                raw["job"][field] = replacement
                raw = N.encode(raw)
                changed["response_base64"] = base64.b64encode(raw).decode()
                changed["response_sha256"] = N.U.sha(raw)
                with self.assertRaisesRegex(ValueError, "inner native|closed original native"):
                    gate.journal.accepted("key", changed)
                self.assertEqual(before, self.snapshot())
                self.assertEqual("uncertain", gate.journal.original("key")["state"])
        self.assertEqual([], self.backend.starts)

    def test_missing_native_digest_is_not_replaced_by_the_outer_digest(self):
        gate = self.gate()
        entry = gate.journal.reserve(N._request("process_start", "key", self.args()),
                                     self.endpoints[1], authority=self.authority)
        changed = self.backend.response(entry)
        raw = json.loads(base64.b64decode(changed["response_base64"]))
        del raw["job"]["request_digest"]
        raw = N.encode(raw)
        changed["response_base64"] = base64.b64encode(raw).decode()
        changed["response_sha256"] = N.U.sha(raw)
        with self.assertRaisesRegex(ValueError, "inner native|closed original native"):
            gate.journal.accepted("key", changed)
        self.assertEqual("uncertain", gate.journal.original("key")["state"])

    def test_different_aliases_do_not_hide_same_physical_root_or_ancestor(self):
        for inherited in (False, True):
            with self.subTest(ancestor=inherited):
                other = copy.deepcopy(self.endpoints[1])
                other["host"], other["ssh_target"] = "another-host-alias", "another-ssh-alias"
                if inherited:
                    other["remote_namespace"]["ancestors"].insert(1, {"device":17,"inode":100})
                else:
                    other["remote_namespace"]["inode"] = 100
                    other["remote_namespace"]["ancestors"][-1]["inode"] = 100
                with self.assertRaisesRegex(ValueError, "physical remote"):
                    N.RouteJournal.create(self.root / ("alias-" + str(inherited)), [self.endpoints[0], other])

    def test_missing_physical_proof_refuses_before_a_journal_is_created(self):
        other = copy.deepcopy(self.endpoints[1])
        del other["remote_namespace"]
        destination = self.root / "missing-proof"
        with self.assertRaisesRegex(ValueError, "closed endpoint"):
            N.RouteJournal.create(destination, [other])
        self.assertFalse(destination.exists())

    def test_request_digest_matches_exact_native_default_encoding(self):
        arguments = self.args(executable="/bin/true")
        explicit = {**arguments, "env":{}, "cwd":None, "stdin":None, "nice":None,
                    "cpu_quota_percent":None, "memory_max_bytes":None, "timeout_seconds":None}
        self.assertEqual(N.native_request_digest(arguments), N.native_request_digest(explicit))
        for change in ({"stdin":"secret"}, {"env":{"TOKEN":"secret"}}, {"host":"other"}):
            self.assertNotEqual(N.native_request_digest(arguments), N.native_request_digest({**arguments, **change}))
        for change in ({"nice":True}, {"cpu_quota_percent":65536}, {"memory_max_bytes":-1}, {"unknown":1}):
            with self.assertRaises(ValueError):
                N.native_request_digest({**arguments, **change})


    def test_exact_native_request_capacity_has_compact_response_and_overflow_has_no_effect(self):
        arguments = self.args(stdin="")
        normalized = {**N._native_request_binding(arguments), "idempotency_key":"key"}
        arguments["stdin"] = "x" * (N.MAX_REQUEST - len(N.encode(normalized)) + 1)
        self.assertEqual(N.MAX_REQUEST,len(N.encode({**N._native_request_binding(arguments),"idempotency_key":"key"}))-1)
        gate = self.gate()
        result = gate.submit("process_start","key",arguments,"new")
        raw = base64.b64decode(result["response_base64"])
        self.assertLess(len(raw),8192)
        self.assertNotIn("stdin",json.loads(raw)["job"])
        before = self.snapshot()
        overflow = {**arguments,"idempotency_key":"extra","stdin":arguments["stdin"]+"x"}
        with self.assertRaisesRegex(ValueError,"normalized native request"):
            gate.submit("process_start","extra",overflow,"new")
        self.assertEqual(before,self.snapshot())
        self.assertEqual(1,len(self.backend.starts))


if __name__ == "__main__":
    unittest.main()
