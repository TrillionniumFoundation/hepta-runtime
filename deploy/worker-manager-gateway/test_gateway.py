# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Closed-contract and state-transition controls; never changes host policy."""
import copy
import errno
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("installed_worker_gateway", Path(__file__).with_name("gateway.py"))
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


def config():
    pin = {"bytes": 123, "sha256": "a" * 64}
    return {"schema": g.SCHEMA, "profile": g.PROFILE, "installation_id": "f" * 64,
        "operator_uid": 1001, "operator_gid": 1001, "runtime_commit": "1" * 40,
        "runtime_tree": "2" * 40, "core_commit": "3" * 40,
        "gateway": dict(pin), "policy": dict(pin), "state_root": g.STATE_ROOT,
        "executables": {name: {**pin, "path": path} for name, path in (
            ("python", "/usr/bin/python3.12"), ("systemctl", "/usr/bin/systemctl"),
            ("systemd_run", "/usr/bin/systemd-run"))},
        "limits": {"active_jobs": 3, "cpu_quota_percent": 100,
            "memory_max_bytes": 256 << 20, "minimum_nice": 10}}


def request(operation="parent-start", *, now=100.0, selected=None):
    selected = selected or config()
    binding = {"job_id": "original_job-1", "unit": "hepta-runtime-job-original_job-1",
        "launch_nonce": "4" * 32, "request_digest": "5" * 64, "subject_sha256": "6" * 64,
        "uid": 1001, "gid": 1001}
    binding["parent_unit"] = g.parent_name(binding)
    value = {"schema": g.REQUEST_SCHEMA, "installation_sha256": g.sha(g.canonical(selected)),
        "operation": operation, "bindings": binding, "deadline_monotonic_ns": int((now + 10) * 1e9),
        "payload": {}}
    if operation == "worker-launch":
        value["payload"] = {"runner": "print('unprivileged fixture')", "binding": "{}",
            "job_dir": "/home/operator/original-job", "timeout_seconds": 8, "custody_seconds": 68,
            "allow_job_network": True, "cpu_quota_percent": 100, "memory_max_bytes": 256 << 20, "nice": 10}
    return value


class MemoryStore:
    """Persist by value, so post-dispatch failure cannot silently update intent."""
    def __init__(self):
        self.record = None
        self.saved = []
        self.completed = False

    def reserve(self, value):
        g.require(self.record is None and not self.completed, "original record exists")
        row = {"schema": g.STATE_SCHEMA, "installation_sha256": value["installation_sha256"],
            "bindings": value["bindings"], "parent_state": "not_started", "worker_state": "not_launched",
            "sequence": 0, "events": []}
        self.save(value, row)
        return copy.deepcopy(row)

    def save(self, value, record):
        self.record = copy.deepcopy(record)
        self.saved.append(copy.deepcopy(record))

    def load(self, value):
        g.require(self.record is not None and not self.completed
            and self.record["bindings"] == value["bindings"]
            and self.record["installation_sha256"] == value["installation_sha256"], "original record mismatch")
        return copy.deepcopy(self.record)

    def complete(self, value, record):
        self.save(value, record)
        self.completed = True


class Manager:
    """Explicit unit/cgroup events; every mutation requires its durable intent."""
    def __init__(self, store):
        self.store = store
        self.binding = request()["bindings"]
        self.parent_active = self.worker_active = False
        self.parent_invocation, self.worker_invocation = "7" * 32, "8" * 32
        self.identity = {"directory": {"device": 29, "inode": 100, "mode": 0o40755},
            "events": {"device": 29, "inode": 101, "mode": 0o100444}}
        self.populated = False
        self.calls = []
        self.next_failure = None
        self.next_returncode = 0

    def parent(self):
        return {"Id": self.binding["parent_unit"], "LoadState": "loaded",
            "ActiveState": "active" if self.parent_active else "inactive",
            "SubState": "active" if self.parent_active else "dead",
            "ControlGroup": "/" + self.binding["parent_unit"] if self.parent_active else "",
            "InvocationID": self.parent_invocation if self.parent_active else "",
            "StopWhenUnneeded": "no", "FragmentPath": "", "SourcePath": "", "DropInPaths": "", "Transient": "no"}

    def service(self):
        b = self.binding
        if not self.worker_active:
            return {"LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead",
                "InvocationID": "", "ControlGroup": "", "MainPID": "0"}
        return {"Id": b["unit"] + ".service", "LoadState": "loaded", "ActiveState": "active",
            "SubState": "running", "MainPID": "123", "InvocationID": self.worker_invocation,
            "Description": "Hepta Runtime job " + b["job_id"] + " " + b["launch_nonce"],
            "ControlGroup": "/" + b["parent_unit"] + "/" + b["unit"] + ".service",
            "User": "1001", "Group": "1001", "Slice": b["parent_unit"], "PrivateUsers": "yes",
            "NoNewPrivileges": "yes", "ProtectControlGroups": "yes", "Delegate": "no",
            "KillMode": "control-group", "Restart": "no", "RemainAfterExit": "yes",
            "CapabilityBoundingSet": "", "AmbientCapabilities": ""}

    def observe(self, unit, fields, deadline):
        return self.parent() if unit.endswith(".slice") else self.service()

    def zero(self, name, expected=None):
        if not self.parent_active:
            raise g.OriginalParentAbsent(name)
        g.require(not self.populated, "actual parent populated=1")
        g.require(expected is None or expected == self.identity, "actual parent inode replaced")
        return {"identity": copy.deepcopy(self.identity), "events_raw": "populated 0\nfrozen 0\n"}

    def run(self, argv, deadline):
        event = self.store.record["events"][-1]
        assert event["result"] is None
        assert event["argv_sha256"] == g.sha(g.canonical(argv))
        assert self.store.record["parent_state"].endswith("intent") or self.store.record["worker_state"].endswith("intent")
        self.calls.append(list(argv))
        if self.next_failure is not None:
            failure, self.next_failure = self.next_failure, None
            raise failure
        if self.next_returncode:
            return {"returncode": self.next_returncode, "stdout_hex": "", "stderr_hex": ""}
        if argv[0].endswith("systemd-run"):
            self.worker_active = True
        elif argv[3] == "start":
            self.parent_active = True
        elif argv[-1].endswith(".service"):
            self.worker_active = False
        else:
            self.parent_active = False
        return {"returncode": 0, "stdout_hex": "", "stderr_hex": ""}


class ClosedRequestControls(unittest.TestCase):
    def accept(self, value, *, selected=None, uid=1001, gid=1001, now=100.0, raw=None):
        return g.validate_request(selected or config(), raw if raw is not None else g.canonical(value), uid, gid, now)

    def reject(self, change, operation="parent-start"):
        value = request(operation); change(value)
        with self.assertRaises((ValueError, TypeError, UnicodeError)):
            self.accept(value)

    def test_all_four_explicit_operations(self):
        for operation in g.OPERATIONS:
            self.assertEqual(self.accept(request(operation))["operation"], operation)

    def test_caller_cannot_select_another_uid_or_gid(self):
        for uid, gid in ((1002, 1001), (1001, 1002), (0, 0)):
            with self.subTest(uid=uid, gid=gid), self.assertRaises(g.Refusal):
                self.accept(request(), uid=uid, gid=gid)

    def test_closed_fields_and_canonical_bytes(self):
        self.reject(lambda v: v.update(argv=["/bin/sh"]))
        self.reject(lambda v: v["bindings"].update(root_path="/etc/shadow"))
        self.reject(lambda v: v["payload"].update(properties=["User=root"]), "worker-launch")
        with self.assertRaises(g.Refusal): self.accept(request(), raw=g.canonical(request()) + b" ")

    def test_duplicate_json_field_rejected(self):
        raw = g.canonical(request()).replace(b'"operation":"parent-start"', b'"operation":"parent-start","operation":"worker-launch"')
        with self.assertRaises(g.Refusal): self.accept(request(), raw=raw)

    def test_installation_pin_and_profile_are_not_advisory(self):
        self.reject(lambda v: v.update(installation_sha256="9" * 64))
        selected = config(); selected["profile"] = "default"
        with self.assertRaises(g.Refusal): self.accept(request(selected=selected), selected=selected)

    def test_original_job_unit_parent_nonce_and_subject_are_bound(self):
        mutations = [lambda b: b.update(job_id="../../system"), lambda b: b.update(unit="sshd"),
            lambda b: b.update(parent_unit="system.slice"), lambda b: b.update(launch_nonce="bad"),
            lambda b: b.update(subject_sha256="f" * 63), lambda b: b.update(uid=True)]
        for mutation in mutations:
            with self.subTest(mutation=mutation): self.reject(lambda v: mutation(v["bindings"]))

    def test_expired_or_expanded_original_deadline_is_refused(self):
        for deadline in (100, 0, 116, True):
            self.reject(lambda v: v.update(deadline_monotonic_ns=deadline if type(deadline) is bool else deadline * 10**9))
        with self.assertRaises(g.Refusal): self.accept(request(), now=float("nan"))

    def test_resource_bounds_require_explicit_original_values(self):
        for key, value in (("cpu_quota_percent", 101), ("memory_max_bytes", 257 << 20),
            ("nice", 9), ("cpu_quota_percent", True), ("allow_job_network", 1)):
            with self.subTest(key=key, value=value):
                self.reject(lambda v: v["payload"].update({key: value}), "worker-launch")

    def test_supervisor_watchdog_keeps_original_custody_tail(self):
        self.reject(lambda v: v["payload"].update(custody_seconds=8), "worker-launch")
        self.reject(lambda v: v["payload"].update(timeout_seconds=86341, custody_seconds=86401), "worker-launch")

    def test_argument_bytes_and_private_paths_are_bounded(self):
        for key, value in (("job_dir", "/home/x/../y"), ("job_dir", "/"),
            ("runner", "x" * (128 << 10)), ("runner", "print(1)\0"), ("binding", "x" * ((16 << 10) + 1))):
            self.reject(lambda v: v["payload"].update({key: value}), "worker-launch")

    def test_admin_cannot_accidentally_replace_fixed_manager_path(self):
        selected = config(); selected["executables"]["systemctl"]["path"] = "/bin/sh"
        with self.assertRaises(g.Refusal): self.accept(request(selected=selected), selected=selected)

    def test_launcher_keeps_fixed_security_and_user_properties(self):
        value = request("worker-launch")
        argv = g.launch_argv(config(), self.accept(value))
        props = [argv[i + 1] for i, word in enumerate(argv) if word == "--property"]
        for wanted in ("User=1001", "Group=1001", "PrivateUsers=yes", "ProtectControlGroups=yes",
            "NoNewPrivileges=yes", "Delegate=no", "KillMode=control-group", "RemainAfterExit=yes",
            "Restart=no", "CapabilityBoundingSet=", "AmbientCapabilities=", "RuntimeMaxSec=68s",
            "CPUQuota=100%", "MemoryMax=268435456", "Nice=10"):
            self.assertIn(wanted, props)
        self.assertEqual(argv[argv.index("--") + 1:][:4], ["/usr/bin/python3.12", "-I", "-S", "-c"])
        self.assertEqual(len(props), len(set(item.split("=", 1)[0] for item in props)))

    def test_network_restriction_remains_explicit(self):
        value = request("worker-launch"); value["payload"]["allow_job_network"] = False
        argv = g.launch_argv(config(), self.accept(value))
        self.assertIn("PrivateNetwork=yes", argv)
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_NETLINK", argv)


class RootIntentControls(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore(); self.manager = Manager(self.store)
        self.clock = patch.object(g.time, "monotonic", return_value=100.0); self.clock.start()
        self.addCleanup(self.clock.stop)

    def execute(self, operation, value=None):
        value = value or request(operation)
        g.validate_request(config(), g.canonical(value), 1001, 1001, 100.0)
        return g.execute_validated(config(), value, self.store, run=self.manager.run,
            observe=self.manager.observe, read_zero=self.manager.zero)

    def active(self):
        self.execute("parent-start"); self.execute("worker-launch")

    def test_original_lifecycle_has_one_intent_per_operation(self):
        for index, operation in enumerate(("parent-start", "worker-launch", "worker-stop", "parent-stop"), 1):
            result = self.execute(operation)
            self.assertEqual(result["sequence"], index)
            self.assertFalse(result["worker_execution_qualified"])
            self.assertFalse(result["lease_release_authorized"])
            self.assertFalse(result["full_hia_business_worker_qualified"])
        self.assertTrue(self.store.completed)
        self.assertEqual(len(self.manager.calls), 4)
        self.assertEqual([r["operation"] for r in self.store.record["events"]],
            ["parent-start", "worker-launch", "worker-stop", "parent-stop"])

    def test_completed_unit_cannot_be_restarted(self):
        self.test_original_lifecycle_has_one_intent_per_operation()
        with self.assertRaises(g.Refusal): self.execute("parent-start")
        self.assertEqual(len(self.manager.calls), 4)

    def test_uncertain_parent_start_is_never_replayed(self):
        self.manager.next_failure = subprocess.TimeoutExpired("systemctl", 10)
        with self.assertRaises(subprocess.TimeoutExpired): self.execute("parent-start")
        self.assertEqual(self.store.record["parent_state"], "start_intent")
        with self.assertRaises(g.Refusal): self.execute("parent-start")
        self.assertEqual(len(self.manager.calls), 1)

    def test_uncertain_launch_is_never_replayed_or_adopted(self):
        self.execute("parent-start")
        self.manager.next_failure = subprocess.TimeoutExpired("systemd-run", 10)
        with self.assertRaises(subprocess.TimeoutExpired): self.execute("worker-launch")
        self.assertEqual(self.store.record["worker_state"], "launch_intent")
        for _ in range(2):
            with self.assertRaises(g.Refusal): self.execute("worker-launch")
        self.assertEqual(len(self.manager.calls), 2)
        self.assertIsNone(self.store.record["events"][-1]["result"])

    def test_nonzero_launch_keeps_intent_and_capacity(self):
        self.execute("parent-start"); self.manager.next_returncode = 1
        with self.assertRaises(g.Refusal): self.execute("worker-launch")
        with self.assertRaises(g.Refusal): self.execute("worker-launch")
        self.assertFalse(self.store.completed)
        self.assertEqual(len(self.manager.calls), 2)

    def assert_unresolved_intent_preserved(self):
        original = copy.deepcopy(self.store.record)
        calls = copy.deepcopy(self.manager.calls)
        self.manager.next_returncode = 0
        self.manager.worker_active = False  # A later empty observation cannot resolve an intent.
        for operation in ("worker-launch", "worker-stop", "parent-stop"):
            with self.subTest(operation=operation):
                with self.assertRaises(g.Refusal): self.execute(operation)
                self.assertEqual(self.manager.calls, calls)
                self.assertEqual(self.store.record, original)
                self.assertFalse(self.store.completed)

    def test_unknown_launch_cannot_be_closed_by_later_empty_parent(self):
        self.execute("parent-start")
        self.manager.next_failure = subprocess.TimeoutExpired("systemd-run", 10)
        with self.assertRaises(subprocess.TimeoutExpired): self.execute("worker-launch")
        self.assert_unresolved_intent_preserved()

    def test_nonzero_launch_cannot_be_closed_by_later_empty_parent(self):
        self.execute("parent-start"); self.manager.next_returncode = 1
        with self.assertRaises(g.Refusal): self.execute("worker-launch")
        self.assert_unresolved_intent_preserved()

    def test_unknown_stop_cannot_be_closed_by_later_empty_parent(self):
        self.active(); self.manager.next_failure = subprocess.TimeoutExpired("systemctl", 10)
        with self.assertRaises(subprocess.TimeoutExpired): self.execute("worker-stop")
        self.assert_unresolved_intent_preserved()

    def test_unconfirmed_post_launch_observation_cannot_be_closed_by_empty_parent(self):
        self.execute("parent-start")
        original = self.manager.observe
        def failed_observation(unit, fields, deadline):
            result = original(unit, fields, deadline)
            if unit.endswith(".service") and self.manager.worker_active: result["InvocationID"] = ""
            return result
        self.manager.observe = failed_observation
        with self.assertRaises(g.Refusal): self.execute("worker-launch")
        self.manager.observe = original
        self.assert_unresolved_intent_preserved()

    def test_known_empty_parent_without_worker_still_cleans_up(self):
        self.execute("parent-start")
        self.execute("parent-stop")
        self.assertTrue(self.store.completed)
        self.assertEqual(len(self.manager.calls), 2)

    def test_confirmed_launch_with_observed_natural_exit_still_cleans_up(self):
        self.active(); self.manager.worker_active = False
        self.execute("parent-stop")
        self.assertTrue(self.store.completed)
        self.assertEqual(len(self.manager.calls), 3)

    def test_replaced_parent_invocation_is_never_stopped(self):
        self.active(); self.manager.parent_invocation = "9" * 32
        with self.assertRaises(g.Refusal): self.execute("worker-stop")
        with self.assertRaises(g.Refusal): self.execute("parent-stop")
        self.assertEqual(len(self.manager.calls), 2)

    def test_replaced_worker_invocation_is_never_stopped(self):
        self.active(); self.manager.worker_invocation = "9" * 32
        with self.assertRaises(g.Refusal): self.execute("worker-stop")
        with self.assertRaises(g.Refusal): self.execute("parent-stop")
        self.assertEqual(len(self.manager.calls), 2)

    def test_live_parent_is_never_stopped(self):
        self.active(); self.manager.worker_active = False; self.manager.populated = True
        with self.assertRaises(g.Refusal): self.execute("parent-stop")
        self.assertEqual(len(self.manager.calls), 2)

    def test_replaced_cgroup_inode_is_never_stopped(self):
        self.active(); self.manager.worker_active = False
        self.manager.identity["directory"]["inode"] += 1
        with self.assertRaises(g.Refusal): self.execute("parent-stop")
        self.assertEqual(len(self.manager.calls), 2)

    def test_changed_parent_after_zero_observation_is_refused(self):
        self.active(); self.manager.worker_active = False
        original = self.manager.zero
        def changed(name, expected=None):
            result = original(name, expected); self.manager.parent_invocation = "9" * 32; return result
        self.manager.zero = changed
        with self.assertRaises(g.Refusal): self.execute("parent-stop")
        self.assertEqual(len(self.manager.calls), 2)

    def test_changed_original_binding_cannot_control_record(self):
        self.active(); value = request("worker-stop"); value["bindings"]["subject_sha256"] = "9" * 64
        with self.assertRaises(g.Refusal): self.execute("worker-stop", value)
        self.assertEqual(len(self.manager.calls), 2)

    def test_existing_service_refuses_parent_start_before_any_mutation(self):
        self.manager.worker_active = True
        with self.assertRaises(g.Refusal): self.execute("parent-start")
        self.assertEqual(self.manager.calls, [])
        self.assertIsNone(self.store.record)

    def test_failed_post_dispatch_observation_keeps_original_intent(self):
        original = self.manager.observe
        def observe(unit, fields, deadline):
            result = original(unit, fields, deadline)
            if self.manager.parent_active: result["InvocationID"] = ""
            return result
        self.manager.observe = observe
        with self.assertRaises(g.Refusal): self.execute("parent-start")
        self.assertEqual(self.store.record["parent_state"], "start_intent")
        self.assertIsNone(self.store.record["events"][0]["result"])

    def test_missing_events_or_base_does_not_prove_named_parent_absence(self):
        for missing in ("cgroup.events", "/sys/fs/cgroup"):
            def error(name, expected=None):
                raise FileNotFoundError(errno.ENOENT, "missing", missing)
            with self.subTest(missing=missing), self.assertRaises(FileNotFoundError):
                g.require_cgroup_absent(request()["bindings"]["parent_unit"], error)

    def test_different_parent_absence_is_not_original_absence(self):
        def error(name, expected=None): raise g.OriginalParentAbsent("hiaworker" + "f" * 32 + ".slice")
        with self.assertRaises(g.Refusal):
            g.require_cgroup_absent(request()["bindings"]["parent_unit"], error)


class RetainedCapacityControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-root-registry-source-control-")
        self.addCleanup(self.temp.cleanup)
        self.store = g.RootStore(config())
        self.store.root = Path(self.temp.name)
        self.store.lock = 123  # No syscall uses this model token in these refusals.

    def test_completed_tombstones_exhaust_new_record_capacity(self):
        rows = {self.store.root / "completed" / (format(i, "064x") + ".json"): 100
            for i in range(g.MAX_RETAINED_RECORDS)}
        with patch.object(self.store, "inventory", return_value=(rows, 409600)), patch.object(self.store, "save") as save:
            with self.assertRaises(g.Refusal): self.store.reserve(request())
            save.assert_not_called()

    def test_exact_active_limit_refuses_257th_record(self):
        rows = {self.store.root / "active" / (format(i, "064x") + ".json"): 100
            for i in range(g.MAX_ACTIVE_RECORDS)}
        with patch.object(self.store, "inventory", return_value=(rows, 25600)), patch.object(self.store, "save") as save:
            with self.assertRaises(g.Refusal): self.store.reserve(request())
            save.assert_not_called()

    def test_existing_record_growth_keeps_actual_total_byte_limit(self):
        target = self.store.root / "active" / self.store.name(request())
        rows = {target: 1, self.store.root / "completed" / ("f" * 64 + ".json"): g.MAX_RETAINED_BYTES - 1}
        with patch.object(self.store, "inventory", return_value=(rows, g.MAX_RETAINED_BYTES)), patch.object(g.os, "open") as opened:
            with self.assertRaises(g.Refusal): self.store.save(request(), {"retained": "new growth"})
            opened.assert_not_called()

    def test_new_record_cannot_exceed_retained_byte_limit(self):
        rows = {self.store.root / "completed" / ("f" * 64 + ".json"): g.MAX_RETAINED_BYTES}
        with patch.object(self.store, "inventory", return_value=(rows, g.MAX_RETAINED_BYTES)), patch.object(g.os, "open") as opened:
            with self.assertRaises(g.Refusal): self.store.save(request(), {"new": "record"})
            opened.assert_not_called()


class StartupRecoveryControls(unittest.TestCase):
    def setUp(self):
        RootIntentControls.setUp(self)
        self.store.lock = 123
        self.keeper = {"pid": 4321, "start_ticks": 12345,
            "boot_id": "11111111-1111-1111-1111-111111111111",
            "custody_deadline_monotonic_ns": 170000000000,
            "request_sha256": "b" * 64, "custody_sha256": "c" * 64}
        reserve = self.store.reserve
        def bound_reservation(value):
            row = reserve(value)
            if "keeper" in value["payload"]:
                row["keeper"] = copy.deepcopy(value["payload"]["keeper"])
                self.store.save(value, row)
            return row
        self.store.reserve = bound_reservation
        self.live = True
        def keeper_state(keeper, binding, *, live):
            g.require(keeper == self.keeper, "original keeper changed")
            g.require(live == self.live, "original keeper liveness differs")
            return {"state": "live" if live else "gone", "pid": keeper["pid"],
                "start_ticks": keeper["start_ticks"], "boot_id": keeper["boot_id"]}
        p = patch.object(g, "keeper_state", side_effect=keeper_state, create=True)
        self.observer = p.start(); self.addCleanup(p.stop)
        caller = patch.object(g, "keeper_caller", create=True)
        caller.start(); self.addCleanup(caller.stop)

    execute = RootIntentControls.execute

    def start(self):
        value = request("parent-start")
        value["payload"] = {"keeper": copy.deepcopy(self.keeper)}
        return value

    def recovery(self):
        value = request("parent-stop")
        value["payload"] = {"startup_recovery": copy.deepcopy(self.keeper)}
        return value

    def reserved(self):
        self.store.reserve(self.start())
        self.live = False

    def test_zero_event_reservation_can_finish_without_dispatching_a_command(self):
        self.reserved()
        error = None
        try:
            result = self.execute("parent-stop", self.recovery())
        except Exception as failure:
            error = failure
        self.assertIsNone(error, "original zero-event reservation remained unresolved: " + repr(error))
        self.assertTrue(self.store.completed)
        self.assertEqual(self.manager.calls, [])
        self.assertEqual(self.store.record["parent_state"], "not_created")
        self.assertEqual(self.store.record["worker_state"], "not_launched")
        self.assertEqual(result["sequence"], 1)
        self.assertFalse(result["lease_release_authorized"])
        self.assertFalse(result["worker_execution_qualified"])

    def test_lost_start_ack_recovers_only_the_bound_empty_parent(self):
        error = None
        try:
            self.execute("parent-start", self.start())
            self.live = False
            result = self.execute("parent-stop", self.recovery())
        except Exception as failure:
            error = failure
        self.assertIsNone(error, "original acknowledged root owner could not close: " + repr(error))
        self.assertTrue(self.store.completed)
        self.assertEqual([argv[3] for argv in self.manager.calls], ["start", "stop"])
        self.assertEqual(self.store.record["parent_state"], "stopped")
        self.assertEqual(self.store.record["startup_recovery"]["state"], "removed_original_parent")
        self.assertFalse(result["lease_release_authorized"])

    def test_live_or_replaced_keeper_cannot_close_a_reservation(self):
        for change in ({}, {"pid": 4322}, {"start_ticks": 12346},
                {"boot_id": "22222222-2222-2222-2222-222222222222"},
                {"request_sha256": "d" * 64}, {"custody_sha256": "e" * 64},
                {"custody_deadline_monotonic_ns": 171000000000}):
            with self.subTest(change=change):
                self.store.record = None; self.store.completed = False
                self.store.reserve(self.start())
                value = self.recovery(); value["payload"]["startup_recovery"].update(change)
                self.live = not change
                with self.assertRaises(g.Refusal): self.execute("parent-stop", value)
                self.assertFalse(self.store.completed)
                self.assertEqual(self.manager.calls, [])

    def test_late_gateway_rechecks_keeper_before_any_start_intent(self):
        original = self.store.reserve
        def expired(value):
            row = original(value)
            self.live = False
            return row
        self.store.reserve = expired
        with self.assertRaises(g.Refusal): self.execute("parent-start", self.start())
        self.assertEqual(self.store.record["sequence"], 0)
        self.assertEqual(self.store.record["events"], [])
        self.assertEqual(self.manager.calls, [])
        self.execute("parent-stop", self.recovery())
        self.assertTrue(self.store.completed)

    def test_late_systemctl_intent_is_never_resolved_by_later_absence(self):
        self.manager.next_failure = subprocess.TimeoutExpired("systemctl", 10)
        with self.assertRaises(subprocess.TimeoutExpired): self.execute("parent-start", self.start())
        before = copy.deepcopy(self.store.record)
        self.live = False
        with self.assertRaises(g.Refusal): self.execute("parent-stop", self.recovery())
        self.assertEqual(self.store.record, before)
        self.assertFalse(self.store.completed)
        self.assertEqual(len(self.manager.calls), 1)

    def test_zero_events_with_existing_parent_service_or_cgroup_is_refused(self):
        for mutation in ("parent", "service", "cgroup", "sequence", "events"):
            self.store.record = None; self.store.completed = False
            self.manager.parent_active = self.manager.worker_active = False
            self.reserved()
            if mutation == "parent": self.manager.parent_active = True
            if mutation == "service": self.manager.worker_active = True
            if mutation == "sequence": self.store.record["sequence"] = 1
            if mutation == "events": self.store.record["events"] = [{"operation": "parent-start", "result": None}]
            before = copy.deepcopy(self.store.record)
            zero = self.manager.zero
            if mutation == "cgroup":
                self.manager.zero = lambda *a: {"identity": self.manager.identity}
            try:
                with self.subTest(mutation=mutation), self.assertRaises(g.Refusal):
                    self.execute("parent-stop", self.recovery())
            finally:
                self.manager.zero = zero
            self.assertEqual(self.store.record, before)
            self.assertFalse(self.store.completed)
            self.assertEqual(self.manager.calls, [])

    def test_live_replaced_or_changed_empty_object_refuses_lost_ack_cleanup(self):
        for mutation in ("populated", "invocation", "inode", "worker"):
            self.store.record = None; self.store.completed = False; self.manager = Manager(self.store)
            self.live = True; self.execute("parent-start", self.start()); self.live = False
            if mutation == "populated": self.manager.populated = True
            if mutation == "invocation": self.manager.parent_invocation = "9" * 32
            if mutation == "inode": self.manager.identity["directory"]["inode"] += 1
            if mutation == "worker": self.manager.worker_active = True
            before = copy.deepcopy(self.store.record)
            with self.subTest(mutation=mutation), self.assertRaises(g.Refusal):
                self.execute("parent-stop", self.recovery())
            self.assertEqual(self.store.record, before)
            self.assertFalse(self.store.completed)
            self.assertEqual(len(self.manager.calls), 1)

    def test_legacy_zero_event_record_has_no_new_recovery_authority(self):
        self.store.reserve(request("parent-start")); self.live = False
        before = copy.deepcopy(self.store.record)
        with self.assertRaises(g.Refusal): self.execute("parent-stop", self.recovery())
        self.assertEqual(self.store.record, before)
        self.assertFalse(self.store.completed)

    def test_recovery_deadline_is_bounded_by_original_custody(self):
        self.reserved(); value = self.recovery()
        value["deadline_monotonic_ns"] = self.keeper["custody_deadline_monotonic_ns"] + 1
        with patch.object(g.time, "monotonic", return_value=165.0), self.assertRaises(g.Refusal):
            g.validate_request(config(), g.canonical(value), 1001, 1001, 165.0)
        self.assertFalse(self.store.completed)
        self.assertEqual(self.manager.calls, [])

    def test_completed_zero_event_recovery_keeps_replay_tombstone(self):
        self.reserved(); self.execute("parent-stop", self.recovery())
        self.live = True
        for operation, value in (("parent-start", self.start()),
                ("worker-launch", request("worker-launch")), ("parent-stop", self.recovery())):
            with self.subTest(operation=operation), self.assertRaises(g.Refusal):
                self.execute(operation, value)
        self.assertEqual(self.manager.calls, [])




    def test_late_gateway_arriving_after_recovery_cannot_create_parent(self):
        delayed = self.start()
        self.reserved()
        self.execute("parent-stop", self.recovery())
        completed = copy.deepcopy(self.store.record)
        with self.assertRaises(g.Refusal): self.execute("parent-start", delayed)
        self.assertEqual(self.store.record, completed)
        self.assertTrue(self.store.completed)
        self.assertEqual(self.manager.calls, [])

    def test_late_systemctl_creation_after_unknown_recovery_stays_unknown(self):
        self.manager.next_failure = subprocess.TimeoutExpired("systemctl", 10)
        with self.assertRaises(subprocess.TimeoutExpired): self.execute("parent-start", self.start())
        original = copy.deepcopy(self.store.record)
        self.live = False
        with self.assertRaises(g.Refusal): self.execute("parent-stop", self.recovery())
        self.manager.parent_active = True  # The old submitted operation arrives late.
        with self.assertRaises(g.Refusal): self.execute("parent-stop", self.recovery())
        self.assertEqual(self.store.record, original)
        self.assertFalse(self.store.completed)
        self.assertEqual(len(self.manager.calls), 1)


class StartupProcessIdentityControls(unittest.TestCase):
    def setUp(self):
        self.keeper = {"pid": 4321, "start_ticks": 12345, "boot_id": "1" * 8 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 12}
        self.binding = {"uid": 1001, "gid": 1002}
        self.current = {"pid": 4321, "start_ticks": 12345, "ppid": 12, "state": "S", "uid": 1001, "gid": 1002}
        self.boot = patch.object(g, "boot_id", return_value=self.keeper["boot_id"])
        self.boot.start(); self.addCleanup(self.boot.stop)

    def test_exact_live_keeper_and_exact_enoent_are_distinct(self):
        with patch.object(g, "process_birth", return_value=self.current):
            self.assertEqual(g.keeper_state(self.keeper, self.binding, live=True), self.current)
            with self.assertRaises(g.Refusal): g.keeper_state(self.keeper, self.binding, live=False)
        with patch.object(g, "process_birth", side_effect=FileNotFoundError(errno.ENOENT, "gone")):
            self.assertEqual(g.keeper_state(self.keeper, self.binding, live=False)["state"], "gone")
            with self.assertRaises(g.Refusal): g.keeper_state(self.keeper, self.binding, live=True)

    def test_reused_pid_wrong_identity_boot_and_zombie_never_authorize(self):
        for change in ({"start_ticks": 12346}, {"uid": 1002}, {"gid": 1003}, {"state": "Z"}):
            with self.subTest(change=change), patch.object(g, "process_birth", return_value={**self.current, **change}):
                for live in (True, False):
                    with self.assertRaises(g.Refusal): g.keeper_state(self.keeper, self.binding, live=live)
        with patch.object(g, "boot_id", return_value="2" * 36), patch.object(g, "process_birth") as read:
            with self.assertRaises(g.Refusal): g.keeper_state(self.keeper, self.binding, live=False)
            read.assert_not_called()

    def test_permission_or_other_proc_error_is_not_absence(self):
        for error in (PermissionError(errno.EACCES, "denied"), OSError(errno.EIO, "I/O")):
            with self.subTest(error=type(error).__name__), patch.object(g, "process_birth", side_effect=error):
                with self.assertRaises(type(error)): g.keeper_state(self.keeper, self.binding, live=False)

    def test_gateway_ancestry_keeps_birth_while_allowing_scheduler_state(self):
        first, last = self.current, {**self.current, "state": "R"}
        rows = [first, {"ppid": 43}, {"ppid": 4321}, last]
        with patch.object(g.os, "getpid", return_value=44), patch.object(g, "process_birth", side_effect=rows) as read:
            g.keeper_caller(self.keeper, self.binding)
        self.assertEqual([x.args[0] for x in read.call_args_list], [4321, 44, 43, 4321])

    def test_gateway_ancestry_cycle_or_changed_keeper_refuses(self):
        for rows in ([self.current, {"ppid": 44}],
                [self.current, {"ppid": 4321}, {**self.current, "start_ticks": 12346}],
                [self.current, {"ppid": 1}]):
            with self.subTest(rows=rows), patch.object(g.os, "getpid", return_value=44), \
                    patch.object(g, "process_birth", side_effect=rows):
                with self.assertRaises(g.Refusal): g.keeper_caller(self.keeper, self.binding)

if __name__ == "__main__":
    unittest.main()
