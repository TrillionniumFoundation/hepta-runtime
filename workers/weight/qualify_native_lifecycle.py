"""Native lifecycle: real SQLite fault cases and a separate actual HIA case.

No 159 model quality, resident Runtime RPC or production adoption is claimed.
"""
from contextlib import redirect_stderr, redirect_stdout
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import resource
import selectors
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
HERE = Path(__file__).resolve().parent
ROOT_ARGUMENTS = argparse.ArgumentParser(add_help=False)
ROOT_ARGUMENTS.add_argument("--hepta-source", default=str(HERE / "qualification_source"))
ROOT_ARGUMENTS.add_argument("--weight-runtime", default=str(HERE / "qualification_runtime"))
ROOT_OPTIONS, _ = ROOT_ARGUMENTS.parse_known_args()
SOURCE = Path(ROOT_OPTIONS.hepta_source).resolve(strict=True)
RUNTIME = Path(ROOT_OPTIONS.weight_runtime).resolve(strict=True)
sys.path[:0] = [str(RUNTIME), str(SOURCE)]
from hepta.hia_owned_leases import OwnedSlotLeases
from hepta.hia_agent_service import HIAAgentService
from hepta.hia_agent_store import AgentRejected
from weight_runtime.native_lifecycle import NativeOwnedSession, SCHEMA
from weight_runtime.errors import WeightError, digest
spec = importlib.util.spec_from_file_location("published_owned_fixture", SOURCE / "tests/test_hia_owned_leases.py")
FIXTURE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(FIXTURE)
OUT = None
EVIDENCE = []

def file_pin(path):
    raw = Path(path).read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def fixtures(root):
    return {alias: FIXTURE.setup(root / alias)[0] for alias in ("affine", "ray")}

def logical_state(services):
    return {alias: "\n".join(service.store.db.iterdump()) for alias, service in services.items()}

def counts(services):
    return {alias: FIXTURE.count(service) for alias, service in services.items()}

def source_bodies(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*.json")}

def profile_for(services, adoptions=None):
    roles = {}
    for name in ("patch", "quality", "affine"):
        alias = "ray" if name == "patch" else "affine"
        adoption = adoptions[alias] if adoptions else {"target_slot": "qualified-slot", "current": {"generation": "1"}, "active_artifact": FIXTURE.ARTIFACT}
        roles[name] = {"service": alias, "target_slot": adoption["target_slot"],
                       "expected_generation": adoption["current"]["generation"],
                       "expected_artifact": adoption["active_artifact"], "functions": ["transform"]}
    package = {p.name: file_pin(p) for p in (RUNTIME / "weight_runtime").glob("*.py")}
    scope = digest({"qualification": "native lifecycle only; not a159 profile", "real_adoptions": adoptions})
    return {"schema": SCHEMA, "worker_package_sha256": digest(package),
            "program_manifest_sha256": digest(roles), "control_profile_sha256": scope,
            "evidence_sha256": scope, "parameter_sha256": scope,
            "services": {alias: {"state_root": str(service.store.root), "implementation": service.identities}
                         for alias, service in services.items()},
            "roles": roles, "max_native_invocations": 4, "max_cleanup_attempts": 3}

def wait_event(child, timeout=10):
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        if not selector.select(timeout):
            child.kill()
            raise AssertionError("child did not reach the declared crash window")
        line = child.stdout.readline()
    if not line:
        raise AssertionError("child exited early: " + child.stderr.read().decode())
    return json.loads(line)

def child_mode(kind, root):
    root = Path(root)
    services = fixtures(root / "services")
    profile = json.loads((root / "profile.json").read_text())
    session = NativeOwnedSession("qualification-session", root / "session", profile=profile, services=services,
                                 create=kind == "invoke")
    if kind == "invoke":
        session.open({"expected_profile_sha256": session.profile_sha256})
        services["affine"].behavior = "pause"
        session.probe({"role": "affine", "function": "transform", "arguments": [10]}, request_id="unknown-native")
    else:
        original = OwnedSlotLeases.close
        def stopped_after_first(owner, **kwargs):
            result = original(owner, **kwargs)
            if owner.owner.endswith("/affine"):
                print(json.dumps({"phase": "first_owner_closed_before_second_owner", "pid": os.getpid()}), flush=True)
                signal.pause()
            return result
        with patch.object(OwnedSlotLeases, "close", stopped_after_first):
            session.close({})
    raise AssertionError("crash fixture unexpectedly returned")

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.root = OUT / self._testMethodName
        self.root.mkdir(mode=0o700)
        self.services = fixtures(self.root / "services")
        self.addCleanup(lambda: [service.close() for service in self.services.values()])
        self.profile = profile_for(self.services)
        self.session = NativeOwnedSession("qualification-session", self.root / "session",
                                          profile=self.profile, services=self.services, create=True)
        self.addCleanup(self.session.detach)

    def opened(self):
        return self.session.open({"expected_profile_sha256": self.session.profile_sha256})

    def refuse(self, code, function):
        with self.assertRaises((WeightError, AgentRejected)) as caught:
            function()
        self.assertEqual(caught.exception.code, code)

    def status_unchanged(self, session, key):
        before, records = logical_state(self.services), source_bodies(session.root)
        changed = {name: service.store.db.total_changes for name, service in self.services.items()}
        traced = {name: [] for name in self.services}
        for name, service in self.services.items():
            service.store.db.set_trace_callback(traced[name].append)
        try:
            result = session.cleanup_status({"close_intent_sha256": key})
        finally:
            for service in self.services.values():
                service.store.db.set_trace_callback(None)
        self.assertEqual(before, logical_state(self.services))
        self.assertEqual(records, source_bodies(session.root))
        self.assertEqual(changed, {name: service.store.db.total_changes for name, service in self.services.items()})
        self.last_status_trace_verbs = sorted({sql.lstrip().split()[0].upper()
                                               for statements in traced.values() for sql in statements})
        self.assertTrue(all(sql.lstrip().split()[0].upper() in ("SELECT", "BEGIN", "COMMIT", "ROLLBACK")
                            for statements in traced.values() for sql in statements))
        self.assertTrue(result["read_only"])
        self.assertFalse(result["lease_release_performed"])
        return result

    def test_missing_owner_snapshot_and_close_create_nothing(self):
        service = self.services["affine"]
        before = logical_state(self.services)
        changed = service.store.db.total_changes
        result = OwnedSlotLeases.observe(service, "missing-session", {"not_created": True})
        self.assertFalse(result["exists"])
        self.assertFalse(result["closed"])
        self.refuse("E_HIA_OWNED_LEASE_BINDING", lambda: OwnedSlotLeases.close_existing(
            service, "missing-session", {"not_created": True}, expected_acquisitions={}))
        self.assertEqual(before, logical_state(self.services))
        self.assertEqual(changed, service.store.db.total_changes)
        EVIDENCE.append({"case": self._testMethodName, "result": result, "logical_database_unchanged": True})

    def test_plan_precedes_partial_open_and_all_services_cleanup(self):
        original = self.session._write
        def fail_unreturned_lease(name, value):
            if name == "role-affine.done.json":
                plan = self.session._plan()
                self.assertEqual(set(plan["acquisition_keys"]), {"patch", "quality", "affine"})
                self.assertEqual(counts(self.services)["affine"]["active"], 1)
                raise RuntimeError("committed acquisition before its caller ACK")
            return original(name, value)
        with patch.object(self.session, "_write", fail_unreturned_lease):
            with self.assertRaisesRegex(RuntimeError, "committed acquisition"):
                self.opened()
        self.assertTrue((self.session.root / "open.failure.json").is_file())
        self.assertFalse(self.session.inspect({})["execution_admitted_this_boot"])
        ack = self.session.close({})
        self.assertTrue(ack["closed"])
        self.assertTrue(self.status_unchanged(self.session, ack["close_intent_sha256"])["cleanup_confirmed"])
        self.assertEqual(sum(row["active"] for row in counts(self.services).values()), 0)
        EVIDENCE.append({"case": self._testMethodName, "counts": counts(self.services),
                         "all_recovery_roles_retained": True, "unreturned_acquisition_released_safely": True})

    def test_false_ack_retained_readonly_status_and_explicit_resume(self):
        self.opened()
        service = self.services["affine"]
        original = service._reference_slot_release
        releases = []
        def first_failure(lease):
            releases.append(lease["id"])
            if len(releases) == 1:
                raise RuntimeError("transient release observation failure")
            return original(lease)
        with patch.object(service, "_reference_slot_release", first_failure):
            ack = self.session.close({})
        self.assertFalse(ack["closed"])
        self.assertIs(self.session.provider, self.session)
        self.assertFalse(self.session.inspect({})["execution_admitted_this_boot"])
        self.assertEqual(sum(row["active"] for row in counts(self.services).values()), 1)
        original_ack = (self.session.root / "close.ack.json").read_bytes()
        key = ack["close_intent_sha256"]
        self.assertFalse(self.status_unchanged(self.session, key)["cleanup_confirmed"])
        resumed = self.session.resume_original_close({"close_intent_sha256": key, "attempt": 1})
        self.assertTrue(resumed["closed"])
        after = logical_state(self.services)
        self.assertEqual(resumed, self.session.resume_original_close({"close_intent_sha256": key, "attempt": 1}))
        self.assertEqual(after, logical_state(self.services))
        self.assertEqual(ack, self.session.close({}))
        self.assertEqual(original_ack, (self.session.root / "close.ack.json").read_bytes())
        observed = self.status_unchanged(self.session, key)
        self.assertTrue(observed["cleanup_confirmed"])
        self.assertFalse(observed["worker_termination_confirmed"])
        self.refuse("NATIVE_IDENTITY", lambda: self.session.cleanup_status({"close_intent_sha256": "0" * 64}))
        self.refuse("INVALID_ARGUMENT", lambda: self.session.resume_original_close({"close_intent_sha256": key, "attempt": 3}))
        restored = NativeOwnedSession("qualification-session", self.session.root, profile=self.profile, services=self.services)
        self.addCleanup(restored.detach)
        before = counts(self.services)
        self.assertTrue(restored.open({"expected_profile_sha256": restored.profile_sha256})["recovery_only"])
        self.assertTrue(self.status_unchanged(restored, key)["cleanup_confirmed"])
        self.assertEqual(before, counts(self.services))
        EVIDENCE.append({"case": self._testMethodName, "false_ack_unchanged": True,
                         "final_status": observed, "fresh_boot_acquisitions": 0, "counts": before})

    def test_unplanned_acquisition_rejected_before_fence_or_release(self):
        self.opened()
        plan = self.session._plan()
        owner = self.session._owner(plan, "affine")
        FIXTURE.acquire(owner, "outside-plan")
        expected = {plan["acquisition_keys"][name]: {k: role[k] for k in
                    ("target_slot", "expected_generation", "expected_artifact")}
                    for name, role in self.profile["roles"].items() if role["service"] == "affine"}
        before = logical_state(self.services)
        descriptor = plan["owners"]["affine"]
        self.refuse("E_HIA_OWNED_LEASE_BINDING", lambda: OwnedSlotLeases.close_existing(
            self.services["affine"], descriptor["owner"], descriptor["binding"], expected_acquisitions=expected))
        self.assertEqual(before, logical_state(self.services))
        snapshot = OwnedSlotLeases.observe(self.services["affine"], descriptor["owner"], descriptor["binding"])
        self.assertEqual(snapshot["state"], "open")
        self.assertTrue(all(row["state"] == "active" for row in snapshot["leases"]))
        EVIDENCE.append({"case": self._testMethodName, "no_fence_or_release_before_rejection": True})

    def crash_child(self, kind):
        (self.root / "profile.json").write_text(json.dumps(self.profile, sort_keys=True))
        (self.root / "profile.json").chmod(0o600)
        child = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()),
                                  "--hepta-source", str(SOURCE), "--weight-runtime", str(RUNTIME),
                                  "--child", kind, "--case-root", str(self.root)],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            event = wait_event(child)
            child.kill()
            code = child.wait(timeout=10)
            self.assertEqual(code, -signal.SIGKILL)
            error = child.stderr.read().decode()
            self.assertEqual(error, "")
            return {"event": event, "exit_code": code}
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            child.stdout.close()
            child.stderr.close()

    def recovered(self):
        restored = NativeOwnedSession("qualification-session", self.session.root, profile=self.profile, services=self.services)
        self.addCleanup(restored.detach)
        self.assertTrue(restored.open({"expected_profile_sha256": restored.profile_sha256})["recovery_only"])
        return restored

    def test_sigkill_native_pending_never_replays_or_releases(self):
        crash = self.crash_child("invoke")
        self.assertEqual(crash["event"]["phase"], "invocation_pending_native_enter")
        restored = self.recovered()
        before = counts(self.services)
        self.assertEqual(before["affine"]["pending"], 1)
        self.assertEqual(before["affine"]["native_fixture_calls"], 1)
        for request_id in ("unknown-native", "replacement-native"):
            self.refuse("NATIVE_OLD_BOOT", lambda: restored.probe(
                {"role": "affine", "function": "transform", "arguments": [10]}, request_id=request_id))
        ack = restored.close({})
        self.assertFalse(ack["closed"])
        key = ack["close_intent_sha256"]
        for attempt in (1, 2):
            self.assertFalse(restored.resume_original_close({"close_intent_sha256": key, "attempt": attempt})["closed"])
        observed = self.status_unchanged(restored, key)
        self.assertFalse(observed["closed"])
        after = counts(self.services)
        self.assertEqual(after["affine"]["active"], 1)
        self.assertEqual(after["affine"]["pending"], 1)
        self.assertEqual(after["affine"]["native_fixture_calls"], 1)
        self.assertEqual(after["ray"]["active"], 0)
        EVIDENCE.append({"case": self._testMethodName, "crash": crash, "counts": after,
                         "unresolved_native_invocation_retained": True, "safe_roles_released": 2})

    def test_sigkill_close_resumes_original_intent_without_old_ack(self):
        self.opened()
        crash = self.crash_child("close")
        self.assertEqual(crash["event"]["phase"], "first_owner_closed_before_second_owner")
        restored = self.recovered()
        self.assertFalse((restored.root / "close.ack.json").exists())
        intent = restored._read("close.intent.json")
        key = digest(intent)
        self.assertFalse(self.status_unchanged(restored, key)["closed"])
        self.refuse("UNKNOWN_CLEANUP_ATTEMPT", lambda: restored.close({}))
        recovered = restored.resume_original_close({"close_intent_sha256": key, "attempt": 1})
        self.assertTrue(recovered["closed"])
        self.assertTrue(self.status_unchanged(restored, key)["closed"])
        self.assertFalse((restored.root / "close.ack.json").exists())
        self.assertEqual(sum(row["active"] for row in counts(self.services).values()), 0)
        self.assertEqual(sum(row["native_fixture_calls"] for row in counts(self.services).values()), 0)
        EVIDENCE.append({"case": self._testMethodName, "crash": crash,
                         "original_close_ack_still_missing": True, "current_cleanup_proved_separately": True})

    def test_pending_local_call_fences_same_and_new_request_ids(self):
        self.opened()
        self.services["affine"].behavior = "raise"
        params = {"role": "affine", "function": "transform", "arguments": [10]}
        with self.assertRaises(RuntimeError):
            self.session.probe(params, request_id="unfinished")
        for request_id in ("unfinished", "replacement"):
            self.refuse("UNKNOWN_OPERATION_STATE", lambda: self.session.probe(params, request_id=request_id))
        self.refuse("UNKNOWN_OPERATION_STATE", lambda: self.session.probe(
            {"role": "patch", "function": "transform", "arguments": [1]}, request_id="other-role"))
        self.assertEqual(counts(self.services)["affine"]["native_fixture_calls"], 1)
        self.assertEqual(len(list(self.session.root.glob("call-*.intent.json"))), 1)
        ack = self.session.close({})
        self.assertFalse(ack["closed"])
        EVIDENCE.append({"case": self._testMethodName, "counts": counts(self.services),
                         "new_role_and_new_id_cannot_replace_unknown": True})

    def test_call_budget_duplicate_conflict_and_local_lock(self):
        self.opened()
        self.assertTrue(self.session.inspect({})["execution_admitted_this_boot"])
        params = {"role": "affine", "function": "transform", "arguments": [10]}
        first = self.session.probe(params, request_id="call-0")
        self.assertEqual(first, self.session.probe(params, request_id="call-0"))
        self.refuse("IDEMPOTENCY_CONFLICT", lambda: self.session.probe(
            {**params, "arguments": [11]}, request_id="call-0"))
        with self.session._locked():
            self.refuse("NATIVE_SESSION_BUSY", lambda: self.session.probe(params, request_id="locked"))
        for number in range(1, 4):
            self.session.probe(params, request_id="call-" + str(number))
        self.refuse("NATIVE_BUDGET", lambda: self.session.probe(params, request_id="over-budget"))
        self.refuse("NATIVE_CAPABILITY", lambda: self.session.probe({**params, "function": "other"}, request_id="not-allowed"))
        self.assertEqual(counts(self.services)["affine"]["native_fixture_calls"], 4)
        self.assertEqual(len(list(self.session.root.glob("call-*.intent.json"))), 4)
        self.assertTrue(self.session.close({})["closed"])
        self.assertFalse(self.session.inspect({})["execution_admitted_this_boot"])
        EVIDENCE.append({"case": self._testMethodName, "native_fixture_calls": 4, "reserved_budget": 4,
                         "duplicate_additional_native_calls": 0, "local_lock_enforced": True})

    def test_lost_owner_never_recreated_by_cleanup(self):
        self.opened()
        plan = self.session._plan()
        owner_name = plan["owners"]["affine"]["owner"]
        service = self.services["affine"]
        with service.store.transaction():
            service.store.db.execute("DELETE FROM hia_owned_lease_owners_v1 WHERE owner=?", (owner_name,))
        before = "\n".join(service.store.db.iterdump())
        ack = self.session.close({})
        self.assertFalse(ack["closed"])
        self.assertEqual(before, "\n".join(service.store.db.iterdump()))
        key = ack["close_intent_sha256"]
        self.assertFalse(self.session.resume_original_close({"close_intent_sha256": key, "attempt": 1})["closed"])
        self.assertEqual(before, "\n".join(service.store.db.iterdump()))
        self.assertFalse(self.status_unchanged(self.session, key)["closed"])
        self.assertEqual(service.store.db.execute("SELECT count(*) FROM hia_owned_lease_owners_v1 WHERE owner=?", (owner_name,)).fetchone()[0], 0)
        EVIDENCE.append({"case": self._testMethodName, "private_corruption_fixture": True,
                         "missing_owner_not_inserted": True, "closed_remains_false": True,
                         "readonly_SQL_verbs": self.last_status_trace_verbs})

class ActualNativeTests(unittest.TestCase):
    def test_real_two_store_three_lease_probe_and_close(self):
        from tools.hia_agent_native_qualification import ToolClient, Session, add_program, exhaustive_u8_workload
        root = OUT / self._testMethodName
        root.mkdir(mode=0o700)
        services, adoptions, native_calls, evaluations = {}, {}, [], {}
        session = None
        try:
            for alias in ("affine", "ray"):
                service = HIAAgentService(root / alias, artifact_roots=(str(root),))
                services[alias] = service
                self.assertIsNone(service._slot_ledger)
                program_session = Session(ToolClient(service.call, validate=False), prefix="native-lifecycle-" + alias)
                program_session.freeze(exhaustive_u8_workload(), budget={"max_candidates": 4, "max_total_wall_ms": 60000})
                candidate = program_session.import_program(add_program(optimized=True))
                checked = program_session.verify(candidate)
                build = program_session.emit(candidate, receipts=[checked["verification_receipt"]])
                encoded = program_session.encoding(candidate, build)
                receipts = [checked["verification_receipt"], encoded["verification_receipt"]]
                evaluated = program_session.evaluate(build, build, receipts=receipts)
                self.assertTrue(evaluated["planned_workload_complete"])
                self.assertTrue(evaluated["termination_confirmed"])
                self.assertEqual(evaluated["outcome"], "unchanged")
                adoptions[alias] = program_session.client.result("hia_adopt", program_session.arguments(
                    target_slot="native-lifecycle/" + alias, expected_current={"generation": "0", "epoch": "0"},
                    candidate_artifact=build["native_artifact"], evaluation_receipt=evaluated["evaluation_receipt"],
                    verification_receipts=receipts))
                evaluations[alias] = {"candidate": candidate, "native_artifact": build["native_artifact"],
                                      "evaluation_receipt": evaluated["evaluation_receipt"],
                                      "planned_workload_complete": True, "termination_confirmed": True}
                original = service._invoke_lease_body
                def counted(*args, _original=original, _alias=alias, **kwargs):
                    native_calls.append({"service": _alias, "lease": args[0]["id"]})
                    return _original(*args, **kwargs)
                service._invoke_lease_body = counted
            profile = profile_for(services, adoptions)
            session = NativeOwnedSession("actual-native-session", root / "session", profile=profile, services=services, create=True)
            opened = session.open({"expected_profile_sha256": session.profile_sha256})
            self.assertEqual(opened["fresh_official_leases"], 3)
            outputs = []
            for role, argument, expected in (("affine", 10, 17), ("patch", 255, 6), ("quality", 0, 7)):
                params = {"role": role, "function": "transform", "arguments": [argument]}
                result = session.probe(params, request_id=role)
                self.assertEqual(result["values"], [expected])
                self.assertTrue(result["termination_confirmed"])
                self.assertEqual(result, session.probe(params, request_id=role))
                outputs.append(result)
            self.assertEqual(len(native_calls), 3)
            release = services["affine"]._reference_slot_release
            attempts = []
            def transient(lease):
                attempts.append(lease["id"])
                if len(attempts) == 1:
                    raise RuntimeError("qualification-only transient release failure")
                return release(lease)
            with patch.object(services["affine"], "_reference_slot_release", transient):
                ack = session.close({})
            self.assertFalse(ack["closed"])
            old_ack = (session.root / "close.ack.json").read_bytes()
            key = ack["close_intent_sha256"]
            self.assertTrue(session.resume_original_close({"close_intent_sha256": key, "attempt": 1})["closed"])
            before, records = logical_state(services), source_bodies(session.root)
            status = session.cleanup_status({"close_intent_sha256": key})
            self.assertTrue(status["cleanup_confirmed"])
            self.assertEqual(before, logical_state(services))
            self.assertEqual(records, source_bodies(session.root))
            self.assertEqual(old_ack, (session.root / "close.ack.json").read_bytes())
            self.assertEqual(sum(s.store.db.execute("SELECT count(*) FROM leases WHERE active=1").fetchone()[0]
                                 for s in services.values()), 0)
            self.assertEqual(len(native_calls), 3)
            EVIDENCE.append({"case": self._testMethodName, "actual_HIA_native_executed": True,
                             "evaluations": evaluations, "adoptions": adoptions, "probe_outputs": outputs,
                             "native_invocations": native_calls, "official_role_leases": 3,
                             "service_stores": 2, "read_only_status_after_explicit_resume": status,
                             "old_false_ack_unchanged": True, "reference_slot_ledger": True,
                             "not_the_original_affine159_images": True})
        finally:
            if session is not None:
                session.detach()
            for service in services.values():
                service.close()

def main():
    global OUT
    parser = argparse.ArgumentParser(parents=[ROOT_ARGUMENTS])
    parser.add_argument("--output")
    parser.add_argument("--child", choices=("close", "invoke"))
    parser.add_argument("--case-root")
    parser.add_argument("--test", help="One named unittest method; preserves a targeted correction run")
    options = parser.parse_args()
    if options.child:
        child_mode(options.child, options.case_root)
        return
    if not options.output:
        parser.error("--output is required")
    OUT = Path(options.output).resolve()
    OUT.mkdir(mode=0o700, parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CPU, (160, 180))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    started = time.monotonic()
    source_paths = [Path(__file__), SOURCE / "hepta/hia_owned_leases.py",
                    SOURCE / "hepta/hia_agent_service.py", SOURCE / "tests/test_hia_owned_leases.py",
                    RUNTIME / "weight_runtime/native_lifecycle.py", RUNTIME / "weight_runtime/errors.py",
                    RUNTIME / "weight_runtime/artifacts.py"]
    pins_before = {str(path): file_pin(path) for path in source_paths}
    loader = unittest.TestLoader()
    suite = (loader.loadTestsFromName(options.test, module=sys.modules[__name__]) if options.test else
             unittest.TestSuite([loader.loadTestsFromTestCase(LifecycleTests), loader.loadTestsFromTestCase(ActualNativeTests)]))
    with (OUT / "unittest.log").open("w") as log, (OUT / "native_stdout.log").open("w") as native_out, (OUT / "native_stderr.log").open("w") as native_error:
        with redirect_stdout(native_out), redirect_stderr(native_error):
            result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    unchanged = pins_before == {str(path): file_pin(path) for path in source_paths}
    native_executed = any(row.get("actual_HIA_native_executed") for row in EVIDENCE)
    report = {"schema": "hepta.native-lifecycle-qualification.v1", "completed": True,
              "passed": result.wasSuccessful() and not result.skipped and (native_executed or bool(options.test))
                        and unchanged and "torch" not in sys.modules,
              "selected_test": options.test, "full_suite_run": options.test is None,
              "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
              "skipped": len(result.skipped), "actual_HIA_case_executed": native_executed,
              "torch_imported": "torch" in sys.modules, "sources_unchanged": unchanged,
              "source_pins": pins_before, "wall_seconds": time.monotonic() - started,
              "CPU_self_seconds": sum(resource.getrusage(resource.RUSAGE_SELF)[:2]),
              "CPU_children_seconds": sum(resource.getrusage(resource.RUSAGE_CHILDREN)[:2]),
              "peak_RSS_KiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
              "cases": EVIDENCE, "full_159_provider_qualified": False, "Runtime_RPC_integration_qualified": False,
              "native_slot_ledger_backend_qualified": False, "production_adoption": False}
    (OUT / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("passed", "tests_run", "failures", "errors", "actual_HIA_case_executed",
                                            "torch_imported", "wall_seconds")}, sort_keys=True), flush=True)
    raise SystemExit(0 if report["passed"] else 1)

if __name__ == "__main__":
    main()
