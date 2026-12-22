#!/usr/bin/env python3
"""Finite local functional qualification. No live SDK, cloud or science calls."""
from pathlib import Path
from contextlib import contextmanager
from types import SimpleNamespace, ModuleType
from unittest.mock import patch
from enum import Enum
import ast
import copy
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent
CONTROL = ROOT / "qualification_closure/control"
ROUTER = ROOT / "qualification_closure/router"
sys.path[:0] = [str(CONTROL), str(ROUTER)]
import hepta_colab as adapter
import manage_colab as manager_api
import stage_absence_contract as contract
import stage_absence_backend as backend_api
import stage_absence_control as control
import stage_absence_router as router_api
import hepta_compute_base as base
from stage_failure_evidence import ContinuationError, canonical, digest, PINS

INPUTS = ROOT / "qualification_inputs"
SNAPSHOT = json.loads((INPUTS / "ORIGINAL_READONLY_SNAPSHOT.json").read_text())
STAMP = "2026-12-20T12:00:10+00:00"  # Explicit offline fixture time, never a live observation.


def original(account="sunfo"):
    return (json.loads((INPUTS / (account + "_MANAGER.json")).read_text()),
            json.loads((INPUTS / (account + "_JOB.json")).read_text()),
            (INPUTS / (account + "_PHASE.jsonl")).read_bytes(),
            json.loads((INPUTS / (account + "_ROUTER.json")).read_text()))


def observations(scope):
    answer = []
    for start, finish in ((1, 2), (4, 5)):
        answer.append({"schema": contract.OBS_SCHEMA, "scope": copy.deepcopy(scope),
            "scope_sha256": digest(canonical(scope)),
            "read_started_at": "2026-12-20T12:00:%02d+00:00" % start,
            "observed_at": "2026-12-20T12:00:%02d+00:00" % finish,
            "response_type": "GetAssignmentResponse", "notebook_identity_verified": True,
            "variant_accelerator_identity_verified": True, "request_spec_bound": True,
            "shape_echo_available": False, "account_identity_verified": True,
            "provider_read_count": 3, "assignment_endpoint_ids_unique": True,
            "assignment_list_count": 0, "consumption_assignment_count": 0,
            "original_endpoint_count": 0, "global_account_idle_claimed": False,
            "remote_mutation_performed": False})
    return answer


def release(job):
    return {"job_id": job["job_id"], "original_runner_sha256": job["runner_sha256"],
            "account_auth_protocol_sdk_identity_preserved": True,
            "registry_or_job_state_written": False,
            "original_runner_only_read_never_imported_or_executed": True,
            "qualification_fixture": True}


def worker(job):
    return {"original_pid": job["worker_pid"], "original_start_ticks": job["worker_start_ticks"],
            "observation": "PID_ABSENT_THIS_READ"}


def retained(account="sunfo"):
    manager, job, phase, router = original(account)
    scope, _ = contract.original_scope(manager, job, phase)
    proof = contract.retirement(manager, job, phase, observations(scope), STAMP,
                                worker=worker(job), release_binding=release(job))
    result = copy.deepcopy(manager)
    result["phase"] = contract.PHASE
    result["pre_science_absence_retirement"] = {
        "original_manager_record": manager, "original_job_snapshot": job,
        "original_phase_log": phase.decode(), "proof": proof}
    return result, contract.public_retirement(result), router


class MemoryJournal:
    def __init__(self, record):
        self.value = copy.deepcopy(record)
        self.root = Path(record["jobs_state_dir"]).parent / "bootstrap"
        self.saves = 0

    @contextmanager
    def locked(self):
        yield

    def load(self, key):
        if key != self.value["key"]:
            raise AssertionError("fixture key changed")
        return copy.deepcopy(self.value)

    def save(self, value):
        self.saves += 1
        value["updated_at"] = STAMP
        self.value = copy.deepcopy(value)


class RouterFixture(base.Router):
    def __init__(self, path, record, response):
        super().__init__(home=path, state=path / "state", launcher=object())
        self.response, self.calls = copy.deepcopy(response), []
        with self.store.connection() as db:
            db.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?)", (
                record["request_id"], record["digest"], record["provider"], record["account"],
                record["state"], record["lease_until"], canonical(record).decode()))

    def call(self, record, args, timeout=90):
        self.calls.append((record["request_id"], args, timeout))
        return copy.deepcopy(self.response)


def sdk_fixture(scope, *, endpoint=None, count=0, wrong_notebook=False):
    module = ModuleType("colab_cli.client")
    module.Variant = Enum("Variant", {"DEFAULT": "DEFAULT"})
    module.Accelerator = Enum("Accelerator", {"NONE": "NONE"})
    module.Shape = Enum("Shape", {"STANDARD": "STANDARD"})
    class GetAssignmentResponse:
        pass
    module.GetAssignmentResponse = GetAssignmentResponse
    module.uuid_to_web_safe_base64 = lambda value: "fixture-" + str(value)
    response = GetAssignmentResponse()
    response.nbh = "wrong" if wrong_notebook else "fixture-" + scope["notebook_hash"]
    response.acc = "NONE"
    response.variant = module.Variant.DEFAULT
    calls = []
    def get_assignment(*args):
        calls.append(("get_assignment", args))
        return response
    def assignments():
        calls.append(("list_assignments",))
        return [] if endpoint is None else [SimpleNamespace(endpoint=endpoint)]
    def consumption():
        calls.append(("consumption",))
        return SimpleNamespace(assignments_count=count)
    email = original()[0]["account_email"]
    instance = SimpleNamespace(account={"status": "authorized", "account_email": email},
        client=SimpleNamespace(_get_assignment=get_assignment, get_consumption_user_info=consumption),
        assignments=assignments)
    return instance, module, calls


class Qualification(unittest.TestCase):
    def test_01_both_actual_original_bindings(self):
        for account in ("qiqian", "sunfo"):
            with self.subTest(account=account):
                m, j, phase, r = original(account)
                scope, proof = contract.original_scope(m, j, phase)
                self.assertEqual(proof["phase_records"], 32)
                self.assertEqual(scope["original_phase_sha256"], SNAPSHOT["accounts"][account]["phase_sha256"])
                self.assertEqual(j["state"], "unknown")
                self.assertEqual(j["submit_attempts"], 1)
                self.assertFalse(SNAPSHOT["accounts"][account]["continuation_intent_exists"])
                self.assertFalse(SNAPSHOT["accounts"][account]["worker_stat_read"]["present"])
                router_api.original_request(r)

    def test_02_both_original_records_retained_exactly(self):
        for account in ("qiqian", "sunfo"):
            with self.subTest(account=account):
                terminal, response, r = retained(account)
                m, j, phase, _ = original(account)
                saved = terminal["pre_science_absence_retirement"]
                self.assertEqual(saved["original_manager_record"], m)
                self.assertEqual(saved["original_job_snapshot"], j)
                self.assertEqual(saved["original_phase_log"].encode(), phase)
                router_api.validate_receipt(r, response)
                self.assertFalse(response["retirement"]["scientific_terminal_receipt_created"])

    def test_03_mismatched_code_and_phase_rejected(self):
        m, j, phase, _ = original()
        j["code"] += "\n# different code\n"
        with self.assertRaises(ContinuationError):
            contract.original_scope(m, j, phase)

    def test_04_cross_identity_manager_rejected(self):
        for field in ("key", "endpoint", "kernel_id", "profile_hash", "account_email", "notebook_hash"):
            with self.subTest(field=field):
                m, j, phase, _ = original()
                m[field] = "different"
                with self.assertRaises(ContinuationError):
                    contract.original_scope(m, j, phase)

    def test_05_partial_phase_and_unclosed_tail_rejected(self):
        m, j, phase, _ = original()
        for partial in (phase[:-10], b"\n".join(phase.splitlines()[:-1]) + b"\n"):
            with self.assertRaises(ContinuationError):
                contract.original_scope(m, j, partial)

    def test_06_worker_identity_missing_or_changed_rejected(self):
        m, j, phase, _ = original()
        scope, _ = contract.original_scope(m, j, phase)
        for w in ({}, {**worker(j), "original_pid": j["worker_pid"] + 1},
                  {**worker(j), "observation": "WORKER_STILL_PRESENT"}):
            with self.assertRaises(ContinuationError):
                contract.retirement(m, j, phase, observations(scope), STAMP, worker=w, release_binding=release(j))

    def test_07_original_source_pins_and_control_release_binding(self):
        source_root = ROOT.parent / "hia_rank4_modular_diagnosis_v71/sources"
        names = {"hepta_colab.py": "scientific_adapter__hepta_colab.py",
                 "remote_runner.py": "scientific_runner__remote_runner.py",
                 "colab_private_protocol.py": "private_protocol__colab_private_protocol.py",
                 "stage_phase_receipts.py": "phase_journal__stage_phase_receipts.py"}
        for name, path in names.items():
            self.assertEqual(digest((source_root / path).read_bytes()), PINS[name])
        m, j, phase, _ = original()
        scope, _ = contract.original_scope(m, j, phase)
        changed = release(j); changed["original_runner_sha256"] = "0" * 64
        with self.assertRaises(ContinuationError):
            contract.retirement(m, j, phase, observations(scope), STAMP, worker=worker(j), release_binding=changed)

    def test_08_two_scoped_observations_require_order_and_freshness(self):
        m, j, phase, _ = original(); scope, _ = contract.original_scope(m, j, phase)
        variants = [[observations(scope)[0]], list(reversed(observations(scope)))]
        stale = observations(scope); stale[0]["observed_at"] = "2026-12-19T12:00:02+00:00"; variants.append(stale)
        for obs in variants:
            with self.assertRaises(ContinuationError):
                contract.retirement(m, j, phase, obs, STAMP, worker=worker(j), release_binding=release(j))

    def test_09_normal_sdk_read_only_sequence(self):
        m, j, phase, _ = original(); scope, _ = contract.original_scope(m, j, phase)
        backend, module, calls = sdk_fixture(scope)
        times = iter(["2026-12-20T12:00:01+00:00", "2026-12-20T12:00:02+00:00", STAMP])
        with patch.dict(sys.modules, {"colab_cli": ModuleType("colab_cli"), "colab_cli.client": module}):
            value = backend_api.observe_original_endpoint(backend, scope, now=lambda: next(times))
        self.assertEqual([c[0] for c in calls], ["get_assignment", "list_assignments", "consumption"])
        self.assertEqual(str(calls[0][1][0]), scope["notebook_hash"])
        self.assertFalse(value["remote_mutation_performed"])

    def test_10_present_original_endpoint_rejected(self):
        m, j, phase, _ = original(); scope, _ = contract.original_scope(m, j, phase)
        backend, module, calls = sdk_fixture(scope, endpoint=scope["endpoint"], count=1)
        with patch.dict(sys.modules, {"colab_cli": ModuleType("colab_cli"), "colab_cli.client": module}):
            with self.assertRaises(ContinuationError):
                backend_api.observe_original_endpoint(backend, scope, now=lambda: STAMP)
        self.assertEqual([c[0] for c in calls], ["get_assignment", "list_assignments"])

    def test_11_mismatched_inventory_count_rejected(self):
        m, j, phase, _ = original(); scope, _ = contract.original_scope(m, j, phase)
        backend, module, _ = sdk_fixture(scope, count=1)
        with patch.dict(sys.modules, {"colab_cli": ModuleType("colab_cli"), "colab_cli.client": module}):
            with self.assertRaises(ContinuationError):
                backend_api.observe_original_endpoint(backend, scope, now=lambda: STAMP)

    def test_12_wrong_notebook_echo_rejected_before_inventory(self):
        m, j, phase, _ = original(); scope, _ = contract.original_scope(m, j, phase)
        backend, module, calls = sdk_fixture(scope, wrong_notebook=True)
        with patch.dict(sys.modules, {"colab_cli": ModuleType("colab_cli"), "colab_cli.client": module}):
            with self.assertRaises(ContinuationError):
                backend_api.observe_original_endpoint(backend, scope, now=lambda: STAMP)
        self.assertEqual(len(calls), 1)

    def test_13_historical_snapshot_modification_rejected(self):
        record, _, _ = retained()
        record["endpoint"] = "changed"
        with self.assertRaises(ContinuationError):
            contract.validate_retained(record)
        record, _, _ = retained()
        record["pre_science_absence_retirement"]["original_job_snapshot"]["submit_attempts"] = 2
        with self.assertRaises(ContinuationError):
            contract.validate_retained(record)

    def test_14_no_claimed_scientific_success_or_allocation_authority(self):
        _, response, r = retained()
        for field in ("scientific_terminal_receipt_created", "scientific_success_claimed", "scientific_ledger_row_changed",
                      "remote_mutation_performed", "new_allocation_authority", "future_absence_proven"):
            modified = copy.deepcopy(response); modified["retirement"][field] = True
            with self.assertRaises(base.RouterError):
                router_api.validate_receipt(r, modified)

    def test_15_router_rejects_other_request_or_additional_effect(self):
        _, response, r = retained()
        changed = copy.deepcopy(r); changed["adapter_job_id"] = "different"
        with self.assertRaises(base.RouterError):
            router_api.validate_receipt(changed, response)
        changed = copy.deepcopy(r); changed["effects"]["release"] = {"status": "unknown"}
        with self.assertRaises(base.RouterError):
            router_api.validate_receipt(changed, response)

    def test_16_router_local_sqlite_preserves_science_and_cost_history(self):
        _, response, record = retained()
        with tempfile.TemporaryDirectory(prefix="hepta-stage-absence-router-") as temp:
            router = RouterFixture(Path(temp), record, response)
            answer = router_api.retire(router, record["request_id"])
            self.assertEqual(answer["state"], base.RETIRED_REMOTE_ABSENT)
            self.assertEqual(answer["pre_science_absence_retirement"]["original_router_record"], record)
            for field in ("effects", "receipts", "evaluation", "intent", "private_input_execution"):
                self.assertEqual(answer[field], record[field])
            self.assertEqual(len(router.calls), 1)
            self.assertEqual(router.calls[0][1], ["manage", "stage-retire-absent", "--key", record["provision_key"],
                                                 "--job-id", record["adapter_job_id"]])
            again = router_api.retire(router, record["request_id"])
            self.assertEqual(again, answer)
            self.assertEqual(len(router.calls), 1)
            self.assertEqual(router.execute(record["request_id"])["state"], base.RETIRED_REMOTE_ABSENT)
            self.assertEqual(len(router.calls), 1)

    def test_17_retained_manager_entrypoints_never_reallocate_or_release(self):
        saved, response, _ = retained()
        journal = MemoryJournal(saved)
        manager = manager_api.Manager(journal, SimpleNamespace(account={"account_email": saved["account_email"]}))
        self.assertEqual(manager.reconcile(saved["key"]), response)
        self.assertEqual(manager.release(saved["key"], saved["jobs_state_dir"]), response)
        self.assertEqual(manager.bind(saved["key"], saved["profile_path"]), response)
        intent = saved["intent"]
        self.assertEqual(manager.create(saved["key"], intent["kind"], intent["accelerator"], intent["shape"]), response)
        self.assertEqual(journal.saves, 0)

    def test_18_normal_control_path_holds_original_ledger_without_row_writes(self):
        self.exercise_control(False)

    def test_19_existing_continuation_intent_rejected_before_provider_reads(self):
        self.exercise_control(True)

    def exercise_control(self, has_intent):
        m, job, phase, _ = original()
        journal = MemoryJournal(m)
        manager = manager_api.Manager(journal, SimpleNamespace(account={"account_email": m["account_email"]}))
        scope, _ = contract.original_scope(m, job, phase)
        reads = []
        sequence = iter(observations(scope))
        def observe(backend, checked_scope, now):
            self.assertEqual(checked_scope, scope); reads.append(checked_scope)
            return next(sequence)
        with tempfile.TemporaryDirectory(prefix="hepta-stage-absence-control-") as temp:
            root = Path(temp); release_dir = root / "old_release"; release_dir.mkdir()
            source_root = ROOT.parent / "hia_rank4_modular_diagnosis_v71/sources"
            for filename, source in {"hepta_colab.py": "scientific_adapter__hepta_colab.py",
                "remote_runner.py": "scientific_runner__remote_runner.py",
                "colab_private_protocol.py": "private_protocol__colab_private_protocol.py",
                "stage_phase_receipts.py": "phase_journal__stage_phase_receipts.py"}.items():
                (release_dir / filename).write_bytes((source_root / source).read_bytes())
            row = SNAPSHOT["accounts"]["sunfo"]["job_row"]
            db = sqlite3.connect(root / "fixture.sqlite3", isolation_level=None)
            db.row_factory = sqlite3.Row
            self.assertTrue(all(k.replace("_", "").isalnum() for k in row))
            db.execute("CREATE TABLE jobs (" + ",".join(row) + ")")
            db.execute("INSERT INTO jobs VALUES (" + ",".join("?" for _ in row) + ")", list(row.values()))
            initial = tuple(db.execute("SELECT * FROM jobs").fetchone()); traces = []
            db.set_trace_callback(traces.append)
            @contextmanager
            def lock(original_adapter, supplied_root):
                self.assertEqual(str(supplied_root), m["jobs_state_dir"])
                db.execute("BEGIN IMMEDIATE")
                try:
                    yield db
                finally:
                    db.execute("ROLLBACK")
            def read_phase(path, limit, owner_private):
                self.assertEqual(str(path), m["jobs_state_dir"] + "/" + job["job_id"] + ".stage-receipts-v1.jsonl")
                self.assertTrue(owner_private); self.assertLessEqual(len(phase), limit)
                return phase
            fixture_adapter = SimpleNamespace(RUNNER=release_dir / "remote_runner.py", Ledger=adapter.Ledger,
                private=SimpleNamespace(regular_bytes=read_phase))
            api = SimpleNamespace(private_read=lambda path: copy.deepcopy(job["profile"]),
                resources=manager_api.resources, now=lambda: STAMP)
            intent_path = Path(m["jobs_state_dir"]) / (job["job_id"] + ".stage-continuation-v1.json")
            real_exists = Path.exists
            def exists(path):
                return has_intent if path == intent_path else real_exists(path)
            with patch.object(control.registered, "resolve_for_stage", return_value=(fixture_adapter, release(job))), \
                    patch.object(control, "locked_original_ledger", lock), \
                    patch.object(control, "original_worker_ended", side_effect=worker), \
                    patch.object(control, "observe_original_endpoint", side_effect=observe), \
                    patch.object(control.time, "sleep", return_value=None), patch.object(Path, "exists", exists):
                if has_intent:
                    with self.assertRaisesRegex(ContinuationError, "CONTINUATION_EFFECT_UNRESOLVED"):
                        control.retire_original_stage(manager, m["key"], job["job_id"], adapter=adapter, manager_api=api)
                    self.assertEqual(len(reads), 0); self.assertEqual(journal.saves, 0)
                else:
                    answer = control.retire_original_stage(manager, m["key"], job["job_id"], adapter=adapter, manager_api=api)
                    self.assertEqual(answer["status"], "RETIRED_PRE_SCIENCE_REMOTE_ABSENT")
                    self.assertEqual(len(reads), 2); self.assertEqual(journal.saves, 1)
                    self.assertEqual(control.retire_original_stage(manager, m["key"], job["job_id"],
                        adapter=adapter, manager_api=api), answer)
                    self.assertEqual(len(reads), 2); self.assertEqual(journal.saves, 1)
            self.assertEqual(tuple(db.execute("SELECT * FROM jobs").fetchone()), initial)
            self.assertFalse(any(s.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE", "REPLACE")) for s in traces))
            self.assertIn("BEGIN IMMEDIATE", traces); self.assertIn("ROLLBACK", traces)
            db.close()

    def test_20_manager_changes_leave_original_guards_unchanged(self):
        before = ast.parse((ROOT.parent / "hia_stage_recovery_v72/source/manage_colab.py").read_text())
        after = ast.parse((CONTROL / "manage_colab.py").read_text())
        a = next(n for n in before.body if isinstance(n, ast.ClassDef) and n.name == "Manager")
        b = next(n for n in after.body if isinstance(n, ast.ClassDef) and n.name == "Manager")
        allowed = {"_record", "_reconcile", "_release"}
        old = {n.name: ast.dump(n) for n in a.body if isinstance(n, ast.FunctionDef)}
        new = {n.name: ast.dump(n) for n in b.body if isinstance(n, ast.FunctionDef)}
        self.assertEqual(set(old), set(new))
        self.assertEqual({k:v for k,v in old.items() if k not in allowed},
                         {k:v for k,v in new.items() if k not in allowed})


def main():
    output = Path(sys.argv[1]); output.mkdir(parents=True, exist_ok=False)
    files = sorted([*CONTROL.glob("*.py"), *ROUTER.glob("*.py"), *INPUTS.glob("*")])
    files = [p for p in files if p.is_file()]
    before = {str(p.relative_to(ROOT)): {"bytes": p.stat().st_size, "sha256": digest(p.read_bytes())} for p in files}
    started_cpu, started_wall = time.process_time(), time.monotonic()
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Qualification)
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    elapsed = {"cpu_seconds": time.process_time()-started_cpu, "wall_seconds": time.monotonic()-started_wall}
    after = {str(p.relative_to(ROOT)): {"bytes": p.stat().st_size, "sha256": digest(p.read_bytes())} for p in files}
    unchanged = before == after
    value = {"schema": "hepta-private-stage-absence-finite-functional-qualification-v1",
        "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "success": result.wasSuccessful() and unchanged, "input_and_source_unchanged": unchanged,
        "live_provider_calls": 0, "scientific_executions": 0, "installed_writes": 0,
        "production_ledger_writes": 0, "fault_or_crash_injection": False,
        "fixture_provider_reads_not_live_observations": True,
        "actual_original_accounts": ["qiqian", "sunfo"], **elapsed,
        "source_and_input_manifest_sha256": digest(canonical(before)),
        "test_source_sha256": digest(Path(__file__).read_bytes())}
    (output / "UNITTEST_OUTPUT.txt").write_text(stream.getvalue())
    (output / "SOURCE_INPUT_MANIFEST.json").write_bytes(canonical(before)+b"\n")
    (output / "RESULT.json").write_bytes(canonical(value)+b"\n")
    print(json.dumps(value, sort_keys=True))
    return 0 if value["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
