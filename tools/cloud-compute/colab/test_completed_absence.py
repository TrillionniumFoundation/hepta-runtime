"""Synthetic, isolated regression evidence; no SDK, cloud, or production state."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import completed_absence as absence
import manage_colab as manage
from hepta_colab import ACTIVE, Ledger, Profile, canonical, identity
import test_scoped_profiles as scoped


class CompletedAbsenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = scoped.ScopedProfileTests(methodName="runTest")
        self.fixture.setUp()
        self.path, self.profile = self.fixture.make_bound()
        self.jobs_root = self.fixture.state / "jobs"
        self.ledger = Ledger(self.jobs_root)
        self.record = self.fixture.journal.load(self.fixture.key)
        self.record.update(owned_runtime=True, owned_kernel=True,
                           jobs_state_dir=str(self.jobs_root), error_code="FIXED_RUNTIME_NOT_FOUND")
        self.fixture.journal.save(self.record)
        self.job = self.ledger.submit(self.profile, "completed-fixture", "pass", ["result.json"], 120)
        self.ledger.claim(self.job["job_id"])
        self.job = self.ledger.get(self.job["job_id"])
        self.cache_files = []
        entries = {}
        for name, payload in (("stdout", b"fixture\n"), ("stderr", b""), ("result.json", b'{"fixture":true}\n')):
            digest = hashlib.sha256(payload).hexdigest()
            path = self.jobs_root / "artifacts" / self.job["job_id"] / digest
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(payload)
            path.chmod(0o600)
            self.cache_files.append(path)
            suffix = {"stdout":"/stdout.bin", "stderr":"/stderr.bin"}.get(name, "/work/"+name)
            entries[name] = {"size":len(payload), "sha256":digest, "remote_path":self.job["remote_dir"]+suffix}
        self.manifest = identity(self.job) | {"entries":entries, "errors":[]}
        raw = canonical(self.manifest)
        self.receipt = identity(self.job) | {"state":"succeeded", "exit_code":0,
            "finished_at":self.job["dispatched_at"]+1, "cloud_execution_stopped":True,
            "cloud_process_group_alive":False, "artifact_manifest_size":len(raw),
            "artifact_manifest_sha256":hashlib.sha256(raw).hexdigest()}
        self.ledger.reconcile(self.job["job_id"], self.receipt, self.manifest)
        self.account = {"account_email":"owner@example.invalid"}
        self.backend = SimpleNamespace(account=self.account, assignments=lambda:[],
            unassign=lambda *args: self.fail("unexpected remote mutation"),
            jupyter=lambda *args: self.fail("unexpected kernel access"))
        self.manager = manage.Manager(self.fixture.journal, self.backend)

    def tearDown(self):
        self.fixture.tearDown()

    def assess(self, record=None, endpoints=None, account=None):
        return absence.completed_absence_diagnostic(record or self.record, account or self.account,
            self.fixture.journal.root, [] if endpoints is None else endpoints)

    def update(self, **changes):
        with self.ledger.connection() as db:
            for key, value in changes.items():
                self.assertIn(key, {"state","submit_attempts","receipt_json","manifest_json", "code", "endpoint"})
                db.execute("UPDATE jobs SET "+key+"=? WHERE job_id=?", (value,self.job["job_id"]))

    def test_complete_collected_fixture_still_requires_exclusive_evidence(self):
        result = self.assess()
        self.assertEqual(result["error_code"], "COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE")
        self.assertEqual(result["verified_completed_jobs"], 1)
        self.assertEqual(result["verified_artifacts"], 3)
        self.assertTrue(result["snapshot_checks_complete"])
        self.assertFalse(result["eligible_for_close"])
        self.assertFalse(result["release_confirmed"])
        self.assertFalse(result["resource_bookkeeping_closed"])
        self.assertEqual(result["missing_evidence"], absence.MISSING_CLOSURE_EVIDENCE)

    def test_manager_repeated_reconcile_never_writes_or_releases(self):
        before = self.fixture.journal.path(self.fixture.key).read_bytes()
        job_before = self.ledger.get(self.job["job_id"])
        caches_before = [p.read_bytes() for p in self.cache_files]
        with patch.object(self.fixture.journal, "save", side_effect=AssertionError("state write")):
            for _ in range(2):
                with self.assertRaises(manage.BootstrapError) as caught:
                    self.manager.reconcile(self.fixture.key)
                self.assertEqual(caught.exception.code, "COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE")
                self.assertEqual(caught.exception.completed_absence["remote_mutations"], 0)
        self.assertEqual(before, self.fixture.journal.path(self.fixture.key).read_bytes())
        self.assertEqual(job_before, self.ledger.get(self.job["job_id"]))
        self.assertEqual(caches_before, [p.read_bytes() for p in self.cache_files])
        self.assertNotIn("release_submit_attempts", self.fixture.journal.load(self.fixture.key))
        self.assertEqual(self.fixture.journal.load(self.fixture.key)["error_code"], "FIXED_RUNTIME_NOT_FOUND")

    def test_account_and_owned_identity_cannot_be_substituted(self):
        self.assertEqual(self.assess(account={"account_email":"other@example.invalid"})["error_code"],
                         "COMPLETED_ABSENCE_ACCOUNT_MISMATCH")
        for field, value in (("owned_runtime",False),("owned_kernel",False),
                             ("runtime_submit_attempts",True),("kernel_submit_attempts",0),
                             ("phase","kernel_unknown")):
            with self.subTest(field=field):
                self.assertEqual(self.assess(record=dict(self.record, **{field:value}))["error_code"],
                                 "COMPLETED_ABSENCE_OWNED_BOUND_IDENTITY_REQUIRED")

    def test_runtime_present_or_duplicate_is_not_absence(self):
        self.assertEqual(self.assess(endpoints=[self.profile.endpoint])["error_code"],
                         "COMPLETED_ABSENCE_ORIGINAL_ENDPOINT_NOT_ABSENT")
        self.backend.assignments=lambda:[SimpleNamespace(endpoint=self.profile.endpoint)]*2
        with self.assertRaises(manage.BootstrapError) as caught:self.manager._assignment(self.record)
        self.assertEqual(caught.exception.code,"FIXED_RUNTIME_NOT_FOUND")
        self.assertIsNone(caught.exception.completed_absence)

    def test_active_and_unknown_jobs_block_before_cache_inspection(self):
        for state in ACTIVE:
            with self.subTest(state=state):
                self.update(state=state)
                with patch.object(absence,"verify_cache_file",side_effect=AssertionError("cache must not be read")):
                    self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_ACTIVE_OR_UNKNOWN_JOB")

    def test_empty_or_missing_original_ledger_is_not_completion(self):
        with self.ledger.connection() as db:db.execute("DELETE FROM jobs")
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_COMPLETED_JOB_SCOPE_REQUIRED")
        moved=self.ledger.path.with_suffix('.retained');self.ledger.path.rename(moved)
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_ORIGINAL_LEDGER_REQUIRED")
        self.assertFalse(self.ledger.path.exists())

    def test_original_scope_and_profile_hash_cannot_change(self):
        for changes, code in (({"jobs_state_dir":str(self.fixture.root/"empty")},"COMPLETED_ABSENCE_ORIGINAL_SCOPE_REQUIRED"),
                              ({"profile_hash":"0"*64},"COMPLETED_ABSENCE_PROFILE_BINDING_MISMATCH"),
                              ({"profile_path":str(self.fixture.root/"other.json")},"COMPLETED_ABSENCE_PROFILE_BINDING_MISMATCH")):
            with self.subTest(changes=changes):self.assertEqual(self.assess(record=dict(self.record,**changes))["error_code"],code)

    def test_terminal_status_without_cloud_stop_proof_is_rejected(self):
        for field, value in (("cloud_execution_stopped",False),("cloud_process_group_alive",True),
                             ("cloud_execution_stopped",1)):
            with self.subTest(field=field,value=value):
                receipt=dict(self.receipt,**{field:value});self.update(receipt_json=canonical(receipt).decode())
                self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_CLOUD_STOP_PROOF_REQUIRED")

    def test_unstarted_cancellation_cannot_use_completed_evidence(self):
        self.update(state="cancelled",submit_attempts=0)
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_TERMINAL_DISPATCH_EVIDENCE_REQUIRED")

    def test_receipt_identity_and_manifest_hash_cannot_change(self):
        receipt=dict(self.receipt,endpoint="different-endpoint")
        self.update(receipt_json=canonical(receipt).decode())
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_EVIDENCE_INVALID")
        receipt=dict(self.receipt,artifact_manifest_sha256="0"*64)
        self.update(receipt_json=canonical(receipt).decode())
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_MANIFEST_INTEGRITY_MISMATCH")

    def test_missing_manifest_or_success_without_zero_exit_rejected(self):
        self.update(receipt_json=canonical(dict(self.receipt,exit_code=1)).decode())
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_SUCCESS_EXIT_CODE_INVALID")
        self.update(receipt_json=canonical(self.receipt).decode(),manifest_json=None)
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_TERMINAL_RECEIPT_REQUIRED")

    def test_missing_requested_artifact_not_hidden_by_valid_manifest_hash(self):
        manifest=deepcopy(self.manifest);manifest["entries"].pop("result.json")
        raw=canonical(manifest);receipt=dict(self.receipt,artifact_manifest_size=len(raw),
            artifact_manifest_sha256=hashlib.sha256(raw).hexdigest())
        self.update(receipt_json=canonical(receipt).decode(),manifest_json=raw.decode())
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_COMPLETE_COLLECTION_REQUIRED")

    def test_same_length_corrupt_or_missing_cache_never_counts_as_collection(self):
        path=self.cache_files[0];original=path.read_bytes();path.write_bytes(b'x'*len(original))
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_CACHE_INTEGRITY_MISMATCH")
        path.unlink()
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_RETAINED_EVIDENCE_MISSING")
        self.assertFalse(path.exists())

    def test_cache_symlink_and_hardlink_are_not_accepted(self):
        path=self.cache_files[0];target=path.with_name('retained-target');path.rename(target);path.symlink_to(target)
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_EVIDENCE_INVALID")
        path.unlink();os.link(target,path)
        self.assertIn(self.assess()["error_code"], {"COMPLETED_ABSENCE_CACHE_NOT_PRIVATE", "COMPLETED_ABSENCE_EVIDENCE_INVALID"})

    def test_foreign_kernel_job_on_original_endpoint_blocks(self):
        other=Profile(**(self.profile.__dict__ | {"kernel_id":"foreign-kernel", "session_id":"foreign-session"}))
        self.ledger.submit(other,"foreign-pending","pass",[],120)
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_ACTIVE_OR_UNKNOWN_JOB")

    def test_changed_endpoint_cannot_hide_original_profile_job(self):
        self.update(endpoint="changed-endpoint")
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_JOB_IDENTITY_MISMATCH")

    def test_caller_asserted_proof_flags_never_enable_closure(self):
        record=dict(self.record,completed_absence_evidence={"fenced":True,"observations":2},
                    release_confirmed=True,resource_bookkeeping_closed=True)
        result=self.assess(record=record)
        self.assertEqual(result["error_code"],"COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE")
        self.assertFalse(result["eligible_for_close"])

    def test_cached_profile_can_enqueue_during_read_snapshot_and_still_no_close(self):
        original=absence.verify_cache_file;enqueued=[]
        def concurrent_enqueue(*args):
            original(*args)
            if not enqueued:
                enqueued.append(self.ledger.submit(self.profile,"late-cached-profile","pass",[],120))
        with patch.object(absence,"verify_cache_file",side_effect=concurrent_enqueue):
            result=self.assess()
        self.assertEqual(result["verified_completed_jobs"],1)
        self.assertEqual(self.ledger.get(enqueued[0]["job_id"])["state"],"queued")
        self.assertEqual(result["error_code"],"COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE")
        self.assertFalse(result["eligible_for_close"])
        self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_ACTIVE_OR_UNKNOWN_JOB")

    def test_cli_retains_blocked_status_and_structured_diagnostic(self):
        import contextlib
        import io
        with patch.object(manage,"Backend",return_value=self.backend), contextlib.redirect_stdout(io.StringIO()) as output:
            status=manage.main(["--state-dir",str(self.fixture.journal.root),"reconcile","--key",self.fixture.key])
        value=json.loads(output.getvalue())
        self.assertEqual(status,2)
        self.assertEqual(value["status"],"blocked")
        self.assertEqual(value["error_code"],"COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE")
        self.assertFalse(value["completed_absence"]["release_confirmed"])


    def test_cache_mutated_then_restored_during_read_is_not_a_stable_snapshot(self):
        path=self.cache_files[0];payload=path.read_bytes();original=os.fdopen
        class Stream:
            def __init__(self,stream):self.stream=stream
            def __enter__(self):return self
            def __exit__(self,*args):self.stream.close()
            def fileno(self):return self.stream.fileno()
            def read(self,size):
                data=self.stream.read(size)
                if not data:path.write_bytes(payload)
                return data
        with patch.object(absence.os,"fdopen",side_effect=lambda *args,**kw:Stream(original(*args,**kw))):
            with self.assertRaises(absence.EvidenceFailure) as caught:
                absence.verify_cache_file(path,len(payload),hashlib.sha256(payload).hexdigest())
        self.assertEqual(caught.exception.code,"COMPLETED_ABSENCE_CACHE_CHANGED_DURING_READ")

    def test_cache_read_budget_is_enforced_before_large_read(self):
        with patch.object(absence,"MAX_CACHE_BYTES",1):
            self.assertEqual(self.assess()["error_code"],"COMPLETED_ABSENCE_CACHE_READ_LIMIT")

    def test_actual_script_entrypoint_can_load_diagnostic_without_import_cycle(self):
        import contextlib
        import io
        import runpy
        import sys
        source=Path(manage.__file__).resolve()
        previous=sys.gettrace()
        def inject_backend(frame,event,arg):
            if event=="call" and frame.f_code.co_name=="main" and Path(frame.f_code.co_filename).resolve()==source:
                frame.f_globals["Backend"]=lambda *args,**kwargs:self.backend
            return None
        try:
            with patch.object(sys,"argv",[str(source),"--state-dir",str(self.fixture.journal.root),"reconcile","--key",self.fixture.key]), contextlib.redirect_stdout(io.StringIO()) as output:
                sys.settrace(inject_backend)
                with self.assertRaises(SystemExit) as caught:runpy.run_path(str(source),run_name="__main__")
                self.assertEqual(caught.exception.code,2)
            value=json.loads(output.getvalue())
            self.assertEqual(value["error_code"],"COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE")
            self.assertEqual(value["completed_absence"]["verified_artifacts"],3)
        finally:sys.settrace(previous)


if __name__ == "__main__":
    unittest.main()
