"""Offline v2 work-file bounds, old identity bytes and actual child limits."""
import ast
import contextlib
from dataclasses import asdict
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import account_launcher
import hepta_colab as adapter
import manage_colab as manage
import remote_runner
import resource_profiles as resources
import test_bind_ledger as binding
import test_resource_profiles as existing

WORK_PROFILE = "research-3600s-128m-artifact-256m-work-v2"
MODEL_BYTES = 166029852
FIXTURES = json.loads(Path(__file__).with_name("work_file_legacy_fixtures.json").read_text())


class WorkFileProfileTests(unittest.TestCase):
    def test_legacy_contract_profile_and_ledger_bytes_stay_identical(self):
        for name, fixture in FIXTURES.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                self.assertEqual(resources.contract(name), fixture["contract"])
                profile = adapter.Profile(**fixture["profile"])
                self.assertEqual(profile.fingerprint, fixture["fingerprint"])
                self.assertEqual(adapter.canonical(profile.to_dict()).hex(), fixture["canonical_profile_hex"])
                self.assertNotIn("max_work_file_bytes", profile.to_dict())
                runner = Path(temporary)/"fixed-runner.py"; runner.write_text("# fixed identity fixture\n")
                with mock.patch.object(adapter, "RUNNER", runner):
                    job = adapter.Ledger(Path(temporary)/"jobs").submit(profile, "old-key", "pass", [], 1)
                expected = adapter.sha256(adapter.canonical(dict(profile_hash=fixture["fingerprint"],
                    code="pass", artifacts=[], wall_seconds=1,
                    runner_sha256=adapter.sha256(runner.read_bytes()), adapter_schema=1)))
                self.assertEqual(job["payload_sha256"], expected)
                self.assertEqual(job["profile"], fixture["profile"])

    def test_new_closed_contract_and_work_field_change_profile_identity(self):
        contract = resources.contract(WORK_PROFILE)
        self.assertEqual(contract["schema"], "hepta-colab-resource-v2")
        self.assertEqual(contract["limits"], dict(max_wall_seconds=3600,
            max_artifact_bytes=128 << 20, max_output_bytes=8 << 20, max_work_file_bytes=256 << 20))
        profile = adapter.Profile(**(FIXTURES[resources.RESEARCH]["profile"] | {"max_work_file_bytes": 256 << 20}))
        self.assertNotEqual(profile.fingerprint, FIXTURES[resources.RESEARCH]["fingerprint"])
        self.assertEqual(profile.to_dict()["max_work_file_bytes"], 256 << 20)
        record = dict(intent={"resource_profile": WORK_PROFILE}, resource_contract=contract,
                      bound_resource_contract_sha256=contract["sha256"])
        self.assertEqual(resources.verify_profile(record, profile), contract)
        with self.assertRaises(resources.ResourceProfileError):
            resources.verify_profile({"intent": {"resource_profile": resources.RESEARCH},
                "resource_contract": resources.contract(resources.RESEARCH)}, profile, bound=False)

    def test_profile_rejects_boolean_float_unknown_or_out_of_range_limits(self):
        base = FIXTURES[resources.RESEARCH]["profile"]
        for value in (True, False, 268435456.0, "268435456", 0, -1, (128 << 20)-1, (256 << 20)+1):
            with self.subTest(value=value), self.assertRaises(adapter.IntegrityError):
                adapter.Profile(**(base | {"max_work_file_bytes": value}))
        for field in ("max_artifact_bytes", "max_output_bytes", "max_wall_seconds"):
            for value in (True, 1.0):
                with self.subTest(field=field, value=value), self.assertRaises(adapter.IntegrityError):
                    adapter.Profile(**(base | {field: value}))
        with self.assertRaises(TypeError):
            adapter.Profile(**(base | {"max_work_files_bytes": 256 << 20}))

    def test_unknown_schema_sha_or_extra_contract_field_is_rejected(self):
        good = resources.contract(WORK_PROFILE)
        changes = [good | {"schema": "hepta-colab-resource-v999"},
                   good | {"sha256": "0"*64}, good | {"unknown": 1},
                   good | {"limits": good["limits"] | {"unknown_limit": 1}},
                   good | {"limits": good["limits"] | {"max_work_file_bytes": True}},
                   good | {"limits": good["limits"] | {"max_work_file_bytes": float(256 << 20)}}]
        for changed in changes:
            with self.subTest(contract=changed), self.assertRaises(resources.ResourceProfileError):
                resources.from_record(dict(intent={"resource_profile": WORK_PROFILE}, resource_contract=changed))
        with self.assertRaises(resources.ResourceProfileError):
            resources.from_record(dict(intent={"resource_profile": WORK_PROFILE}, resource_contract=good,
                                       bound_resource_contract_sha256="0"*64))

    def test_actual_engine_payload_carries_work_budget_only_when_explicit(self):
        class CaptureProvider:
            def execute(self, job, wrapper, output_hook):
                self.payload = ast.literal_eval(wrapper.splitlines()[0].split(" = ", 1)[1])
            def read_bytes(self, path):
                raise FileNotFoundError("No remote effect in offline capture")
            def close(self):
                pass
        for work in (None, 256 << 20):
            with self.subTest(work=work), tempfile.TemporaryDirectory() as temporary:
                fields = dict(FIXTURES[resources.RESEARCH]["profile"])
                if work is not None:
                    fields["max_work_file_bytes"] = work
                profile = adapter.Profile(**fields)
                ledger = adapter.Ledger(Path(temporary)/"jobs")
                provider = CaptureProvider()
                job = ledger.submit(profile, "capture-only", "pass", [], 1)
                adapter.Engine(profile, ledger, lambda _: provider).run(job["job_id"])
                self.assertEqual(provider.payload["max_artifact_bytes"], 128 << 20)
                self.assertEqual(provider.payload["max_output_bytes"], 8 << 20)
                if work is None:
                    self.assertNotIn("max_work_file_bytes", provider.payload)
                else:
                    self.assertEqual(provider.payload["max_work_file_bytes"], work)

    def test_new_contract_is_durable_before_allocation_and_tamper_blocks_reconcile(self):
        fixture = existing.ResourceContractTests(methodName="runTest"); fixture.setUp()
        try:
            receipt = fixture.manager.create("resource-case", "cpu", resource_profile=WORK_PROFILE)
            self.assertEqual(fixture.backend.contract_before_assign, resources.contract(WORK_PROFILE))
            self.assertEqual(receipt["resource_contract"], resources.contract(WORK_PROFILE))
            self.assertEqual(fixture.backend.calls, 1)
            record = fixture.f.journal.load("resource-case")
            record["resource_contract"]["limits"]["max_work_file_bytes"] = 257 << 20
            fixture.f.journal.save(record)
            with self.assertRaises(resources.ResourceProfileError):
                fixture.manager.reconcile("resource-case")
            self.assertEqual(fixture.backend.calls, 1)
        finally:
            fixture.tearDown()

    def test_actual_bind_scoped_profile_checks_work_limit(self):
        fixture = binding.BindLedgerTests(methodName="runTest"); fixture.setUp()
        try:
            f = fixture.c.f; record = f.journal.load(f.key)
            record.update(intent={"kind": "gpu", "accelerator": "T4", "shape": "standard", "resource_profile": WORK_PROFILE},
                          resource_contract=resources.contract(WORK_PROFILE))
            f.journal.save(record); receipt = fixture.bind()
            profile = adapter.Profile.load(fixture.profile_path)
            self.assertEqual(profile.max_work_file_bytes, 256 << 20)
            self.assertEqual(receipt["bound_resource_contract_sha256"], resources.contract(WORK_PROFILE)["sha256"])
            account_launcher.scoped_profile(f.entry, "account-a", f.key, "run", ["submit"])
            changed = adapter.Profile(**(profile.to_dict() | {"max_work_file_bytes": 255 << 20}))
            manage.private_write(Path(fixture.profile_path), changed.to_dict())
            record = f.journal.load(f.key); record["profile_hash"] = changed.fingerprint; f.journal.save(record)
            with self.assertRaises(resources.ResourceProfileError):
                account_launcher.scoped_profile(f.entry, "account-a", f.key, "run", ["submit"])
        finally:
            fixture.tearDown()


class WorkFileRunnerTests(unittest.TestCase):
    def child(self, work_limit=None, artifact_limit=128 << 20, declare_large=False,
              size=MODEL_BYTES):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)/"owned-child"
            # A real ftruncate syscall exercises RLIMIT_FSIZE without allocating
            # a model-sized Python object or filling model-sized disk blocks.
            code = ("import json,resource\nfrom pathlib import Path\n"
                    "with open('whole.bin','xb') as f: f.truncate("+str(size)+")\n"
                    "Path('result.json').write_text(json.dumps({'size':Path('whole.bin').stat().st_size,"
                    "'limits':resource.getrlimit(resource.RLIMIT_FSIZE)}))\n")
            payload = dict(job_id="work-file-fixture", payload_sha256="a"*64,
                endpoint="fixture", kernel_id="kernel", session_id="session", remote_dir=str(root),
                code=code, code_sha256=hashlib.sha256(code.encode()).hexdigest(),
                artifacts=["result.json"]+(["whole.bin"] if declare_large else []),
                wall_seconds=10, max_artifact_bytes=artifact_limit, max_output_bytes=8 << 20)
            if work_limit is not None:
                payload["max_work_file_bytes"] = work_limit
            with contextlib.redirect_stdout(io.StringIO()):
                remote_runner._hepta_main(payload)
            status = json.loads((root/"status.json").read_text())
            manifest = json.loads((root/"artifacts.json").read_text())
            result_path = root/"work/result.json"
            result = json.loads(result_path.read_text()) if result_path.exists() else None
            size_path = root/"work/whole.bin"
            actual_size = size_path.stat().st_size if size_path.exists() else None
            self.assertTrue(status["cloud_execution_stopped"])
            self.assertFalse(status["cloud_process_group_alive"])
            return status, manifest, result, actual_size

    def test_new_work_budget_accepts_exact_public_model_file_size(self):
        status, manifest, result, size = self.child(work_limit=256 << 20)
        self.assertEqual(status["state"], "succeeded")
        self.assertEqual(status["exit_code"], 0)
        self.assertEqual(size, MODEL_BYTES)
        self.assertEqual(result, {"size": MODEL_BYTES, "limits": [256 << 20, 256 << 20]})
        self.assertNotIn("whole.bin", manifest["entries"])

    def test_larger_work_file_still_cannot_be_an_oversize_artifact(self):
        status, manifest, result, size = self.child(work_limit=256 << 20, declare_large=True)
        self.assertEqual(status["exit_code"], 0)
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["reason"], "artifact_contract_failed")
        self.assertEqual(size, MODEL_BYTES)
        self.assertNotIn("whole.bin", manifest["entries"])
        self.assertTrue(any(x["artifact"]=="whole.bin" for x in manifest["errors"]))

    def test_both_old_profiles_retain_their_original_file_hard_limit(self):
        for limit in (32 << 20, 128 << 20):
            with self.subTest(limit=limit):
                status, _, result, size = self.child(artifact_limit=limit)
                self.assertEqual(status["state"], "failed")
                self.assertNotEqual(status["exit_code"], 0)
                self.assertIsNone(result)
                self.assertLessEqual(size, limit)

    def test_explicit_work_hard_limit_is_enforced_by_real_child(self):
        status, _, result, size = self.child(work_limit=256 << 20, size=(256 << 20)+1)
        self.assertEqual(status["state"], "failed")
        self.assertNotEqual(status["exit_code"], 0)
        self.assertIsNone(result)
        self.assertLessEqual(size, 256 << 20)

    def test_bad_work_fields_reject_before_remote_claim(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)/"not-created"
            good = dict(wall_seconds=10, max_output_bytes=8 << 20,
                        max_artifact_bytes=128 << 20, remote_dir=str(root))
            for value in (None, True, False, 268435456.0, "268435456", 0, -1, (128 << 20)-1, (256 << 20)+1):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "invalid_resource_max_work_file_bytes"):
                    remote_runner._hepta_main(good | {"max_work_file_bytes": value})
                self.assertFalse(root.exists())
            with self.assertRaisesRegex(ValueError, "unknown_payload_field"):
                remote_runner._hepta_main(good | {"max_work_files_bytes": 256 << 20})
            self.assertFalse(root.exists())


if __name__ == "__main__":
    unittest.main()
