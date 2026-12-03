"""Offline resource-contract controls; no provider authorization/allocation."""
from dataclasses import asdict
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

import account_launcher
import manage_colab as manage
import remote_runner
import resource_profiles as resources
from hepta_colab import Profile, Ledger, Conflict, IntegrityError
import test_bind_ledger as binding
import test_scoped_profiles as scoped


class ResourceContractTests(unittest.TestCase):
    def setUp(self):
        self.f = scoped.ScopedProfileTests(methodName="runTest")
        self.f.setUp()
        outer = self

        class Backend:
            account = {"account_email": "owner@example.invalid"}
            assigned = []
            calls = 0

            def inventory(self):
                return {"assignments": {"status": "available", "runtimes": []},
                        "eligibility": {"status": "available", "runtime_specs": [
                            {"variant": "DEFAULT", "accelerator": "NONE",
                             "shape": "STANDARD", "eligible": True}]}}

            def assign(self, notebook, spec):
                record = outer.f.journal.load("resource-case")
                self.contract_before_assign = resources.from_record(record)
                outer.assertEqual(record["runtime_submit_attempts"], 1)
                outer.assertEqual(record["phase"], "allocation_unknown")
                self.calls += 1
                item = SimpleNamespace(endpoint="resource-endpoint", variant="DEFAULT",
                                       accelerator="NONE", machine_shape="STANDARD")
                self.assigned = [item]
                return item

            def assignments(self):
                return self.assigned

        self.backend = Backend()
        self.manager = manage.Manager(self.f.journal, self.backend)

    def tearDown(self):
        self.f.tearDown()

    def test_new_profile_is_durable_before_single_allocation_and_same_key_conflicts(self):
        receipt = self.manager.create("resource-case", "cpu", resource_profile=resources.RESEARCH)
        self.assertEqual(self.backend.contract_before_assign, resources.contract(resources.RESEARCH))
        self.assertEqual(receipt["resource_contract"], resources.contract(resources.RESEARCH))
        again = self.manager.create("resource-case", "cpu", resource_profile=resources.RESEARCH)
        self.assertEqual(again["endpoint"], receipt["endpoint"])
        with self.assertRaises(manage.BootstrapError) as caught:
            self.manager.create("resource-case", "cpu")
        self.assertEqual(caught.exception.code, "REQUEST_KEY_INTENT_CONFLICT")
        self.assertEqual(self.backend.calls, 1)

    def test_old_record_without_selector_keeps_original_intent_and_limits(self):
        self.manager.create("resource-case", "cpu")
        record = self.f.journal.load("resource-case")
        record.pop("resource_contract")
        original_intent = dict(record["intent"])
        self.f.journal.save(record)
        self.manager.create("resource-case", "cpu", resource_profile=resources.LEGACY)
        after = self.f.journal.load("resource-case")
        self.assertEqual(after["intent"], original_intent)
        self.assertNotIn("resource_contract", after)
        self.assertEqual(resources.from_record(after)["limits"]["max_artifact_bytes"], 32 << 20)
        self.assertEqual(self.backend.calls, 1)
        with self.assertRaises(manage.BootstrapError):
            self.manager.create("resource-case", "cpu", resource_profile=resources.RESEARCH)

    def test_unknown_selector_and_tampered_contract_refuse_before_effect(self):
        for name in ("custom", True, None):
            with self.assertRaises(resources.ResourceProfileError):
                self.manager.create("resource-case", "cpu", resource_profile=name)
        self.assertEqual(self.backend.calls, 0)
        self.manager.create("resource-case", "cpu", resource_profile=resources.RESEARCH)
        record = self.f.journal.load("resource-case")
        record["resource_contract"]["limits"]["max_artifact_bytes"] = 129 << 20
        self.f.journal.save(record)
        with self.assertRaises(resources.ResourceProfileError):
            self.manager.reconcile("resource-case")
        self.assertEqual(self.backend.calls, 1)

    def test_missing_new_contract_is_not_legacy_normalization(self):
        with self.assertRaises(resources.ResourceProfileError):
            resources.from_record({"intent": {"resource_profile": resources.RESEARCH}})
        self.assertEqual(resources.normalized_intent({"kind": "cpu", "resource_profile": resources.LEGACY}),
                         {"kind": "cpu"})

    def test_full_private_code_bytes_are_bound_without_new_input_channel(self):
        profile = Profile("fixture", "session", str(self.f.journal.state_file),
                          "endpoint", "kernel", "client", **resources.contract(resources.RESEARCH)["limits"])
        ledger = Ledger(self.f.root / "jobs")
        code = "#" + "x" * (262144 - 1)
        job = ledger.submit(profile, "whole-code", code, ["result.json"], 3600)
        self.assertEqual(job["code_sha256"], hashlib.sha256(code.encode()).hexdigest())
        self.assertEqual(ledger.submit(profile, "whole-code", code, ["result.json"], 3600)["job_id"], job["job_id"])
        with self.assertRaises(IntegrityError):
            ledger.submit(profile, "oversize", code + "x", [], 3600)
        with self.assertRaises(Conflict):
            ledger.submit(profile, "whole-code", code[:-1] + "y", ["result.json"], 3600)


class BoundResourceTests(unittest.TestCase):
    def setUp(self):
        self.b = binding.BindLedgerTests(methodName="runTest")
        self.b.setUp()

    def tearDown(self):
        self.b.tearDown()

    def test_real_bind_and_scoped_run_match_original_resource_contract(self):
        f = self.b.c.f
        record = f.journal.load(f.key)
        record.update(intent={"kind": "gpu", "accelerator": "T4", "shape": "standard",
                              "resource_profile": resources.RESEARCH},
                      resource_contract=resources.contract(resources.RESEARCH))
        f.journal.save(record)
        receipt = self.b.bind()
        profile = Profile.load(self.b.profile_path)
        self.assertEqual(profile.max_wall_seconds, 3600)
        self.assertEqual(profile.max_artifact_bytes, 128 << 20)
        self.assertEqual(receipt["bound_resource_contract_sha256"], resources.contract(resources.RESEARCH)["sha256"])
        self.assertEqual(account_launcher.scoped_profile(f.entry, "account-a", f.key,
                         "run", ["submit"])[0], self.b.profile_path)
        changed = Profile(**(asdict(profile) | {"max_artifact_bytes": 64 << 20}))
        manage.private_write(Path(self.b.profile_path), asdict(changed))
        record = f.journal.load(f.key)
        record["profile_hash"] = changed.fingerprint
        f.journal.save(record)
        with self.assertRaises(resources.ResourceProfileError):
            account_launcher.scoped_profile(f.entry, "account-a", f.key, "run", ["submit"])

    def test_legacy_bind_has_unchanged_profile_fields(self):
        receipt = self.b.bind()
        profile = Profile.load(self.b.profile_path)
        self.assertEqual(resources.verify_profile(self.b.c.f.journal.load(self.b.c.f.key),
                         profile)["limits"], resources.contract()["limits"])
        expected = Profile(**(asdict(profile) | resources.contract()["limits"]))
        self.assertEqual(profile.fingerprint, expected.fingerprint)
        self.assertEqual(receipt["bound_resource_contract_sha256"], resources.contract()["sha256"])


class RemoteResourceTests(unittest.TestCase):
    def test_resource_rejection_occurs_before_remote_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "must-not-exist"
            good = {"wall_seconds": 3600, "max_artifact_bytes": 128 << 20,
                    "max_output_bytes": 8 << 20, "remote_dir": str(root)}
            for key, value in (("wall_seconds", True), ("wall_seconds", 3601),
                               ("max_artifact_bytes", (128 << 20) + 1),
                               ("max_output_bytes", 0), ("max_artifact_bytes", 1)):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    remote_runner._hepta_main(good | {key: value})
                self.assertFalse(root.exists())

    def test_real_child_complete_file_above_legacy_limit_uses_new_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "owned-research"
            code = "with open('whole.bin','xb') as f:\n for _ in range(33): f.write(b'x'*(1<<20))\n"
            payload = {"job_id": "resource-file", "payload_sha256": "a" * 64,
                       "endpoint": "fixture", "kernel_id": "kernel", "session_id": "session",
                       "remote_dir": str(root), "code": code,
                       "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
                       "artifacts": ["whole.bin"], "wall_seconds": 10,
                       "max_artifact_bytes": 128 << 20, "max_output_bytes": 8 << 20}
            with contextlib.redirect_stdout(io.StringIO()):
                remote_runner._hepta_main(payload)
            status = json.loads((root / "status.json").read_text())
            manifest = json.loads((root / "artifacts.json").read_text())
            self.assertEqual(status["state"], "succeeded")
            self.assertTrue(status["cloud_execution_stopped"])
            self.assertEqual(manifest["entries"]["whole.bin"]["size"], 33 << 20)


if __name__ == "__main__":
    unittest.main()
