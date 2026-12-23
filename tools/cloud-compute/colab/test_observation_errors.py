"""Regression coverage for preserving the first unresolved adapter error."""
import concurrent.futures
import json
from pathlib import Path
import tempfile
import threading
import unittest

import hepta_colab as colab


class FaultProvider:
    def __init__(self):
        self.files = {}
        self.execute_calls = 0
        self.read_error = FileNotFoundError("private-refresh-fixture")
        self.execute_error = RuntimeError("private-dispatch-fixture")

    def execute(self, job, wrapper, output_hook):
        self.execute_calls += 1
        raise self.execute_error

    def read_bytes(self, path):
        if path in self.files:
            return self.files[path]
        raise self.read_error

    def close(self):
        pass


class ObservationErrorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-observation-errors-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.profile = colab.Profile(
            name="fixture", session_name="fixture",
            state_file=str(self.root / "sessions.json"),
            endpoint="fixture-endpoint", kernel_id="fixture-kernel",
            session_id="fixture-session")
        self.ledger = colab.Ledger(self.root / "jobs")
        self.provider = FaultProvider()
        self.engine = colab.Engine(self.profile, self.ledger, lambda _: self.provider)
        self.job_id = self.engine.submit("first-error-fixture", "print('fixture')")["job_id"]

    def errors(self):
        with self.ledger.connection() as db:
            return [json.loads(row["details_json"])["error_code"] for row in db.execute(
                "SELECT details_json FROM events WHERE job_id=? "
                "AND event='observation_problem' ORDER BY seq", (self.job_id,))]

    def test_dispatch_failure_survives_missing_status_and_later_provider_failure(self):
        result = self.engine.run(self.job_id)
        self.assertEqual(result["error_code"], "RuntimeError")
        self.assertEqual(result["refresh_error"], "FileNotFoundError")
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["submit_attempts"], 1)
        self.assertIsNone(result["cloud_receipt"])

        def unavailable(_):
            raise colab.IntegrityError("private-provider-fixture")

        restarted = colab.Engine(self.profile, colab.Ledger(self.ledger.root), unavailable)
        result = restarted.run(self.job_id)
        self.assertEqual(result["job_id"], self.job_id)
        self.assertEqual(result["error_code"], "RuntimeError")
        self.assertEqual(result["refresh_error"], "IntegrityError")
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["submit_attempts"], 1)
        self.assertEqual(self.provider.execute_calls, 1)
        self.assertEqual(self.errors(), ["RuntimeError", "FileNotFoundError", "IntegrityError"])
        with self.ledger.connection() as db:
            retained = "\n".join(db.iterdump())
        for private_text in ("private-dispatch-fixture", "private-refresh-fixture",
                             "private-provider-fixture"):
            self.assertNotIn(private_text, retained)
            self.assertNotIn(private_text, json.dumps(result))

    def test_verified_receipt_clears_first_error_before_a_new_observation_failure(self):
        self.engine.run(self.job_id)
        job = self.ledger.get(self.job_id)
        status_path = job["remote_dir"] + "/status.json"
        self.provider.files[status_path] = colab.canonical(
            colab.identity(job) | {"state": "running"})
        observed = self.engine.status(self.job_id)
        self.assertEqual(observed["cloud_observation"], "fresh")
        self.assertEqual(observed["state"], "running")
        self.assertIsNone(observed["error_code"])

        del self.provider.files[status_path]
        self.provider.read_error = PermissionError("private-next-observation")
        first = self.engine.status(self.job_id)
        self.assertEqual(first["error_code"], "PermissionError")
        self.provider.read_error = TimeoutError("private-later-observation")
        later = self.engine.status(self.job_id)
        self.assertEqual(later["error_code"], "PermissionError")
        self.assertEqual(later["refresh_error"], "TimeoutError")
        self.assertEqual(later["cloud_observation"], "retained")
        self.assertEqual(self.provider.execute_calls, 1)

    def test_invalid_terminal_receipt_cannot_clear_the_original_error(self):
        self.engine.run(self.job_id)
        job = self.ledger.get(self.job_id)
        self.provider.files[job["remote_dir"] + "/status.json"] = colab.canonical(
            colab.identity(job) | {"state": "succeeded", "exit_code": 0})
        result = self.engine.status(self.job_id)
        self.assertEqual(result["error_code"], "RuntimeError")
        self.assertEqual(result["refresh_error"], "IntegrityError")
        self.assertEqual(result["state"], "unknown")
        self.assertFalse(result["cloud_execution_stopped"])
        self.assertIsNone(result["cloud_receipt"])

    def test_verified_terminal_result_is_retained_after_observation_failure(self):
        self.engine.run(self.job_id)
        job = self.ledger.get(self.job_id)
        entries = {}
        for name in ("stdout", "stderr"):
            path = job["remote_dir"] + "/" + name + ".bin"
            self.provider.files[path] = b""
            entries[name] = {"remote_path": path, "size": 0,
                             "sha256": colab.sha256(b"")}
        manifest = colab.canonical(colab.identity(job) | {"entries": entries})
        receipt = colab.identity(job) | {
            "state": "succeeded", "exit_code": 0,
            "cloud_execution_stopped": True, "cloud_process_group_alive": False,
            "artifact_manifest_size": len(manifest),
            "artifact_manifest_sha256": colab.sha256(manifest)}
        self.provider.files[job["remote_dir"] + "/artifacts.json"] = manifest
        self.provider.files[job["remote_dir"] + "/status.json"] = colab.canonical(receipt)
        completed = self.engine.status(self.job_id)
        self.assertEqual(completed["state"], "succeeded")
        self.assertIsNone(completed["error_code"])

        def unavailable(_):
            raise colab.AuthRequired("private-credential-fixture")

        restarted = colab.Engine(self.profile, colab.Ledger(self.ledger.root), unavailable)
        retained = restarted.status(self.job_id)
        self.assertEqual(retained["state"], "succeeded")
        self.assertIsNone(retained["error_code"])
        self.assertEqual(retained["refresh_error"], "AuthRequired")
        self.assertEqual(retained["cloud_receipt"], receipt)
        self.assertTrue(retained["cloud_execution_stopped"])
        self.assertEqual(self.provider.execute_calls, 1)

    def test_concurrent_errors_preserve_the_first_committed_problem(self):
        self.ledger.claim(self.job_id)
        barrier = threading.Barrier(2)

        def problem(code):
            barrier.wait(timeout=5)
            self.ledger.problem(self.job_id, code)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(problem, ("RuntimeError", "FileNotFoundError")))
        recorded = self.errors()
        self.assertCountEqual(recorded, ["RuntimeError", "FileNotFoundError"])
        job = self.ledger.get(self.job_id)
        self.assertEqual(job["error_code"], recorded[0])
        self.assertEqual(job["state"], "unknown")
        self.assertEqual(job["submit_attempts"], 1)


if __name__ == "__main__":
    unittest.main()
