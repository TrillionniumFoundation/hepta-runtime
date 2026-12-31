"""Real temporary-directory controls for the compiled management entry only."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

payload = json.load(sys.stdin)
kept = {}


class DiagnosticControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hepta-retirement-diagnostics-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve(strict=True)
        self.job = self.root / "state" / "jobs" / "original"
        self.job.mkdir(parents=True, mode=0o700)
        (self.root / "state").chmod(0o700)
        (self.root / "state" / "jobs").chmod(0o700)
        self.query = dict(payload["qualification"], job_id="original",
                          job_dir=str(self.job), unit="hepta-runtime-job-original",
                          request_digest="a" * 64, host_alias="fixture",
                          original_launch_state="launch_unknown",
                          acknowledge_historical_unknown=True)

    def run_entry(self, script, hook=""):
        before, entry = script.rstrip().rsplit("\n", 1)
        code = before + "\ntime.time = lambda: 1234567890.0\n" + hook + "\n" + entry + "\n"
        return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code],
                              input=json.dumps(self.query).encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=15, check=False)

    def snapshot(self):
        return {p.name: (p.read_bytes(), p.stat().st_mode, p.stat().st_ino)
                for p in self.job.iterdir()}

    def add_prior(self):
        for name in ("request.json", "runner.py", "launch.lock"):
            p = self.job / name
            p.write_bytes(b"secret fixture bytes must not enter the response")
            p.chmod(0o600)

    def test_actual_prior_artifacts_are_refused_without_any_fence_or_mutation(self):
        self.add_prior()
        before = self.snapshot()
        result = self.run_entry(payload["management_script"])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"")
        value = json.loads(result.stdout)
        self.assertEqual(value["schema"], "hepta.process-retire-unobserved-refusal.v1")
        self.assertEqual(value["reason_code"], "RETIREMENT_PRIOR_ARTIFACT_REFUSED")
        self.assertEqual(value["request_digest"], self.query["request_digest"])
        self.assertNotIn(b"secret", result.stdout)
        self.assertNotIn("future_original_launch_fenced", value)
        self.assertEqual(before, self.snapshot())
        self.assertFalse((self.job / "launch.json").exists())
        kept["prior_refusal"] = value

    def test_positive_ack_bytes_equal_original_entry_with_same_existing_fence(self):
        first = self.run_entry(payload["management_script"])
        self.assertEqual(first.returncode, 0, first.stderr)
        before = self.snapshot()
        direct = self.run_entry(payload["original_entry_script"])
        wrapped = self.run_entry(payload["management_script"])
        self.assertEqual(direct.returncode, 0, direct.stderr)
        self.assertEqual(wrapped.returncode, 0, wrapped.stderr)
        self.assertEqual(direct.stdout, wrapped.stdout)
        self.assertEqual(direct.stderr, wrapped.stderr)
        self.assertEqual(before, self.snapshot())
        value = json.loads(wrapped.stdout)
        self.assertTrue(value["reused_retirement"])
        self.assertNotIn("diagnostic", value)
        self.assertEqual(value["historical_execution_outcome"], "unknown")
        self.assertFalse(value["current_process_quiescence_verified"])
        kept["positive_ack"] = value

    def test_arbitrary_runtime_error_text_does_not_become_typed_refusal(self):
        self.add_prior()
        before = self.snapshot()
        hook = 'def _retirement_fail(code):\n    raise RuntimeError("RETIREMENT_PRIOR_ARTIFACT_REFUSED secret")'
        result = self.run_entry(payload["management_script"], hook)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"secret", result.stderr)
        self.assertEqual(before, self.snapshot())
        self.assertFalse((self.job / "launch.json").exists())


suite = unittest.defaultTestLoader.loadTestsFromTestCase(DiagnosticControls)
result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
report = {"schema": "hepta.retirement-diagnostic-controls.v1", "tests": result.testsRun,
          "failures": len(result.failures), "errors": len(result.errors), "skips": len(result.skipped),
          "all_passed": result.wasSuccessful(), "production_or_original_operation_touched": False,
          "workload_or_ssh_dispatches": 0, **kept}
print(json.dumps(report, sort_keys=True))
raise SystemExit(0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped else 1)
