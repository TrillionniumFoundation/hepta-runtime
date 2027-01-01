"""Exercise output contracts with actual short-lived child processes, offline."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import remote_runner


class RemoteRunnerOutputTest(unittest.TestCase):
    def run_finished_child(self, stream, size):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "owned-run"
            code = f"import sys; sys.{stream}.write('x' * {size}); sys.{stream}.flush()"
            payload = {
                "job_id": "output-contract", "payload_sha256": "a" * 64,
                "endpoint": "fixture", "kernel_id": "fixture-kernel",
                "session_id": "fixture-session", "remote_dir": str(root),
                "code": code, "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
                "artifacts": [], "wall_seconds": 10,
                "max_output_bytes": 100, "max_artifact_bytes": 10000,
            }
            real_popen = subprocess.Popen

            def completed_before_first_poll(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                child.wait(timeout=5)
                return child

            # Use a real child and deterministic completion before the polling
            # loop, so the test specifically covers the missed-final-poll race.
            with mock.patch("subprocess.Popen", side_effect=completed_before_first_poll), \
                    contextlib.redirect_stdout(io.StringIO()):
                remote_runner._hepta_main(payload)
            status = json.loads((root / "status.json").read_text())
            manifest = json.loads((root / "artifacts.json").read_text())
            self.assertEqual(status["exit_code"], 0)
            self.assertTrue(status["cloud_execution_stopped"])
            self.assertFalse(status["cloud_process_group_alive"])
            self.assertEqual(manifest["entries"][stream]["size"], size)
            return status

    def test_fast_stdout_over_limit_cannot_report_success(self):
        status = self.run_finished_child("stdout", 1001)
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["reason"], "output_size_limit")

    def test_fast_stderr_over_limit_cannot_report_success(self):
        status = self.run_finished_child("stderr", 1001)
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["reason"], "output_size_limit")

    def test_exact_output_limit_is_accepted(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                status = self.run_finished_child(stream, 100)
                self.assertEqual(status["state"], "succeeded")
                self.assertIsNone(status["reason"])


class RemoteRunnerArgvTest(unittest.TestCase):
    def run_argument_child(self, script_args=()):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "owned-argv-run"
            code = """import argparse
import json
from pathlib import Path
import sys

Path("argv.json").write_text(json.dumps(
    {"argv": sys.argv, "file": __file__, "name": __name__}))
parser = argparse.ArgumentParser()
parser.add_argument("--value")
parser.add_argument("labels", nargs="*")
args = parser.parse_args()
Path("parsed.json").write_text(json.dumps(vars(args)))
"""
            payload = {
                "job_id": "argv-contract", "payload_sha256": "b" * 64,
                "endpoint": "fixture", "kernel_id": "fixture-kernel",
                "session_id": "fixture-session", "remote_dir": str(root),
                "code": code, "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
                "artifacts": ["argv.json"], "wall_seconds": 10,
                "max_output_bytes": 10000, "max_artifact_bytes": 10000,
            }
            real_popen = subprocess.Popen

            def launch_with_arguments(command, *args, **kwargs):
                # Exercise the actual bootstrap in a real child. The current
                # payload has no argv field; append arguments only at the
                # process boundary to verify that normalization preserves them.
                return real_popen([*command, *script_args], *args, **kwargs)

            with mock.patch("subprocess.Popen", side_effect=launch_with_arguments), \
                    contextlib.redirect_stdout(io.StringIO()):
                remote_runner._hepta_main(payload)
            status = json.loads((root / "status.json").read_text())
            recorded = json.loads((root / "work" / "argv.json").read_text())
            parsed_path = root / "work" / "parsed.json"
            parsed = json.loads(parsed_path.read_text()) if parsed_path.exists() else None
            stderr = (root / "stderr.bin").read_text()
            self.assertTrue(status["cloud_execution_stopped"])
            self.assertFalse(status["cloud_process_group_alive"])
            self.assertEqual(recorded["file"], str(root / "code.py"))
            self.assertEqual(recorded["name"], "__main__")
            self.assertEqual(recorded["argv"], [str(root / "code.py"), *script_args])
            return status, parsed, stderr

    def test_strict_argument_parser_accepts_empty_script_arguments(self):
        status, parsed, stderr = self.run_argument_child()
        self.assertEqual(status["state"], "succeeded", stderr)
        self.assertEqual(status["exit_code"], 0)
        self.assertEqual(parsed, {"value": None, "labels": []})

    def test_script_flags_and_positional_arguments_are_preserved(self):
        status, parsed, stderr = self.run_argument_child(
            ["--value", "two words", "label", "三"])
        self.assertEqual(status["state"], "succeeded", stderr)
        self.assertEqual(status["exit_code"], 0)
        self.assertEqual(parsed, {"value": "two words", "labels": ["label", "三"]})

    def test_unknown_script_flags_still_fail(self):
        status, parsed, stderr = self.run_argument_child(["--unexpected"])
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["exit_code"], 2)
        self.assertIsNone(parsed)
        self.assertIn("unrecognized arguments: --unexpected", stderr)


if __name__ == "__main__":
    unittest.main()
