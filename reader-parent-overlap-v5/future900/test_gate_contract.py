"""Data-only whole-job clock controls; no request, original gate, or native image is run."""
import copy
from datetime import datetime, timezone
from email.message import Message
from email.utils import format_datetime
import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("original_gate_contract", ROOT / "gate_contract.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class JobClockDataControls(unittest.TestCase):
    def setUp(self):
        self.environment = {"GITHUB_REPOSITORY": m.REPOSITORY, "GITHUB_JOB": m.JOB_ID,
                            "GITHUB_RUN_ID": "47250918343", "GITHUB_RUN_ATTEMPT": "1",
                            "GITHUB_SHA": "6f91f697f1025281f428267b1a871d46bc71fdec",
                            "RUNNER_NAME": "explicit-source-control-runner", "GITHUB_TOKEN": "fixture-not-a-credential"}
        self.expected = m.context(self.environment)
        self.job = {"id": 144768560732, "name": m.JOB_NAME, "run_id": 47250918343, "run_attempt": 1,
                    "head_sha": self.expected["head_sha"], "runner_name": self.expected["runner_name"],
                    "runner_id": 1, "status": "in_progress", "conclusion": None, "completed_at": None,
                    "started_at": "2026-12-04T02:26:55Z", "labels": ["ubuntu-24.04"],
                    "run_url": "https://api.github.com/repos/" + m.REPOSITORY + "/actions/runs/47250918343"}
        self.raw = json.dumps({"total_count": 1, "jobs": [self.job]}).encode()
        self.date = "Fri, 04 Dec 2026 02:37:24 GMT"

    def derive(self, raw=None, date=None, age=None, sent=1000.0, received=1000.25):
        return m.derive_clock(self.raw if raw is None else raw, self.date if date is None else date,
                              age, self.expected, sent, received)

    def test_original_629_elapsed_conservatively_leaves_270_from_request_origin(self):
        result = self.derive()
        self.assertEqual(result["server_elapsed_seconds_upper"], 630)
        self.assertEqual(result["absolute_deadline_monotonic"], 1270.0)
        self.assertEqual(result["absolute_deadline_monotonic"] - result["response_received_monotonic"], 269.75)
        self.assertFalse(result["local_utc_used"])
        self.assertFalse(result["fresh_stage_budget_created"])

    def test_transport_time_cannot_restart_or_extend_deadline(self):
        early, late = self.derive(received=1000.001), self.derive(received=1015)
        self.assertEqual(early["absolute_deadline_monotonic"], late["absolute_deadline_monotonic"])
        for sent, received in ((1000, 1015.000001), (1000, 999), (float("nan"), 1000), (1000, float("inf"))):
            with self.subTest(sent=sent, received=received), self.assertRaises(ValueError):
                self.derive(sent=sent, received=received)

    def test_http_date_before_start_absent_non_utc_or_stale_refuses(self):
        for date in ("", "Fri, 04 Dec 2026 02:26:54 GMT", "Fri, 04 Dec 2026 02:37:24 +0100"):
            with self.subTest(date=date), self.assertRaises((ValueError, TypeError)):
                self.derive(date=date)
        with self.assertRaises(ValueError):
            self.derive(age="1")

    def test_whole_job_expired_is_refused_instead_of_seal_plus900(self):
        for date in ("Fri, 04 Dec 2026 02:41:54 GMT", "Fri, 04 Dec 2026 02:41:55 GMT"):
            with self.subTest(date=date), self.assertRaises(ValueError):
                self.derive(date=date)

    def test_missing_duplicate_or_incomplete_job_set_refuses(self):
        variants = ({"total_count": 0, "jobs": []}, {"total_count": 2, "jobs": [self.job]},
                    {"total_count": 2, "jobs": [self.job, self.job]},
                    {"total_count": 2, "jobs": [self.job, {**self.job, "id": 2}]},
                    {"total_count": 101, "jobs": [self.job]})
        for value in variants:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.derive(raw=json.dumps(value).encode())

    def test_wrong_run_attempt_head_runner_state_and_label_each_refuse(self):
        mutations = {"run_id": 2, "run_attempt": 2, "head_sha": "a" * 40,
                     "runner_name": "another-runner", "runner_id": 0, "status": "completed",
                     "conclusion": "success", "completed_at": "2026-12-04T02:37:24Z",
                     "labels": ["ubuntu-latest"], "run_url": "https://example.invalid/run"}
        for key, value in mutations.items():
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.derive(raw=json.dumps({"total_count": 1, "jobs": [{**self.job, key: value}]}).encode())

    def test_duplicate_json_keys_and_nonfinite_values_refuse(self):
        for raw in (b'{"total_count":1,"total_count":1,"jobs":[]}', b'{"total_count":NaN,"jobs":[]}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.derive(raw=raw)

    def test_unknown_workflow_context_or_missing_authority_refuses(self):
        for key, value in (("GITHUB_REPOSITORY", "elsewhere/repo"), ("GITHUB_JOB", "seal-start"),
                           ("GITHUB_RUN_ID", "0"), ("GITHUB_RUN_ATTEMPT", "01"),
                           ("GITHUB_SHA", "0" * 40), ("RUNNER_NAME", "")):
            with self.subTest(field=key), self.assertRaises(ValueError):
                m.context({**self.environment, key: value})

    def test_authentication_redirect_refuses_before_a_second_request(self):
        redirect = m.ExactActionsResponse()
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "must not redirect"):
                redirect.redirect_request(None, None, code, "redirect", {}, "https://example.invalid")

    def test_capture_uses_one_exact_request_and_preserves_full_raw_response(self):
        url = ("https://api.github.com/repos/" + m.REPOSITORY
               + "/actions/runs/47250918343/attempts/1/jobs?per_page=100")
        headers = Message(); headers["Date"] = self.date
        test = self
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def geturl(self): return url
            def read(self, limit):
                test.assertEqual(limit, m.MAX_API_BYTES + 1)
                return test.raw
        response = Response(); response.headers = headers
        calls = []
        def open_once(request, timeout):
            calls.append(request.full_url)
            self.assertEqual(request.full_url, url)
            self.assertEqual(timeout, 15)
            return response
        opener = types.SimpleNamespace(open=open_once)
        with patch.object(m.urllib.request, "build_opener", return_value=opener) as factory:
            with patch.object(m.time, "monotonic", side_effect=(1000.0, 1000.25)):
                record, raw = m.capture_job_clock(self.environment)
        self.assertEqual(calls, [url]); self.assertEqual(raw, self.raw)
        self.assertIsInstance(factory.call_args.args[0], m.ExactActionsResponse)
        self.assertEqual(record["absolute_deadline_monotonic"], 1270)


if __name__ == "__main__":
    unittest.main(verbosity=2)
