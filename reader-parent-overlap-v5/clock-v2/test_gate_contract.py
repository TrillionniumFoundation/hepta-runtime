"""Data-only whole-job clock controls; no request, original gate, or native image is run."""
import copy
from contextlib import nullcontext
from datetime import datetime, timezone
from email.message import Message
from email.utils import format_datetime
import importlib.util
import json
from pathlib import Path
import types
import signal
import time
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
            with patch.object(m, "request_walltime", side_effect=lambda sent: nullcontext()) as budget:
                with patch.object(m.time, "monotonic", side_effect=(1000.0, 1000.25)):
                    record, raw = m.capture_job_clock(self.environment)
            budget.assert_called_once_with(1000.0)
        self.assertEqual(calls, [url]); self.assertEqual(raw, self.raw)
        self.assertIsInstance(factory.call_args.args[0], m.ExactActionsResponse)
        self.assertEqual(record["absolute_deadline_monotonic"], 1270)

    def response(self, *, slow_read=False, slow_close=False):
        test = self
        state = {"read_chunks": 0, "close_entered": False}
        headers = Message(); headers["Date"] = self.date
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args):
                state["close_entered"] = True
                if slow_close: time.sleep(0.5)
                return False
            def geturl(self):
                return ("https://api.github.com/repos/" + m.REPOSITORY
                        + "/actions/runs/47250918343/attempts/1/jobs?per_page=100")
            def read(self, limit):
                if slow_read:
                    for _ in range(100):
                        time.sleep(0.02)
                        state["read_chunks"] += 1
                return test.raw
        response = Response(); response.headers = headers
        return types.SimpleNamespace(open=lambda *args, **kwargs: response), state

    def test_slow_chunks_cannot_restart_the_request_wall_deadline(self):
        opener, state = self.response(slow_read=True)
        previous = signal.getsignal(signal.SIGALRM)
        start = time.monotonic()
        with patch.object(m, "REQUEST_SECONDS", 0.09), patch.object(m.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(m.RequestDeadlineExpired):
                m.capture_job_clock(self.environment)
        self.assertLess(time.monotonic() - start, 0.5)
        self.assertGreater(state["read_chunks"], 1)
        self.assertLess(state["read_chunks"], 100)
        self.assertTrue(state["close_entered"])
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), previous)

    def test_response_close_is_inside_the_same_wall_deadline(self):
        opener, state = self.response(slow_close=True)
        previous = signal.getsignal(signal.SIGALRM)
        start = time.monotonic()
        with patch.object(m, "REQUEST_SECONDS", 0.09), patch.object(m.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(m.RequestDeadlineExpired):
                m.capture_job_clock(self.environment)
        self.assertLess(time.monotonic() - start, 0.5)
        self.assertTrue(state["close_entered"])
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), previous)

    def test_any_active_caller_watchdog_is_untouched_and_request_is_refused(self):
        previous = signal.getsignal(signal.SIGALRM)
        def caller_deadline(*args):
            raise AssertionError("the original caller watchdog must not be borrowed")
        signal.signal(signal.SIGALRM, caller_deadline)
        try:
            for delay, interval in ((0.3, 0), (20, 0), (20, 1)):
                with self.subTest(delay=delay, interval=interval):
                    signal.setitimer(signal.ITIMER_REAL, delay, interval)
                    before = signal.getitimer(signal.ITIMER_REAL)
                    with patch.object(m.urllib.request, "build_opener") as factory:
                        with self.assertRaisesRegex(ValueError, "active caller watchdog"):
                            m.capture_job_clock(self.environment)
                        factory.assert_not_called()
                    after = signal.getitimer(signal.ITIMER_REAL)
                    self.assertGreater(after[0], 0)
                    self.assertLessEqual(after[0], before[0])
                    self.assertEqual(after[1], before[1])
                    self.assertIs(signal.getsignal(signal.SIGALRM), caller_deadline)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    def test_request_walltime_uses_original_sent_origin_without_fresh_allowance(self):
        previous = signal.getsignal(signal.SIGALRM)
        with patch.object(m, "REQUEST_SECONDS", 0.01):
            with self.assertRaisesRegex(ValueError, "already exhausted"):
                with m.request_walltime(time.monotonic() - 1):
                    self.fail("late request must never enter its network body")
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), previous)


if __name__ == "__main__":
    unittest.main(verbosity=2)
