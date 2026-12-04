"""Refusal controls for the current installed-native consumer's evidence boundary."""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


PATH = Path(__file__).with_name("hia_current_native_acceptance.py")
SPEC = importlib.util.spec_from_file_location("current_native_consumer", PATH)
consumer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(consumer)
HEAD = "a" * 40


def defaults():
    cases = []
    for name, supplied in (("omitted", False), ("explicit-false", True)):
        cases.append({"name": name, "config_settings_supplied": supplied,
            "config_settings": {"hia.reference-wheel": "false"} if supplied else None,
            "qualified_first_cold_reused": supplied,
            "actual_native_adapter_calls": [{"returned": True}], "observed_reference_calls": [],
            "actual_cold": consumer.pin(b"cold"), "actual_compiler": consumer.pin(b"compiler"),
            "ordinary_installation": {"returncode": 0, "stderr": {"bytes": 0}},
            "artifact_gate": {"passed": True,
                "scope": "COMPLETE_NATIVE_WHEEL_PIP_INSTALL_AND_ORIGINAL_7_CLI",
                "all_installed_native_members_identical": True, "no_hosted_runtime_files": True,
                "terminal_inputs_unchanged": True, "original_cli_cases": 7,
                "cli": [{"equal": True} for _ in range(7)]}})
    return {"schema": "hepta.hia.native-default-pep517-install-qualification.v1",
        "scope": "ACTUAL_PUBLIC_PEP517_DEFAULT_AND_FALSE_NATIVE_BUILDS", "source_head": HEAD,
        "passed": True, "public_default_calls": 2, "actual_native_builds": 2,
        "reference_build_called": False, "terminal_source_unchanged": True, "cases": cases}


def distribution():
    return {"schema": "hepta.hia.native-distribution-build.v1", "passed": True,
        "scope": "distribution", "source": "/source", "output": "/result", "cold_fresh": False,
        "native_distribution_qualified": True, "source_and_inputs_unchanged": True,
        "installed_rebuild_equal": True, "installed_verify_passed": True,
        "whole_worker_or_public_qualification_claimed": False,
        "stages": [{"name": name, "wall_limit_seconds": seconds,
            "cleanup_wall_limit_seconds": 3, "executed": name != "cold"}
            for name, seconds in consumer.NATIVE_STAGES]}


def metadata():
    row = {"accepted_unix_ms": 1, "elapsed_ms": 2, "request_id": "original",
           "state": "completed", "tool_name": "hia_context"}
    common = {"automatic_operation_retry": False, "history_is_live": True,
              "requests": [row], "next_after_id": None}
    history = [{**copy.deepcopy(common), "cross_session_resume": False,
                "session_scope": "native_mcp_session_only"}]
    archive = [{**copy.deepcopy(common), "contains_parameters_or_output": False,
                "archive_retention": "no_automatic_metadata_eviction", "total": 1}]
    usage = {"schema": "hepta-private-usage-v1", "contains_parameters_or_output": False,
             "scope": "same_verified_credential_or_native_session",
             "first_accepted_unix_ms": 1, "last_accepted_unix_ms": 1,
             "total_requests": 1, "tool_counts": {"hia_context": 1},
             "active": 0, "completed": 1, "failed": 0, "unknown": 0}
    return history, archive, usage


class AdmissionControls(unittest.TestCase):
    def test_complete_default_false_pair_is_admitted(self):
        self.assertEqual(len(consumer.validate_default_report(defaults(), HEAD)), 2)

    def test_old_source_partial_build_or_reference_builder_is_refused(self):
        for field, value in (("source_head", "b" * 40), ("actual_native_builds", 1),
                             ("reference_build_called", True), ("passed", False),
                             ("terminal_source_unchanged", False)):
            with self.subTest(field=field):
                value_report = defaults()
                value_report[field] = value
                with self.assertRaises(ValueError):
                    consumer.validate_default_report(value_report, HEAD)

    def test_false_case_cannot_reuse_an_unqualified_or_different_cold(self):
        for field, value in (("qualified_first_cold_reused", False),
                             ("actual_cold", consumer.pin(b"different")),
                             ("actual_compiler", consumer.pin(b"different")),
                             ("observed_reference_calls", [{"called": True}])):
            with self.subTest(field=field):
                value_report = defaults()
                value_report["cases"][1][field] = value
                with self.assertRaises(ValueError):
                    consumer.validate_default_report(value_report, HEAD)

    def test_partial_install_and_cli_subset_are_not_success(self):
        for field, value in (("cli", [{"equal": True}]),
                             ("cli", [{"equal": True}] * 6 + [{"equal": False}]),
                             ("terminal_inputs_unchanged", False),
                             ("all_installed_native_members_identical", False),
                             ("no_hosted_runtime_files", False),
                             ("scope", "mocked-default-caller")):
            with self.subTest(field=field):
                value_report = defaults()
                value_report["cases"][0]["artifact_gate"][field] = value
                with self.assertRaises(ValueError):
                    consumer.validate_default_report(value_report, HEAD)

    def test_all_native_stages_keep_original_budgets(self):
        value = distribution()
        self.assertEqual(len(consumer.validate_distribution_receipt(value, Path("/source"), Path("/result"))), 8)
        for index in range(8):
            changed = copy.deepcopy(value)
            changed["stages"][index]["wall_limit_seconds"] += 1
            with self.subTest(stage=index), self.assertRaises(ValueError):
                consumer.validate_distribution_receipt(changed, Path("/source"), Path("/result"))

    def test_skipped_rebuild_and_false_full_scope_are_refused(self):
        for field in ("installed_rebuild_equal", "installed_verify_passed", "source_and_inputs_unchanged"):
            value = distribution()
            value[field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                consumer.validate_distribution_receipt(value, Path("/source"), Path("/result"))
        value = distribution()
        value["stages"][6]["executed"] = False
        with self.assertRaises(ValueError):
            consumer.validate_distribution_receipt(value, Path("/source"), Path("/result"))

    def test_json_duplicates_nonfinite_and_boolean_extent_are_refused(self):
        for raw in (b'{"a":1,"a":1}', b'{"a":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                consumer.read_json(raw)
        with self.assertRaises(ValueError):
            consumer.content({"bytes": True, "sha256": "a" * 64})

    def test_complete_metadata_pages_have_independent_usage_readback(self):
        result = consumer.validate_audit(*metadata())
        self.assertEqual(result, {"retained_requests": 1, "tool_counts": {"hia_context": 1}})

    def test_incomplete_pages_duplicates_parameters_and_wrong_counts_are_refused(self):
        history, archive, usage = metadata()
        variations = []
        changed = copy.deepcopy(archive)
        changed[0]["next_after_id"] = "original"
        variations.append((history, changed, usage))
        changed = copy.deepcopy(archive)
        changed[0]["requests"] *= 2
        variations.append((history, changed, usage))
        changed = copy.deepcopy(archive)
        changed[0]["requests"][0]["arguments"] = {"private": True}
        variations.append((history, changed, usage))
        variations.append((history, archive, {**usage, "tool_counts": {"hia_emit": 1}}))
        variations.append((history, archive, {**usage, "total_requests": 2}))
        variations.append((history, archive, {**usage, "active": 1, "completed": 0}))
        for index, args in enumerate(variations):
            with self.subTest(index=index), self.assertRaises(ValueError):
                consumer.validate_audit(*args)


class OwnedControlTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-native-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def test_isolated_child_imports_exact_selected_module_and_writes_no_cache(self):
        source = self.root / "source"
        (source / "tools").mkdir(parents=True)
        (source / "tools/probe.py").write_text(
            "import json,sys\nprint(json.dumps({'isolated':sys.flags.isolated,"
            "'bytecode':sys.dont_write_bytecode,'args':sys.argv[1:],'file':__file__}))\n")
        command = consumer.isolated_module_command(source, "tools.probe", self.root / "cache", ["one"])
        result = subprocess.run(command, check=True, capture_output=True, timeout=10,
                                cwd=self.root, env={**os.environ, "PYTHONPATH": "/wrong-source"})
        value = json.loads(result.stdout)
        self.assertEqual((value["isolated"], value["bytecode"], value["args"]), (1, True, ["one"]))
        self.assertEqual(value["file"], str(source / "tools/probe.py"))
        self.assertFalse(list(self.root.rglob("*.pyc")))

    def test_capture_keeps_original_input_output_and_exit(self):
        row = consumer.capture_owned([sys.executable, "-I", "-B", "-c",
            "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read());sys.stderr.write('e')"],
            self.root, "actual", cwd=self.root, env=dict(os.environ), timeout=10, packet=b"original")
        self.assertEqual(row["stdin"], consumer.pin(b"original"))
        self.assertEqual(row["stdout"], consumer.pin(b"original"))
        self.assertEqual(row["stderr"], consumer.pin(b"e"))
        self.assertEqual(row["exit_code"], 0)
        self.assertFalse(row["automatic_retry"])

    def test_deadline_is_failure_and_original_child_is_reaped(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            consumer.capture_owned([sys.executable, "-I", "-B", "-c", "import time;time.sleep(10)"],
                self.root, "deadline", cwd=self.root, env=dict(os.environ), timeout=0.1)
        row = json.loads((self.root / "deadline.command.json").read_bytes())
        self.assertTrue(row["timed_out"])
        self.assertNotEqual(row["exit_code"], 0)
        with self.assertRaises(ChildProcessError):
            os.waitpid(row["pid"], os.WNOHANG)

    def test_only_exact_private_native_job_can_be_observed_or_cancelled(self):
        config = {"hosts": {consumer.HOST: {"remote_state_dir": str(self.root / "owner")}}}
        installed = self.root / "installed"
        row = {"id": "original-1", "host": consumer.HOST, "ssh_target": "same-host",
               "execution_mode": "operator", "system_jobctl": False,
               "executable": str(installed / "hia-agent-worker"), "cwd": str(installed),
               "remote_job_dir": str(self.root / "owner/jobs/original-1"),
               "unit": "hepta-runtime-job-original-1", "request_digest": "a" * 64,
               "idempotency_key": "hia-agent-" + "b" * 64}
        query = consumer.job_query(row, config, installed, "same-host")
        for field, value in (("host", "other"), ("ssh_target", "other"), ("system_jobctl", True),
                             ("remote_job_dir", "/unrelated/job"), ("executable", "/unrelated/worker"),
                             ("unit", "shared.service"), ("id", "../outside"), ("idempotency_key", "unrelated")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                consumer.job_query({**row, field: value}, config, installed, "same-host")
        frame = consumer.observation_frame(query)
        self.assertEqual(struct.unpack_from("<8s9Q", frame)[:5], (b"HIAJOBQ1", 1, 0, 0, 16384))
        self.assertEqual(struct.unpack_from("<8s9Q", frame)[-1], 63)
        images = [b"\x7fELF\x02\x01\x01" + bytes([i]) * 100 for i in (1, 2)]
        cancel = consumer.cancellation_frame(query, *images)
        header = struct.unpack_from("<8s9Q", cancel)
        self.assertEqual(header[:5], (b"HIAJCQ02", 1000000000, 107, 107, 0))
        self.assertEqual(cancel[-278:-214], b"".join(bytes.fromhex(consumer.digest(raw)) for raw in images))
        self.assertEqual(cancel[-214:], b"".join(images))


class OriginalFailureEvidenceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-owner-diagnostics-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.installed = self.root / "installed"
        self.config = {"hosts": {consumer.HOST: {"remote_state_dir": str(self.root / "owner")}}}
        self.directory = self.root / "owner/jobs/original-1"
        self.record = {"id": "original-1", "host": consumer.HOST, "ssh_target": "same-host",
            "execution_mode": "operator", "system_jobctl": False,
            "executable": str(self.installed / "hia-agent-worker"), "cwd": str(self.installed),
            "remote_job_dir": str(self.directory), "unit": "hepta-runtime-job-original-1",
            "request_digest": "a" * 64, "idempotency_key": "hia-agent-" + "b" * 64}
        self.calls = []

    def fake_capture(self, command, output, label, **options):
        self.calls.append((command, options))
        raw = b"LoadState=not-found\n" if label == "unit" else b'{"MESSAGE":"exec failed"}\n'
        (output / (label + ".stdout")).write_bytes(raw)
        (output / (label + ".stderr")).write_bytes(b"")
        row = {"argv": command, "exit_code": 0, "automatic_retry": False,
               "diagnostic_output_complete": True, "stdout": consumer.pin(raw), "stderr": consumer.pin(b"")}
        (output / (label + ".command.json")).write_text(json.dumps(row))
        return row

    def diagnose(self, *, record=None, deadline=None):
        ordinary_calls = []
        class Public:
            @staticmethod
            def ordinary(path, limit, *, mode=None):
                ordinary_calls.append(path)
                if path.is_symlink() or path.parent.resolve() != path.parent:
                    raise ValueError("noncanonical publication")
                raw = path.read_bytes()
                if len(raw) > limit or path.stat().st_mode & 0o777 != mode:
                    raise ValueError("unsafe publication")
                return raw
        with mock.patch.object(consumer, "capture_owned", side_effect=self.fake_capture):
            result = consumer.original_owner_diagnostics(self.record if record is None else record,
                self.config, self.installed, "same-host", public=Public, output=self.root,
                cwd=self.root, env={}, deadline_ns=consumer.time.monotonic_ns() + 1000000000
                if deadline is None else deadline)
        return result, ordinary_calls

    def test_failed_control_is_retained_once_without_replacing_its_exception(self):
        rows = []
        with self.assertRaisesRegex(ValueError, "original-failed failed"):
            consumer.capture_recorded([sys.executable, "-I", "-B", "-c", "raise SystemExit(65)"],
                self.root, "original-failed", retain=rows.append, cwd=self.root,
                env=dict(os.environ), timeout=5)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["exit_code"], 65)
        self.assertFalse(rows[0]["automatic_retry"])
        self.assertEqual(rows[0]["stdout"], consumer.pin(b""))
        with self.assertRaises(ChildProcessError):
            os.waitpid(rows[0]["pid"], os.WNOHANG)

    def test_bounded_diagnostic_streams_keep_exact_complete_bytes(self):
        row = consumer.capture_owned([sys.executable, "-I", "-B", "-c",
            "import sys;sys.stdout.write('a'*32);sys.stderr.write('b'*17)"],
            self.root, "bounded", cwd=self.root, env=dict(os.environ), timeout=5, diagnostic_limit=32)
        self.assertTrue(row["diagnostic_output_complete"])
        self.assertEqual(row["stdout"], consumer.pin(b"a" * 32))
        self.assertEqual(row["stderr"], consumer.pin(b"b" * 17))

    def test_failed_retention_cannot_replace_the_original_control_failure(self):
        def reject_retention(row):
            raise OSError("report write unavailable")
        with self.assertRaisesRegex(ValueError, "original-retain-error failed") as raised:
            consumer.capture_recorded([sys.executable, "-I", "-B", "-c", "raise SystemExit(65)"],
                self.root, "original-retain-error", retain=reject_retention, cwd=self.root,
                env=dict(os.environ), timeout=5)
        self.assertEqual(raised.exception.__notes__, [
            "original control record could not be retained: report write unavailable"])
        row = json.loads((self.root / "original-retain-error.command.json").read_bytes())
        self.assertEqual(row["exit_code"], 65)

    def test_successful_control_cannot_hide_a_failed_ledger_write(self):
        def reject_retention(row):
            raise OSError("report write unavailable")
        with self.assertRaisesRegex(OSError, "report write unavailable"):
            consumer.capture_recorded([sys.executable, "-I", "-B", "-c", "pass"],
                self.root, "successful-retain-error", retain=reject_retention, cwd=self.root,
                env=dict(os.environ), timeout=5)

    def test_output_budget_is_incomplete_failure_and_original_child_is_reaped(self):
        with self.assertRaisesRegex(ValueError, "retained prefix is incomplete"):
            consumer.capture_owned([sys.executable, "-I", "-B", "-c", "print('x'*100000)"],
                self.root, "over-budget", cwd=self.root, env=dict(os.environ), timeout=5, diagnostic_limit=1024)
        row = json.loads((self.root / "over-budget.command.json").read_bytes())
        self.assertFalse(row["diagnostic_output_complete"])
        self.assertEqual(row["diagnostic_truncated_stream"], "stdout")
        self.assertEqual(row["stdout"]["bytes"], 1024)
        self.assertFalse(row["automatic_retry"])
        with self.assertRaises(ChildProcessError):
            os.waitpid(row["pid"], os.WNOHANG)

    def test_bounded_diagnostic_timeout_retains_failure_and_reaps(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            consumer.capture_owned([sys.executable, "-I", "-B", "-c", "import time;time.sleep(10)"],
                self.root, "bounded-timeout", cwd=self.root, env=dict(os.environ), timeout=0.1,
                diagnostic_limit=1024)
        row = json.loads((self.root / "bounded-timeout.command.json").read_bytes())
        self.assertTrue(row["timed_out"])
        self.assertFalse(row["diagnostic_output_complete"])
        with self.assertRaises(ChildProcessError):
            os.waitpid(row["pid"], os.WNOHANG)

    def test_bounded_diagnostics_cannot_accept_a_native_request_frame(self):
        with self.assertRaisesRegex(ValueError, "native frame or image custody"):
            consumer.capture_owned(["/must-not-execute"], self.root, "native-frame", cwd=self.root,
                env={}, timeout=1, packet=b"original", diagnostic_limit=1024)
        row = json.loads((self.root / "native-frame.command.json").read_bytes())
        self.assertNotIn("pid", row)

    def test_missing_original_directory_keeps_exact_unit_and_no_authority(self):
        result, reads = self.diagnose()
        observation = result["observation"]
        self.assertEqual(observation["directory"], {"exists": False})
        self.assertFalse(observation["execution_or_terminal_authority"])
        self.assertFalse(observation["original_job_mutated"])
        self.assertEqual(reads, [])
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.calls[0][0][-1], "hepta-runtime-job-original-1.service")
        self.assertIn("--unit=hepta-runtime-job-original-1.service", self.calls[1][0])
        self.assertIn("--lines=64", self.calls[1][0])
        self.assertEqual([options["diagnostic_limit"] for _, options in self.calls], [65536, 65536])

    def test_publication_bytes_are_pinned_without_copying_environment_or_payload(self):
        self.directory.mkdir(parents=True)
        raw = json.dumps({"job_id": "original-1", "launch_nonce": "c" * 32,
            "env": {"TOKEN": "do-not-export-this-value"}, "stdin": "do-not-export-this-payload"}).encode()
        path = self.directory / "request.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        result, _ = self.diagnose()
        retained = result["observation"]["files"]["request.json"]
        self.assertEqual({key: retained[key] for key in ("bytes", "sha256")}, consumer.pin(raw))
        self.assertEqual(retained["identity_projection"], {"job_id": "original-1", "launch_nonce": "c" * 32})
        self.assertNotIn("do-not-export", json.dumps(result))
        self.assertFalse(result["observation"]["files"]["launch.json"]["exists"])
        self.assertEqual(path.read_bytes(), raw)

    def test_forged_unit_or_path_is_rejected_before_any_diagnostic_command(self):
        for key, replacement in (("unit", "unrelated"), ("remote_job_dir", "/unrelated"),
                                 ("id", "../outside"), ("host", "other")):
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.diagnose(record={**self.record, key: replacement})
        self.assertEqual(self.calls, [])
        self.assertFalse(list(self.root.glob("owner-diagnostics-*")))

    def test_malformed_publication_keeps_full_original_byte_identity(self):
        self.directory.mkdir(parents=True)
        raw = b'{"job_id":"original-1","job_id":"different"}'
        path = self.directory / "launch.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        result, _ = self.diagnose()
        retained = result["observation"]["files"]["launch.json"]
        self.assertTrue(retained["exists"])
        self.assertFalse(retained["available"])
        self.assertEqual({key: retained[key] for key in ("bytes", "sha256")}, consumer.pin(raw))
        self.assertNotIn("identity_projection", retained)
        self.assertEqual(path.read_bytes(), raw)

    def test_symlinked_publication_directory_is_not_read(self):
        target = self.root / "elsewhere"
        target.mkdir()
        self.directory.parent.mkdir(parents=True)
        self.directory.symlink_to(target, target_is_directory=True)
        result, reads = self.diagnose()
        self.assertFalse(result["observation"]["directory"]["available"])
        self.assertEqual(reads, [])

    def test_exhausted_diagnostic_budget_never_starts_a_command(self):
        result, _ = self.diagnose(deadline=consumer.time.monotonic_ns() - 1)
        self.assertTrue(all(row["attempted"] is False for row in result["observation"]["commands"].values()))
        self.assertEqual(self.calls, [])


class PreTeardownCleanupControls(unittest.TestCase):
    """Execute the real finalizer with inert collaborators; no native or SSH calls."""

    def exercise(self, failure, *, status="HOLD"):
        source = ast.parse(PATH.read_bytes(), filename=str(PATH))
        main, = [node for node in source.body if isinstance(node, ast.FunctionDef) and node.name == "main"]
        outer, = [node for node in main.body if isinstance(node, ast.Try) and node.finalbody]
        code = compile(ast.fix_missing_locations(ast.Module(
            body=copy.deepcopy(outer.finalbody), type_ignores=[])), str(PATH) + ":finalizer", "exec")
        events = []
        original_error = {"type": "OriginalControlError", "message": "original job failed"}
        report = {"status": status, "error": copy.deepcopy(original_error), "checks": {}}
        saves = 0

        def save():
            nonlocal saves
            saves += 1
            events.append("save")
            if failure == "all_saves" or (failure == "first_save" and saves == 1):
                raise OSError("evidence write failed")

        def diagnose(*args, **kwargs):
            events.append("diagnostic")
            if failure == "interrupt":
                raise KeyboardInterrupt("observer interrupted")
            if failure == "exit":
                raise SystemExit("observer interrupted")
            return {"execution_or_terminal_authority": False}

        def reconcile(*, cancel_unconfirmed):
            self.assertIs(cancel_unconfirmed, True)
            events.append("reconcile")

        def close_ssh():
            events.append("ssh")
            return []

        environment = {"report": report, "binding": object(), "cleanup_errors": [],
            "time": SimpleNamespace(monotonic_ns=lambda: 0),
            "job_records": lambda: {"original": {"pin": {}, "query": {},
                "record": {"launch_state": "launched", "env": {"TOKEN": "do-not-copy"}}}},
            "save": save, "original_owner_diagnostics": diagnose,
            "close_transport": lambda: events.append("transport"),
            "reconcile_jobs": reconcile, "ssh": SimpleNamespace(close=close_ssh),
            "journal": SimpleNamespace(close=lambda: events.append("journal")),
            **{key: None for key in ("config", "installation", "target", "public", "output",
                                     "private", "environment")}}
        escaped = None
        try:
            exec(code, environment)
        except BaseException as exc:
            escaped = exc
        self.assertEqual(report["error"], original_error)
        self.assertNotIn("do-not-copy", json.dumps(report))
        cleanup = [event for event in events if event in {"transport", "reconcile", "ssh", "journal"}]
        self.assertEqual(cleanup, ["transport", "reconcile", "ssh", "journal"] if status == "HOLD"
                         else ["transport", "ssh", "journal"])
        return report, events, escaped

    def test_observer_interruptions_preserve_original_error_and_cleanup(self):
        for failure, expected in (("interrupt", "KeyboardInterrupt"), ("exit", "SystemExit")):
            with self.subTest(failure=failure):
                report, _, escaped = self.exercise(failure)
                self.assertIsNone(escaped)
                self.assertEqual(report["original_failure_diagnostics_error"]["type"], expected)
                self.assertEqual(report["status"], "HOLD")

    def test_failed_diagnostic_report_writes_cannot_skip_original_cleanup(self):
        for failure in ("first_save", "all_saves"):
            with self.subTest(failure=failure):
                report, _, escaped = self.exercise(failure)
                self.assertEqual(report["original_failure_diagnostics_error"]["type"], "OSError")
                if failure == "all_saves":
                    self.assertIsInstance(escaped, OSError)
                else:
                    self.assertIsNone(escaped)

    def test_diagnostics_finish_before_original_transport_and_job_cleanup(self):
        report, events, escaped = self.exercise(None)
        self.assertIsNone(escaped)
        self.assertLess(events.index("diagnostic"), events.index("transport"))
        self.assertEqual(report["status"], "HOLD")

    def test_pass_skips_diagnostics_and_cancellation_but_keeps_cleanup(self):
        report, events, escaped = self.exercise(None, status="PASS")
        self.assertIsNone(escaped)
        self.assertNotIn("diagnostic", events)
        self.assertNotIn("reconcile", events)
        self.assertEqual(report["status"], "PASS")


class NativeTerminalProjectionControls(unittest.TestCase):
    """Observer framing controls; callback fixtures do not qualify native owners."""

    def envelope(self):
        receipt = {"job_id": "original-1", "launch_nonce": "a" * 32,
                   "terminal_publication_protocol": 1, "exit_code": 0,
                   "output_complete": True, "output_durable": True,
                   "timed_out": False, "cancelled": False}
        raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
        return {"job_id": "original-1", "_hia_terminal": {
            "receipt": receipt, "confirmed": False, "witness": {
                "protocol": [1, 1, 1], "job": "original-1", "request_nonce": "a" * 32,
                "nonce": "a" * 32, "digest": consumer.digest(raw), "raw": raw.hex()}}}

    def project(self, value=None, *, witness=0, terminal=5):
        value = self.envelope() if value is None else value
        self.calls = []
        def invoke(role, packet):
            self.calls.append((role, packet))
            return (struct.pack("<8sQ", b"HIAJWR01", witness) if role == "hia-worker-prepare"
                    else struct.pack("<Q8sQ", 16, b"HIAJTV01", terminal))
        return consumer.project_native_terminal(value, "original-1", invoke)

    def test_both_complete_native_frames_are_required_in_order(self):
        value = self.envelope()
        result = self.project(value)
        self.assertEqual([role for role, _ in self.calls],
                         ["hia-worker-prepare", "hia-agent-job-terminal-receipt"])
        packet = self.calls[0][1]
        header = struct.unpack_from("<8s11Q", packet)
        self.assertEqual(header[:4], (b"HIAJWC01", 1, 1, 1))
        parts, offset = [], 96
        for size in header[4:]:
            parts.append(packet[offset:offset + size]); offset += size
        raw = bytes.fromhex(value["_hia_terminal"]["witness"]["raw"])
        self.assertEqual(offset, len(packet))
        self.assertEqual(parts, [b"original-1"] * 3 + [b"a" * 32] * 3
                         + [consumer.digest(raw).encode(), raw])
        self.assertEqual(self.calls[1][1], raw)
        self.assertEqual(result, {**value["_hia_terminal"]["receipt"], "state": "succeeded",
                         "terminal_publication_confirmed": True, "automatic_retry": False})
        self.assertIs(value["_hia_terminal"]["confirmed"], False)

    def test_native_witness_rejections_never_reach_receipt_owner(self):
        for code in range(1, 5):
            with self.subTest(code=code):
                result = self.project(witness=code)
                self.assertEqual(len(self.calls), 1)
                self.assertEqual((result["state"], result["outcome"]), ("finalizing", "unknown"))
                self.assertIs(result["terminal_publication_confirmed"], False)
                self.assertIs(result["automatic_retry"], False)
                self.assertNotIn("exit_code", result)

    def test_terminal_states_come_from_the_native_receipt_owner(self):
        for code, state in enumerate(("finalizing", "effect_unknown", "timed_out", "cancelled", "failed", "succeeded")):
            with self.subTest(code=code):
                result = self.project(terminal=code)
                self.assertEqual(result["state"], state)
                self.assertEqual(len(self.calls), 2)
                self.assertIs(result["terminal_publication_confirmed"], code != 0)
                self.assertIs(result["automatic_retry"], False)

    def test_receipt_identity_and_json_types_cannot_be_relabelled(self):
        for field, replacement in (("job_id", "other"), ("launch_nonce", "b" * 32),
                                   ("exit_code", False), ("exit_code", 0.0),
                                   ("output_complete", 1)):
            value = self.envelope()
            value["_hia_terminal"]["receipt"][field] = replacement
            with self.subTest(field=field, replacement=replacement), self.assertRaises(ValueError):
                self.project(value)
            self.assertEqual(self.calls, [])

    def test_invalid_witness_shape_and_nonexact_protocols_are_refused(self):
        changes = (("protocol", [True, 1, 1]), ("protocol", [1, -1, 1]),
                   ("protocol", [1, 4, 1]), ("protocol", [1, 1]),
                   ("raw", "0"), ("raw", "GG"), ("raw", "{}"))
        for field, replacement in changes:
            value = self.envelope(); value["_hia_terminal"]["witness"][field] = replacement
            with self.subTest(field=field, replacement=replacement), self.assertRaises(ValueError):
                self.project(value)
            self.assertEqual(self.calls, [])
        value = self.envelope(); value["_hia_terminal"]["witness"]["extra"] = True
        with self.assertRaises(ValueError):
            self.project(value)

    def test_preconfirmed_legacy_extra_and_other_job_envelopes_are_refused(self):
        changes = []
        value = self.envelope(); value["_hia_terminal"]["confirmed"] = True; changes.append(value)
        value = self.envelope(); value["extra"] = 1; changes.append(value)
        value = self.envelope(); value["job_id"] = "other"; changes.append(value)
        value = self.envelope(); value["_hia_terminal"]["facts"] = [1] * 6; changes.append(value)
        value = self.envelope(); del value["_hia_terminal"]["witness"]; changes.append(value)
        changes.append({"job_id": "original-1", "terminal_publication_confirmed": True,
                        "automatic_retry": False, "state": "succeeded", "exit_code": 0})
        for value in changes:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.project(value)
            self.assertEqual(self.calls, [])

    def test_lifecycle_unknown_stays_unconfirmed_without_authority_calls(self):
        value = {"job_id": "original-1", "_hia_lifecycle": {"observations": {}, "systemd": {}}}
        self.assertIs(self.project(value), value)
        self.assertEqual(self.calls, [])
        self.assertNotIn("terminal_publication_confirmed", value)

    def test_malformed_witness_authority_frames_are_refused(self):
        for answer in (b"", b"HIAJWR01", struct.pack("<8sQ", b"HIAJWR00", 0),
                       struct.pack("<8sQ", b"HIAJWR01", 5), struct.pack("<8sQ", b"HIAJWR01", 0) + b"x"):
            with self.subTest(answer=answer), self.assertRaises(ValueError):
                consumer.project_native_terminal(self.envelope(), "original-1", lambda role, packet: answer)

    def test_malformed_receipt_authority_frames_are_refused(self):
        for answer in (b"", struct.pack("<Q", 16), struct.pack("<Q8sQ", 17, b"HIAJTV01", 5),
                       struct.pack("<Q8sQ", 16, b"HIAJTV00", 5),
                       struct.pack("<Q8sQ", 16, b"HIAJTV01", 6),
                       struct.pack("<Q8sQ", 16, b"HIAJTV01", 5) + b"x"):
            with self.subTest(answer=answer), self.assertRaises(ValueError):
                consumer.project_native_terminal(self.envelope(), "original-1",
                    lambda role, packet: struct.pack("<8sQ", b"HIAJWR01", 0)
                    if role == "hia-worker-prepare" else answer)

    def test_native_receipt_refusal_remains_unknown(self):
        for code in (0xfffffff0, 0xfffffffc, 0xfffffffd, 0xfffffffe, 0xffffffff):
            value = consumer.project_native_terminal(self.envelope(), "original-1",
                lambda role, packet: struct.pack("<8sQ", b"HIAJWR01", 0)
                if role == "hia-worker-prepare" else struct.pack("<Q", code))
            self.assertIs(value["terminal_publication_confirmed"], False)
            self.assertEqual(value["outcome"], "unknown")

    def test_all_filters_share_the_original_absolute_control_deadline(self):
        with mock.patch.object(consumer.time, "monotonic_ns", return_value=1000000000):
            self.assertEqual(consumer.remaining_native_control(16000000000), 15)
            self.assertEqual(consumer.remaining_native_control(16000000000, 5), 5)
            self.assertEqual(consumer.remaining_native_control(2000000000, 5), 1)
            with self.assertRaises(ValueError):
                consumer.remaining_native_control(1000000000)
            with self.assertRaises(ValueError):
                consumer.remaining_native_control(999999999)

    def test_witness_oversized_strings_keep_the_native_empty_field_refusal_path(self):
        value = self.envelope(); value["_hia_terminal"]["witness"]["request_nonce"] = "z" * 129
        self.project(value, witness=2)
        header = struct.unpack_from("<8s11Q", self.calls[0][1])
        self.assertEqual(header[7], 0)
        self.assertEqual(len(self.calls), 1)


class NativeProjectionCaptureControls(unittest.TestCase):
    """Physical capture fixtures exercise custody without claiming HIA execution."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-terminal-capture-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.directory = self.root / "controller"; self.directory.mkdir()
        self.output = self.root / "output"; self.output.mkdir()
        self.roles = ("hia-worker-prepare", "hia-agent-job-terminal-receipt")
        self.binding = {"controller_directory": str(self.directory), "roles": {}}
        for name in self.roles:
            raw = ("explicit non-executable authority fixture " + name).encode()
            path = self.directory / name; path.write_bytes(raw); path.chmod(0o500)
            self.binding["roles"][name] = consumer.pin(raw)
        public_path = PATH.with_name("hia_installed_public_jobs_integration.py")
        spec = importlib.util.spec_from_file_location("terminal_capture_public", public_path)
        self.public = importlib.util.module_from_spec(spec)
        exec(compile(public_path.read_bytes(), str(public_path), "exec"), self.public.__dict__)
        self.clock = 0
        self.commands, self.retained = [], []
        self.after = lambda role: None

    def capture(self, command, output, label, *, cwd, env, timeout, packet=None, native_filter_image=None):
        role = Path(command[0]).name
        self.assertEqual(consumer.pin(native_filter_image), self.binding["roles"][role])
        self.commands.append({"role": role, "timeout": timeout, "packet": packet})
        answer = (struct.pack("<8sQ", b"HIAJWR01", 0) if role == self.roles[0]
                  else struct.pack("<Q8sQ", 16, b"HIAJTV01", 5))
        (output / (label + ".stdin")).write_bytes(packet)
        (output / (label + ".stdout")).write_bytes(answer)
        (output / (label + ".stderr")).write_bytes(b"")
        row = {"argv": list(map(str, command)), "timeout_seconds": timeout,
               "exit_code": 0, "automatic_retry": False, "stdin": consumer.pin(packet),
               "stdout": consumer.pin(answer), "stderr": consumer.pin(b"")}
        (output / (label + ".command.json")).write_text(json.dumps(row))
        self.after(role)
        return row

    def execute(self):
        with mock.patch.object(consumer, "capture_owned", side_effect=self.capture), \
                mock.patch.object(consumer.time, "monotonic_ns", side_effect=lambda: self.clock):
            return consumer.capture_native_terminal(NativeTerminalProjectionControls().envelope(), "original-1",
                public=self.public, binding=self.binding, output=self.output, label="original-control",
                cwd=self.root, env={"PATH": "", "LANG": "C", "LC_ALL": "C"},
                deadline_ns=15000000000, retain=self.retained.append)

    def test_complete_authority_and_capture_bytes_are_retained(self):
        result = self.execute()
        self.assertIs(result["terminal_publication_confirmed"], True)
        self.assertEqual([row["role"] for row in self.commands], list(self.roles))
        self.assertEqual([row["timeout"] for row in self.commands], [5, 5])
        self.assertEqual(len(self.retained), 2)
        for row in self.retained:
            self.assertEqual(row["authority"], self.binding["roles"][row["role"]])
            stem = self.output / ("original-control-" + row["role"])
            self.assertEqual(consumer.pin(stem.with_name(stem.name + ".stdin").read_bytes()), row["command"]["stdin"])
            self.assertIs(row["command"]["automatic_retry"], False)

    def test_mismatched_authority_is_refused_before_capture(self):
        self.binding["roles"][self.roles[0]] = consumer.pin(b"another complete role")
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(self.commands, [])

    def test_authority_mode_change_is_refused_before_capture(self):
        (self.directory / self.roles[0]).chmod(0o400)
        with self.assertRaises(RuntimeError):
            self.execute()
        self.assertEqual(self.commands, [])

    def test_authority_change_after_capture_keeps_raw_failure_evidence(self):
        def change(role):
            path = self.directory / role; path.chmod(0o600)
            path.write_bytes(b"changed role after use"); path.chmod(0o500)
        self.after = change
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(len(self.commands), 1)
        self.assertEqual(len(self.retained), 1)
        self.assertTrue((self.output / "original-control-hia-worker-prepare.stdout").exists())

    def test_late_authority_return_cannot_reset_the_original_control_window(self):
        def late(role):
            self.clock = 15000000001
        self.after = late
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(len(self.commands), 1)
        self.assertEqual(len(self.retained), 1)


class NativeSealedInputControls(unittest.TestCase):
    def test_non_linux_never_falls_back_to_an_unsealed_transport(self):
        with mock.patch.object(consumer.sys, "platform", "darwin"), self.assertRaisesRegex(ValueError, "Linux"):
            consumer.sealed_native_bytes("unsupported-platform", b"original", 0o400)

    def test_complete_input_is_rewound_immutable_and_still_fully_readable(self):
        raw = b"original complete input\n" * 17
        fd, initial = consumer.sealed_native_bytes("test-original-native-input", raw, 0o400)
        try:
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            self.assertEqual(os.read(fd, len(raw) + 1), raw)
            self.assertEqual(consumer.native_sealed_identity(fd, raw, 0o400), initial)
            with self.assertRaises(OSError):
                os.pwrite(fd, b"changed", 0)
            with self.assertRaises(OSError):
                os.ftruncate(fd, len(raw) - 1)
            with self.assertRaises(OSError):
                os.ftruncate(fd, len(raw) + 1)
            with self.assertRaises(ValueError):
                consumer.native_sealed_identity(fd, raw + b"x", 0o400)
        finally:
            os.close(fd)

    def test_complete_image_has_read_execute_mode_and_full_terminal_identity(self):
        raw = b"explicit image-byte fixture, not an executed native program"
        fd, initial = consumer.sealed_native_bytes("test-original-native-image", raw, 0o500)
        try:
            self.assertEqual(initial["mode"], 0o500)
            self.assertEqual(initial["sha256"], consumer.digest(raw))
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            self.assertEqual(consumer.native_sealed_identity(fd, raw, 0o500), initial)
            with self.assertRaises(ValueError):
                consumer.native_sealed_identity(fd, raw, 0o400)
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
