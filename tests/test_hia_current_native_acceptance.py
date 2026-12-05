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


class OwnerPublicationMetadataControls(unittest.TestCase):
    """Temporary data and mocked observers only; no owner or native invocation."""
    setUp = OriginalFailureEvidenceControls.setUp
    fake_capture = OriginalFailureEvidenceControls.fake_capture
    BOOT = "01234567-89ab-cdef-0123-456789abcdef"
    OWNER_PID = 987601
    CHILD_PID = 987602

    def write_publication(self, name, value):
        raw = value if type(value) is bytes else (json.dumps(value, sort_keys=True) + "\n").encode()
        path = self.directory / name
        path.write_bytes(raw)
        path.chmod(0o600)
        return raw

    def populate(self):
        self.directory.mkdir(parents=True, mode=0o700)
        for path in (self.directory.parent.parent, self.directory.parent):
            path.chmod(0o700)
        query = consumer.job_query(self.record, self.config, self.installed, "same-host")
        request = {**query, "launch_nonce": "c" * 32,
                   "env": {"TOKEN": "secret-owner-value", "LANG": "C"}, "stdin": "secret-payload"}
        owner = {"at_unix_ms": 1, "invocation_id": "d" * 32,
                 "job_id": query["job_id"], "launch_nonce": request["launch_nonce"],
                 "supervisor_pid": self.OWNER_PID, "supervisor_uid": os.geteuid(),
                 "supervisor_identity": {"kind": "proc_start_ticks", "value": self.BOOT + ":42"}}
        child = {"pid": self.CHILD_PID,
                 "identity": {"kind": "proc_start_ticks", "value": self.BOOT + ":43"}}
        for name, value in (("request.json", request), ("owner-intent.json", owner),
                            ("started.json", owner), ("child.json", child)):
            self.write_publication(name, value)
        return request, owner, child

    def diagnose_data(self, *, ordinary=None, process=None, deadline=None):
        spec = importlib.util.spec_from_file_location("diagnostic_public_source",
            PATH.with_name("hia_installed_public_jobs_integration.py"))
        public = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(public)
        original_ordinary = public.ordinary
        if ordinary is not None:
            public.ordinary = lambda path, limit, **options: ordinary(
                original_ordinary, path, limit, **options)
        self.process_calls = []
        def observe(pid, identity, uid, deadline_ns, **options):
            self.process_calls.append((pid, identity, uid, deadline_ns, options))
            if process is not None:
                return process(pid, identity, uid, deadline_ns, **options)
            return {"available": True, "pid": pid, "identity": identity,
                    "environment_names": {"names": ["TOKEN"], "count": 1}}
        index = len(list(self.root.glob("diagnostic-output-*")))
        output = self.root / ("diagnostic-output-" + str(index))
        output.mkdir(mode=0o700)
        with mock.patch.object(consumer, "capture_owned", side_effect=self.fake_capture), \
                mock.patch.object(consumer, "diagnostic_process", side_effect=observe):
            return consumer.original_owner_diagnostics(self.record, self.config, self.installed, "same-host",
                public=public, output=output, cwd=self.root, env={"OBSERVER_TOKEN": "secret-observer-value"},
                deadline_ns=consumer.time.monotonic_ns() + 1000000000 if deadline is None else deadline)

    def test_exact_new_publications_keep_full_bytes_and_real_metadata(self):
        _, owner, child = self.populate()
        receipt = struct.pack("<8sq14Q", b"HIASBR01", -15, 0, 15, self.CHILD_PID,
                              0, 0, 0, 0, 0, 0, 0, 1, 1, 4000, 1)
        self.write_publication("native-exit.bin", receipt)
        before = {path.name: path.read_bytes() for path in self.directory.iterdir()}
        bounds = {}
        def ordinary(original, path, limit, **options):
            bounds.setdefault(path.name, set()).add(limit)
            return original(path, limit, **options)
        result = self.diagnose_data(ordinary=ordinary)
        observed = result["observation"]
        for name in ("owner-intent.json", "started.json", "child.json"):
            self.assertEqual(bounds[name], {16384})
        self.assertEqual(bounds["native-exit.bin"], {128})
        self.assertEqual(set(observed["files"]), {"request.json", "launch.json", "exit.json",
            "exit.witness.json", "owner-intent.json", "started.json", "child.json", "native-exit.bin"})
        for name, raw in before.items():
            self.assertEqual({field: observed["files"][name][field] for field in ("bytes", "sha256")},
                             consumer.pin(raw))
            self.assertEqual(observed["files"][name]["physical"]["mode"], 0o600)
            self.assertEqual((self.directory / name).read_bytes(), raw)
        self.assertEqual(observed["files"]["started.json"]["identity_projection"]["supervisor_identity"],
                         owner["supervisor_identity"])
        self.assertEqual(observed["files"]["child.json"]["identity_projection"]["identity"], child["identity"])
        native = observed["files"]["native-exit.bin"]["receipt_projection"]
        self.assertEqual(bytes.fromhex(native["raw_hex"]), receipt)
        self.assertEqual(native["fields"]["exit_code"], -15)
        self.assertFalse(native["execution_or_terminal_authority"])
        self.assertFalse(observed["execution_or_terminal_authority"])
        self.assertFalse(observed["original_job_mutated"])
        for name in ("owner-intent.json", "started.json", "child.json"):
            self.assertEqual(bytes.fromhex(observed["files"][name]["safe_complete_raw_hex"]), before[name])
            self.assertTrue(observed["files"][name]["initial_publication_binding_valid"])
            self.assertTrue(observed["files"][name]["final_publication_binding_valid"])
        self.assertNotIn("safe_complete_raw_hex", observed["files"]["request.json"])

    def test_original_three_parent_modes_are_observed_without_changing_them(self):
        self.populate()
        self.directory.parent.chmod(0o755)
        observation = self.diagnose_data()["observation"]
        for name, path in (("owner_state", self.directory.parent.parent),
                           ("jobs", self.directory.parent), ("job", self.directory)):
            row = observation["parents_before"][name]
            self.assertEqual(row["inode"], path.stat().st_ino)
            self.assertEqual(row["uid"], os.geteuid())
            self.assertEqual(row["path"], str(path))
        self.assertEqual(observation["parents_before"]["jobs"]["mode"], 0o755)
        self.assertEqual(self.directory.parent.stat().st_mode & 0o7777, 0o755)
        self.assertFalse(observation["execution_or_terminal_authority"])

    def test_child_without_bound_owner_cannot_select_a_process(self):
        self.populate()
        for name in ("owner-intent.json", "started.json"):
            (self.directory / name).unlink()
        observed = self.diagnose_data()["observation"]
        self.assertFalse(observed["original_processes"]["available"])
        self.assertTrue(all(options.get("observer") is True for *_, options in self.process_calls))
        self.assertTrue(observed["files"]["child.json"]["exists"])

    def test_foreign_job_nonce_uid_or_process_identity_refuses_process_capture(self):
        _, owner, _ = self.populate()
        variants = [("job_id", "other"), ("launch_nonce", "e" * 32),
                    ("supervisor_uid", os.geteuid() + 1), ("supervisor_pid", True),
                    ("supervisor_identity", {"kind": "proc_start_ticks", "value": "42"}),
                    ("invocation_id", "not-an-invocation")]
        for key, replacement in variants:
            with self.subTest(field=key):
                self.write_publication("started.json", {**owner, key: replacement})
                observed = self.diagnose_data()["observation"]
                self.assertFalse(observed["original_processes"]["available"])
                self.assertTrue(all(options.get("observer") is True for *_, options in self.process_calls))
        self.write_publication("started.json", owner)

    def test_two_valid_but_different_owner_publications_refuse_process_capture(self):
        _, owner, _ = self.populate()
        self.write_publication("started.json", {**owner, "supervisor_pid": self.OWNER_PID + 10})
        observed = self.diagnose_data()["observation"]
        self.assertFalse(observed["original_processes"]["available"])
        self.assertTrue(all(options.get("observer") is True for *_, options in self.process_calls))

    def test_incomplete_request_cannot_supply_an_owner_nonce(self):
        request, _, _ = self.populate()
        del request["request_digest"]
        self.write_publication("request.json", request)
        observed = self.diagnose_data()["observation"]
        self.assertFalse(observed["original_processes"]["available"])
        self.assertTrue(all(options.get("observer") is True for *_, options in self.process_calls))

    def test_changed_bound_request_discards_collected_process_details(self):
        self.populate()
        reads = 0
        def changing(original, path, limit, **options):
            nonlocal reads
            if path.name == "request.json":
                reads += 1
                if reads == 3:
                    path.write_bytes(path.read_bytes().replace(b"secret-owner-value", b"secret-other-value"))
            return original(path, limit, **options)
        def process(pid, identity, uid, deadline_ns, **options):
            return {"available": True, "pid": pid,
                    "environment_names": {"names": ["DO_NOT_RETAIN_STALE_CONTEXT"], "count": 1}} \
                if not options.get("observer") else {"available": True, "pid": pid}
        observed = self.diagnose_data(ordinary=changing, process=process)["observation"]
        self.assertFalse(observed["original_processes"]["available"])
        for name in ("owner-intent.json", "started.json", "child.json"):
            self.assertTrue(observed["files"][name]["initial_publication_binding_valid"])
            self.assertFalse(observed["files"][name]["final_publication_binding_valid"])
        self.assertNotIn("DO_NOT_RETAIN_STALE_CONTEXT", json.dumps(observed))
        self.assertGreaterEqual(reads, 3)

    def test_replaced_job_directory_discards_collected_process_details(self):
        self.populate()
        changed = False
        def process(pid, identity, uid, deadline_ns, **options):
            nonlocal changed
            if not options.get("observer") and not changed:
                changed = True
                old = self.directory.with_name("retained-original")
                self.directory.rename(old)
                self.directory.mkdir(mode=0o700)
                for path in old.iterdir():
                    self.write_publication(path.name, path.read_bytes())
            return {"available": True, "pid": pid,
                    "environment_names": {"names": ["DO_NOT_RETAIN_REBOUND_CONTEXT"], "count": 1}} \
                if not options.get("observer") else {"available": True, "pid": pid}
        observed = self.diagnose_data(process=process)["observation"]
        self.assertFalse(observed["original_processes"]["available"])
        self.assertNotIn("DO_NOT_RETAIN_REBOUND_CONTEXT", json.dumps(observed))
        self.assertTrue(changed)

    def test_new_publications_keep_symlink_hardlink_and_mode_refusals(self):
        _, owner, _ = self.populate()
        path = self.directory / "owner-intent.json"
        outside = self.root / "unrelated.json"
        outside.write_bytes((json.dumps(owner) + "\n").encode())
        outside.chmod(0o600)
        for kind in ("symlink", "hardlink", "mode"):
            with self.subTest(kind=kind):
                path.unlink()
                if kind == "symlink":
                    path.symlink_to(outside)
                elif kind == "hardlink":
                    os.link(outside, path)
                else:
                    self.write_publication(path.name, owner)
                    path.chmod(0o644)
                observed = self.diagnose_data()["observation"]
                self.assertFalse(observed["files"][path.name]["available"])
                self.assertNotIn("identity_projection", observed["files"][path.name])
                self.assertTrue(all(options.get("observer") is True for *_, options in self.process_calls))
        self.assertEqual(outside.stat().st_nlink, 1)

    def test_duplicate_json_and_invalid_native_receipt_keep_failure_without_raw_secrets(self):
        self.populate()
        secret = "secret-parser-input-value"
        self.write_publication("owner-intent.json",
            ('{"' + secret + '":0,"' + secret + '":1}').encode())
        self.write_publication("native-exit.bin", b"secret-native-invalid")
        observed = self.diagnose_data()["observation"]
        for name in ("owner-intent.json", "native-exit.bin"):
            self.assertFalse(observed["files"][name]["available"])
            self.assertIn("sha256", observed["files"][name])
        self.assertNotIn(secret, json.dumps(observed))
        self.assertNotIn("secret-native-invalid", json.dumps(observed))
        self.assertNotIn("receipt_projection", observed["files"]["native-exit.bin"])

    def test_over_extent_receipt_is_not_retained_as_a_valid_prefix(self):
        self.populate()
        self.write_publication("native-exit.bin", b"HIASBR01" + b"\0" * 121)
        observed = self.diagnose_data()["observation"]
        row = observed["files"]["native-exit.bin"]
        self.assertEqual(row["physical"]["bytes"], 129)
        self.assertFalse(row["available"])
        self.assertNotIn("sha256", row)
        self.assertNotIn("receipt_projection", row)

    def test_environment_has_names_and_counts_without_values_or_absence_inference(self):
        self.populate()
        observed = self.diagnose_data()["observation"]
        declared = observed["files"]["request.json"]["declared_environment_names"]
        self.assertEqual(declared["names"], ["LANG", "TOKEN"])
        self.assertEqual(declared["count"], 2)
        command = observed["observer_context"]["command_environment_names"]
        self.assertEqual(command["names"], ["OBSERVER_TOKEN"])
        self.assertNotIn("secret-", json.dumps(observed))
        self.assertEqual(consumer.diagnostic_environment(None, present=False), {"present": False})
        self.assertFalse(consumer.diagnostic_environment(None)["available"])
        self.assertEqual(consumer.diagnostic_environment({})["count"], 0)
        malformed = consumer.diagnostic_environment({"BAD\nsecret-key": "secret-value", "OK": "secret-value"})
        self.assertEqual(malformed["names"], ["OK"])
        self.assertEqual(malformed["omitted_names"], 1)
        self.assertNotIn("secret", json.dumps(malformed))

    def test_missing_live_supervisor_does_not_read_child_environment(self):
        self.populate()
        def process(pid, identity, uid, deadline_ns, **options):
            return {"available": False, "pid": pid}
        observed = self.diagnose_data(process=process)["observation"]
        self.assertFalse(observed["original_processes"]["supervisor"]["available"])
        self.assertFalse(observed["original_processes"]["child"]["attempted"])
        self.assertNotIn(self.CHILD_PID, [row[0] for row in self.process_calls])

    def test_absolute_deadline_exhaustion_stops_new_files_and_original_commands(self):
        self.populate()
        now, deadline = [1], 100
        reads = []
        def ordinary(original, path, limit, **options):
            reads.append(path.name)
            raw = original(path, limit, **options)
            if path.name == "owner-intent.json":
                now[0] = deadline
            return raw
        with mock.patch.object(consumer.time, "monotonic_ns", side_effect=lambda: now[0]):
            observed = self.diagnose_data(ordinary=ordinary, deadline=deadline)["observation"]
        self.assertNotIn("started.json", reads)
        self.assertNotIn("child.json", reads)
        self.assertTrue(all(row["attempted"] is False for row in observed["commands"].values()))
        self.assertEqual(self.calls, [])
        self.assertTrue(all(row[3] == deadline for row in self.process_calls))
        self.assertFalse(observed["original_processes"]["available"])

    def test_only_two_original_unit_commands_remain_and_never_request_environment_values(self):
        self.populate()
        self.diagnose_data()
        self.assertEqual(len(self.calls), 2)
        unit, journal = [row[0] for row in self.calls]
        self.assertEqual(unit[:4], ["/usr/bin/systemctl", "--user", "show", "--no-pager"])
        properties = next(arg for arg in unit if arg.startswith("--property=")).split("=", 1)[1].split(",")
        self.assertTrue({"NoNewPrivileges", "CapabilityBoundingSet", "AmbientCapabilities"} <= set(properties))
        self.assertNotIn("Environment", properties)
        self.assertEqual(unit[-1], "hepta-runtime-job-original-1.service")
        self.assertIn("--lines=64", journal)
        self.assertIn("--unit=hepta-runtime-job-original-1.service", journal)
        self.assertTrue(all(options["timeout"] <= 5 and options["diagnostic_limit"] == 65536
                            for _, options in self.calls))


    def test_same_bytes_new_publication_inode_cannot_rebind_process_context(self):
        self.populate()
        changed = False
        def process(pid, identity, uid, deadline_ns, **options):
            nonlocal changed
            if not options.get("observer") and not changed:
                changed = True
                path = self.directory / "started.json"
                raw = path.read_bytes()
                path.rename(path.with_name("started.retained"))
                self.write_publication(path.name, raw)
            return {"available": True, "pid": pid}
        observed = self.diagnose_data(process=process)["observation"]
        self.assertFalse(observed["original_processes"]["available"])
        for name in ("owner-intent.json", "started.json", "child.json"):
            self.assertTrue(observed["files"][name]["initial_publication_binding_valid"])
            self.assertFalse(observed["files"][name]["final_publication_binding_valid"])
        self.assertTrue(changed)

    def test_vanished_publication_keeps_initial_metadata_without_claiming_it_never_existed(self):
        self.populate()
        def disappearing(original, path, limit, **options):
            if path.name == "started.json":
                path.unlink()
            return original(path, limit, **options)
        observed = self.diagnose_data(ordinary=disappearing)["observation"]
        row = observed["files"]["started.json"]
        self.assertTrue(row["exists"])
        self.assertTrue(row["vanished_during_capture"])
        self.assertFalse(row["available"])
        self.assertIn("physical", row)
        self.assertFalse(observed["original_processes"]["available"])

    def test_malformed_new_identity_fields_are_not_an_unrestricted_string_projection(self):
        _, owner, _ = self.populate()
        self.write_publication("owner-intent.json", {**owner,
            "supervisor_uid": "secret-uid-value", "invocation_id": "secret-invocation-value",
            "supervisor_identity": {"kind": "proc_start_ticks", "value": "secret-identity-value"}})
        observed = self.diagnose_data()["observation"]
        row = observed["files"]["owner-intent.json"]["identity_projection"]
        for key in ("supervisor_uid", "invocation_id", "supervisor_identity"):
            self.assertNotIn(key, row)
        self.assertNotIn("secret-", json.dumps(observed))
        self.assertFalse(observed["original_processes"]["available"])


    def test_extra_owner_fields_never_turn_safe_projection_into_raw_secret_capture(self):
        _, owner, _ = self.populate()
        for name in ("owner-intent.json", "started.json"):
            self.write_publication(name, {**owner, "env": {"TOKEN": "secret-extra-value"}})
        observed = self.diagnose_data()["observation"]
        for name in ("owner-intent.json", "started.json"):
            self.assertFalse(observed["files"][name]["safe_complete_raw_retained"])
            self.assertNotIn("safe_complete_raw_hex", observed["files"][name])
        self.assertNotIn("secret-extra-value", json.dumps(observed))
        self.assertNotIn("secret-extra-value".encode().hex(), json.dumps(observed))


class OwnerProcessMetadataDataControls(unittest.TestCase):
    """Only synthetic proc bytes and temporary data files, never a native child."""
    PID, PPID = 987601, 987600
    BOOT = "01234567-89ab-cdef-0123-456789abcdef"

    def stat_bytes(self, *, tick=42, ppid=None):
        fields = ["S", str(self.PPID if ppid is None else ppid)] + ["0"] * 17 + [str(tick)]
        return (str(self.PID) + " (owner with ) parentheses) " + " ".join(fields) + "\n").encode()

    def status_bytes(self, *, uid=None, nnp=1):
        uid = os.geteuid() if uid is None else uid
        return (f"Name:\tignored-secret-name\nPid:\t{self.PID}\nUid:\t{uid} {uid} {uid} {uid}\n"
                "CapInh:\t0000000000000000\nCapPrm:\t0000000000000001\n"
                "CapEff:\t0000000000000001\nCapBnd:\t000001ffffffffff\n"
                f"CapAmb:\t0000000000000000\nNoNewPrivs:\t{nnp}\n").encode()

    def observe(self, *, supplied=None, identity=None, parent_pid=None):
        raw = {"boot": (self.BOOT + "\n").encode(), "stat": self.stat_bytes(),
               "status": self.status_bytes(), "environ": b"TOKEN=secret-value\0LANG=C\0"}
        raw.update(supplied or {})
        calls, counts = [], {}
        def read(directory_fd, name, limit, deadline_ns):
            calls.append((directory_fd, name, limit, deadline_ns))
            key = "boot" if name == "/proc/sys/kernel/random/boot_id" else name
            count = counts.get(key, 0)
            counts[key] = count + 1
            value = raw[key]
            if isinstance(value, Exception):
                raise value
            return value[count] if type(value) is list else value
        info = SimpleNamespace(st_dev=1, st_ino=2)
        with mock.patch.object(consumer.os, "open", return_value=31) as opened, \
                mock.patch.object(consumer.os, "fstat", return_value=info), \
                mock.patch.object(consumer.os, "close") as closed, \
                mock.patch.object(consumer.Path, "resolve", autospec=True, side_effect=lambda path, **kw: path), \
                mock.patch.object(consumer.Path, "lstat", return_value=info), \
                mock.patch.object(consumer, "diagnostic_read_proc", side_effect=read):
            result = consumer.diagnostic_process(self.PID,
                self.BOOT + ":42" if identity is None else identity, os.geteuid(),
                consumer.time.monotonic_ns() + 1000000000, parent_pid=parent_pid)
        self.assertEqual(opened.call_count, 1)
        closed.assert_called_once_with(31)
        return result, calls

    def test_bound_identity_uid_capabilities_and_environment_names_are_observed(self):
        observed, calls = self.observe(parent_pid=self.PPID)
        self.assertTrue(observed["available"])
        self.assertEqual(observed["identity"], self.BOOT + ":42")
        self.assertEqual(observed["status_before"]["Uid"], [os.geteuid()] * 4)
        self.assertEqual(observed["status_after"]["NoNewPrivs"], 1)
        self.assertEqual(observed["status_before"]["CapEff"], "0000000000000001")
        self.assertEqual(observed["environment_names"]["names"], ["LANG", "TOKEN"])
        self.assertNotIn("secret", json.dumps(observed))
        self.assertFalse(observed["atomic_snapshot"])
        self.assertEqual([name for _, name, _, _ in calls],
                         ["/proc/sys/kernel/random/boot_id", "stat", "status", "environ", "stat", "status"])

    def test_wrong_boot_ticks_uid_or_parent_never_reads_environment(self):
        variants = [
            {"identity": self.BOOT + ":43"},
            {"supplied": {"boot": b"fedcba98-7654-3210-fedc-ba9876543210\n"}},
            {"supplied": {"status": self.status_bytes(uid=os.geteuid() + 1)}},
            {"parent_pid": self.PPID + 1},
        ]
        for options in variants:
            with self.subTest(options=tuple(options)):
                observed, calls = self.observe(**options)
                self.assertFalse(observed["available"])
                self.assertNotIn("environ", [name for _, name, _, _ in calls])
                self.assertNotIn("environment_names", observed)

    def test_final_pid_reuse_or_uid_change_discards_previously_read_environment_names(self):
        variants = [{"stat": [self.stat_bytes(), self.stat_bytes(tick=99)]},
                    {"status": [self.status_bytes(), self.status_bytes(uid=os.geteuid() + 1)]}]
        for supplied in variants:
            with self.subTest(field=tuple(supplied)):
                observed, calls = self.observe(supplied=supplied)
                self.assertFalse(observed["available"])
                self.assertIn("environ", [name for _, name, _, _ in calls])
                self.assertNotIn("TOKEN", json.dumps(observed))
                self.assertNotIn("secret", json.dumps(observed))

    def test_missing_or_duplicate_security_status_fields_are_not_fabricated(self):
        for status in (self.status_bytes().replace(b"NoNewPrivs:\t1\n", b""),
                       self.status_bytes() + b"Uid:\t0 0 0 0\n", self.status_bytes(nnp=2)):
            with self.subTest(status_bytes=len(status)):
                observed, calls = self.observe(supplied={"status": status})
                self.assertFalse(observed["available"])
                self.assertNotIn("environ", [name for _, name, _, _ in calls])

    def test_failed_environment_read_cannot_disclose_exception_text_or_secret_values(self):
        observed, _ = self.observe(supplied={"environ": PermissionError("secret-environment-value")})
        self.assertFalse(observed["available"])
        self.assertEqual(observed["error"]["type"], "PermissionError")
        self.assertNotIn("secret", json.dumps(observed))

    def test_incomplete_environment_and_duplicate_names_are_explicit(self):
        rejected, _ = self.observe(supplied={"environ": b"TOKEN=secret-without-terminator"})
        self.assertFalse(rejected["available"])
        self.assertNotIn("secret", json.dumps(rejected))
        accepted, _ = self.observe(supplied={"environ": b"TOKEN=secret-one\0TOKEN=secret-two\0"})
        self.assertEqual(accepted["environment_names"]["count"], 2)
        self.assertEqual(accepted["environment_names"]["names"], ["TOKEN"])

    def test_bounded_reader_refuses_oversized_data_and_does_not_open_after_deadline(self):
        with tempfile.TemporaryDirectory(prefix="hia-proc-data-control-") as temporary:
            directory = Path(temporary)
            path = directory / "status"
            path.write_bytes(b"x" * 65)
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(ValueError):
                    consumer.diagnostic_read_proc(fd, "status", 64, consumer.time.monotonic_ns() + 1000000000)
                with mock.patch.object(consumer.os, "open") as opened, self.assertRaises(TimeoutError):
                    consumer.diagnostic_read_proc(fd, "status", 64, consumer.time.monotonic_ns() - 1)
                opened.assert_not_called()
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
