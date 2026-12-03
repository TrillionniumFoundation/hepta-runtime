"""Refusal controls for the current installed-native consumer's evidence boundary."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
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
