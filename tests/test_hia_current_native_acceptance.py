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


class CurrentInstallResultControls(unittest.TestCase):
    """Real private file readback; no synthetic result claims installation."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="current-install-result-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.installation = self.root / "installation"
        self.installation.mkdir(mode=0o700)
        self.controller = self.installation / "controller" / ("c" * 64)
        self.controller.mkdir(mode=0o700, parents=True)
        self.package = "a" * 64
        elf = bytearray(96)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        elf[16:20] = b"\x02\x00\x3e\x00"
        sources = {"worker.json": (b"real-private-profile\n", 0o400),
                   "hia-agent-worker": (bytes(elf), 0o500),
                   "runtime-config.json": (b"real-private-config\n", 0o600)}
        for kind in consumer.WORKER_PROFILE_KINDS:
            sources[kind + "-worker.json"] = (("profile/" + kind + "\n").encode(), 0o400)
        for name, (raw, mode) in sources.items():
            path = self.installation / name
            path.write_bytes(raw)
            path.chmod(mode)
        manifest = self.controller / "hia-controller.json"
        manifest.write_bytes(b"real-private-controller\n")
        manifest.chmod(0o400)
        self.binding = {
            "worker_profile_sha256": consumer.digest(sources["worker.json"][0]),
            "worker_entry_sha256": consumer.digest(sources["hia-agent-worker"][0]),
            "runtime_config_sha256": consumer.digest(sources["runtime-config.json"][0]),
            "controller_manifest_sha256": consumer.digest(manifest.read_bytes()),
            "controller_directory": str(self.controller),
        }
        self.result = {
            "native_helpers_manifest": str(self.installation / "worker.json"),
            "native_helpers_sha256": self.binding["worker_profile_sha256"],
            "package_sha256": self.package,
            "production_activated": False,
            "python_executable": str(self.installation / "hia-agent-worker"),
            "native_worker_executable_sha256": self.binding["worker_entry_sha256"],
            "runtime_config": str(self.installation / "runtime-config.json"),
            "hia_controller_manifest": str(manifest),
            "hia_controller_sha256": self.binding["controller_manifest_sha256"],
        }
        for kind in consumer.WORKER_PROFILE_KINDS:
            label = "native_" + kind.replace("-", "_") + "_worker_"
            self.result[label + "manifest"] = str(self.installation / (kind + "-worker.json"))
            self.result[label + "sha256"] = consumer.digest(sources[kind + "-worker.json"][0])
        public_path = PATH.with_name("hia_installed_public_jobs_integration.py")
        spec = importlib.util.spec_from_file_location("original_public_receipt_reader", public_path)
        self.public = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.public)

    def admit(self, result=None, ordinary=None):
        return consumer.native_mode8_install_receipt(
            json.dumps(self.result if result is None else result).encode(),
            self.package, self.installation, self.binding, self.public.ordinary if ordinary is None else ordinary)

    def test_all_twenty_one_actual_fields_and_ten_complete_files_are_bound(self):
        self.assertEqual(len(self.result), 21)
        value, files = self.admit()
        self.assertEqual(value, self.result)
        self.assertEqual(len(files), 10)
        self.assertEqual({Path(name).name for name in files}, {
            "worker.json", "hia-agent-worker", "runtime-config.json", "hia-controller.json",
            *(kind + "-worker.json" for kind in consumer.WORKER_PROFILE_KINDS)})

    def test_missing_extra_or_historical_wrapper_fields_do_not_change_profiles(self):
        for field in self.result:
            changed = dict(self.result)
            del changed[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                self.admit(changed)
        for field, value in (("schema", "hepta.hia.native-worker-install.v1"),
                             ("installed", True), ("source_attested", True), ("production_activated", 0)):
            with self.subTest(extra=field), self.assertRaises(ValueError):
                self.admit({**self.result, field: value})
        with self.assertRaises(RuntimeError):
            self.public.install_receipt(json.dumps(self.result).encode(), self.package)

    def test_wrong_image_package_controller_and_each_profile_pin_are_refused(self):
        for field in [key for key in self.result if key.endswith("sha256")]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.admit({**self.result, field: "d" * 64})

    def test_complete_bytes_with_changed_actual_publication_mode_are_refused(self):
        _, files = self.admit()
        for name, row in files.items():
            path = Path(name)
            path.chmod(0o644)
            try:
                with self.subTest(path=path.name), self.assertRaises(RuntimeError):
                    self.admit()
            finally:
                path.chmod(row["mode"])

    def test_same_receipt_cannot_accept_a_different_worker_or_profile_body(self):
        for name in ("hia-agent-worker", "read-worker.json", "evaluate-full-worker.json"):
            path = self.installation / name
            original, mode = path.read_bytes(), path.stat().st_mode & 0o777
            path.chmod(0o600)
            path.write_bytes(original + b"different")
            path.chmod(mode)
            try:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.admit()
            finally:
                path.chmod(0o600)
                path.write_bytes(original)
                path.chmod(mode)

    def test_second_complete_file_read_refuses_mutation_after_first_read(self):
        selected = self.installation / "worker.json"
        reads = 0
        def mutate(path, limit, *, mode):
            nonlocal reads
            if path == selected:
                reads += 1
                if reads == 2:
                    path.chmod(0o600)
                    path.write_bytes(b"late different profile\n")
                    path.chmod(0o400)
            return self.public.ordinary(path, limit, mode=mode)
        with self.assertRaises(ValueError):
            self.admit(ordinary=mutate)
        self.assertEqual(reads, 2)


if __name__ == "__main__":
    unittest.main()
