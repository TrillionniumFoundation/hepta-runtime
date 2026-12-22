#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Offline controls with actual Python subprocesses and explicitly fake modules.

These tests never run Runtime, HIA machine code, SSH or a model. Passing them is
not the installed MCP qualification; that requires the separate real CI driver.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import package_private_release as base
import package_hia_release_pair as pair
import hia_installed_worker_entry as entry
import qualify_hia_installed_mcp as gate


class InstalledEntryControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hia-installed-entry-control-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.installed, self.native, self.cwd, self.observations, self.checkout = [
            self.root / name for name in ("installed", "native", "empty", "observations", "checkout")]
        for directory in (self.installed, self.native, self.cwd, self.observations, self.checkout):
            directory.mkdir(mode=0o700)
        base.write_new(self.installed / "hepta/__init__.py", b"# Explicit offline fixture package.\n", 0o644)
        base.write_new(self.installed / "hepta/_data/unloaded-resource.txt", b"original fixture resource\n", 0o644)
        base.write_new(self.native / "fixture.bin", b"NONEXECUTED NATIVE FIXTURE\n", 0o400)
        self.body = ("import sys\n"
            "def main(argv):\n"
            "    raw = sys.stdin.buffer.read()\n"
            "    sys.stdout.buffer.write(raw)\n"
            "    return 0\n")

    def prepare(self, body=None, changes=None):
        base.write_new(self.installed / "hepta/hia_agent_worker.py", (body or self.body).encode(), 0o644)
        config = {"schema": entry.SCHEMA, "mode": "worker", "installed_root": str(self.installed),
            "native_root": str(self.native), "cwd": str(self.cwd), "observation_root": str(self.observations),
            "installed_files": entry.inventory(self.installed), "native_files": entry.inventory(self.native),
            "forbidden_source_roots": [str(self.checkout)], "bundle": str(self.native / "fixture.bin"),
            "bundle_sha256": "a" * 64, "state_root": str(self.root / "state"), "artifact_root": str(self.root / "artifacts")}
        if changes:
            config.update(changes)
        self.launcher = gate.make_launcher(self.root / "worker-entry", config, sys.executable)
        return self.launcher

    def execute(self, raw=b'{ "original" : "bytes" }\n', prefix=entry.WORKER_PREFIX, cwd=None, command=None):
        argv = command or [self.launcher["path"], *prefix, "--request-json-stdin"]
        return subprocess.run(argv, input=raw, cwd=cwd or self.cwd, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=10, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8",
                "PYTHONPATH": str(self.checkout), "HIA_TRANSPORT_ARGUMENTS_SHA256": "b" * 64})

    def observation(self):
        paths = list(self.observations.glob("*.json"))
        self.assertEqual(len(paths), 1)
        return paths[0], gate.verify_entry_observation(paths[0], {"worker": self.launcher})

    def test_actual_isolated_entry_preserves_noncanonical_original_stdin_and_stdout(self):
        self.prepare()
        raw = ' { "unchanged" : "原始字节", "n":1 }  \n'.encode()
        result = self.execute(raw)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, raw, b""))
        _, (observed, streams) = self.observation()
        self.assertEqual(streams, {"stdin": raw, "stdout": raw})
        self.assertEqual(observed["stdin_product_bytes"], len(raw))
        self.assertEqual(observed["stdin_after_product_bytes"], 0)
        self.assertEqual(observed["python_flags"], {"isolated": 1, "no_site": 1, "dont_write_bytecode": True})
        self.assertEqual(set(observed["hepta_origins"]), {"hepta", "hepta.hia_agent_worker"})
        self.assertEqual(observed["transport_arguments_sha256"], "b" * 64)
        self.assertFalse(list(self.installed.rglob("*.pyc")))

    def test_early_product_refusal_captures_remainder_only_after_zero_product_reads(self):
        self.prepare("def main(argv):\n    return 2\n")
        raw = b'{ "request_key": "original-untouched" }\n'
        result = self.execute(raw)
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        _, (observed, streams) = self.observation()
        self.assertEqual(streams["stdin"], raw)
        self.assertEqual(observed["stdin_product_bytes"], 0)
        self.assertEqual(observed["stdin_after_product_bytes"], len(raw))

    def test_original_runtime_prefix_cannot_be_replaced(self):
        self.prepare()
        result = self.execute(prefix=("-c", "print('not admitted')"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"original Runtime Worker argv prefix", result.stderr)

    def test_nonisolated_interpreter_invocation_is_refused(self):
        self.prepare()
        result = self.execute(command=[sys.executable, "-B", self.launcher["path"], *entry.WORKER_PREFIX, "--request-json-stdin"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"actual Python -I -S -B", result.stderr)

    def test_actual_python_executable_digest_is_checked(self):
        self.prepare()
        path = Path(self.launcher["path"])
        content = path.read_bytes().replace(self.launcher["configuration"]["python"]["identity"]["sha256"].encode(), b"0" * 64, 1)
        path.write_bytes(content)
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"actual installed interpreter", result.stderr)

    def test_registered_external_working_directory_is_required(self):
        self.prepare()
        result = self.execute(cwd=self.checkout)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"outside source checkouts", result.stderr)

    def test_checkout_tools_import_does_not_fall_back_even_when_present(self):
        base.write_new(self.checkout / "tools/__init__.py", b"raise RuntimeError('must not run')\n")
        self.prepare("import tools\n" + self.body)
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"checkout qualification code", result.stderr)
        self.assertNotIn(b"must not run", result.stderr)

    def test_missing_installed_module_has_no_checkout_fallback(self):
        self.prepare()
        base.write_new(self.checkout / "hepta/hia_agent_worker.py", self.body.encode())
        (self.installed / "hepta/hia_agent_worker.py").unlink()
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"complete installed payload", result.stderr)

    def test_unloaded_resource_changed_before_start_is_refused(self):
        self.prepare()
        (self.installed / "hepta/_data/unloaded-resource.txt").write_bytes(b"tampered\n")
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"complete installed payload", result.stderr)

    def test_unloaded_resource_changed_during_product_call_is_refused(self):
        resource = str(self.installed / "hepta/_data/unloaded-resource.txt")
        self.prepare(self.body.replace("    return 0", "    open(" + repr(resource) + ", 'wb').write(b'changed')\n    return 0"))
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"complete installed payload", result.stderr)

    def test_native_image_changed_during_product_call_is_refused(self):
        image = self.native / "fixture.bin"
        image.chmod(0o600)
        self.prepare(self.body.replace("    return 0", "    open(" + repr(str(image)) + ", 'wb').write(b'changed')\n    return 0"))
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"complete installed payload", result.stderr)

    def test_preexisting_hepta_bytecode_shadow_is_not_an_admissible_inventory(self):
        base.write_new(self.installed / "hepta/__pycache__/shadow.pyc", b"never loaded")
        with self.assertRaisesRegex(ValueError, "bytecode or extension shadow"):
            self.prepare()

    def test_added_hepta_bytecode_shadow_is_refused_before_execution(self):
        self.prepare()
        base.write_new(self.installed / "hepta/__pycache__/shadow.pyc", b"never loaded")
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"bytecode or extension shadow", result.stderr)

    def test_loaded_origin_cannot_be_relabelled_to_checkout(self):
        body = self.body.replace("    return 0", "    sys.modules[__name__].__file__ = " + repr(str(self.checkout / "false.py")) + "\n    return 0")
        self.prepare(body)
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"forbidden source checkout", result.stderr)

    def test_observation_boolean_like_flags_and_counts_are_rejected(self):
        self.prepare()
        self.assertEqual(self.execute().returncode, 0)
        path, (observed, _) = self.observation()
        for mutate in (lambda row: row["python_flags"].update(isolated=True),
                       lambda row: row.update(returncode=False), lambda row: row.update(source_checkout_imports=False),
                       lambda row: row.update(stdin_product_bytes=False),
                       lambda row: row["streams"]["stdin"].update(retained_bytes=float(row["streams"]["stdin"]["retained_bytes"]))):
            changed = copy.deepcopy(observed)
            mutate(changed)
            path.write_bytes(base.canonical(changed))
            with self.assertRaises(ValueError):
                gate.verify_entry_observation(path, {"worker": self.launcher})

    def test_original_raw_stream_tamper_or_truncation_is_rejected(self):
        self.prepare()
        self.assertEqual(self.execute().returncode, 0)
        path, (observed, _) = self.observation()
        stream = path.parent / observed["streams"]["stdin"]["path"]
        stream.write_bytes(stream.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "passed-through bytes"):
            gate.verify_entry_observation(path, {"worker": self.launcher})

    def test_actual_installed_consumer_entry_keeps_original_stdin_protocol_and_origins(self):
        base.write_new(self.installed / "hepta/hia_native_helpers.py",
            b"from contextlib import contextmanager\n@contextmanager\ndef native_helpers_scope(*args):\n    yield\n", 0o644)
        base.write_new(self.installed / "hepta/hia_agent_service.py",
            b"class HIAAgentService:\n    def __init__(self,*args,**kwargs): self.identities={'fixture':'not MCP'}\n"
            b"    def close(self): pass\n", 0o644)
        self.prepare(changes={"mode": "consumer"})
        raw = b'{"action":"installation"}\n{"action":"unknown"}\n{"action":"exit"}\n'
        result = self.execute(raw, command=[self.launcher["path"]])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        answers = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(answers[0], {"ok": True, "result": {"fixture": "not MCP"}})
        self.assertEqual(answers[1]["error"]["type"], "ValueError")
        path = next(self.observations.glob("*.json"))
        observed, streams = gate.verify_entry_observation(path, {"consumer": self.launcher})
        self.assertEqual(streams["stdin"], raw)
        self.assertEqual(streams["stdout"], result.stdout)
        self.assertEqual(observed["consumer_authority"], "original installed service lease only")
        self.assertEqual(set(observed["hepta_origins"]), {"hepta", "hepta.hia_agent_service", "hepta.hia_native_helpers"})


class OriginalProfileControls(unittest.TestCase):
    def profile(self):
        return {"host": "loopback", "python_executable": "/private/entry", "working_directory": "/private/cwd",
            "state_root": "/private/state", "artifact_roots": ["/private/input"],
            "worker_sha256": "a" * 64, "backend_sha256": "b" * 64, "catalog_sha256": "c" * 64,
            "native_helpers_manifest": "/private/native/native-helpers.json", "native_helpers_sha256": "d" * 64,
            "timeout_seconds": 120, "memory_max_bytes": 1073741824}

    def test_exact_original_worker_argv_retains_all_pins_paths_and_input_mode(self):
        profile = self.profile()
        args = gate.worker_argv(profile)
        self.assertEqual(args, [profile["python_executable"], *entry.WORKER_PREFIX,
            "--state-root", profile["state_root"], "--expected-worker-sha256", profile["worker_sha256"],
            "--expected-backend-sha256", profile["backend_sha256"], "--expected-catalog-sha256", profile["catalog_sha256"],
            "--artifact-root", profile["artifact_roots"][0], "--native-helpers-manifest", profile["native_helpers_manifest"],
            "--expected-native-helpers-sha256", profile["native_helpers_sha256"], "--request-json-stdin"])

    def test_typed_combined_profiles_or_extended_budgets_are_not_granted(self):
        for fields in ({"typed_scalar_workspace_profile": "invented"}, {"complete_pipeline_source_profile": "invented"},
                       {"worker_release_manifest": "/new/authority"}, {"timeout_seconds": 121},
                       {"timeout_seconds": 120.0}, {"memory_max_bytes": 1073741824.0}, {"host": "foreign"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                gate.worker_argv({**self.profile(), **fields})


class InstalledReportControls(unittest.TestCase):
    """Synthetic metadata controls never grant a real qualification."""
    def fixture(self):
        sources = {"runtime": {"commit": "a" * 40, "tree": "b" * 40},
                   "hepta": {"commit": pair.HEPTA_SOURCE, "tree": pair.HEPTA_TREE}}
        binary = {"sha256": "c" * 64, "bytes": 321, "mode": "0755"}
        wheel = {"installed_files": {"hepta/__init__.py": {"sha256": "d" * 64, "bytes": 10, "mode": "0644"}},
                 "discovery": {"installation": {"worker_sha256": "e" * 64, "backend_sha256": "f" * 64,
                    "catalog_sha256": pair.CATALOG_SHA256, "native_helpers_sha256": "1" * 64}}}
        native = {"fake.bin": {"sha256": "2" * 64, "bytes": 123, "mode": "0400"}}
        arguments = {"sources": sources, "binary": binary, "client_sha256": "3" * 64, "wheel": wheel,
            "wheel_raw": b"SYNTHETIC WHEEL METADATA", "source_mcp_raw": b"SYNTHETIC SOURCE MCP METADATA",
            "cold_raw": b"SYNTHETIC COLD METADATA", "native_files": native}
        report = {"schema": gate.SCHEMA, "status": "PASS", "cleanup_errors": [], "sources": sources,
            "sources_after": copy.deepcopy(sources), "runtime_binary": binary, "runtime_binary_sha256": binary["sha256"],
            "client_sha256": arguments["client_sha256"],
            "wheel_installation_report_sha256": base.sha256(arguments["wheel_raw"]),
            "source_mcp_report_sha256": base.sha256(arguments["source_mcp_raw"]),
            "cold_report_sha256": base.sha256(arguments["cold_raw"]), "installation": wheel["discovery"]["installation"],
            "native_bundle_sha256": wheel["discovery"]["installation"]["native_helpers_sha256"],
            "installed_inventory_sha256": base.sha256(base.canonical(wheel["installed_files"])),
            "native_inventory_sha256": base.sha256(base.canonical(native)),
            "checks": {key: True for key in pair.REQUIRED_CHECKS | gate.EXTRA_CHECKS},
            "scope": {"controller": "fixed_source_oracle_and_original_public_qualification_helpers",
                "worker_and_lease_consumer": "actual_wheel_installed_public_entries",
                "transport": "same_retained_Rust_binary_stdio_MCP_existing_loopback_owner",
                "worker_json_and_journal": "hosted_python", "native_helpers": [row[2] for row in pair.COMPONENTS],
                "installed_MCP_verified": True, "installed_cold_rebuild_verified": False,
                "complete_pipeline_or_Typed_combined_profile_verified": False, "whole_worker_native": False,
                "fresh_model_learning_test": False, "net_optimization_benefit_proved": False, "production_activated": False},
            "budgets": {"worker_seconds": 120, "transport_seconds": 180, "consumer_response_seconds": 30},
            "environment_profile": "github-disposable-ssh-v1",
            "environment_observation": {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
            "installed_execution_origins": {"worker_count": 1, "workers": [{"synthetic": True}],
                "discovery_processes": 1, "consumer_processes": 1, "consumer_protocol_messages": 1, "source_checkout_imports": 0,
                "original_stdin_preserved_without_reencoding": True, "all_loaded_hepta_origins_inside_installation": True}}
        return report, arguments

    def test_complete_metadata_is_required_but_is_not_itself_an_actual_run(self):
        report, arguments = self.fixture()
        admitted = gate.admit_report(report, **arguments)
        self.assertEqual(admitted["worker_count"], 1)
        self.assertEqual(admitted["all_original_positive_and_refusal_controls"], len(pair.REQUIRED_CHECKS | gate.EXTRA_CHECKS))

    def test_source_only_discovery_partial_and_cleanup_failure_cannot_be_promoted(self):
        original, arguments = self.fixture()
        for mutate in (lambda r: r.update(schema="hepta.runtime.hia-native-helper-integration.v1"),
                       lambda r: r.update(status="HOLD"), lambda r: r.update(cleanup_errors=["unconfirmed original owner"]),
                       lambda r: r["scope"].update(installed_MCP_verified=False),
                       lambda r: r["checks"].pop("wrong_pin_unknown_keeps_original_job_across_restart"),
                       lambda r: r["checks"].update(actual_isolated_installed_worker_and_consumer_origins=1),
                       lambda r: r["installed_execution_origins"].update(worker_count=0, workers=[])):
            report = copy.deepcopy(original)
            mutate(report)
            with self.subTest(report=report.get("status")), self.assertRaises(ValueError):
                gate.admit_report(report, **arguments)

    def test_report_different_binary_source_wheel_or_native_inventory_is_rejected(self):
        report, original = self.fixture()
        mutations = (lambda a: a["binary"].update(sha256="0" * 64),
            lambda a: a["sources"]["hepta"].update(commit="0" * 40),
            lambda a: a.update(client_sha256="0" * 64), lambda a: a.update(wheel_raw=b"different original receipt"),
            lambda a: a.update(source_mcp_raw=b"different source MCP"), lambda a: a.update(cold_raw=b"different cold"),
            lambda a: a["wheel"]["installed_files"]["hepta/__init__.py"].update(sha256="0" * 64),
            lambda a: a["native_files"]["fake.bin"].update(mode="0600"))
        for mutate in mutations:
            arguments = copy.deepcopy(original)
            mutate(arguments)
            with self.assertRaises(ValueError):
                gate.admit_report(report, **arguments)

    def test_bool_like_counts_scope_escalation_changed_budgets_and_environment_are_refused(self):
        original, arguments = self.fixture()
        for mutate in (lambda r: r["installed_execution_origins"].update(worker_count=True),
                       lambda r: r["installed_execution_origins"].update(source_checkout_imports=False),
                       lambda r: r["installed_execution_origins"].update(discovery_processes=1.0),
                       lambda r: r["scope"].update(whole_worker_native=True),
                       lambda r: r["scope"].update(production_activated=0),
                       lambda r: r["scope"].update(complete_pipeline_or_Typed_combined_profile_verified=True),
                       lambda r: r["budgets"].update(worker_seconds=121),
                       lambda r: r["budgets"].update(transport_seconds=180.0),
                       lambda r: r["environment_observation"].update(RUNNER_ENVIRONMENT="dev")):
            report = copy.deepcopy(original)
            mutate(report)
            with self.assertRaises(ValueError):
                gate.admit_report(report, **arguments)


class OriginalOwnerJoinControls(unittest.TestCase):
    """Synthetic owner observations isolate the cross-process custody join."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hia-installed-owner-control-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.output, self.state = self.root / "out", self.root / "controller"
        (self.output / "entry-observations").mkdir(parents=True)
        (self.state / "jobs").mkdir(parents=True)
        profile = OriginalProfileControls().profile()
        self.config = {"state_dir": str(self.state), "hia_worker": profile}
        arguments = {"request_key": "original-key", "operation": "synthetic"}
        self.call = {"tool": "hia_artifact", "arguments": arguments, "response": {"status": "completed"},
                     "profile": profile, "profile_sha256": base.sha256(base.canonical(profile))}
        request = {"schema": "hia-agent-worker-request-v1", "tool": self.call["tool"], "arguments": arguments,
            "profile_sha256": self.call["profile_sha256"], "catalog_sha256": profile["catalog_sha256"]}
        request["request_sha256"] = base.sha256(base.canonical(request))
        worker = {"schema": "hia-agent-worker-report-v1", "complete": True, "tool": self.call["tool"],
            "profile_sha256": request["profile_sha256"], "request_sha256": request["request_sha256"],
            "response": self.call["response"]}
        self.stdout = base.canonical(worker) + b"\n"
        key = "hia-agent-" + base.sha256(base.canonical({"tool": self.call["tool"], "key": arguments["request_key"]}))
        self.owner = {"id": "original-job", "idempotency_key": key}
        base.write_json(self.state / "jobs/original.json", self.owner)
        self.observations = {
            "worker.json": ({"mode": "worker", "returncode": 0, "argv": gate.worker_argv(profile),
                "transport_arguments_sha256": base.sha256(base.canonical(arguments))},
                {"stdin": base.canonical(request) + b"\n", "stdout": self.stdout}),
            "discovery.json": ({"mode": "worker", "returncode": 0, "argv": ["--installation-manifest"]}, {}),
            "consumer.json": ({"mode": "consumer", "returncode": 0}, {})}
        for name in self.observations:
            base.write_json(self.output / "entry-observations" / name, {"synthetic_join_fixture": True})
        self.helper = mock.Mock()
        self.helper.encoded = base.canonical
        self.helper.generic_call.return_value = {"job_id": "original-job", "state": "succeeded",
            "exit_code": 0, "terminal_publication_confirmed": True}
        def retain(transport, job, output, journal, *, directory_name):
            base.write_new(output / directory_name / "stdout.raw", self.stdout)
            return {"status": "COMPLETE", "streams": {"stdout": {"path": "stdout.raw"}}}
        self.helper.retain_failed_worker_output.side_effect = retain

    def join(self):
        with mock.patch.object(gate, "verify_entry_observation", side_effect=lambda path, _: self.observations[path.name]), \
             mock.patch.object(gate, "bind_support_processes", return_value={"consumer_processes": 1, "discovery_processes": 1}):
            return gate.bind_all_worker_origins(self.helper, object(), self.config, self.output, object(),
                {"worker": {"path": self.config["hia_worker"]["python_executable"]}}, [self.call])

    def test_join_requires_original_request_key_profile_caller_bytes_stdout_and_terminal_owner(self):
        result = self.join()
        self.assertEqual(result["worker_count"], 1)
        self.assertEqual(result["workers"][0]["owner"], self.owner)
        self.assertTrue(result["original_stdin_preserved_without_reencoding"])

    def test_missing_original_worker_observation_rejects_complete_claim(self):
        (self.output / "entry-observations/worker.json").unlink()
        with self.assertRaisesRegex(ValueError, "not every original Worker"):
            self.join()

    def test_unobserved_second_owner_is_not_hidden_by_one_complete_origin(self):
        base.write_json(self.state / "jobs/second.json", {"id": "other", "idempotency_key": "hia-agent-unobserved"})
        with self.assertRaisesRegex(ValueError, "not every original Worker"):
            self.join()

    def test_changed_original_caller_arguments_are_not_reconstructed_under_old_request(self):
        self.call["arguments"] = {"request_key": "replacement-key", "operation": "synthetic"}
        with self.assertRaisesRegex(ValueError, "original MCP call"):
            self.join()

    def test_changed_runtime_profile_argv_is_rejected(self):
        self.observations["worker.json"][0]["argv"][-1] = "--installation-manifest"
        with self.assertRaises(ValueError):
            self.join()

    def test_owner_incomplete_terminal_or_wrong_exit_is_rejected(self):
        for update in ({"terminal_publication_confirmed": False}, {"exit_code": False}, {"exit_code": 2}, {"job_id": "other"}):
            with self.subTest(update=update):
                self.helper.generic_call.return_value = {"job_id": "original-job", "state": "succeeded",
                    "exit_code": 0, "terminal_publication_confirmed": True, **update}
                with self.assertRaisesRegex(ValueError, "authoritative terminal owner"):
                    self.join()

    def test_original_owner_stdout_cannot_differ_from_entry_witness(self):
        self.stdout += b"substituted"
        with self.assertRaisesRegex(ValueError, "original retained Runtime owner"):
            self.join()


class SupportProcessJoinControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hia-installed-support-control-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.helper = mock.Mock()
        self.helper.encoded = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        self.launchers = {"worker": {"path": "/private/worker", "configuration": {
            "bundle": "/private/native/native-helpers.json", "bundle_sha256": "a" * 64}},
            "consumer": {"path": "/private/consumer"}}
        request = {"action": "installation"}
        response = {"ok": True, "result": {"fixture": "原始协议"}}
        events = [{"phase": "consumer_intent", "request": request},
                  {"phase": "consumer_response", "request": request, "response": response}]
        base.write_new(self.root / "calls.jsonl", b"".join(self.helper.encoded(event) + b"\n" for event in events))
        base.write_new(self.root / "installation.stdout.json", b'{"fixture":"discovery"}\n')
        self.observations = [
            (Path("discovery.json"), {"mode": "worker", "returncode": 0, "argv": ["/private/worker", *entry.WORKER_PREFIX,
                "--installation-manifest", "--native-helpers-manifest", "/private/native/native-helpers.json",
                "--expected-native-helpers-sha256", "a" * 64]}, {"stdin": b"", "stdout": b'{"fixture":"discovery"}\n'}),
            (Path("consumer.json"), {"mode": "consumer", "returncode": 0, "argv": ["/private/consumer"],
                "consumer_authority": "original installed service lease only"},
                {"stdin": self.helper.encoded(request) + b'\n{"action":"exit"}\n',
                 "stdout": self.helper.encoded(response) + b"\n"})]

    def test_original_discovery_and_consumer_streams_are_joined_to_actual_controller_records(self):
        result = gate.bind_support_processes(self.observations, self.launchers, self.root, self.helper)
        self.assertEqual(result, {"discovery_processes": 1, "consumer_processes": 1, "consumer_protocol_messages": 1})

    def test_missing_or_duplicated_support_processes_are_rejected(self):
        for observations in (self.observations[:1], self.observations + self.observations[1:]):
            with self.assertRaises(ValueError):
                gate.bind_support_processes(observations, self.launchers, self.root, self.helper)

    def test_discovery_pin_or_original_stdout_substitution_is_rejected(self):
        for mutate in (lambda rows: rows[0][1]["argv"].__setitem__(-1, "0" * 64),
                       lambda rows: rows[0][2].update(stdout=b"substitution"),
                       lambda rows: rows[0][2].update(stdin=b"unobserved input")):
            rows = copy.deepcopy(self.observations)
            mutate(rows)
            with self.assertRaisesRegex(ValueError, "original argv and stdout"):
                gate.bind_support_processes(rows, self.launchers, self.root, self.helper)

    def test_consumer_injected_argv_authority_or_protocol_bytes_are_rejected(self):
        for mutate in (lambda rows: rows[1][1]["argv"].append("--new-authority"),
                       lambda rows: rows[1][1].update(consumer_authority="direct executable"),
                       lambda rows: rows[1][2].update(stdin=b'{"action":"invoke"}\n'),
                       lambda rows: rows[1][2].update(stdout=b'{"ok":true}\n')):
            rows = copy.deepcopy(self.observations)
            mutate(rows)
            with self.assertRaises(ValueError):
                gate.bind_support_processes(rows, self.launchers, self.root, self.helper)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not result.skipped else 1)
