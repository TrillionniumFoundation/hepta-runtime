#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""V3 archive/client controls; all service effects use an isolated test adapter.

The payload binaries and execution declarations below are inert fixtures.
These controls never compile Rust, contact SSH, activate a service, or qualify
an installed host. Actual subprocesses only exercise Git, Python imports/help,
archive extraction and package admission.
"""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load_script(path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


package = load_script(ROOT / "deploy/release_package.py", "_test_operator_package")
release = load_script(ROOT / "scripts/hia_release_bundle.py", "_test_v3_release_bundle")


matrix_controls = load_script(ROOT / "tests/test_operator_acceptance_matrix.py", "_operator_matrix_fixtures")
OperatorAcceptanceMatrixTests = matrix_controls.OperatorAcceptanceMatrixTests
OperatorAcceptanceOwnerTests = matrix_controls.OperatorAcceptanceOwnerTests
OperatorCaptureConstructorTests = matrix_controls.OperatorCaptureConstructorTests


def git(root, *args):
    environment = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                   "GIT_AUTHOR_DATE": "2026-12-21T00:00:00+00:00",
                   "GIT_COMMITTER_DATE": "2026-12-21T00:00:00+00:00"}
    return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null",
                                   "-c", "commit.gpgsign=false", *args],
                                  cwd=root, env=environment, stderr=subprocess.PIPE, timeout=30)


def file_record(raw, mode):
    return {**package.pin(raw), "mode": format(mode, "04o")}


builder = types.SimpleNamespace(file_record=file_record)


def remote_inspection_fixture():
    state = "/fixture/.local/state/hepta-runtime-operator-host"
    return {"hostname": "fixture", "uid": os.getuid(), "home": "/fixture", "platform": "linux",
            "remote_state_dir": state,
            "remote_state_check": {"schema": "hepta.operator.remote-state-readiness.v1",
                                   "status": "READY", "path": state, "read_only": True}}


def captured_client_adapter(module, client):
    original = module._release_package.load_http_client
    def selected(root, selection=None):
        actual = original(root, selection)
        if not callable(actual) or not callable(getattr(actual, "call", None)):
            raise AssertionError("selected captured HTTP Client interface missing")
        return client
    return patch.object(module._release_package, "load_http_client", side_effect=selected)


def captured_recovery_adapter(module, reference):
    original = module._release_package.load_operator_recovery
    def selected(root, selection=None):
        actual = original(root, selection)
        if actual.SCHEMA != reference.SCHEMA:
            raise AssertionError("selected recovery source interface differs")
        for name in ("_run", "_system_service", "_controller_identity", "_roundtrip"):
            setattr(actual, name, getattr(reference, name))
        return actual
    return patch.object(module._release_package, "load_operator_recovery", side_effect=selected)



class PrivateReleasePackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = tempfile.TemporaryDirectory(prefix="hepta-v3-package-source-control-")
        cls.base = Path(cls.shared.name).resolve()
        cls.source, cls.core = cls.base / "Runtime", cls.base / "Core"
        cls.source.mkdir(); cls.core.mkdir()
        def put(path, raw, mode=0o644):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw); path.chmod(mode)
        def commit(root):
            git(root, "init", "-q"); git(root, "add", ".")
            git(root, "-c", "user.name=Package Source Fixture",
                "-c", "user.email=fixture@example.invalid", "commit", "-qm",
                "inert source-control inputs; no executable qualification")
            return git(root, "rev-parse", "HEAD").decode().strip()
        core_inputs = {
            "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": (ROOT / "src/mcp/hia_tool_catalog.json").read_bytes(),
            "docs/HIA_SELFHOST_CORE_SUPPORT.json": b'{"scope":"inert support source fixture"}\n',
            "docs/HIA_LANGUAGE_REGISTRY.json": (ROOT / "src/mcp/hia_core_language_registry.json").read_bytes(),
        }
        for _, source, _, core_source in package.EXECUTION_CATALOGS:
            core_inputs[core_source.removeprefix("core/source/")] = (ROOT / source).read_bytes()
        for name, raw in core_inputs.items(): put(cls.core / name, raw)
        core_commit = commit(cls.core)
        core_tree = git(cls.core, "rev-parse", "HEAD^{tree}").decode().strip()
        for name in sorted(package.SOURCE_REQUIRED):
            put(cls.source / name, (ROOT / name).read_bytes())
        pair = json.loads((cls.source / "config/hia-source-pair.json").read_bytes())
        pair["hepta_source_sha"] = core_commit
        pair["selfhost_support_sha256"] = package.digest(core_inputs["docs/HIA_SELFHOST_CORE_SUPPORT.json"])
        pair["language_registry_sha256"] = package.digest(core_inputs["docs/HIA_LANGUAGE_REGISTRY.json"])
        put(cls.source / "config/hia-source-pair.json", release.canonical(pair))
        selected = json.loads((cls.source / release.CONTRACT).read_bytes())
        selected["core"].update(commit=core_commit, tree=core_tree)
        put(cls.source / release.CONTRACT, release.canonical(selected))
        cls.source_commit = commit(cls.source)
        source = release.snapshot(cls.source, cls.core, cls.source_commit)
        source_raw = release.canonical(source)
        cls.release = cls.base / "release"; cls.release.mkdir(mode=0o700)
        cls.original = cls.release / "bundle"; cls.original.mkdir(mode=0o700)
        files = {}
        def stage(name, raw, mode):
            put(cls.original / name, raw, mode)
            files[name] = file_record(raw, mode)
        for name in sorted(package.SOURCE_REQUIRED):
            stage(name, (cls.source / name).read_bytes(), 0o644)
        for name, raw in core_inputs.items(): stage("core/source/" + name, raw, 0o644)
        header = bytearray(64); header[:6] = b"\x7fELF\x02\x01"; header[18:20] = (62).to_bytes(2, "little")
        for index, name in enumerate(package.BINARY_NAMES):
            stage("bin/" + name, bytes(header) + bytes([index]) + b"inert source fixture", 0o755)
        stage("core/cold-B3.bin", b"inert compiler fixture: never executed", 0o400)
        stage("qualification/source-before.json", source_raw, 0o600)
        build = {
            "schema": package.SCHEMA + ".build", "source": source, "source_before": package.pin(source_raw),
            "build": selected["build"], "whole_release_qualified": False,
            "files": {name: files["bin/" + name] for name in package.BINARY_NAMES},
            "cargo_lock": package.pin((cls.source / "Cargo.lock").read_bytes()),
            "workflow": {"repository": "TrillionniumFoundation/hepta-runtime",
                         "runtime_commit": cls.source_commit, "run_id": "1", "run_attempt": "1"},
        }
        stage("qualification/build.json", release.canonical(build), 0o600)
        for name in ("cold.json", "cold-nested.json", "language.json", "language.assertions.json",
                     "mcp.json", "formal-admission.json"):
            stage("qualification/" + name, b'{"scope":"inert declaration; never executed"}\n', 0o600)
        stage("qualification/mcp-calls.jsonl", b"", 0o600)
        qualification = {
            field: package.row_pin(files[name])
            for field, name in (("cold", "qualification/cold.json"), ("cold_B3", "core/cold-B3.bin"),
                                ("language", "qualification/language.json"),
                                ("language_assertions", "qualification/language.assertions.json"),
                                ("mcp", "qualification/mcp.json"),
                                ("formal", "qualification/formal-admission.json"))
        }
        qualification.update(required_mcp_checks=sorted(release.MCP_REQUIRED),
                             original_formal_profiles=list(package.FORMAL_PROFILES))
        manifest = {
            "schema": package.SCHEMA, "profile": package.PROFILE,
            "sources": {name: {key: item[key] for key in ("commit", "tree")}
                        for name, item in source["sources"].items()},
            "source_manifest": package.pin(source_raw), "catalog": source["catalog"], "build": build,
            "qualification": qualification, "operator_client": package.operator_client_contract(),
            "scope": {"platform": "linux-x86_64-lp64", "worker_json_and_journal": "hosted_python",
                      "actual_release_binary_qualified": True, "native_hia_scalar_consumers_qualified": True,
                      "whole_worker_native": False, "full_language_formally_proved": False,
                      "mac_or_android_release_qualified": False, "service_installed": False,
                      "cross_boot_recovery_qualified": False},
            "files": files,
        }
        # The original real archiver runs; its execution admissions are not
        # simulated as qualification. Consumer admission explicitly returns
        # build_execution_verified=False even for this complete fixture.
        cls.receipt = release.seal_bundle(cls.release, cls.original, manifest)

    @classmethod
    def tearDownClass(cls):
        cls.shared.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-v3-package-case-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name).resolve()
        self.bundle = self.work / "hepta-core-runtime"
        shutil.copytree(self.original, self.bundle)
        self.manifest = self.bundle / "manifest.json"
        self.expected = package.digest(self.manifest.read_bytes())
        self.binary = self.bundle / "bin/hepta-runtime"

    def verify(self):
        return package.verify_release(self.bundle, self.manifest, self.expected, self.binary)

    def rewrite_manifest(self, mutate=None):
        value = json.loads(self.manifest.read_bytes())
        if mutate is not None: mutate(value)
        self.manifest.write_bytes(release.canonical(value))
        self.expected = package.digest(self.manifest.read_bytes())

    def replace_payload(self, relative, content):
        path = self.bundle / relative; path.write_bytes(content)
        self.rewrite_manifest(lambda value: value["files"].update({
            relative: file_record(content, stat.S_IMODE(path.stat().st_mode))}))

    def cli(self, script, *arguments):
        return subprocess.run([sys.executable, "-B", str(self.bundle / script), *map(str, arguments)],
                              cwd=self.work, capture_output=True, timeout=30)

    def test_actual_archive_extracts_complete_members_and_executable_modes(self):
        extracted = self.work / "extract"
        extracted.mkdir()
        # The selected v3 manifest pins readonly cold/proof modes. Python's
        # generic data filter adds owner-write, so retain only exact already
        # selected ordinary modes after its pathname/link checks.
        declared = json.loads((self.release / "manifest.json").read_bytes())["files"]
        def selected_filter(member, destination):
            filtered = tarfile.data_filter(member, destination)
            self.assertTrue(member.isfile())
            name = member.name.removeprefix("hepta-core-runtime/")
            self.assertNotEqual(name, member.name)
            expected_mode = 0o600 if name == "manifest.json" else int(declared[name]["mode"], 8)
            self.assertEqual(member.mode, expected_mode)
            self.assertIn(format(expected_mode, "04o"), package.REVIEWED_MODES)
            return filtered.replace(mode=expected_mode)
        with tarfile.open(self.release / "hepta-core-runtime-release.tar.gz", "r:gz") as archive:
            archive.extractall(extracted, filter=selected_filter)
        root = extracted / "hepta-core-runtime"
        result = package.verify_release(root, root / "manifest.json", self.expected,
                                        root / "bin/hepta-runtime")
        self.assertEqual(result["source_commit"], git(self.source, "rev-parse", "HEAD").decode().strip())
        self.assertEqual(result["hia_source_pair"]["tool_count"], 12)
        for name in ("hepta-runtime", "hepta-runtime-jobctl"):
            self.assertEqual(stat.S_IMODE((root / "bin" / name).stat().st_mode), 0o755)
        self.assertFalse(result["publisher_authenticated"])
        self.assertFalse(result["build_execution_verified"])
        self.assertFalse(result["native_or_mcp_qualified"])
        self.assertFalse(result["production_activated"])

    def test_original_operator_help_runs_from_extracted_package_without_git(self):
        before = package.inventory(self.bundle)
        self.assertFalse((self.bundle / ".git").exists())
        for name in ("install-operator-user.py", "upgrade-operator-user.py"):
            with self.subTest(name=name):
                # Normal Python intentionally checks that these entry points
                # suppress package bytecode writes themselves.
                completed = subprocess.run([sys.executable, str(self.bundle / "deploy" / name),
                                            "--help"], cwd=self.work, capture_output=True, timeout=30)
                self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(before, package.inventory(self.bundle))

    def test_original_catalog_cli_retains_default_and_c703_scopes(self):
        before = self.verify()
        for profile, count in (("default", 12), ("c703-native-v1", 11)):
            completed = self.cli("deploy/hia_mcp_catalog.py", "--build-contract-profile", profile,
                                 "--output", self.work / (profile + ".json"))
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertEqual(json.loads(completed.stdout)["tool_count"], count)
        package.recheck_selection(before)

    def test_selected_catalog_clis_run_from_extracted_package_without_git(self):
        selected = self.verify()
        self.assertFalse((self.bundle / ".git").exists())
        for mode, count in (("macos-arm64-scalar-executable", 4),
                            ("linux-owned-native-v1", 14)):
            with self.subTest(mode=mode):
                completed = self.cli("deploy/hia_mcp_catalog.py", "--execution-mode", mode,
                                     "--output", self.work / (mode + ".json"))
                self.assertEqual(completed.returncode, 0, completed.stderr.decode())
                self.assertEqual(json.loads(completed.stdout)["tool_count"], count)
        package.recheck_selection(selected)

    def test_selected_execution_catalog_and_contract_bindings_are_required(self):
        manifest = json.loads(self.manifest.read_bytes())
        original = {name: (self.bundle / name).read_bytes() for name in package.SOURCE_REQUIRED}
        pair = json.loads(original["config/hia-source-pair.json"])
        for mode, source, contract_name, _ in package.EXECUTION_CATALOGS:
            with self.subTest(mode=mode, changed="catalog"):
                retained = dict(original)
                retained[source] += b" "
                files = dict(manifest["files"])
                files[source] = file_record(retained[source], 0o644)
                with self.assertRaisesRegex(ValueError, "selected execution catalog differs"):
                    package.check_pair(self.bundle, pair, retained, files, manifest["sources"])
            with self.subTest(mode=mode, changed="contract"):
                retained = dict(original)
                retained[contract_name] += b" "
                files = dict(manifest["files"])
                files[contract_name] = file_record(retained[contract_name], 0o644)
                with self.assertRaisesRegex(ValueError, "selected execution catalog:"):
                    package.check_pair(self.bundle, pair, retained, files, manifest["sources"])
        package.check_pair(self.bundle, pair, original, manifest["files"], manifest["sources"])

    def test_selected_manifest_digest_is_not_taken_from_itself(self):
        self.expected = "0" * 64
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_either_binary_is_refused(self):
        for name in ("hepta-runtime", "hepta-runtime-jobctl"):
            path = self.bundle / "bin" / name
            content = path.read_bytes()
            path.unlink()
            with self.assertRaises(ValueError):
                self.verify()
            path.write_bytes(content)
            path.chmod(0o755)

    def test_changed_binary_or_script_is_refused_and_restored_bytes_can_be_reselected(self):
        for relative in ("bin/hepta-runtime", "bin/hepta-runtime-jobctl",
                         "tests/runtime_http_acceptance.py", "deploy/install-operator-user.py"):
            with self.subTest(relative=relative):
                path = self.bundle / relative
                original = path.read_bytes()
                path.write_bytes(original + b"\n# changed\n")
                with self.assertRaises(ValueError):
                    self.verify()
                path.write_bytes(original)
                self.verify()

    def test_modes_and_self_consistent_nonexecutable_binary_are_refused(self):
        path = self.bundle / "bin/hepta-runtime-jobctl"
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.verify()
        self.rewrite_manifest(lambda value: value["files"]["bin/hepta-runtime-jobctl"].update(mode="0644"))
        with self.assertRaises(ValueError):
            self.verify()

    def test_extra_member_and_empty_writable_directory_are_refused(self):
        extra = self.bundle / "unlisted"
        extra.write_text("extra")
        with self.assertRaises(ValueError):
            self.verify()
        extra.unlink()
        extra.mkdir()
        extra.chmod(0o777)
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink_file_and_ancestor_are_refused_without_following(self):
        path = self.bundle / "bin/hepta-runtime-jobctl"
        saved = self.work / "saved-jobctl"
        path.rename(saved)
        path.symlink_to(saved)
        with self.assertRaises(ValueError):
            self.verify()
        path.unlink()
        saved.rename(path)
        directory, moved = self.bundle / "bin", self.work / "moved-bin"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.verify()

    def test_hard_link_is_refused(self):
        os.link(self.binary, self.work / "another-link")
        with self.assertRaises(ValueError):
            self.verify()

    def test_fifo_is_refused_without_blocking(self):
        os.mkfifo(self.bundle / "fifo")
        with self.assertRaises(ValueError):
            self.verify()

    def test_manifest_duplicate_members_and_nonfinite_numbers_are_refused(self):
        original = self.manifest.read_bytes()
        for raw in (b'{"schema":"duplicate",' + original.lstrip()[1:],
                    original.replace(b'"bytes": ', b'"bytes": NaN, "ignored": ', 1)):
            self.manifest.write_bytes(raw)
            self.expected = package.digest(raw)
            with self.assertRaises(ValueError):
                self.verify()

    def test_member_path_escape_is_refused(self):
        outside = self.work / "outside"
        outside.write_bytes(b"original")
        self.rewrite_manifest(lambda value: value["files"].update(
            {"../outside": {"bytes": 8, "mode": "0644", "sha256": package.digest(b"original")}}))
        with self.assertRaises(ValueError):
            self.verify()
        self.assertEqual(outside.read_bytes(), b"original")

    def test_boolean_size_is_not_an_integer_length(self):
        self.rewrite_manifest(lambda value: value["files"]["bin/hepta-runtime"].update(bytes=True))
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_pair_catalog_and_worker_pin_binding_are_refused(self):
        relative = "config/hia-source-pair.json"
        original = (self.bundle / relative).read_bytes()
        for field in ("catalog_sha256", "default_worker_installation", "tool_count", "production_activated"):
            value = json.loads(original)
            if field == "catalog_sha256":
                value[field] = "0" * 64
            elif field == "default_worker_installation":
                value[field]["catalog_sha256"] = "0" * 64
            elif field == "tool_count":
                value[field] = True
            else:
                value[field] = True
            self.replace_payload(relative, (json.dumps(value) + "\n").encode())
            with self.assertRaises(ValueError):
                self.verify()
        self.replace_payload(relative, original)
        self.verify()

    def test_changed_template_and_generated_contract_are_refused_even_when_rehashed(self):
        relative = "config/hia-worker.example.json"
        value = json.loads((self.bundle / relative).read_bytes())
        value["hia_worker"]["catalog_sha256"] = "0" * 64
        self.replace_payload(relative, json.dumps(value).encode())
        with self.assertRaises(ValueError):
            self.verify()
        self.replace_payload(relative, (self.original / relative).read_bytes())
        relative = "deploy/contracts/hepta-hia-agent-native-v1.json"
        self.replace_payload(relative, (self.bundle / relative).read_bytes() + b" ")
        with self.assertRaises(ValueError):
            self.verify()

    def test_final_use_rechecks_original_physical_payload(self):
        selected = self.verify()
        path = self.bundle / "config/hia-worker.example.json"
        original = path.read_bytes()
        replacement = self.work / "replacement"
        replacement.write_bytes(original)
        replacement.chmod(0o644)
        os.replace(replacement, path)
        self.verify()
        with self.assertRaises(ValueError):
            package.recheck_selection(selected)

    def test_installer_selection_is_explicit_and_original_git_default_is_preserved(self):
        args = argparse.Namespace(release_manifest=None, expected_release_manifest_sha256=None,
                                  binary=None, out=str(self.work / "report.json"))
        self.assertIsNone(package.select_for_installer(args, self.bundle))
        args.release_manifest = self.manifest
        with self.assertRaises(ValueError):
            package.select_for_installer(args, self.bundle)
        args.expected_release_manifest_sha256 = self.expected
        with self.assertRaises(ValueError):
            package.select_for_installer(args, self.bundle)
        args.binary = str(self.binary)
        args.out = str(self.bundle / "report.json")
        with self.assertRaises(ValueError):
            package.select_for_installer(args, self.bundle)
        args.out = str(self.work / "report.json")
        self.assertEqual(package.select_for_installer(args, self.bundle), self.verify())

    def operator_arguments(self, script, *, upgrade=False):
        args = [str(self.bundle / "deploy" / script),
                "--release-manifest", str(self.manifest),
                "--expected-release-manifest-sha256", self.expected,
                "--binary", str(self.binary), "--out", str(self.work / "operator-report.json")]
        if not upgrade:
            args += ["--host", "main=existing"]
        return args

    def test_selected_install_check_only_uses_original_ssh_preflight_without_writes(self):
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_install_check")
        calls = []
        def run(args, **_kwargs):
            calls.append(args)
            return types.SimpleNamespace(stdout=json.dumps(
                remote_inspection_fixture()))
        args = self.operator_arguments("install-operator-user.py") + ["--check-only"]
        with patch.object(sys, "argv", args), patch.object(module, "run", run), contextlib.redirect_stdout(io.StringIO()):
            module.main()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:2], ["ssh", "-T"])
        self.assertIn("StrictHostKeyChecking=yes", calls[0])
        report = json.loads((self.work / "operator-report.json").read_bytes())
        self.assertFalse(report["installed"])
        self.assertEqual(report["release_selection"], self.verify())

    def test_invalid_package_is_refused_before_operator_transport(self):
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_install_refusal")
        self.binary.write_bytes(b"changed")
        args = self.operator_arguments("install-operator-user.py") + ["--check-only"]
        with patch.object(sys, "argv", args), patch.object(module, "run") as run:
            with self.assertRaises(ValueError):
                module.main()
        run.assert_not_called()

    def assert_remote_inspection_refused_before_installation(self, value, arguments=()):
        home = self.work / "rejected-install-home"
        home.mkdir(exist_ok=True)
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_install_remote_refusal")
        argv = self.operator_arguments("install-operator-user.py") + list(arguments)
        before = package.inventory(self.bundle)
        with patch.object(sys, "argv", argv), patch.object(Path, "home", return_value=home), \
             patch.object(module.os, "geteuid", return_value=os.getuid() or 1000), \
             patch.object(module, "run", return_value=types.SimpleNamespace(stdout=json.dumps(value))) as run, \
             patch.object(module.socket, "socket") as socket:
            with self.assertRaisesRegex(RuntimeError, "remote state inspection differs from the explicit selection: main"):
                module.main()
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][:2], ["ssh", "-T"])
        socket.assert_not_called()
        self.assertEqual(list(home.iterdir()), [])
        self.assertFalse((self.work / "operator-report.json").exists())
        self.assertEqual(package.inventory(self.bundle), before)

    def test_selected_install_rejects_missing_remote_state_binding_before_writes(self):
        missing = (("remote_state_dir",), ("remote_state_check",),
                   ("remote_state_check", "schema"), ("remote_state_check", "status"),
                   ("remote_state_check", "path"), ("remote_state_check", "read_only"))
        for fields in missing:
            value = remote_inspection_fixture()
            target = value if len(fields) == 1 else value[fields[0]]
            del target[fields[-1]]
            with self.subTest(missing=fields):
                self.assert_remote_inspection_refused_before_installation(value)

    def test_selected_install_rejects_mismatched_remote_state_binding_before_writes(self):
        changes = (("remote_state_dir", None, "/fixture/.local/state/another-host"),
                   ("remote_state_check", "schema", "hepta.operator.remote-state-readiness.v2"),
                   ("remote_state_check", "status", "STARTING"),
                   ("remote_state_check", "path", "/fixture/.local/state/another-host"),
                   ("remote_state_check", "read_only", False),
                   ("remote_state_check", "read_only", 1))
        for field, key, replacement in changes:
            value = remote_inspection_fixture()
            if key is None:
                value[field] = replacement
            else:
                value[field][key] = replacement
            with self.subTest(field=field, key=key, replacement=replacement):
                self.assert_remote_inspection_refused_before_installation(value)
        self.assert_remote_inspection_refused_before_installation(
            remote_inspection_fixture(), ("--remote-state-namespace", "candidate"))

    def upgrade_fixture(self):
        home = self.work / "home"
        conf = home / ".config/hepta-runtime-operator"
        conf.mkdir(parents=True)
        old_binary = home / "original-runtime"
        old_binary.write_bytes(b"original-runtime")
        old_binary.chmod(0o755)
        manifest = {
            "endpoint": "http://127.0.0.1:8790/mcp", "service": "hepta-runtime-operator.service",
            "binary": str(old_binary), "binary_sha256": package.digest(old_binary.read_bytes()),
            "hosts": {"main": {"uid": os.getuid(), "home": "/fixture/target-home", "platform": "linux"}},
        }
        (conf / "manifest.json").write_text(json.dumps(manifest))
        (conf / "runtime.json").write_text(json.dumps({"hosts": {
            "main": {"ssh_target": "fixture-alias", "remote_state_dir": "/fixture/target-home/.local/state/runtime"}}}))
        (conf / "token").write_text("private-fixture-token")
        unit = home / ".config/systemd/user/hepta-runtime-operator.service"
        unit.parent.mkdir(parents=True)
        unit.write_text('[Service]\nExecStart="' + str(old_binary) + '" mcp\n')
        selected = self.verify()
        binding = matrix_controls.package.operator_matrix_binding(
            self.bundle, selected["binary_sha256"], selected)
        matrix = matrix_controls.fixture_matrix(binding, [
            matrix_controls.fixture_host("main", "fixture-alias", os.getuid(), "linux")])
        matrix_path = self.work / "matrix.json"
        matrix_path.write_text(json.dumps(matrix))
        return home, conf, unit, manifest, matrix_path


    def run_upgrade_adapter(self, *, mutate_before_final_use=False,
                            ssh_recovery=False, recovery_refused_after=False):
        home, conf, unit, manifest, matrix = self.upgrade_fixture()
        module = load_script(self.bundle / "deploy/upgrade-operator-user.py", "release_upgrade_control")
        recovery = load_script(self.bundle / "deploy/operator_recovery.py", "release_upgrade_recovery_control")
        original_unit, original_manifest = unit.read_bytes(), json.loads((conf / "manifest.json").read_bytes())
        actual_sha = module.sha
        state = {"running": manifest["binary_sha256"], "calls": [], "mutated": False,
                 "recovery_observations": 0}
        def run(args):
            state["calls"].append(args)
            if args[:3] == ["systemctl", "--user", "show"]:
                self.assertEqual(args[3], module.SERVICE)
                return "123"
            if args[:3] == ["systemctl", "--user", "restart"]:
                state["running"] = (manifest["binary_sha256"]
                                    if str(home / "original-runtime") in unit.read_text()
                                    else package.digest(self.binary.read_bytes()))
            return "active"
        def recovery_run(args, timeout):
            self.assertEqual(args, ["systemctl", "--user", "show", recovery.DC_SERVICE,
                                    "-p", "MainPID", "--value"])
            self.assertEqual(timeout, 10)
            state["recovery_observations"] += 1
            if mutate_before_final_use and not state["mutated"]:
                p = self.bundle / "config/hia-worker.example.json"
                p.write_bytes(p.read_bytes() + b" ")
                state["mutated"] = True
            if recovery_refused_after and state["recovery_observations"] > 1:
                return "0"
            return "456"
        def selected_sha(path):
            return state["running"] if str(path) == "/proc/123/exe" else actual_sha(path)
        class Client:
            def __init__(self, _url, _token):
                pass
            def call(self, name, _arguments):
                if name == "pty_list":
                    return {"sessions": [], "has_more": False, "next_after_session_id": None}
                if name == "host_list":
                    return {"hosts": [{"name": "main", "execution_mode": "operator"}]}
                raise AssertionError("unexpected operation in the original rollback drill: " + name)
        argv = self.operator_arguments("upgrade-operator-user.py", upgrade=True)
        argv += ["--matrix", str(matrix), "--exercise-rollback"]
        if ssh_recovery:
            argv += ["--recovery-profile", recovery.SSH_PROFILE,
                     "--recovery-system-unit", "ssh.service",
                     "--recovery-peer-ssh-alias", "fixture-peer",
                     "--recovery-return-ssh-alias", "fixture-controller"]
        # This adapter tests the real upgrade/recheck/report branch. Actual
        # daemon ancestry and authenticated SSH have their independent controls.
        service = {"manager": "system", "unit": "ssh.service", "process": {"pid": 456}}
        controller = {"uid": os.getuid(), "home": str(home), "hostname": "fixture", "boot_id": "fixture"}
        with patch.dict(sys.modules, {"operator_recovery": recovery}), \
             patch.object(sys, "argv", argv), patch.object(Path, "home", return_value=home), \
             patch.object(module.os, "geteuid", return_value=os.getuid() or 1000), \
             patch.object(module, "run", run), patch.object(module, "sha", selected_sha), \
             patch.object(recovery, "_run", recovery_run), \
             patch.object(recovery, "_system_service", return_value=service), \
             patch.object(recovery, "_controller_identity", return_value=controller), \
             patch.object(recovery, "_roundtrip", return_value={"completed": True, "fixture": True}) as roundtrip, \
             captured_recovery_adapter(module, recovery), \
             captured_client_adapter(module, Client), contextlib.redirect_stdout(io.StringIO()):
            if mutate_before_final_use:
                with self.assertRaises(module._release_package.ReleaseRefused):
                    module.main()
            elif recovery_refused_after:
                with self.assertRaisesRegex(RuntimeError, "HEPTA_EXPECTED_ROLLBACK_DRILL"):
                    module.main()
            else:
                module.main()
        self.assertEqual(unit.read_bytes(), original_unit)
        self.assertEqual(json.loads((conf / "manifest.json").read_bytes()), original_manifest)
        self.assertEqual(state["running"], manifest["binary_sha256"])
        self.assertFalse(any(call and call[0] == "git" for call in state["calls"]))
        report = json.loads((self.work / "operator-report.json").read_bytes())
        self.assertTrue(report["rolled_back"])
        self.assertTrue(report["original_unit_restored"])
        self.assertTrue(report["original_manifest_restored"])
        self.assertFalse(report["installed"])
        self.assertFalse(report["verified"])
        if ssh_recovery:
            self.assertEqual(roundtrip.call_count, 2)
            self.assertEqual(state["recovery_observations"], 0)
            self.assertFalse(any(name.startswith("desktop_commander_") for name in report))
        else:
            self.assertEqual(state["recovery_observations"], 2)
            self.assertEqual(roundtrip.call_count, 0)
            self.assertEqual(report["desktop_commander_pid_before"], 456)
        return report


    def test_package_upgrade_uses_original_controlled_rollback_branch(self):
        self.assertTrue(self.run_upgrade_adapter()["rollback_drill_passed"])

    def test_original_rollback_restores_installation_when_package_changes_before_final_use(self):
        report = self.run_upgrade_adapter(mutate_before_final_use=True)
        self.assertFalse(report["rollback_drill_passed"])
        self.assertIn("ReleaseRefused", report["error"])

    def test_package_upgrade_rejects_wrong_real_matrix_source_before_service_use(self):
        home, _conf, _unit, _manifest, matrix = self.upgrade_fixture()
        value = json.loads(matrix.read_bytes())
        value["source_revision"] = "0" * 40
        matrix.write_text(json.dumps(value))
        module = load_script(self.bundle / "deploy/upgrade-operator-user.py", "release_upgrade_wrong_source")
        argv = self.operator_arguments("upgrade-operator-user.py", upgrade=True) + ["--matrix", str(matrix)]
        with patch.object(sys, "argv", argv), patch.object(Path, "home", return_value=home), \
             patch.object(module.os, "geteuid", return_value=os.getuid() or 1000), \
             patch.object(module, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "real-host matrix source differs from the selected package declaration"):
                module.main()
        run.assert_not_called()

    def test_unlisted_readonly_directory_is_refused(self):
        (self.bundle / "unlisted-empty").mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            self.verify()

    def test_unknown_manifest_and_pair_fields_do_not_expand_selection(self):
        original_manifest = self.manifest.read_bytes()
        self.rewrite_manifest(lambda value: value.update(native_execution_enabled=True))
        with self.assertRaises(ValueError):
            self.verify()
        self.manifest.write_bytes(original_manifest)
        self.expected = package.digest(original_manifest)
        relative = "config/hia-source-pair.json"
        value = json.loads((self.bundle / relative).read_bytes())
        value["selfhost_module_profile"] = "unselected-profile"
        self.replace_payload(relative, json.dumps(value).encode())
        with self.assertRaises(ValueError):
            self.verify()

    def test_package_bytecode_cannot_run_before_selection_validation(self):
        import importlib._bootstrap_external as bytecode
        path = self.bundle / "deploy/release_package.py"
        cache = path.parent / "__pycache__"
        cache.mkdir()
        code = compile("raise RuntimeError('UNREVIEWED_PACKAGE_CACHE_EXECUTED')", str(path), "exec")
        payload = bytecode._code_to_timestamp_pyc(code, int(path.stat().st_mtime), path.stat().st_size)
        (cache / ("release_package." + sys.implementation.cache_tag + ".pyc")).write_bytes(payload)
        completed = subprocess.run(
            [sys.executable, str(self.bundle / "deploy/install-operator-user.py"), "--help"],
            cwd=self.work, capture_output=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertNotIn(b"UNREVIEWED_PACKAGE_CACHE_EXECUTED", completed.stderr)
        with self.assertRaises(ValueError):
            self.verify()

    def run_install_adapter(self, *, tamper_after_start=False):
        home = self.work / "install-home"
        home.mkdir()
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_install_original_path")
        runtime_http_acceptance = load_script(self.bundle / "tests/runtime_http_acceptance.py",
                                              "release_http_acceptance_adapter")
        calls = []
        def run(args, **_kwargs):
            calls.append(args)
            if args[0] == "ssh":
                return types.SimpleNamespace(stdout=json.dumps(
                    remote_inspection_fixture()))
            self.assertNotEqual(args[0], "git")
            if args[:3] == ["systemctl", "--user", "is-active"] and tamper_after_start:
                path = self.bundle / "config/hia-worker.example.json"
                path.write_bytes(path.read_bytes() + b" ")
            return types.SimpleNamespace(stdout="active")
        class Client:
            def __init__(self, _url, _token):
                pass
            def call(self, name, _arguments):
                if name == "host_list":
                    return {"hosts": [{"name": "main", "execution_mode": "operator"}]}
                if name == "process_start":
                    return {"job": {"id": "owned-adapter-job"}}
                if name == "process_wait":
                    return {"state": "succeeded"}
                if name == "process_read":
                    return {"stdout": {"text": str(os.getuid())}}
                raise AssertionError(name)
        class Socket:
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                pass
            def bind(self, address):
                self.address = address
        cleanup_calls = []
        def cleanup(args, **_kwargs):
            cleanup_calls.append(args)
            return types.SimpleNamespace(returncode=0)
        argv = self.operator_arguments("install-operator-user.py")
        with patch.object(sys, "argv", argv), patch.object(Path, "home", return_value=home), \
             patch.object(module.os, "geteuid", return_value=os.getuid() or 1000), \
             patch.object(module, "run", run), patch.object(module.socket, "socket", return_value=Socket()), \
             captured_client_adapter(module, Client), \
             patch.object(module.subprocess, "run", cleanup), contextlib.redirect_stdout(io.StringIO()):
            if tamper_after_start:
                with self.assertRaises(ValueError):
                    module.main()
            else:
                module.main()
                token_before = (home / ".config/hepta-runtime-operator/token").read_bytes()
                with self.assertRaisesRegex(RuntimeError, "installation already exists"):
                    module.main()
                self.assertEqual((home / ".config/hepta-runtime-operator/token").read_bytes(), token_before)
        return home, calls, cleanup_calls

    def test_selected_package_uses_original_create_only_installation_path(self):
        home, calls, cleanup = self.run_install_adapter()
        report = json.loads((self.work / "operator-report.json").read_bytes())
        self.assertTrue(report["installed"])
        self.assertEqual(report["source_revision"], self.verify()["source_commit"])
        self.assertFalse(report["release_selection"]["publisher_authenticated"])
        self.assertIn(["systemctl", "--user", "enable", "--now", "hepta-runtime-operator.service"], calls)
        self.assertEqual(cleanup, [])
        unit = home / ".config/systemd/user/hepta-runtime-operator.service"
        self.assertIn("KillMode=control-group\n", unit.read_text())

    def test_late_package_change_uses_original_new_unit_cleanup(self):
        home, _calls, cleanup = self.run_install_adapter(tamper_after_start=True)
        self.assertEqual(cleanup, [["systemctl", "--user", "disable", "--now", "hepta-runtime-operator.service"]])
        self.assertTrue((home / ".config/hepta-runtime-operator/runtime.json").exists())
        report = json.loads((self.work / "operator-report.json").read_bytes())
        self.assertFalse(report["installed"])
        self.assertEqual(len(report["probe_attempt"]), 32)
        self.assertEqual(set(report["uid_probe_keys"]), {"main"})
        self.assertNotIn("source_revision", report)
        self.assertFalse((home / ".config/hepta-runtime-operator/manifest.json").exists())



    def test_standalone_admission_and_client_import_need_no_git(self):
        before = package.inventory(self.bundle)
        completed = subprocess.run(
            [sys.executable, "-I", "-B", str(self.bundle / "deploy/release_package.py"),
             "--manifest", str(self.manifest), "--expected-manifest-sha256", self.expected,
             "--check-client-import"], cwd=self.work, env={"PATH": "/no-external-commands"},
            capture_output=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        report = json.loads(completed.stdout)
        self.assertTrue(report["client_import_checked"])
        self.assertFalse(report["build_execution_verified"])
        self.assertFalse(report["service_installed"])
        self.assertEqual(before, package.inventory(self.bundle))

    def test_closed_declared_tree_rejects_omissions_and_foreign_runtime_source(self):
        original = self.manifest.read_bytes()
        for field in ("runtime", "hepta"):
            value = json.loads(original)
            value["sources"][field]["tree"] = "0" * 40
            self.manifest.write_bytes(release.canonical(value))
            self.expected = package.digest(self.manifest.read_bytes())
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify()
        self.manifest.write_bytes(original); self.expected = package.digest(original)
        path = "qualification/source-before.json"
        source = json.loads((self.bundle / path).read_bytes())
        source["sources"]["runtime"]["files"].pop()
        self.replace_payload(path, release.canonical(source))
        with self.assertRaises(ValueError): self.verify()

    def test_original_binary_build_core_pair_and_false_scope_cannot_be_relabelled(self):
        original = self.manifest.read_bytes()
        changes = (
            lambda m: m["build"]["files"]["hepta-runtime"].update(sha256="0" * 64),
            lambda m: m["build"]["workflow"].update(runtime_commit="0" * 40),
            lambda m: m["sources"]["hepta"].update(commit="0" * 40),
            lambda m: m["scope"].update(service_installed=True),
            lambda m: m["scope"].update(service_installed=0),
            lambda m: m["scope"].update(actual_release_binary_qualified=1),
            lambda m: m["operator_client"].update(git_checkout_required=0),
            lambda m: m["qualification"].update(cold_B3={"bytes": 1, "sha256": "0" * 64}),
        )
        for index, change in enumerate(changes):
            self.manifest.write_bytes(original)
            self.rewrite_manifest(change)
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.verify()

    def test_legacy_v2_manifest_is_not_silently_admitted_as_the_v3_release(self):
        self.rewrite_manifest(lambda value: value.update(schema="hepta-runtime-release-manifest-v2"))
        with self.assertRaises(ValueError): self.verify()

    def test_cached_python_module_cannot_replace_the_selected_client(self):
        selected = self.verify()
        sentinel = types.SimpleNamespace(Client=object)
        with patch.dict(sys.modules, {"runtime_http_acceptance": sentinel}):
            client = package.load_http_client(self.bundle, selected)
        self.assertTrue(callable(getattr(client, "call", None)))
        self.assertEqual(client.__module__, "_selected_runtime_http_acceptance")

    def test_import_closure_is_required_before_staging(self):
        raw = (self.source / "deploy/release_package.py").read_bytes()
        source = release.snapshot(self.source, self.core, self.source_commit)
        value, payload = release.operator_client(self.source, source)
        self.assertEqual(value, package.operator_client_contract())
        self.assertEqual(payload, frozenset(package.SOURCE_PAYLOAD))
        source["sources"]["runtime"]["files"] = [
            row for row in source["sources"]["runtime"]["files"]
            if row["path"] != "tests/runtime_http_acceptance.py"]
        with self.assertRaises(ValueError):
            release.operator_client(self.source, source)
        self.assertEqual((self.source / "deploy/release_package.py").read_bytes(), raw)

    def test_selected_report_alias_cannot_write_into_the_payload(self):
        alias = self.work / "outside-alias"; alias.symlink_to(self.bundle, target_is_directory=True)
        args = argparse.Namespace(release_manifest=self.manifest,
            expected_release_manifest_sha256=self.expected, binary=str(self.binary),
            out=str(alias / "report.json"))
        with self.assertRaises(ValueError):
            package.select_for_installer(args, self.bundle)

    def test_refusal_does_not_leak_open_package_descriptors(self):
        if not Path("/proc/self/fd").is_dir():
            self.skipTest("Linux descriptor observer required")
        before = len(list(Path("/proc/self/fd").iterdir()))
        self.expected = "0" * 64
        for _ in range(3):
            with self.assertRaises(ValueError): self.verify()
        self.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before)

    def test_readonly_compiler_mode_is_refused_without_in_place_repair(self):
        path = self.bundle / "core/cold-B3.bin"
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            self.verify()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


    def smoke_inputs(self):
        inputs=self.work/"sealed-input";inputs.mkdir(mode=0o700)
        for name in ("manifest.json","archive.json","hepta-core-runtime-release.tar.gz"):
            shutil.copy2(self.release/name,inputs/name)
        return inputs

    def changed_archive(self, change):
        inputs=self.smoke_inputs();path=inputs/"hepta-core-runtime-release.tar.gz"
        with tarfile.open(path,"r:gz") as archive:
            items=[(member,archive.extractfile(member).read()) for member in archive.getmembers()]
        items=change(items)
        with tarfile.open(path,"w:gz") as archive:
            for member,raw in items:
                archive.addfile(member,io.BytesIO(raw) if member.isfile() else None)
        receipt=json.loads((inputs/"archive.json").read_bytes())
        receipt["archive"]=package.pin(path.read_bytes())
        (inputs/"archive.json").write_bytes(release.canonical(receipt))
        return inputs

    def test_actual_sealed_archive_smoke_runs_three_clients_without_git_or_runtime(self):
        inputs=self.smoke_inputs();before={p.name:p.read_bytes() for p in inputs.iterdir()}
        output=self.work/"smoke"
        report=release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
        self.assertEqual(report["status"],"PASS")
        self.assertEqual([c["name"] for c in report["checks"]],
                         ["selected-client-import","install-help","upgrade-help"])
        self.assertTrue(all(c["returncode"]==0 for c in report["checks"]))
        self.assertEqual(report["source_before"],report["source_after"])
        self.assertFalse(report["runtime_executed"])
        self.assertFalse(report["service_installed"])
        self.assertFalse((output/"hepta-core-runtime/.git").exists())
        self.assertEqual(stat.S_IMODE((output/"hepta-core-runtime/core/cold-B3.bin").stat().st_mode),0o400)
        selected=json.loads((output/"selected-client-import.stdout").read_bytes())
        self.assertTrue(selected["client_import_checked"])
        self.assertFalse(selected["build_execution_verified"])
        self.assertEqual(before,{p.name:p.read_bytes() for p in inputs.iterdir()})

    def test_smoke_refuses_archive_receipt_and_source_relabel_before_extraction(self):
        inputs=self.smoke_inputs();path=inputs/"archive.json";raw=path.read_bytes()
        value=json.loads(raw);value["archive"]["sha256"]="0"*64
        path.write_bytes(release.canonical(value))
        output=self.work/"smoke"
        with self.assertRaises(ValueError):
            release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
        self.assertFalse(output.exists())
        path.write_bytes(raw)
        value=json.loads((inputs/"manifest.json").read_bytes())
        value["sources"]["runtime"]["tree"]="0"*40
        (inputs/"manifest.json").write_bytes(release.canonical(value))
        with self.assertRaises(ValueError):
            release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
        self.assertFalse(output.exists())

    def test_smoke_refuses_duplicate_or_link_archive_members(self):
        for case in ("duplicate","symlink","hardlink"):
            with self.subTest(case=case):
                def change(items):
                    member,raw=items[0]
                    if case=="duplicate":
                        return items+[(member,raw)]
                    member.type=tarfile.SYMTYPE if case=="symlink" else tarfile.LNKTYPE
                    member.linkname="/foreign";member.size=0
                    return [(member,b""),*items[1:]]
                inputs=self.changed_archive(change);output=self.work/("smoke-"+case)
                with self.assertRaises(ValueError):
                    release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
                self.assertFalse(output.exists())
                shutil.rmtree(inputs)

    def test_smoke_refuses_archive_mode_or_member_bytes_even_with_fresh_archive_digest(self):
        for case in ("mode","bytes"):
            with self.subTest(case=case):
                def change(items):
                    for member,raw in items:
                        if member.name.endswith("/core/cold-B3.bin"):
                            if case=="mode":member.mode=0o600
                            else:
                                index=items.index((member,raw))
                                items[index]=(member,b"X"+raw[1:])
                            break
                    return items
                inputs=self.changed_archive(change);output=self.work/("smoke-"+case)
                with self.assertRaises(ValueError):
                    release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
                self.assertFalse(output.exists())
                shutil.rmtree(inputs)

    def test_smoke_never_chmods_replacement_path(self):
        if not Path("/proc/self/fd").is_dir():
            self.skipTest("Linux descriptor observer required")
        inputs=self.smoke_inputs();output=self.work/"smoke"
        foreign=self.work/"foreign";foreign.write_bytes(b"original foreign bytes");foreign.chmod(0o600)
        original=release.os.fchmod;hits=[]
        def replace(fd,mode):
            if mode==0o400 and not hits:
                name=Path(os.readlink("/proc/self/fd/"+str(fd)))
                saved=name.with_name(name.name+".owned")
                name.rename(saved);name.symlink_to(foreign)
                hits.append((str(name),str(saved)))
            return original(fd,mode)
        with patch.object(release.os,"fchmod",replace),self.assertRaises(ValueError):
            release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
        self.assertEqual(len(hits),1)
        self.assertEqual(foreign.read_bytes(),b"original foreign bytes")
        self.assertEqual(stat.S_IMODE(foreign.stat().st_mode),0o600)
        self.assertEqual(json.loads((output/"REPORT.json").read_bytes())["status"],"FAILED")

    def test_smoke_output_is_create_only_and_rejects_alias(self):
        inputs=self.smoke_inputs()
        for output in (self.work/"existing",self.work/"alias"):
            if output.name=="existing":output.mkdir()
            else:output.symlink_to(self.bundle,target_is_directory=True)
            with self.assertRaises(ValueError):
                release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
        self.assertEqual(self.binary.read_bytes(),(self.original/"bin/hepta-runtime").read_bytes())

    def test_smoke_records_original_failed_python_streams(self):
        inputs=self.smoke_inputs();output=self.work/"smoke";run=release.subprocess.run
        def refused(argv,*args,**kwargs):
            if len(argv)>3 and str(argv[3]).endswith("/deploy/release_package.py"):
                return subprocess.CompletedProcess(argv,17,b"raw selected failure\n",b"raw stderr\n")
            return run(argv,*args,**kwargs)
        with patch.object(release.subprocess,"run",refused),self.assertRaises(ValueError):
            release.smoke_package(self.source,self.core,self.source_commit,inputs,output)
        report=json.loads((output/"REPORT.json").read_bytes())
        self.assertEqual(report["checks"][0]["returncode"],17)
        self.assertEqual((output/"selected-client-import.stdout").read_bytes(),b"raw selected failure\n")
        self.assertEqual((output/"selected-client-import.stderr").read_bytes(),b"raw stderr\n")
        self.assertFalse(report["runtime_executed"])

    def test_install_atomic_creation_refuses_existing_regular_and_dangling_names(self):
        module=load_script(self.bundle/"deploy/install-operator-user.py","_test_creation_install")
        for kind in ("regular","dangling"):
            name=self.work/kind
            if kind=="regular":name.write_bytes(b"keep exact original")
            else:name.symlink_to(self.work/"absent-target")
            before=name.lstat()
            with self.subTest(kind=kind),self.assertRaises(FileExistsError):
                module.atomic_write(name,"must never replace",0o600)
            self.assertEqual((before.st_dev,before.st_ino),(name.lstat().st_dev,name.lstat().st_ino))
            if kind=="regular":self.assertEqual(name.read_bytes(),b"keep exact original")
            else:self.assertTrue(name.is_symlink());self.assertFalse((self.work/"absent-target").exists())
            self.assertEqual(list(self.work.glob(kind+".new-*")),[])
        new=self.work/"new";module.atomic_write(new,"original complete bytes",0o400)
        self.assertEqual(new.read_text(),"original complete bytes")
        self.assertEqual(stat.S_IMODE(new.stat().st_mode),0o400)
        self.assertEqual(new.stat().st_nlink,1)




    def test_runtime_module_projection_is_bound_to_complete_core_registry(self):
        manifest = json.loads(self.manifest.read_bytes())
        retained = {name: (self.bundle / name).read_bytes() for name in package.SOURCE_REQUIRED}
        pair = json.loads(retained["config/hia-source-pair.json"])
        package.check_pair(self.bundle, pair, retained, manifest["files"], manifest["sources"])
        name = "src/mcp/hia_core_language_registry.json"
        retained[name] += b" "
        manifest["files"][name] = file_record(retained[name], 0o644)
        with self.assertRaisesRegex(ValueError, "module registry projection differs"):
            package.check_pair(self.bundle, pair, retained, manifest["files"], manifest["sources"])



    def reviewed_program_members(self):
        module = load_script(ROOT / "src/mcp/runtime/hia_reviewed_program_host.py",
                             "_package_reviewed_program_source_shape")
        return set(module.SOURCE_PATHS) | {"tests/hia_reviewed_program_integration.py"}

    def test_reviewed_program_complete_archive_runs_without_source_checkout(self):
        expected = self.reviewed_program_members()
        manifest = json.loads(self.manifest.read_bytes())
        self.assertTrue(hasattr(package, "REVIEWED_PROGRAM_SOURCE_PAYLOAD"),
                        "reviewed program package closure is not declared")
        self.assertEqual(set(package.REVIEWED_PROGRAM_SOURCE_PAYLOAD), expected)
        self.assertLessEqual(expected, set(manifest["files"]))
        if "operator_client" in manifest:
            contract = manifest["operator_client"]["reviewed_program"]
            self.assertEqual(set(contract["runtime_members"]), expected)
            self.assertFalse(contract["package_admission_authorizes_execution"])
            self.assertFalse(contract["default_memfd_qualified"])
            self.assertTrue(contract["producer_admission_requires_normal_sources"])
            self.assertTrue(contract["execution_requires_root_owned_operator_and_fsverity_installation"])
        before = package.inventory(self.bundle)
        self.assertFalse((self.bundle / ".git").exists())
        code = r"""
import ast,contextlib,json,sys,time,types
from pathlib import Path
root=Path(sys.argv[1])
entry=root/"deploy/worker-connected-verity/reviewed_program.py"
module=types.ModuleType("_installed_reviewed_program_cli");module.__file__=str(entry)
exec(compile(entry.read_bytes(),str(entry),"exec",dont_inherit=True),module.__dict__)
resource,host=module.current_modules()
deadline=time.monotonic()+10
with contextlib.ExitStack() as held:
    sources={name:held.enter_context(host.capture(str(root/name),
        host.pin((root/name).read_bytes()),deadline)) for name in host.SOURCE_PATHS}
    for name in ("START_CODE","PRIVATE_DIRECTORY_CODE","STATUS_CODE"):
        ast.parse(host.extract(sources["src/mcp/runtime/jobs.rs"].decode(),name))
    for name,raw in sources.items():
        if name.endswith(".py"):ast.parse(raw)
print(json.dumps({"sources":sorted(sources),"root":str(module.ROOT),
    "native_executions":0,"service_changes":0},sort_keys=True))
"""
        completed = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(self.bundle)],
            cwd=self.work, env={**os.environ, "PATH": "/no-external-commands"},
            capture_output=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        result = json.loads(completed.stdout)
        self.assertEqual(set(result["sources"]), expected - {"tests/hia_reviewed_program_integration.py"})
        self.assertEqual(result["root"], str(self.bundle))
        self.assertEqual((result["native_executions"], result["service_changes"]), (0, 0))
        for entry in ("deploy/worker-connected-verity/reviewed_program.py",
                      "tests/hia_reviewed_program_integration.py"):
            completed = subprocess.run([sys.executable, "-I", "-B", str(self.bundle / entry), "--help"],
                cwd=self.work, env={**os.environ, "PATH": "/no-external-commands"},
                capture_output=True, timeout=30)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(before, package.inventory(self.bundle))
        self.verify()

    def test_reviewed_program_partial_manifest_group_is_refused(self):
        original = self.manifest.read_bytes()
        for relative in sorted(self.reviewed_program_members()):
            with self.subTest(relative=relative):
                path = self.bundle / relative
                self.assertTrue(path.is_file(), "actual archive omitted " + relative)
                raw, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
                path.unlink()
                self.rewrite_manifest(lambda value: value["files"].pop(relative))
                try:
                    with self.assertRaises(ValueError):
                        self.verify()
                finally:
                    path.write_bytes(raw); path.chmod(mode)
                    self.manifest.write_bytes(original)
                    self.expected = package.digest(original)

    def test_reviewed_program_changed_source_bytes_are_refused(self):
        for relative in sorted(self.reviewed_program_members()):
            with self.subTest(relative=relative):
                path = self.bundle / relative
                self.assertTrue(path.is_file(), "actual archive omitted " + relative)
                raw = path.read_bytes()
                path.write_bytes(raw + b"\n")
                try:
                    with self.assertRaises(ValueError):
                        self.verify()
                finally:
                    path.write_bytes(raw)


    def test_ubuntu_platform_entry_and_matrix_are_shipped_from_one_description(self):
        expected = set(package.PLATFORM_SOURCE_PAYLOAD)
        self.assertLessEqual(expected, set(json.loads(self.manifest.read_bytes())["files"]))
        module = load_script(self.bundle / package.PLATFORM_ENTRY, "_installed_ubuntu_platform")
        self.assertEqual(expected, set(module.PLATFORM["platform_payload"]))
        self.assertEqual(package.platform_source_contract(
            (self.bundle / package.PLATFORM_ENTRY).read_bytes()), module.PLATFORM)
        before = package.inventory(self.bundle)
        completed = subprocess.run(
            [sys.executable, "-I", "-B", str(self.bundle / package.PLATFORM_ENTRY),
             "describe", "--profile", module.PLATFORM["profile"]],
            cwd=self.work, env={**os.environ, "PATH": "/no-external-commands"},
            capture_output=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        description = json.loads(completed.stdout)
        self.assertEqual(description["platform"], module.PLATFORM)
        self.assertFalse(description["platform"]["configuration_qualifies_worker"])
        self.assertFalse(description["platform"]["configuration_qualifies_release_binary_consumer"])
        self.assertEqual(before, package.inventory(self.bundle))
        self.verify()

    def test_ubuntu_platform_missing_entry_or_dependency_is_refused(self):
        original = self.manifest.read_bytes()
        for relative in package.PLATFORM_SOURCE_PAYLOAD:
            with self.subTest(relative=relative):
                path = self.bundle / relative
                raw, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
                path.unlink()
                self.rewrite_manifest(lambda value: value["files"].pop(relative))
                try:
                    with self.assertRaises(ValueError):
                        self.verify()
                finally:
                    path.write_bytes(raw); path.chmod(mode)
                    self.manifest.write_bytes(original)
                    self.expected = package.digest(original)


    def test_current_hosted_adapter_is_shipped_with_explicit_hosted_contract(self):
        expected = set(package.CURRENT_HOSTED_SOURCE_PAYLOAD)
        self.assertEqual(expected, {"deploy/worker-current-hosted.py"})
        self.assertLessEqual(expected, set(json.loads(self.manifest.read_bytes())["files"]))
        raw = (self.bundle / package.CURRENT_HOSTED_ENTRY).read_bytes()
        value = package.current_hosted_source_contract(raw)
        self.assertEqual(value["PROFILE"], "linux-current-hosted-python-worker-v1")
        self.assertFalse(value["SCOPE"]["native_hiaset01"])
        self.assertFalse(value["SCOPE"]["installed_typed_mcp_qualified"])
        before = package.inventory(self.bundle)
        completed = subprocess.run(
            [sys.executable, "-I", "-B", str(self.bundle / package.CURRENT_HOSTED_ENTRY),
             "describe", "--profile", value["PROFILE"]],
            cwd=self.work, env={**os.environ, "PATH": "/no-external-commands"},
            capture_output=True, timeout=20)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(json.loads(completed.stdout)["scope"], value["SCOPE"])
        self.assertEqual(before, package.inventory(self.bundle))
        self.verify()

    def test_current_hosted_adapter_cannot_be_omitted_or_claim_native_receipt(self):
        relative = package.CURRENT_HOSTED_ENTRY
        original = self.manifest.read_bytes()
        path = self.bundle / relative
        raw, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        path.unlink()
        self.rewrite_manifest(lambda value: value["files"].pop(relative))
        try:
            with self.assertRaises(ValueError):
                self.verify()
        finally:
            path.write_bytes(raw); path.chmod(mode)
            self.manifest.write_bytes(original)
            self.expected = package.digest(original)
        with self.assertRaises(ValueError):
            package.current_hosted_source_contract(
                raw.replace(b'"native_receipt": False', b'"native_receipt": True'))

if __name__ == "__main__":
    unittest.main()
