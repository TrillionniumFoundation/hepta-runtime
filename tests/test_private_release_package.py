#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real package/layout controls; service effects use an isolated test adapter.

These tests do not compile Rust, contact SSH, activate a service, or qualify an
installed host. They exercise the original install/rollback file paths in a
private HOME and preserve the original production authority checks.
"""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "scripts")]
import release_package_v2 as package
import build_private_release as builder


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)


def load_script(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


matrix_controls = load_script(ROOT / "tests/test_operator_acceptance_matrix.py", "_operator_matrix_fixtures")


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
        cls.shared = tempfile.TemporaryDirectory(prefix="hepta-release-package-")
        cls.base = Path(cls.shared.name)
        cls.source = cls.base / "source"
        cls.source.mkdir()
        paths = {os.fsdecode(raw) for raw in git(ROOT, "ls-files", "-z", "--", "deploy").split(b"\0") if raw}
        paths.update(package.REQUIRED - {"bin/hepta-runtime", "bin/hepta-runtime-jobctl"})
        paths.update(package.MODULE_SOURCE_PAYLOAD)
        paths.update(getattr(package, "REVIEWED_PROGRAM_SOURCE_PAYLOAD", ()))
        paths.update(getattr(package, "OPERATOR_CAPTURE_SOURCE_PAYLOAD", ()))
        paths.add("scripts/build_private_release.py")
        paths.add("Cargo.lock")
        for relative in sorted(paths):
            src, dst = ROOT / relative, cls.source / relative
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            dst.chmod(stat.S_IMODE(src.stat().st_mode))
        (cls.source / ".gitignore").write_text("target/\n")
        git(cls.source, "init", "-q")
        git(cls.source, "add", ".")
        git(cls.source, "-c", "user.name=Package Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
            "commit", "-qm", "Local source-closure fixture only")
        for name in ("hepta-runtime", "hepta-runtime-jobctl"):
            path = cls.source / "target/release" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("#!/bin/sh\n# inert package fixture: " + name + "\nexit 0\n").encode())
            path.chmod(0o755)
        cls.release = cls.base / "release"
        cls.receipt = builder.build_release(cls.source, cls.release,
            rustc_version="rustc 1.95.0 fixture-package-control",
            cargo_version="cargo 1.95.0 fixture-package-control")
        cls.original = cls.release / "bundle"

    @classmethod
    def tearDownClass(cls):
        cls.shared.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-release-case-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.bundle = self.work / "hepta-runtime"
        shutil.copytree(self.original, self.bundle)
        self.manifest = self.bundle / "manifest.json"
        self.expected = package.digest(self.manifest.read_bytes())
        self.binary = self.bundle / "bin/hepta-runtime"

    def verify(self):
        return package.verify_release(self.bundle, self.manifest, self.expected, self.binary)

    def rewrite_manifest(self, mutate=None):
        value = json.loads(self.manifest.read_bytes())
        if mutate is not None:
            mutate(value)
        self.manifest.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
        self.expected = package.digest(self.manifest.read_bytes())

    def replace_payload(self, relative, content):
        path = self.bundle / relative
        path.write_bytes(content)
        def update(value):
            value["files"][relative] = builder.file_record(content, stat.S_IMODE(path.stat().st_mode))
            if relative == "config/hia-source-pair.json":
                value["hia_source_pair"]["sha256"] = package.digest(content)
        self.rewrite_manifest(update)

    def cli(self, script, *arguments):
        return subprocess.run([sys.executable, "-B", str(self.bundle / script), *map(str, arguments)],
                              cwd=self.work, capture_output=True, timeout=30)

    def test_actual_archive_extracts_complete_members_and_executable_modes(self):
        extracted = self.work / "extract"
        extracted.mkdir()
        with tarfile.open(self.release / "hepta-runtime-release.tar.gz", "r:gz") as archive:
            archive.extractall(extracted, filter="data")
        root = extracted / "hepta-runtime"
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
                if name == "install-operator-user.py":
                    self.assertIn("--remote-state-namespace", completed.stdout.decode())
                if name == "upgrade-operator-user.py":
                    for flag in ("--recovery-profile", "--recovery-system-unit",
                                 "--recovery-peer-ssh-alias", "--recovery-return-ssh-alias"):
                        self.assertIn(flag, completed.stdout.decode())
        self.assertEqual(before, package.inventory(self.bundle))

    def test_original_catalog_cli_retains_default_and_c703_scopes(self):
        before = self.verify()
        for profile, count in (("default", 12), ("c703-native-v1", 11)):
            completed = self.cli("deploy/hia_mcp_catalog.py", "--build-contract-profile", profile,
                                 "--output", self.work / (profile + ".json"))
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertEqual(json.loads(completed.stdout)["tool_count"], count)
        package.recheck_selection(before)

    def test_original_pair_cli_has_its_complete_import_closure(self):
        completed = self.cli("scripts/check_hia_source_pair.py", "--help")
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertIn(b"--observe-default-worker", completed.stdout)
        refused = self.cli("scripts/check_hia_source_pair.py", "--hepta-root", self.work / "missing")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"HIA source pair refused", refused.stderr)

    def test_selected_manifest_digest_is_not_taken_from_itself(self):
        self.expected = "0" * 64
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def test_missing_either_binary_is_refused(self):
        for name in ("hepta-runtime", "hepta-runtime-jobctl"):
            path = self.bundle / "bin" / name
            content = path.read_bytes()
            path.unlink()
            with self.assertRaises(package.ReleaseRefused):
                self.verify()
            path.write_bytes(content)
            path.chmod(0o755)

    def test_changed_binary_or_script_is_refused_and_restored_bytes_can_be_reselected(self):
        for relative in ("bin/hepta-runtime", "bin/hepta-runtime-jobctl",
                         "tests/runtime_http_acceptance.py", "deploy/install-operator-user.py",
                         "deploy/operator_recovery.py"):
            with self.subTest(relative=relative):
                path = self.bundle / relative
                original = path.read_bytes()
                path.write_bytes(original + b"\n# changed\n")
                with self.assertRaises(package.ReleaseRefused):
                    self.verify()
                path.write_bytes(original)
                self.verify()

    def test_changed_recovery_owner_is_refused_before_import(self):
        sentinel = self.work / "unreviewed-recovery-executed"
        helper = self.bundle / "deploy/operator_recovery.py"
        helper.write_text("from pathlib import Path\n"
                          f"Path({str(sentinel)!r}).write_text('unreviewed helper ran')\n"
                          "raise RuntimeError('UNREVIEWED_RECOVERY_EXECUTED')\n")
        original = self.operator_arguments("upgrade-operator-user.py", upgrade=True)
        original += ["--matrix", str(self.work / "unused-matrix.json")]
        abbreviated = ["--release-m" if value == "--release-manifest"
                       else "--expected-release-m" if value == "--expected-release-manifest-sha256"
                       else value for value in original]
        repeated = [original[0], "--release-manifest", str(self.work / "ignored-manifest.json"),
                    "--expected-release-manifest-sha256", "0" * 64] + original[1:]
        for selection, args in (("full", original), ("abbreviated", abbreviated), ("repeated", repeated)):
            with self.subTest(selection=selection):
                sentinel.unlink(missing_ok=True)
                completed = subprocess.run([sys.executable, *args], cwd=self.work,
                                           capture_output=True, timeout=30)
                stderr = completed.stderr.decode(errors="replace")
                self.assertNotEqual(completed.returncode, 0)
                self.assertFalse(sentinel.exists(), stderr)
                self.assertIn("ReleaseRefused", stderr)
                self.assertNotIn("UNREVIEWED_RECOVERY_EXECUTED", stderr)
                self.assertFalse((self.work / "operator-report.json").exists())

    def test_self_consistent_package_cannot_omit_upgrade_recovery_owner(self):
        relative = "deploy/operator_recovery.py"
        (self.bundle / relative).unlink()
        self.rewrite_manifest(lambda value: value["files"].pop(relative))
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def test_modes_and_self_consistent_nonexecutable_binary_are_refused(self):
        path = self.bundle / "bin/hepta-runtime-jobctl"
        path.chmod(0o644)
        with self.assertRaises(package.ReleaseRefused):
            self.verify()
        self.rewrite_manifest(lambda value: value["files"]["bin/hepta-runtime-jobctl"].update(mode="0644"))
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def test_extra_member_and_empty_writable_directory_are_refused(self):
        extra = self.bundle / "unlisted"
        extra.write_text("extra")
        with self.assertRaises(package.ReleaseRefused):
            self.verify()
        extra.unlink()
        extra.mkdir()
        extra.chmod(0o777)
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def test_symlink_file_and_ancestor_are_refused_without_following(self):
        path = self.bundle / "bin/hepta-runtime-jobctl"
        saved = self.work / "saved-jobctl"
        path.rename(saved)
        path.symlink_to(saved)
        with self.assertRaises(package.ReleaseRefused):
            self.verify()
        path.unlink()
        saved.rename(path)
        directory, moved = self.bundle / "bin", self.work / "moved-bin"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def test_hard_link_is_refused(self):
        os.link(self.binary, self.work / "another-link")
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def test_fifo_is_refused_without_blocking(self):
        os.mkfifo(self.bundle / "fifo")
        with self.assertRaises(package.ReleaseRefused):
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
        with self.assertRaises(package.ReleaseRefused):
            self.verify()
        self.assertEqual(outside.read_bytes(), b"original")

    def test_boolean_size_is_not_an_integer_length(self):
        self.rewrite_manifest(lambda value: value["files"]["bin/hepta-runtime"].update(bytes=True))
        with self.assertRaises(package.ReleaseRefused):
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
            with self.assertRaises(package.ReleaseRefused):
                self.verify()
        self.replace_payload(relative, original)
        self.verify()

    def test_changed_template_and_generated_contract_are_refused_even_when_rehashed(self):
        relative = "config/hia-worker.example.json"
        value = json.loads((self.bundle / relative).read_bytes())
        value["hia_worker"]["catalog_sha256"] = "0" * 64
        self.replace_payload(relative, json.dumps(value).encode())
        with self.assertRaises(package.ReleaseRefused):
            self.verify()
        self.replace_payload(relative, (self.original / relative).read_bytes())
        relative = "deploy/contracts/hepta-hia-agent-native-v1.json"
        self.replace_payload(relative, (self.bundle / relative).read_bytes() + b" ")
        with self.assertRaises(package.ReleaseRefused):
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
        with self.assertRaises(package.ReleaseRefused):
            package.recheck_selection(selected)

    def test_installer_selection_is_explicit_and_original_git_default_is_preserved(self):
        args = argparse.Namespace(release_manifest=None, expected_release_manifest_sha256=None,
                                  binary=None, out=str(self.work / "report.json"))
        self.assertIsNone(package.select_for_installer(args, self.bundle))
        args.release_manifest = self.manifest
        with self.assertRaises(package.ReleaseRefused):
            package.select_for_installer(args, self.bundle)
        args.expected_release_manifest_sha256 = self.expected
        with self.assertRaises(package.ReleaseRefused):
            package.select_for_installer(args, self.bundle)
        args.binary = str(self.binary)
        args.out = str(self.bundle / "report.json")
        with self.assertRaises(package.ReleaseRefused):
            package.select_for_installer(args, self.bundle)
        args.out = str(self.work / "report.json")
        self.assertEqual(package.select_for_installer(args, self.bundle), self.verify())

    def test_cargo_hardlinked_inputs_become_independent_payload_files(self):
        source = self.work / "source"
        shutil.copytree(self.source, source)
        deps = source / "target/release/deps"
        deps.mkdir()
        for name in ("hepta-runtime", "hepta-runtime-jobctl"):
            os.link(source / "target/release" / name, deps / (name + "-fixture"))
        receipt = builder.build_release(source, self.work / "hardlinked-release",
            rustc_version="rustc 1.95.0 fixture", cargo_version="cargo 1.95.0 fixture")
        for name, record in receipt["built_binary_inputs"].items():
            self.assertEqual(record["identity"]["nlink"], 2)
            copied = Path(receipt["selected_release"]["root"]) / "bin" / name
            self.assertEqual(copied.stat().st_nlink, 1)
            self.assertEqual(package.digest(copied.read_bytes()), record["sha256"])
        package.recheck_selection(receipt["selected_release"])

    def test_cargo_input_symlink_is_not_a_hardlink_allowance(self):
        source = self.work / "source"
        shutil.copytree(self.source, source)
        binary = source / "target/release/hepta-runtime"
        original = binary.with_name("original-runtime")
        binary.rename(original)
        binary.symlink_to(original.name)
        output = self.work / "symlink-rejected"
        with self.assertRaises((OSError, package.ReleaseRefused)):
            builder.build_release(source, output,
                rustc_version="rustc 1.95.0 fixture", cargo_version="cargo 1.95.0 fixture")
        self.assertFalse(output.exists())

    def test_builder_rechecks_original_binary_after_archive_verification(self):
        source = self.work / "source"
        shutil.copytree(self.source, source)
        original_check = builder.verify_archive
        def changed_input(*arguments):
            result = original_check(*arguments)
            binary = source / "target/release/hepta-runtime-jobctl"
            binary.write_bytes(binary.read_bytes() + b"# changed build input\n")
            return result
        with patch.object(builder, "verify_archive", changed_input):
            with self.assertRaisesRegex(package.ReleaseRefused, "built release binary changed"):
                builder.build_release(source, self.work / "changed-input-release",
                    rustc_version="rustc 1.95.0 fixture", cargo_version="cargo 1.95.0 fixture")

    def test_archive_consumer_rejects_links_duplicates_modes_and_changed_bytes(self):
        raw = self.manifest.read_bytes()
        selected = json.loads(raw)["files"]
        for case in ("link", "duplicate", "mode", "bytes"):
            with self.subTest(case=case):
                path = self.work / (case + ".tar.gz")
                with tarfile.open(self.release / "hepta-runtime-release.tar.gz", "r:gz") as original:
                    with tarfile.open(path, "w:gz") as changed:
                        for member in original:
                            stream = original.extractfile(member)
                            content = stream.read() if stream is not None else b""
                            if member.name == "hepta-runtime/bin/hepta-runtime":
                                if case == "link":
                                    member.type, member.linkname, member.size = tarfile.SYMTYPE, "/outside", 0
                                    changed.addfile(member)
                                    continue
                                if case == "mode":
                                    member.mode = 0o644
                                if case == "bytes":
                                    content = content[:-1] + bytes([content[-1] ^ 1])
                                if case == "duplicate":
                                    changed.addfile(member, io.BytesIO(content))
                            changed.addfile(member, io.BytesIO(content))
                with self.assertRaises(package.ReleaseRefused):
                    builder.verify_archive(path, raw, selected)

    def test_builder_detects_hidden_tracked_drift_before_creating_output(self):
        source = self.work / "source"
        shutil.copytree(self.source, source)
        name = "deploy/install-operator-user.py"
        git(source, "update-index", "--assume-unchanged", name)
        path = source / name
        path.write_bytes(path.read_bytes() + b"\n# concealed change\n")
        self.assertEqual(git(source, "status", "--porcelain=v1"), b"")
        output = self.work / "rejected-output"
        with self.assertRaises(ValueError):
            builder.build_release(source, output, rustc_version="rustc 1.95.0 fixture",
                                  cargo_version="cargo 1.95.0 fixture")
        self.assertFalse(output.exists())

    def operator_arguments(self, script, *, upgrade=False):
        args = [str(self.bundle / "deploy" / script),
                "--release-manifest", str(self.manifest),
                "--expected-release-manifest-sha256", self.expected,
                "--binary", str(self.binary), "--out", str(self.work / "operator-report.json")]
        if not upgrade:
            args += ["--host", "main=existing"]
        return args

    def remote_home(self, name="remote-home"):
        home = self.work / name
        (home / ".local/state").mkdir(parents=True)
        return home

    def inspect_ssh_payload(self, module, args, home, *, expected_uid=None):
        self.assertEqual(args[:2], ["ssh", "-T"])
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes",
                       "ForwardAgent=no", "ConnectTimeout=8"):
            self.assertIn(option, args)
        command = shlex.split(args[-1])
        self.assertEqual(command[:4], ["/usr/bin/python3", "-I", "-B", "-c"])
        self.assertEqual(len(command), 6)
        self.assertEqual(command[4], module.REMOTE_STATE_INSPECTION)
        output = io.StringIO()
        # Execute the exact shipped SSH payload against real fixture inodes.
        # Only the selected login home/UID are supplied by this local adapter;
        # no SSH, remote mutation, service, or environment HOME change occurs.
        with patch.object(Path, "home", return_value=home), \
             patch.object(sys, "argv", ["remote-state-inspection", command[5]]), \
             patch.object(os, "geteuid", return_value=os.getuid() if expected_uid is None else expected_uid), \
             contextlib.redirect_stdout(output):
            exec(compile(command[4], "<shipped-remote-state-inspection>", "exec"),
                 {"__name__": "__main__"})
        return types.SimpleNamespace(stdout=output.getvalue())

    def remote_fixture_identity(self, *paths):
        return {str(path): tuple(getattr(path.lstat(), field) for field in
                ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                 "st_size", "st_mtime_ns", "st_ctime_ns")) for path in paths}

    def run_readonly_install_probe(self, remote_home, *, namespace=None, extra_hosts=(),
                                   expected_uid=None):
        module = load_script(self.bundle / "deploy/install-operator-user.py",
                             "release_remote_state_probe")
        home = self.work / "controller-home"
        calls = []
        argv = self.operator_arguments("install-operator-user.py") + ["--check-only"]
        if namespace is not None:
            argv += ["--remote-state-namespace", namespace]
        for host in extra_hosts:
            argv += ["--host", host]
        def run(args, **_kwargs):
            calls.append(args)
            self.assertEqual(args[0], "ssh")
            selected = remote_home[args[-2]] if isinstance(remote_home, dict) else remote_home
            return self.inspect_ssh_payload(module, args, selected, expected_uid=expected_uid)
        with patch.object(sys, "argv", argv), patch.object(Path, "home", return_value=home), \
             patch.object(module, "run", run), contextlib.redirect_stdout(io.StringIO()):
            module.main()
        self.assertFalse(home.exists())
        return json.loads((self.work / "operator-report.json").read_bytes()), calls

    def test_selected_install_check_only_uses_original_ssh_preflight_without_writes(self):
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_install_check")
        remote_home = self.remote_home()
        calls = []
        def run(args, **_kwargs):
            calls.append(args)
            return self.inspect_ssh_payload(module, args, remote_home)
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
            with self.assertRaises(module._release_package.ReleaseRefused):
                module.main()
        run.assert_not_called()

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
        report = self.run_upgrade_adapter()
        self.assertTrue(report["rollback_drill_passed"])
        self.assertTrue(report["independent_recovery_unchanged"])
        self.assertEqual(report["desktop_commander_pid_after"], 456)

    def test_explicit_ssh_recovery_rechecks_actual_upgrade_branch_without_claiming_dc(self):
        report = self.run_upgrade_adapter(ssh_recovery=True)
        self.assertTrue(report["rollback_drill_passed"])
        self.assertTrue(report["independent_recovery_unchanged"])
        self.assertEqual(report["independent_recovery_after"]["selection"]["profile"],
                         "system-openssh-roundtrip-v1")

    def test_restored_binary_without_fresh_recovery_cannot_pass_rollback_drill(self):
        report = self.run_upgrade_adapter(recovery_refused_after=True)
        self.assertFalse(report["rollback_drill_passed"])
        self.assertFalse(report["independent_recovery_unchanged"])
        self.assertIn("DC rescue service is not active", report["independent_recovery_error"])
        self.assertNotIn("independent_recovery_after", report)
        self.assertNotIn("desktop_commander_pid_after", report)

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
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def test_unknown_manifest_and_pair_fields_do_not_expand_selection(self):
        original_manifest = self.manifest.read_bytes()
        self.rewrite_manifest(lambda value: value.update(native_execution_enabled=True))
        with self.assertRaises(package.ReleaseRefused):
            self.verify()
        self.manifest.write_bytes(original_manifest)
        self.expected = package.digest(original_manifest)
        relative = "config/hia-source-pair.json"
        value = json.loads((self.bundle / relative).read_bytes())
        value["selfhost_module_profile"] = "unselected-profile"
        self.replace_payload(relative, json.dumps(value).encode())
        with self.assertRaises(package.ReleaseRefused):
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
        with self.assertRaises(package.ReleaseRefused):
            self.verify()

    def run_install_adapter(self, *, tamper_after_start=False, namespace=None, remote_home=None):
        home = self.work / "install-home"
        home.mkdir()
        remote_home = self.remote_home() if remote_home is None else remote_home
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_install_original_path")
        runtime_http_acceptance = load_script(self.bundle / "tests/runtime_http_acceptance.py",
                                              "release_http_acceptance_adapter")
        calls = []
        probe_records = []
        probe_path = self.work / "operator-report.json"
        def run(args, **_kwargs):
            calls.append(args)
            if args[0] == "ssh":
                return self.inspect_ssh_payload(module, args, remote_home)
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
                    probe_records.append({"request": dict(_arguments),
                                          "report": json.loads(probe_path.read_bytes())})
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
        if namespace is not None:
            argv += ["--remote-state-namespace", namespace]
        with patch.object(sys, "argv", argv), patch.object(Path, "home", return_value=home), \
             patch.object(module.os, "geteuid", return_value=os.getuid() or 1000), \
             patch.object(module, "run", run), patch.object(module.socket, "socket", return_value=Socket()), \
             patch.dict(sys.modules, {"runtime_http_acceptance": runtime_http_acceptance}), \
             captured_client_adapter(module, Client), \
             patch.object(module.subprocess, "run", cleanup), contextlib.redirect_stdout(io.StringIO()):
            if tamper_after_start:
                with self.assertRaises(module._release_package.ReleaseRefused):
                    module.main()
            else:
                module.main()
                token_before = (home / ".config/hepta-runtime-operator/token").read_bytes()
                with self.assertRaisesRegex(RuntimeError, "installation already exists"):
                    module.main()
                self.assertEqual((home / ".config/hepta-runtime-operator/token").read_bytes(), token_before)
        self.assertEqual(len(probe_records), 1)
        saved = probe_records[0]["report"]
        self.assertFalse(saved["installed"])
        self.assertEqual(probe_records[0]["request"]["idempotency_key"], saved["uid_probe_keys"]["main"])
        final = json.loads(probe_path.read_bytes())
        self.assertEqual(final["probe_attempt"], saved["probe_attempt"])
        self.assertEqual(final["uid_probe_keys"], saved["uid_probe_keys"])
        return home, calls, cleanup_calls

    def test_explicit_namespace_preserves_old_shared_jobs_and_is_recorded(self):
        remote_home = self.remote_home()
        shared = remote_home / ".local/state/hepta-runtime-operator-host"
        jobs = shared / "jobs"
        jobs.mkdir(parents=True)
        shared.chmod(0o775)
        jobs.chmod(0o775)
        retained = jobs / "unrelated-history"
        retained.write_bytes(b"existing tasks must remain untouched")
        before = self.remote_fixture_identity(shared, jobs, retained)
        home, calls, cleanup = self.run_install_adapter(namespace="isolated-7b17",
                                                         remote_home=remote_home)
        expected = str(shared.with_name(shared.name + "-isolated-7b17"))
        manifest = json.loads((home / ".config/hepta-runtime-operator/manifest.json").read_bytes())
        cfg = json.loads((home / ".config/hepta-runtime-operator/runtime.json").read_bytes())
        self.assertEqual(manifest["remote_state_namespace"], "isolated-7b17")
        self.assertEqual(manifest["hosts"]["main"]["remote_state_dir"], expected)
        self.assertEqual(cfg["hosts"]["main"]["remote_state_dir"], expected)
        self.assertEqual(manifest["hosts"]["main"]["remote_state_check"]["root"], {"exists": False})
        self.assertEqual(manifest["hosts"]["main"]["remote_state_check"]["jobs"], {"exists": False})
        self.assertEqual(before, self.remote_fixture_identity(shared, jobs, retained))
        self.assertEqual(retained.read_bytes(), b"existing tasks must remain untouched")
        self.assertFalse(Path(expected).exists())
        # The original adapter attempts the create-only install twice and
        # verifies that the second invocation cannot replace its token.
        ssh_calls = [call for call in calls if call[0] == "ssh"]
        self.assertEqual(len(ssh_calls), 2)
        self.assertTrue(all(json.loads(shlex.split(call[-1])[-1]) == "isolated-7b17"
                            for call in ssh_calls))
        self.assertEqual(cleanup, [])

    def test_namespace_selector_rejects_path_and_unbounded_inputs_before_transport(self):
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_namespace_refusal")
        for namespace in ("", ".", "..", "/outside", "a/b", "-leading", "a b", "a\nb",
                          "x" * 65, "a;touch-file"):
            with self.subTest(namespace=namespace):
                argv = self.operator_arguments("install-operator-user.py") + [
                    "--remote-state-namespace=" + namespace, "--check-only"]
                with patch.object(sys, "argv", argv), patch.object(module, "run") as run, \
                     contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        module.main()
                run.assert_not_called()
                self.assertFalse((self.work / "operator-report.json").exists())

    def test_unsafe_existing_remote_root_or_jobs_is_refused_without_repairs(self):
        for role in ("root", "jobs"):
            for mode in (0o755, 0o775, 0o2700):
                with self.subTest(role=role, mode=oct(mode)):
                    remote_home = self.remote_home(role + "-" + str(mode))
                    root = remote_home / ".local/state/hepta-runtime-operator-host"
                    jobs = root / "jobs"
                    jobs.mkdir(parents=True)
                    root.chmod(0o700)
                    jobs.chmod(0o700)
                    (root if role == "root" else jobs).chmod(mode)
                    before = self.remote_fixture_identity(root, jobs)
                    with self.assertRaisesRegex(RuntimeError, "existing permissions are never repaired"):
                        self.run_readonly_install_probe(remote_home)
                    self.assertEqual(before, self.remote_fixture_identity(root, jobs))
                    self.assertFalse((self.work / "operator-report.json").exists())
                    self.assertFalse((self.work / "controller-home").exists())

    def test_symlinked_remote_ancestors_root_or_jobs_are_refused_without_writes(self):
        for relative in (".local", ".local/state",
                         ".local/state/hepta-runtime-operator-host",
                         ".local/state/hepta-runtime-operator-host/jobs"):
            with self.subTest(relative=relative):
                remote_home = self.remote_home("symlink-" + relative.replace("/", "-"))
                root = remote_home / ".local/state/hepta-runtime-operator-host"
                jobs = root / "jobs"
                jobs.mkdir(parents=True)
                root.chmod(0o700)
                jobs.chmod(0o700)
                path = remote_home / relative
                target = self.work / ("target-" + relative.replace("/", "-"))
                path.rename(target)
                path.symlink_to(target, target_is_directory=True)
                before = self.remote_fixture_identity(path, target)
                with self.assertRaises(OSError):
                    self.run_readonly_install_probe(remote_home)
                self.assertEqual(before, self.remote_fixture_identity(path, target))
                self.assertFalse((self.work / "operator-report.json").exists())
                self.assertFalse((self.work / "controller-home").exists())

    def test_foreign_remote_directory_owner_is_refused(self):
        remote_home = self.remote_home()
        root = remote_home / ".local/state/hepta-runtime-operator-host"
        root.mkdir(mode=0o700)
        root.chmod(0o700)
        before = self.remote_fixture_identity(root)
        # Use an explicit different expected login UID against the real inode.
        # No privileged chown or relaxed permission check is involved.
        with self.assertRaisesRegex(RuntimeError, "existing permissions are never repaired"):
            self.run_readonly_install_probe(remote_home, expected_uid=os.getuid() + 1)
        self.assertEqual(before, self.remote_fixture_identity(root))
        self.assertFalse((root / "jobs").exists())
        self.assertFalse((self.work / "operator-report.json").exists())

    def test_second_host_refusal_precedes_all_controller_installation_writes(self):
        first, second = self.remote_home("first"), self.remote_home("second")
        root = second / ".local/state/hepta-runtime-operator-host"
        root.mkdir()
        root.chmod(0o755)
        module = load_script(self.bundle / "deploy/install-operator-user.py", "release_two_host_refusal")
        controller = self.work / "controller-home"
        calls = []
        before = self.remote_fixture_identity(first / ".local/state", root)
        argv = self.operator_arguments("install-operator-user.py") + ["--host", "other=second"]
        def run(args, **_kwargs):
            calls.append(args)
            self.assertEqual(args[0], "ssh")
            return self.inspect_ssh_payload(module, args, first if args[-2] == "existing" else second)
        with patch.object(sys, "argv", argv), patch.object(Path, "home", return_value=controller), \
             patch.object(module.os, "geteuid", return_value=os.getuid() or 1000), \
             patch.object(module, "run", run):
            with self.assertRaisesRegex(RuntimeError, "existing permissions are never repaired"):
                module.main()
        self.assertEqual([call[-2] for call in calls], ["existing", "second"])
        self.assertEqual(before, self.remote_fixture_identity(first / ".local/state", root))
        self.assertFalse(controller.exists())
        self.assertFalse((self.work / "operator-report.json").exists())
        self.assertFalse((first / ".local/state/hepta-runtime-operator-host").exists())
        self.assertFalse((root / "jobs").exists())

    def test_missing_namespace_check_only_is_readonly_and_reports_both_absent(self):
        remote_home = self.remote_home()
        parent = remote_home / ".local/state"
        before = self.remote_fixture_identity(parent)
        report, calls = self.run_readonly_install_probe(remote_home, namespace="fresh.v1")
        self.assertFalse(report["installed"])
        self.assertEqual(report["remote_state_namespace"], "fresh.v1")
        check = report["hosts"]["main"]["remote_state_check"]
        self.assertEqual(check["status"], "READY")
        self.assertTrue(check["read_only"])
        self.assertEqual(check["root"], {"exists": False})
        self.assertEqual(check["jobs"], {"exists": False})
        self.assertEqual(before, self.remote_fixture_identity(parent))
        self.assertEqual(list(parent.iterdir()), [])
        self.assertEqual(len(calls), 1)

    def test_existing_owned_private_state_is_observed_without_mutation(self):
        remote_home = self.remote_home()
        root = remote_home / ".local/state/hepta-runtime-operator-host"
        jobs = root / "jobs"
        jobs.mkdir(parents=True)
        root.chmod(0o700)
        jobs.chmod(0o700)
        held = jobs / "previous-job"
        held.write_bytes(b"retained")
        before = self.remote_fixture_identity(root, jobs, held)
        report, calls = self.run_readonly_install_probe(remote_home)
        self.assertIsNone(report["remote_state_namespace"])
        self.assertEqual(report["hosts"]["main"]["remote_state_dir"], str(root))
        check = report["hosts"]["main"]["remote_state_check"]
        for role in ("root", "jobs"):
            self.assertTrue(check[role]["exists"])
            self.assertEqual(check[role]["mode"], "0700")
            self.assertEqual(check[role]["uid"], os.getuid())
        self.assertEqual(before, self.remote_fixture_identity(root, jobs, held))
        self.assertEqual(held.read_bytes(), b"retained")
        self.assertEqual(len(calls), 1)

    def test_missing_shared_parent_is_refused_without_creation(self):
        remote_home = self.work / "missing-shared-parent"
        remote_home.mkdir()
        before = self.remote_fixture_identity(remote_home)
        with self.assertRaisesRegex(RuntimeError, "shared parent is missing"):
            self.run_readonly_install_probe(remote_home, namespace="fresh")
        self.assertEqual(before, self.remote_fixture_identity(remote_home))
        self.assertEqual(list(remote_home.iterdir()), [])
        self.assertFalse((self.work / "operator-report.json").exists())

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
        token = (home / ".config/hepta-runtime-operator/token").lstat()
        self.assertTrue(stat.S_ISREG(token.st_mode))
        self.assertEqual(stat.S_IMODE(token.st_mode), 0o600)
        self.assertEqual(token.st_uid, os.geteuid())
        self.assertEqual(token.st_nlink, 1)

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

    def test_legacy_v2_without_reviewed_program_group_remains_admitted(self):
        selected = self.reviewed_program_members()
        self.assertLessEqual(selected, set(json.loads(self.manifest.read_bytes())["files"]))
        for name in sorted(selected):
            (self.bundle / name).unlink()
        self.rewrite_manifest(lambda value: [value["files"].pop(name) for name in sorted(selected)])
        for directory in sorted((p for p in self.bundle.rglob("*") if p.is_dir()),
                                key=lambda p: len(p.parts), reverse=True):
            if not any(directory.iterdir()):
                directory.rmdir()
        self.assertFalse((self.bundle / ".git").exists())
        result = self.verify()
        self.assertFalse(result["native_or_mcp_qualified"])
        self.assertFalse(result["production_activated"])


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
