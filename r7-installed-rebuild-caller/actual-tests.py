#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Current-profile refusal controls; fixtures never execute a native tool.

Original native cold controls run against the separately selected nine-tool
reader. Release fixtures inject the previously admitted chain and collection
parser to test physical installation/rebuild custody and call budgets; these
are observer controls, not compiler, native installation or Worker evidence.
"""
from __future__ import annotations

import ast
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import unittest
from unittest import mock


def loaded(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


current = loaded("current_release_under_test", "hia_native_current_release.py")
legacy = loaded("original_current_cold_controls", "test_hia_native_helper_mcp_integration.py")


class CurrentColdReadbackTests(legacy.NativeColdReadbackTests):
    def setUp(self):
        super().setUp()
        self.tools["hia-release-set"] = b"never executable: explicit current release set"
        self.save_bootstrap()

    def admit(self):
        return current.admit_current_native_cold_compiler(self.hepta, self.report_path, self.bootstrap)

    def test_current_ninth_tool_does_not_relax_legacy_eight_tool_reader(self):
        with self.assertRaisesRegex(RuntimeError, "installed tool inventory differs"):
            legacy.integration.admit_native_cold_compiler(self.hepta, self.report_path, self.bootstrap)
        _, _, binding = self.admit()
        self.assertEqual(binding["native_set_installer_sha256"], current.pin(self.tools["hia-release-set"])["sha256"])
        self.assertEqual(binding["native_installer_sha256"], current.pin(self.tools["hia-release"])["sha256"])
        self.tools.pop("hia-release-set")
        self.save_bootstrap()
        legacy.integration.admit_native_cold_compiler(self.hepta, self.report_path, self.bootstrap)
        with self.assertRaisesRegex(RuntimeError, "installed tool inventory differs"):
            self.admit()

    def test_current_ninth_tool_must_match_the_actual_complete_manifest(self):
        (self.bootstrap / "hia-release-set").write_bytes(b"foreign set installer")
        with self.assertRaisesRegex(RuntimeError, "installed tool differs from its receipt"):
            self.admit()

    def test_complete_original_cold_function_predicates_are_preserved(self):
        old_raw = Path(legacy.integration.__file__).read_text()
        new_raw = Path(current.__file__).read_text()
        old = next(n for n in ast.parse(old_raw).body if isinstance(n, ast.FunctionDef)
                   and n.name == "admit_native_cold_compiler")
        new = next(n for n in ast.parse(new_raw).body if isinstance(n, ast.FunctionDef)
                   and n.name == "admit_current_native_cold_compiler")
        restored = ast.get_source_segment(new_raw, new)
        restored = restored.replace("def admit_current_native_cold_compiler(", "def admit_native_cold_compiler(", 1)
        restored = restored.replace('"hia-source-bootstrap", "hia-release", "hia-release-set"}',
                                    '"hia-source-bootstrap", "hia-release"}', 1)
        restored = restored.replace(',\n               "native_set_installer_sha256": tool_rows["hia-release-set"]["sha256"]', "", 1)
        self.assertEqual(restored, ast.get_source_segment(old_raw, old))


class CurrentExecutionChainTests(unittest.TestCase):
    """Real Git/source/FD custody with non-executable admitted-chain fixtures."""

    def setUp(self):
        self.fixture = legacy.NativeColdReadbackTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        fixture = self.fixture
        fixture.tools["hia-release-set"] = b"not executable: current set fixture"
        fixture.save_bootstrap()
        for name in fixture.tools:
            (fixture.bootstrap / name).chmod(0o400 if name == "cold-inputs.receipt" else 0o500)
        self.source_identity = {"commit": fixture.git("rev-parse", "HEAD"),
                                "tree": fixture.git("rev-parse", "HEAD^{tree}")}
        self.derived_identity = {"commit": "3" * 40, "tree": "4" * 40}
        self.staging = fixture.root / "already-admitted-staging"
        self.source = self.staging / "source"
        self.roots = self.staging / "bootstrap"
        self.roots.mkdir(parents=True)
        self.entry = self.staging / "hia-cold-build"
        initial = {}
        for name in (*current.ROOT_NAMES, "hia-cold-build"):
            path = self.entry if name == "hia-cold-build" else self.roots / name
            raw = b"not executable: initial " + name.encode()
            path.write_bytes(raw)
            path.chmod(0o500)
            initial[name] = {**current.pin(raw), "path": "bin/" + name}
        for name in fixture.sources:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((fixture.hepta / name).read_bytes())
            path.chmod(0o400)
        self.toolchain = fixture.root / "prebuild"
        self.toolchain.mkdir()
        pre_tools = {}
        for name in ("hia-cold", "hia-source-bootstrap"):
            raw = b"not executable: prebuild " + name.encode()
            (self.toolchain / name).write_bytes(raw)
            (self.toolchain / name).chmod(0o500)
            pre_tools[name] = current.pin(raw)
        (self.toolchain / "build.receipt").write_bytes(b"non-native prebuild receipt fixture")
        self.release = fixture.root / "release"
        self.release.mkdir()
        self.package = self.release / "store.hiapack"
        self.finalize = b"non-native original finalizer stdout fixture"
        self.binding = current.admit_current_native_cold_compiler(
            fixture.hepta, fixture.report_path, fixture.bootstrap)[2]
        post_tools = current.native_file_manifest((fixture.bootstrap / "toolchain.manifest.hiasxm").read_bytes())
        selected = {"hepta_source": self.source_identity["commit"],
                    "hepta_source_tree": self.source_identity["tree"],
                    "hepta_distribution": self.derived_identity["commit"],
                    "hepta_distribution_tree": self.derived_identity["tree"]}
        self.chain = {"distribution": {
            "source": dict(self.source_identity), "distribution": dict(self.derived_identity),
            "admission_profile": "current-pinned13-v1",
            "current_custody": {"tuple": selected,
                "source_complete": {**self.source_identity, "full_gitblob_sha256_mode_readback": True},
                "distribution_complete": {**self.derived_identity, "full_gitblob_sha256_mode_readback": True}},
            "executables": initial, "native_source_count": len(fixture.sources),
            "source_manifest_sha256": sha256(current.encoded(fixture.sources)).hexdigest(),
            "staged": {"source": str(self.source), "bootstrap": str(self.roots), "entry": str(self.entry)}},
            "prebuild_products": {"tools": pre_tools},
            "post_products": {"tools": post_tools,
                "receipt": current.pin((fixture.bootstrap / "build.receipt").read_bytes()),
                "source_manifest": current.pin((fixture.bootstrap / "source.manifest.hiasxm").read_bytes()),
                "tool_manifest": current.pin((fixture.bootstrap / "toolchain.manifest.hiasxm").read_bytes())}}
        argv = {
            "prebuild": [str(self.entry), "--source", str(self.source), "--bootstrap", str(self.roots),
                         "--output", str(self.toolchain)],
            "cold": [str(self.toolchain / "hia-cold"), "--source", str(self.source), "--output", str(fixture.cold),
                     "--toolchain", str(self.toolchain), "--bundle", str(self.toolchain / "cold-bundle.hiadat")],
            "post": [str(self.toolchain / "hia-source-bootstrap"), "--source", str(self.source),
                     "--cold", str(fixture.cold), "--bootstrap", str(self.roots), "--output", str(fixture.bootstrap)],
            "release": [str(fixture.bootstrap / "hia-release-build"), "--output", str(self.release),
                        "--compiler", str(fixture.compiler), "--cold-report", str(fixture.report_path),
                        "--source", str(self.source), "--timeout-seconds", "1800"]}
        outputs = {"prebuild": (self.toolchain / "build.receipt").read_bytes(),
                   "cold": fixture.report_path.read_bytes(),
                   "post": (fixture.bootstrap / "build.receipt").read_bytes(), "release": self.finalize}
        for stage, arguments in argv.items():
            self.chain[stage] = {"stage": stage, "source_commit": self.source_identity["commit"],
                "argv": arguments, "entry": current.pin(Path(arguments[0]).read_bytes()),
                "stdout": current.pin(outputs[stage]), "whole_stack_native": False}

    def admit(self, chain=None):
        return current._chain_context(self.fixture.hepta, self.fixture.bootstrap, self.package,
            self.finalize, self.binding, self.chain if chain is None else chain)

    def test_complete_current_chain_binds_real_git_and_all_staged_source_bytes(self):
        value = self.admit()
        self.assertEqual(value["source"], self.source)
        self.assertEqual(value["compiler"], self.fixture.compiler)
        self.assertEqual(value["sources"], self.fixture.sources)
        self.assertEqual(value["source_identity"], self.source_identity)
        self.assertEqual(value["distribution_identity"], self.derived_identity)

    def test_legacy_or_unadmitted_chain_cannot_enter_current_release(self):
        for change in ("missing-stage", "extra-stage", "legacy", "missing-custody", "incomplete-source", "incomplete-D"):
            chain = copy.deepcopy(self.chain)
            with self.subTest(change=change):
                if change == "missing-stage":
                    chain.pop("release")
                elif change == "extra-stage":
                    chain["foreign"] = {}
                elif change == "legacy":
                    chain["distribution"]["admission_profile"] = "historical-add-only-v1"
                elif change == "missing-custody":
                    chain["distribution"].pop("current_custody")
                else:
                    key = "source_complete" if change == "incomplete-source" else "distribution_complete"
                    chain["distribution"]["current_custody"][key]["full_gitblob_sha256_mode_readback"] = 1
                with self.assertRaises(RuntimeError):
                    self.admit(chain)

    def test_F_D_tuple_and_complete_source_identities_cannot_diverge(self):
        for key in ("hepta_source", "hepta_source_tree", "hepta_distribution", "hepta_distribution_tree"):
            chain = copy.deepcopy(self.chain)
            chain["distribution"]["current_custody"]["tuple"][key] = "9" * 40
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "admitted Runtime tuple"):
                self.admit(chain)
        for key in ("source_complete", "distribution_complete"):
            chain = copy.deepcopy(self.chain)
            chain["distribution"]["current_custody"][key]["tree"] = "9" * 40
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "complete F/D source custody"):
                self.admit(chain)
        chain = copy.deepcopy(self.chain)
        chain["distribution"]["source"]["commit"] = "9" * 40
        chain["distribution"]["current_custody"]["tuple"]["hepta_source"] = "9" * 40
        chain["distribution"]["current_custody"]["source_complete"]["commit"] = "9" * 40
        with self.assertRaisesRegex(RuntimeError, "checked-out source differs"):
            self.admit(chain)

    def test_staging_paths_and_complete_manifest_are_not_receipt_selected(self):
        for field, value in (("source", str(self.fixture.hepta)), ("bootstrap", str(self.fixture.bootstrap)),
                             ("entry", str(self.toolchain / "hia-cold"))):
            chain = copy.deepcopy(self.chain)
            chain["distribution"]["staged"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "staging relation differs"):
                self.admit(chain)
        for field, value in (("native_source_count", 2.0), ("native_source_count", True),
                             ("source_manifest_sha256", "0" * 64)):
            chain = copy.deepcopy(self.chain)
            chain["distribution"][field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(RuntimeError, "source count or complete source digest"):
                self.admit(chain)

    def test_each_original_stage_argv_entry_stdout_and_scope_are_bound(self):
        for stage in ("prebuild", "cold", "post", "release"):
            for field in ("argv", "entry", "stdout", "source_commit", "whole_stack_native"):
                chain = copy.deepcopy(self.chain)
                if field == "argv":
                    chain[stage][field][1] = "--foreign-option"
                elif field in ("entry", "stdout"):
                    chain[stage][field]["bytes"] = float(chain[stage][field]["bytes"])
                elif field == "source_commit":
                    chain[stage][field] = "9" * 40
                else:
                    chain[stage][field] = 0
                with self.subTest(stage=stage, field=field), self.assertRaisesRegex(RuntimeError, "admitted " + stage):
                    self.admit(chain)

    def test_actual_entry_replacement_is_refused_despite_unchanged_claims(self):
        entry = self.toolchain / "hia-cold"
        entry.chmod(0o700)
        entry.write_bytes(b"foreign physical entry")
        entry.chmod(0o500)
        with self.assertRaisesRegex(RuntimeError, "admitted cold"):
            self.admit()

    def test_post_products_and_binding_must_match_whole_retained_receipts(self):
        for name in ("receipt", "source_manifest", "tool_manifest", "tools"):
            chain = copy.deepcopy(self.chain)
            selected = chain["post_products"][name]
            if name == "tools":
                selected = selected["hia-release-set"]
            selected["sha256"] = "0" * 64
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "post-cold products differ"):
                self.admit(chain)
        self.binding["native_set_installer_sha256"] = "0" * 64
        with self.assertRaisesRegex(RuntimeError, "post-cold binding changed"):
            self.admit()

    def test_staged_missing_extra_wrong_mode_and_changed_bytes_are_refused(self):
        path = self.source / "examples/fixture.hepta"
        original = path.read_bytes()
        for change in ("missing", "extra", "mode", "bytes"):
            if change == "missing":
                path.unlink()
            elif change == "extra":
                (self.source / "unexpected").write_bytes(b"unadmitted source")
            elif change == "mode":
                path.chmod(0o600)
            else:
                path.chmod(0o600)
                path.write_bytes(b"changed staged source")
                path.chmod(0o400)
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.admit()
            if (self.source / "unexpected").exists():
                (self.source / "unexpected").unlink()
            if path.exists():
                path.chmod(0o600)
            path.write_bytes(original)
            path.chmod(0o400)


class ExactFileAndReceiptTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.directory = self.root / "input"
        self.directory.mkdir()
        self.path = self.directory / "file"
        self.path.write_bytes(b"complete original input")
        self.path.chmod(0o400)

    def test_owned_complete_regular_file_is_read_without_path_reopen(self):
        expected = self.path.read_bytes()
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("path reopen")):
            self.assertEqual(current._owned_bytes(self.path, 1024, mode=0o400), expected)

    def test_fifo_symlink_hardlink_and_changed_modes_are_refused(self):
        for kind in ("fifo", "symlink", "hardlink", "mode"):
            with self.subTest(kind=kind):
                name = self.directory / kind
                if kind == "fifo":
                    os.mkfifo(name, 0o400)
                elif kind == "symlink":
                    name.symlink_to(self.path)
                elif kind == "hardlink":
                    name.hardlink_to(self.path)
                else:
                    name.write_bytes(self.path.read_bytes())
                    name.chmod(0o600)
                try:
                    with self.assertRaises((OSError, RuntimeError)):
                        current._owned_bytes(name, 1024, mode=0o400)
                finally:
                    name.unlink()

    def test_parent_directory_rebound_during_same_fd_read_is_refused(self):
        read = os.read
        saved = self.root / "retained"
        alternate = self.root / "alternate"
        alternate.mkdir()
        (alternate / "file").write_bytes(b"foreign")
        swapped = False

        def switch(descriptor, count):
            nonlocal swapped
            raw = read(descriptor, count)
            if not swapped:
                swapped = True
                self.directory.rename(saved)
                alternate.rename(self.directory)
            return raw

        with mock.patch.object(current.os, "read", switch):
            with self.assertRaisesRegex(RuntimeError, "parent name was rebound"):
                current._owned_bytes(self.path, 1024, mode=0o400)

    def test_held_input_preserves_original_fd_and_refuses_name_replacement(self):
        expected = current.pin(self.path.read_bytes())
        with self.assertRaisesRegex(RuntimeError, "changed during execution"):
            with current._held_native_input(self.path, expected, 1024, 0o400) as descriptor:
                old = self.directory / "old"
                self.path.rename(old)
                self.path.write_bytes(b"replacement")
                self.path.chmod(0o400)
                self.assertEqual(os.read(descriptor, 1024), b"complete original input")

    def test_strict_collection_receipt_rejects_type_and_duplicate_fields(self):
        package = {"bytes": 300, "sha256": "a" * 64}
        members, collection = {"a": {}}, {"volumes": 1}
        good = {"schema": "hepta.hia.release-set-finalize.v1", **package,
                "files": 1, "volumes": 1, "published": True, "source_attested": True}
        current._collection_receipt(json.dumps(good).encode(), package, members, collection)
        changes = ({"files": True}, {"volumes": 1.0}, {"published": 1}, {"bytes": 300.0},
                   {"source_attested": False}, {"extra": 1}, {"schema": "hepta.hia.release-finalize.v1"})
        for delta in changes:
            with self.subTest(delta=delta), self.assertRaises(RuntimeError):
                current._collection_receipt(json.dumps({**good, **delta}).encode(), package, members, collection)
        duplicate = json.dumps(good)[:-1] + ',"published":true}'
        with self.assertRaisesRegex(RuntimeError, "duplicate key"):
            current._collection_receipt(duplicate.encode(), package, members, collection)


class NativeCallDeadlineTests(unittest.TestCase):
    """Popen is controlled; no fixture bytes are executable or launched."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.entry = self.root / "entry"
        self.entry.write_bytes(b"not executable: selected byte fixture")
        self.entry.chmod(0o500)
        self.entry_pin = current.pin(self.entry.read_bytes())
        self.clock = 0.0
        self.child = mock.Mock(pid=1234567)
        self.child.returncode = None
        self.child.poll.side_effect = lambda: self.child.returncode

        def finish(timeout):
            self.child.returncode = 0
            return 0

        self.child.wait.side_effect = finish
        self.created = []

    def popen(self, argv, **kwargs):
        self.created.append((argv, kwargs))
        kwargs["stdout"].write(b"{}\n")
        kwargs["stdout"].flush()
        self.assertTrue(kwargs["executable"].startswith("/proc/self/fd/"))
        self.assertEqual(argv[0], str(self.entry))
        self.assertEqual(len(kwargs["pass_fds"]), 1)
        self.assertEqual(os.pread(kwargs["pass_fds"][0], 1024, 0), self.entry.read_bytes())
        return self.child

    def run_call(self, popen=None):
        with mock.patch.object(current.time, "monotonic", side_effect=lambda: self.clock), \
             mock.patch.object(current.subprocess, "Popen", side_effect=popen or self.popen):
            return current._native_call([self.entry], self.root, "actual-call-control", 180,
                                        expected_entry=self.entry_pin)

    def test_timely_call_preserves_original_argv_and_fixed_budget(self):
        stdout, row = self.run_call()
        self.assertEqual(stdout, b"{}\n")
        self.assertEqual(row["timeout_seconds"], 180)
        self.assertEqual(row["cleanup_seconds"], 3)
        self.assertFalse(row["automatic_retry"])
        self.assertEqual(self.child.wait.call_args.kwargs["timeout"], 180)

    def test_expiry_after_spawn_still_reaps_the_owned_child(self):
        def late_spawn(argv, **kwargs):
            result = self.popen(argv, **kwargs)
            self.clock = 181
            return result

        with mock.patch.object(current.os, "getpgid", return_value=self.child.pid), \
             mock.patch.object(current.os, "killpg") as killed:
            with self.assertRaisesRegex(RuntimeError, "deadline expired after spawn"):
                self.run_call(late_spawn)
        killed.assert_called_once_with(self.child.pid, signal.SIGKILL)
        self.assertLessEqual(self.child.wait.call_args.kwargs["timeout"], 3)
        saved = json.loads((self.root / "actual-call-control.command.json").read_bytes())
        self.assertTrue(saved["timed_out"])
        self.assertEqual(saved["returncode"], 0)

    def test_successful_child_return_after_deadline_is_refused(self):
        def late(timeout):
            self.clock = 180.001
            self.child.returncode = 0
            return 0

        self.child.wait.side_effect = late
        with self.assertRaisesRegex(RuntimeError, "returned after its original deadline"):
            self.run_call()

    def test_late_output_capture_is_refused(self):
        original = current._owned_bytes

        def late(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            self.clock = 180.001
            return result

        with mock.patch.object(current, "_owned_bytes", side_effect=late):
            with self.assertRaisesRegex(RuntimeError, "receipt finalization exceeded"):
                self.run_call()

    def test_late_durable_report_is_refused(self):
        original = current.custody.write_json

        def late(path, value):
            original(path, value)
            self.clock = 180.001

        with mock.patch.object(current.custody, "write_json", side_effect=late):
            with self.assertRaisesRegex(RuntimeError, "receipt finalization exceeded"):
                self.run_call()

    def test_foreign_entry_pin_is_rejected_before_spawn(self):
        self.entry_pin = {**self.entry_pin, "sha256": "0" * 64}
        with self.assertRaisesRegex(RuntimeError, "input bytes or identity differ"):
            self.run_call()
        self.assertEqual(self.created, [])


class InstalledCollectionCustodyTests(unittest.TestCase):
    """Inject prior admissions; exercise real private files and all postconditions."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.hepta = self.root / "source"
        self.hepta.mkdir()
        self.post = self.root / "post"
        self.post.mkdir()
        self.output = self.root / "result"
        self.output.mkdir()
        self.reader = self.root / "selected-reader.py"
        self.reader.write_bytes(b"not an executed reader: explicit source-custody fixture\n")
        self.image = b"non-executable image fixture"
        self.compiler_sha = "b" * 64
        self.source_sha = "c" * 64
        manifest = {"schema": "hepta.hia.agent-identity-native.v1", "source_sha256": self.source_sha,
                    "image_path": "agent-identity.image.bin", "image_sha256": current.pin(self.image)["sha256"],
                    "compiler_sha256": self.compiler_sha}
        self.contents = {"agent-identity.image.bin": (self.image, 0o400),
                         "agent-identity-manifest.json": (json.dumps(manifest).encode(), 0o400),
                         "hia-release-build": (b"not executable: installed rebuild", 0o500),
                         "hia-release-set": (b"not executable: installed verifier", 0o500)}
        self.raw, self.members = b"fixture independent collection header\n", {}
        for name, (raw, mode) in sorted(self.contents.items()):
            self.members[name] = {**current.pin(raw), "offset": len(self.raw), "mode": mode}
            self.raw += raw
        self.package = self.root / "store.hiapack"
        self.package.write_bytes(self.raw)
        self.package.chmod(0o400)
        self.package_pin = current.pin(self.raw)
        self.collection = {"volumes": 2, "members": len(self.members)}
        self.finalize = {"schema": "hepta.hia.release-set-finalize.v1", **self.package_pin,
                         "files": len(self.members), "volumes": 2, "published": True, "source_attested": True}
        self.finalize_path = self.root / "stdout"
        self.finalize_raw = json.dumps(self.finalize).encode() + b"\n"
        self.finalize_path.write_bytes(self.finalize_raw)
        self.installer = self.post / "hia-release-set"
        self.installer.write_bytes(b"not executable: admitted installer")
        self.installer.chmod(0o500)
        self.binding = {"native_set_installer_sha256": current.pin(self.installer.read_bytes())["sha256"],
                        "compiler_sha256": self.compiler_sha}
        self.context = {"source": self.root / "already-admitted-staged-source", "compiler": self.root / "B3.flat",
                        "cold_report": self.root / "final-cold.json", "cold_raw": b"fixture cold",
                        "sources": {"examples/hia_bootstrap/agent_identity.hepta": self.source_sha},
                        "source_identity": {"commit": "1" * 40, "tree": "2" * 40},
                        "distribution_identity": {"commit": "3" * 40, "tree": "4" * 40}}
        self.calls = []
        self.mutate = lambda label, installation: None

    def fake_native(self, argv, output, label, timeout, **kwargs):
        self.calls.append((list(map(str, argv)), label, timeout, kwargs))
        installation = output / "installed-release" / self.package_pin["sha256"]
        if label == "release-install":
            installation.mkdir()
            for name, (raw, mode) in self.contents.items():
                path = installation / name
                path.write_bytes(raw)
                path.chmod(mode)
            installation.chmod(0o500)
        if label == "installed-source-rebuild":
            target = Path(argv[argv.index("--output") + 1])
            self.assertEqual(target, output / "installed-rebuild")
            self.assertFalse(os.path.lexists(target), "native release entry requires an absent output")
            target.mkdir(mode=0o700)
            path = target / "store.hiapack"
            path.write_bytes(self.raw)
            path.chmod(0o400)
            stdout = self.finalize_raw
        else:
            stdout = json.dumps({"schema": "hepta.hia.release-set-install.v1", **self.package_pin,
                "files": len(self.members), "volumes": 2, "published": label == "release-install"}).encode()
        self.mutate(label, installation)
        return stdout, {"argv": list(map(str, argv)), "timeout_seconds": timeout, "returncode": 0,
                        "scope": "non-executable test fixture"}

    def admit(self):
        with mock.patch.object(current, "_chain_context", return_value=self.context), \
             mock.patch.object(current, "_collection_reader", return_value=(
                 lambda raw, digest: (copy.deepcopy(self.members), dict(self.collection)),
                 self.reader, self.reader.read_bytes())), \
             mock.patch.object(current, "_native_call", side_effect=self.fake_native):
            return current.native_release_set_identity(self.hepta, self.post, self.package,
                self.finalize_path, self.output, self.binding, execution_chain={"fixture": "already admitted"})

    def test_complete_members_and_installed_source_rebuild_use_original_budgets(self):
        manifest, record = self.admit()
        self.assertEqual(json.loads(manifest.read_bytes()), record["manifest"])
        self.assertEqual([row[2] for row in self.calls], [180, 180, 1830])
        self.assertTrue(self.calls[1][0][0].endswith("/installed-release/" + self.package_pin["sha256"] + "/hia-release-set"))
        self.assertTrue(self.calls[2][0][0].endswith("/installed-release/" + self.package_pin["sha256"] + "/hia-release-build"))
        self.assertEqual(self.calls[2][0][-2:], ["--timeout-seconds", "1800"])
        self.assertEqual(self.calls[2][0][self.calls[2][0].index("--source") + 1], str(self.context["source"]))
        self.assertTrue(record["installed_source_rebuild_equal"])
        self.assertEqual(record["installed_rebuild_source"]["origin"], "already_admitted_staged_F")
        self.assertEqual(record["installed_rebuild_source"]["source"], self.context["source_identity"])
        self.assertTrue(record["requires_admitted_staged_F_for_rebuild"])
        self.assertFalse(record["self_contained_installed_source_rebuild"])
        self.assertFalse(record["installed_rebuild_source"]["extracted_from_installed_package"])
        self.assertEqual(record["current_package_capture_limit_bytes"], 512 << 20)
        self.assertFalse(record["whole_native_worker_qualified"])

    def test_installed_same_bytes_wrong_mode_are_refused(self):
        def change(label, installation):
            if label == "release-verify":
                (installation / "agent-identity.image.bin").chmod(0o600)
        self.mutate = change
        with self.assertRaisesRegex(RuntimeError, "wrong type, mode"):
            self.admit()
        self.assertEqual(len(self.calls), 2)

    def test_extra_installed_member_cannot_be_hidden(self):
        def change(label, installation):
            if label == "release-verify":
                installation.chmod(0o700)
                (installation / "undeclared").write_bytes(b"not declared")
                installation.chmod(0o500)
        self.mutate = change
        with self.assertRaisesRegex(RuntimeError, "complete member inventory differs"):
            self.admit()

    def test_installed_verifier_substitution_is_rejected_before_verify(self):
        def change(label, installation):
            if label == "release-install":
                path = installation / "hia-release-set"
                path.chmod(0o700)
                path.write_bytes(b"foreign executable bytes")
                path.chmod(0o500)
        self.mutate = change
        with self.assertRaisesRegex(RuntimeError, "installed verifier differs"):
            self.admit()
        self.assertEqual(len(self.calls), 1)

    def test_preexisting_rebuild_directory_is_preserved_before_native_launch(self):
        target = self.output / "current-release-set/installed-rebuild"
        def change(label, installation):
            if label == "release-verify":
                target.mkdir(mode=0o700)
                (target / "keep").write_bytes(b"existing private output")
        self.mutate = change
        with self.assertRaisesRegex(RuntimeError, "rebuild output must not exist"):
            self.admit()
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(set(target.iterdir()), {target / "keep"})
        self.assertEqual((target / "keep").read_bytes(), b"existing private output")

    def test_dangling_rebuild_symlink_is_preserved_before_native_launch(self):
        target = self.output / "current-release-set/installed-rebuild"
        destination = self.root / "absent-link-target"
        def change(label, installation):
            if label == "release-verify":
                target.symlink_to(destination, target_is_directory=True)
        self.mutate = change
        with self.assertRaisesRegex(RuntimeError, "rebuild output must not exist"):
            self.admit()
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(target.is_symlink())
        self.assertEqual(target.readlink(), destination)
        self.assertFalse(destination.exists())

    def test_rebuild_output_must_match_every_original_byte(self):
        def change(label, installation):
            if label == "installed-source-rebuild":
                path = self.output / "current-release-set/installed-rebuild/store.hiapack"
                path.chmod(0o600)
                path.write_bytes(self.raw + b"trailing")
                path.chmod(0o400)
        self.mutate = change
        with self.assertRaisesRegex(RuntimeError, "complete original package"):
            self.admit()

    def test_collection_schema_cannot_silently_fall_back_to_legacy(self):
        self.finalize_path.write_bytes(json.dumps({**self.finalize, "schema": "hepta.hia.release-finalize.v1"}).encode())
        with self.assertRaisesRegex(RuntimeError, "receipt differs"):
            self.admit()
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
