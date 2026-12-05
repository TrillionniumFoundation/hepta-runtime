#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic Git/source custody controls; no fixture is a native executable."""
from hashlib import sha256
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import struct
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "hia_native_bootstrap_distribution", Path(__file__).with_name("hia_native_bootstrap_distribution.py"))
distribution = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(distribution)


class NativeBootstrapDistributionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.git(self.source, "init", "-q", "--template=", "--initial-branch=fixture")
        self.names = sorted(distribution.REQUIRED_SOURCES | {"docs/HIA_SELFHOST_CORE_SUPPORT.json"})
        for name in self.names:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"non-executable source fixture\n" + name.encode())
        self.write_json(self.source / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", {
            "schema": "hepta.hia.native-source-authority.v1", "paths": self.names})
        self.write_json(self.source / "docs/HIA_SELFHOST_CORE_SUPPORT.json", {
            "schema": "hepta.hia.selfhost-core-support.v1", "profile": "distribution-custody-fixture",
            "native_cold_qualification": {"schema": "hepta.hia.selfhost-cold-replay.v2"},
            "source_identity": {"files": {name: sha256((self.source / name).read_bytes()).hexdigest()
                                for name in self.names if name != "docs/HIA_SELFHOST_CORE_SUPPORT.json"}}})
        self.git(self.source, "add", ".")
        self.commit(self.source, "source custody fixture")
        self.source_sha = self.git(self.source, "rev-parse", "HEAD")
        self.source_tree = self.git(self.source, "rev-parse", "HEAD^{tree}")
        self.published = self.root / "published"
        subprocess.run(["git", "clone", "--shared", "--template=", "--quiet",
                        str(self.source), str(self.published)], check=True)
        self.base = self.published / distribution.PREFIX
        (self.base / "bin").mkdir(parents=True)
        (self.base / "evidence").mkdir()
        for name in (*distribution.ROOT_NAMES, distribution.ENTRY):
            path = self.base / "bin" / name
            path.write_bytes(b"non-executable bootstrap custody fixture: " + name.encode())
            path.chmod(0o755)
        self.write_json(self.base / "evidence/construction.json", {
            "scope": "non-executable custody fixture", "native_execution_claimed": False})
        self.manifest = {
            "schema": "hepta.hia.native-bootstrap-distribution.v1", "target": "linux-x86_64",
            "source": {"repository": "TrillionniumFoundation/Hepta", "commit": self.source_sha,
                       "tree": self.source_tree},
            "source_files": {name: self.row(self.source / name) for name in distribution.REQUIRED_SOURCES},
            "executables": {name: {"path": "bin/" + name, **self.row(self.base / "bin" / name)}
                            for name in (*distribution.ROOT_NAMES, distribution.ENTRY)},
            "evidence": {"evidence/construction.json": self.row(self.base / "evidence/construction.json")},
        }
        self.write_manifest()

    @staticmethod
    def git(root, *arguments):
        return subprocess.check_output(["git", "-C", str(root), *arguments], text=True).strip()

    def commit(self, root, message, *, amend=False):
        args = ["-c", "user.name=HIA custody fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", message]
        if amend:
            args.append("--amend")
        self.git(root, *args)

    @staticmethod
    def row(path):
        raw = path.read_bytes()
        return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}

    @staticmethod
    def write_json(path, value):
        path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

    def write_manifest(self):
        self.write_json(self.base / "manifest.json", self.manifest)
        self.git(self.published, "add", ".")
        previous = self.git(self.published, "rev-parse", "HEAD")
        self.commit(self.published, "distribution custody fixture", amend=previous != self.source_sha)
        self.distribution_sha = self.git(self.published, "rev-parse", "HEAD")

    def admit(self):
        return distribution.admit_distribution(self.source, self.published, self.source_sha, self.distribution_sha)

    def test_staged_bytes_are_read_back_from_F_D_not_a_forged_admission_report(self):
        staging = self.root / "staged"
        expected = distribution.stage_distribution(self.source, self.published, self.source_sha, self.distribution_sha, staging)
        actual, _ = distribution.admit_staged_distribution(self.source, self.published, self.source_sha, self.distribution_sha, staging)
        self.assertEqual(actual, expected)
        for target in (staging / distribution.ENTRY, staging / "bootstrap" / distribution.ROOT_NAMES[0],
                       staging / "source" / self.names[0]):
            original = target.read_bytes()
            target.chmod(0o600)
            target.write_bytes(b"self-reported replacement with a different source identity")
            target.chmod(0o400 if target.is_relative_to(staging / "source") else 0o500)
            with self.subTest(path=target), self.assertRaisesRegex(RuntimeError, "staged native"):
                distribution.admit_staged_distribution(self.source, self.published, self.source_sha, self.distribution_sha, staging)
            target.chmod(0o600)
            target.write_bytes(original)
            target.chmod(0o400 if target.is_relative_to(staging / "source") else 0o500)
        (staging / "untrusted-admission.json").write_text('{"status":"BOOTSTRAP_DISTRIBUTION_ADMITTED"}')
        with self.assertRaisesRegex(RuntimeError, "undeclared paths"):
            distribution.admit_staged_distribution(self.source, self.published, self.source_sha, self.distribution_sha, staging)

    def test_exact_pinned_distribution_stages_all_roots_entry_and_only_native_sources(self):
        output = self.root / "staged"
        binding = distribution.stage_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, output)
        self.assertEqual(binding["source"]["commit"], self.source_sha)
        self.assertEqual(binding["distribution"]["commit"], self.distribution_sha)
        self.assertEqual({p.name for p in (output / "bootstrap").iterdir()}, set(distribution.ROOT_NAMES))
        self.assertEqual((output / distribution.ENTRY).stat().st_mode & 0o777, 0o500)
        for name in self.names:
            self.assertEqual((output / "source" / name).read_bytes(), (self.source / name).read_bytes())
            self.assertEqual((output / "source" / name).stat().st_mode & 0o777, 0o400)
        self.assertFalse((output / "source/.git").exists())
        with self.assertRaisesRegex(RuntimeError, "fresh ordinary output"):
            distribution.stage_distribution(self.source, self.published,
                self.source_sha, self.distribution_sha, output)

    def test_source_tree_and_required_source_pins_cannot_be_rebound(self):
        self.manifest["source"]["tree"] = "0" * 40
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "exact frozen source and target"):
            self.admit()
        self.manifest["source"]["tree"] = self.source_tree
        first = sorted(distribution.REQUIRED_SOURCES)[0]
        self.manifest["source_files"][first]["sha256"] = "f" * 64
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "file differs from its manifest"):
            self.admit()

    def test_missing_root_or_undeclared_extra_file_is_refused(self):
        name = distribution.ROOT_NAMES[0]
        row = self.manifest["executables"].pop(name)
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "exactly seven initial roots"):
            self.admit()
        self.manifest["executables"][name] = row
        self.write_manifest()
        (self.base / "bin/unlisted").write_bytes(b"not a declared root")
        with self.assertRaisesRegex(RuntimeError, "missing or undeclared"):
            self.admit()

    def test_assume_unchanged_cannot_hide_executable_drift(self):
        relative = distribution.PREFIX + "/bin/" + distribution.ROOT_NAMES[0]
        self.git(self.published, "update-index", "--assume-unchanged", relative)
        (self.published / relative).write_bytes(b"different fixture bytes")
        self.assertEqual(self.git(self.published, "status", "--porcelain", "--untracked-files=no"), "")
        with self.assertRaisesRegex(RuntimeError, "file differs from its manifest"):
            self.admit()

    def test_symlinked_or_hardlinked_executable_is_refused(self):
        name = distribution.ROOT_NAMES[0]
        relative = distribution.PREFIX + "/bin/" + name
        path = self.published / relative
        original = path.read_bytes()
        outside = self.root / "outside"
        outside.write_bytes(original)
        self.git(self.published, "update-index", "--assume-unchanged", relative)
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "symbolic links"):
            self.admit()
        path.unlink()
        path.hardlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "file type or extent differs"):
            self.admit()

    def test_unsafe_evidence_paths_and_duplicate_manifest_keys_are_refused(self):
        self.manifest["evidence"] = {"../escape": self.row(self.base / "evidence/construction.json")}
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "unsafe relative path"):
            self.admit()
        path = self.base / "manifest.json"
        raw = path.read_text().rstrip()
        path.write_text(raw[:-1] + ',"target":"linux-x86_64"}\n')
        self.git(self.published, "add", ".")
        self.commit(self.published, "duplicate-key fixture", amend=True)
        self.distribution_sha = self.git(self.published, "rev-parse", "HEAD")
        with self.assertRaisesRegex(RuntimeError, "duplicate key"):
            self.admit()

    def test_roots_keep_64_MiB_and_current_entry_keeps_one_MiB_bounds(self):
        root = distribution.ROOT_NAMES[0]
        path = self.base / "bin" / root
        path.write_bytes(b"x" * (1024 * 1024 + 1))
        self.manifest["executables"][root].update(self.row(path))
        self.write_manifest()
        self.admit()
        for name, size in ((root, 64 * 1024 * 1024 + 1), (distribution.ENTRY, 1024 * 1024 + 1)):
            with self.subTest(name=name):
                original = self.manifest["executables"][name]["bytes"]
                self.manifest["executables"][name]["bytes"] = size
                self.write_manifest()
                with self.assertRaisesRegex(RuntimeError, "invalid file extent or pin"):
                    self.admit()
                self.manifest["executables"][name]["bytes"] = original

    def test_distribution_cannot_change_other_source_or_add_another_parent_generation(self):
        (self.published / "unrelated.txt").write_text("outside the sole distribution delta\n")
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "outside its sole added directory"):
            self.admit()
        self.git(self.published, "-c", "user.name=HIA custody fixture", "-c",
                 "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                 "commit", "--allow-empty", "-qm", "foreign parent generation")
        self.distribution_sha = self.git(self.published, "rev-parse", "HEAD")
        with self.assertRaisesRegex(RuntimeError, "direct child"):
            self.admit()

    def test_existing_report_is_not_overwritten_on_refusal(self):
        report = self.root / "retained.json"
        report.write_bytes(b"original retained outcome\n")
        with self.assertRaisesRegex(RuntimeError, "fresh ordinary admission report"):
            distribution.main(["--hepta", str(self.source), "--distribution", str(self.published),
                "--expected-hepta-source", self.source_sha, "--expected-distribution", self.distribution_sha,
                "--output", str(self.root / "staged"), "--report", str(report)])
        self.assertEqual(report.read_bytes(), b"original retained outcome\n")
        self.assertFalse((self.root / "staged").exists())


class CurrentNativeBootstrapDistributionTests(unittest.TestCase):
    """Small custody fixtures; a synthetic ELF is never executed or qualified.

    Only historical byte pins are replaced in this test namespace. Production
    admission retains the seven original pins; actual F/D readback exercises
    those unchanged pins separately without mocks.
    """
    git = staticmethod(NativeBootstrapDistributionTests.git)
    commit = NativeBootstrapDistributionTests.commit
    row = staticmethod(NativeBootstrapDistributionTests.row)
    write_json = staticmethod(NativeBootstrapDistributionTests.write_json)

    @staticmethod
    def elf(payload):
        size = 120 + len(payload)
        ident = b"\x7fELF\x02\x01\x01" + bytes(9)
        header = ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078,
            64, 0, 0, 64, 56, 1, 0, 0, 0)
        segment = struct.pack("<II6Q", 1, 5, 0, 0x400000, 0x400000, size, size, 4096)
        return header + segment + payload

    @staticmethod
    def pin(raw):
        return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.git(self.source, "init", "-q", "--template=", "--initial-branch=fixture")
        self.names = sorted(distribution.REQUIRED_SOURCES | distribution.FRONTEND_SOURCE_NAMES | {
            "docs/HIA_SELFHOST_CORE_SUPPORT.json", "examples/hia_bootstrap/cold_qualification_driver.hepta",
            "examples/hia_bootstrap/cold_sha256_nonalias.hepta"})
        for name in self.names:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"non-executable current source fixture: " + name.encode())
        self.author_name = "tools/generate_hia_cold_qualification_driver.py"
        author = self.source / self.author_name
        author.parent.mkdir()
        author.write_bytes(b'"""Independent source author fixture; never imported."""\n')
        self.write_json(self.source / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", {
            "schema": "hepta.hia.native-source-authority.v1", "paths": self.names})
        self.write_json(self.source / "docs/HIA_SELFHOST_CORE_SUPPORT.json", {
            "schema": "hepta.hia.selfhost-core-support.v1", "profile": "current-transport-fixture",
            "native_cold_qualification": {"schema": "hepta.hia.selfhost-cold-replay.v2"},
            "source_identity": {"files": {name: self.row(self.source / name)["sha256"]
                for name in self.names if name != "docs/HIA_SELFHOST_CORE_SUPPORT.json"}}})
        self.source_rows = {name: self.row(self.source / name) for name in self.names}
        initial = {name: self.elf(b"unexecuted historical root: " + name.encode())
                   for name in distribution.ROOT_NAMES}
        pins = {name: self.pin(raw) for name, raw in initial.items()}
        patcher = mock.patch.object(distribution, "HISTORICAL_ROOT_PINS", pins)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name, raw in initial.items():
            path = self.source / distribution.PREFIX / "bin" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o755)
        (self.source / distribution.PREFIX / "bin" / distribution.ENTRY).write_bytes(self.elf(b"old entry"))
        (self.source / distribution.PREFIX / "bin" / distribution.ENTRY).chmod(0o755)
        self.inherited_name = "evidence/unchanged-historical.json"
        evidence = self.source / distribution.PREFIX / self.inherited_name
        evidence.parent.mkdir()
        evidence.write_bytes(b'{"historical":true,"current_qualification":false}\n')
        (self.source / distribution.PREFIX / "manifest.json").write_bytes(b'{"historical_manifest":true}\n')
        front = self.source / distribution.FRONTEND_PREFIX
        (front / "bin").mkdir(parents=True)
        for name in distribution.FRONTEND_NAMES:
            (front / "bin" / name).write_bytes(self.elf(b"old frontend"))
            (front / "bin" / name).chmod(0o755)
        (front / "manifest.json").write_bytes(b'{"old_frontend_manifest":true}\n')
        (front / "sources.hiasxm").write_bytes(b"old source table")
        self.git(self.source, "add", ".")
        self.commit(self.source, "frozen current source fixture with inherited distribution")
        self.source_sha = self.git(self.source, "rev-parse", "HEAD")
        self.source_tree = self.git(self.source, "rev-parse", "HEAD^{tree}")
        self.published = self.root / "published"
        subprocess.run(["git", "clone", "--shared", "--template=", "--quiet",
                        str(self.source), str(self.published)], check=True)
        self.base = self.published / distribution.PREFIX
        self.front = self.published / distribution.FRONTEND_PREFIX
        driver_policy, native_sha = b"complete driver policy fixture", b"complete SHA fixture"
        driver = self.elf(b"driver wrapper" + driver_policy + native_sha)
        (self.base / "bin/hia-cold-qualification-driver").write_bytes(driver)
        (self.base / "bin" / distribution.ENTRY).write_bytes(self.elf(b"current source-rebuilt entry"))
        executables = {name: {"path": "bin/" + name, **self.row(self.base / "bin" / name)}
                       for name in (*distribution.ROOT_NAMES, distribution.ENTRY)}
        reference = lambda name: {"path": "/original/producer/" + name, **self.pin(name.encode())}
        self.manifest = {"schema": "hepta.hia.native-bootstrap-distribution.v1", "target": "linux-x86_64",
            "source": {"repository": "TrillionniumFoundation/Hepta", "commit": self.source_sha,
                       "tree": self.source_tree},
            "source_manifest": self.pin(distribution.native_source_manifest(self.source_rows)),
            "executables": executables,
            "historical_initial_root_source": copy.deepcopy(distribution.HISTORICAL_ROOT_SOURCE),
            "historical_initial_root_inputs": copy.deepcopy(pins),
            "current_root_derivation": {"name": "hia-cold-qualification-driver",
                "source_path": "examples/hia_bootstrap/cold_qualification_driver.hepta",
                "source": self.source_rows["examples/hia_bootstrap/cold_qualification_driver.hepta"],
                "policy": self.pin(driver_policy), "sha256_flat": self.pin(native_sha),
                "product": self.pin(driver), "native_packer": reference("native-packer"),
                "independent_reference_author": {"path": "/original/source/" + self.author_name,
                                                  **self.row(author)},
                "independent_complete_byte_comparison": True, "whole_cold_qualification_claimed": False},
            "construction": {"scope": "original_seven_stage_native_construction_only",
                "original_root_count": 7, "bootstrap_executable_count": 8, "additional_trust_roots": 0,
                "eighth_entry_source_rebuilt_equal": True, "all_seven_current_roots_source_rebuilt_equal": True,
                "whole_cold_qualified": False, "whole_native_delivery_qualified": False,
                "reports": {name: reference(name) for name in ("preseed", "preparation", "construction")}}}
        wheel_policy, frontend_policy = b"complete wheel fixture", b"complete distribution fixture"
        wheel = self.elf(b"wheel wrapper" + wheel_policy)
        (self.front / "bin/hia-subprocess-wheel").write_bytes(wheel)
        order = [*distribution.ROOT_NAMES, distribution.ENTRY, "hia-subprocess-wheel"]
        digests = [executables[name]["sha256"] for name in order[:-1]] + [self.pin(wheel)["sha256"]]
        table = b"".join(bytes.fromhex(value) for value in digests)
        entry = self.elf(bytes(56) + table + b"entry gap" + frontend_policy + native_sha)
        (self.front / "bin/hia-native-distribution").write_bytes(entry)
        native_sources = {name: self.source_rows[name] for name in distribution.FRONTEND_SOURCE_NAMES}
        (self.front / "sources.hiasxm").write_bytes(distribution.native_source_manifest(native_sources))
        self.frontend = {"schema": "hepta.hia.native-distribution-frontend.v1", "target": "linux-x86_64",
            "entry_protocol": "hepta.hia.native-distribution-build.v1",
            "cold_only_protocol": "hepta.hia.native-distribution-cold.v1",
            "executables": {name: {"path": "bin/" + name, "mode": 0o500,
                **self.row(self.front / "bin" / name)} for name in distribution.FRONTEND_NAMES},
            "bootstrap": {}, "entry_binding": {"order": order, "sha256": digests, "table_offset": 176},
            "native_sources": native_sources, "source_manifest": {"path": "sources.hiasxm",
                **self.row(self.front / "sources.hiasxm")},
            "native_policy": self.pin(frontend_policy), "native_sha": self.pin(native_sha),
            "subprocess_policy": self.pin(wheel_policy),
            "construction": {"method": "seven-seed-native-assembly-projector-backend-packer",
                "root_names": list(distribution.ROOT_NAMES), "root_count": 7,
                "bootstrap_publication_count_unchanged": 8, "additional_trust_roots": 0,
                "independent_rebuilds": 2, "complete_product_bytes_equal": True,
                "native_packer_and_binder_executed": True,
                "target_or_successor_compiler_used_for_compilation": False,
                "source_and_inputs_unchanged": True,
                "receipts": [self.pin(b"first receipt"), self.pin(b"second receipt")]},
            "whole_cold_qualified": False, "whole_native_distribution_qualified": False}
        self.write_manifest()

    def write_manifest(self, *, update_frontend_binding=True):
        self.write_json(self.base / "manifest.json", self.manifest)
        if update_frontend_binding:
            self.frontend["bootstrap"] = {"manifest": self.row(self.base / "manifest.json"), "executables": {
                name: {key: row[key] for key in ("bytes", "sha256")}
                for name, row in self.manifest["executables"].items()}}
        self.write_json(self.front / "manifest.json", self.frontend)
        self.git(self.published, "add", ".")
        previous = self.git(self.published, "rev-parse", "HEAD")
        self.commit(self.published, "current distribution fixture", amend=previous != self.source_sha)
        self.distribution_sha = self.git(self.published, "rev-parse", "HEAD")

    def admit(self):
        return distribution.admit_distribution(self.source, self.published, self.source_sha, self.distribution_sha)

    def test_current_replacement_stages_exact_sources_and_preserves_historical_evidence(self):
        before = (self.base / self.inherited_name).read_bytes()
        stage = self.root / "staged"
        expected = distribution.stage_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, stage)
        actual, sources = distribution.admit_staged_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, stage)
        self.assertEqual(actual, expected)
        self.assertEqual(set(sources), set(self.names))
        self.assertNotIn(self.author_name, sources)
        self.assertEqual(expected["native_source_manifest"], self.manifest["source_manifest"])
        self.assertEqual(expected["current_export"]["frontend"]["native_sources"], self.frontend["native_sources"])
        self.assertFalse(expected["current_export"]["fresh_native_cold_qualified"])
        self.assertFalse(expected["current_export"]["whole_native_qualified"])
        self.assertEqual((self.base / self.inherited_name).read_bytes(), before)
        for name in self.names:
            self.assertEqual((stage / "source" / name).read_bytes(), (self.source / name).read_bytes())
            self.assertEqual((stage / "source" / name).stat().st_mode & 0o7777, 0o400)
        self.assertEqual((stage / distribution.ENTRY).stat().st_mode & 0o7777, 0o500)
        leaf = stage / "source" / self.names[0]
        leaf.chmod(0o600)
        leaf.write_bytes(b"different actual staged source")
        leaf.chmod(0o400)
        with self.assertRaisesRegex(RuntimeError, "staged native source"):
            distribution.admit_staged_distribution(self.source, self.published,
                self.source_sha, self.distribution_sha, stage)

    def test_mixed_or_extra_current_format_fields_do_not_fall_back_to_history(self):
        for key in ("source_files", "evidence", "unrecognized"):
            with self.subTest(key=key):
                self.manifest[key] = {}
                self.write_manifest()
                with self.assertRaisesRegex(RuntimeError, "current bootstrap distribution"):
                    self.admit()
                del self.manifest[key]

    def test_all_native_sources_bind_the_complete_hiasxm_manifest(self):
        original = copy.deepcopy(self.manifest["source_manifest"])
        for replacement in (self.pin(distribution.native_source_manifest({
                name: row for name, row in self.source_rows.items() if name != self.names[0]})),
                {"bytes": original["bytes"], "sha256": "f" * 64}):
            self.manifest["source_manifest"] = replacement
            self.write_manifest()
            with self.assertRaisesRegex(RuntimeError, "source manifest differs"):
                self.admit()
        self.manifest["source_manifest"] = original
        self.write_manifest()
        name = "examples/hia_bootstrap/selfhost.hepta"
        self.git(self.source, "update-index", "--assume-unchanged", name)
        (self.source / name).write_bytes(b"hidden drift of actual source")
        with self.assertRaisesRegex(RuntimeError, "source contract"):
            self.admit()

    def test_frontend_source_table_and_all_fourteen_source_pins_are_bound(self):
        original = copy.deepcopy(self.frontend)
        name = sorted(distribution.FRONTEND_SOURCE_NAMES)[0]
        self.frontend["native_sources"][name]["sha256"] = "f" * 64
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "actual frozen source"):
            self.admit()
        self.frontend = copy.deepcopy(original)
        del self.frontend["native_sources"][name]
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "source domain differs"):
            self.admit()
        self.frontend = copy.deepcopy(original)
        path = self.front / "sources.hiasxm"
        path.write_bytes(path.read_bytes() + b"undeclared trailing data")
        self.frontend["source_manifest"].update(self.row(path))
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "source table differs"):
            self.admit()

    def test_frontend_requires_rolling_sha_even_when_nonrolling_is_frozen(self):
        rolling = "examples/hia_bootstrap/cold_sha256_nonalias_rolling.hepta"
        nonrolling = "examples/hia_bootstrap/cold_sha256_nonalias.hepta"
        original = copy.deepcopy(self.frontend["native_sources"])
        self.assertEqual(len(original), 14)
        self.assertIn(rolling, original)
        self.assertNotIn(nonrolling, original)
        self.assertIn(nonrolling, self.source_rows)
        self.admit()
        without_rolling = {name: row for name, row in original.items() if name != rolling}
        cases = {
            "substituted_frozen_nonrolling": {**without_rolling, nonrolling: self.source_rows[nonrolling]},
            "missing_rolling": without_rolling,
            "both_frozen_sha_policies": {**original, nonrolling: self.source_rows[nonrolling]},
        }
        for label, rows in cases.items():
            with self.subTest(case=label):
                self.frontend["native_sources"] = rows
                table = self.front / "sources.hiasxm"
                table.write_bytes(distribution.native_source_manifest(rows))
                self.frontend["source_manifest"].update(self.row(table))
                self.write_manifest()
                # Every substituted row and the rewritten source table are
                # correctly pinned to F; the exact construction domain rejects.
                with self.assertRaisesRegex(RuntimeError, "source domain differs"):
                    self.admit()

    def test_frontend_manifest_link_and_actual_embedded_table_cannot_be_rebound(self):
        self.frontend["bootstrap"]["manifest"]["sha256"] = "f" * 64
        self.write_manifest(update_frontend_binding=False)
        with self.assertRaisesRegex(RuntimeError, "exact bootstrap manifest"):
            self.admit()
        self.write_manifest()
        entry = self.front / "bin/hia-native-distribution"
        raw = bytearray(entry.read_bytes())
        raw[176] ^= 1
        entry.write_bytes(raw)
        self.frontend["executables"]["hia-native-distribution"].update(self.row(entry))
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "complete nine-input SHA table"):
            self.admit()

    def test_native_policy_tail_is_checked_after_whole_product_pin_changes(self):
        path = self.front / "bin/hia-native-distribution"
        raw = bytearray(path.read_bytes())
        raw[-1] ^= 1
        path.write_bytes(raw)
        self.frontend["executables"]["hia-native-distribution"].update(self.row(path))
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "complete native policy images"):
            self.admit()

    def test_current_driver_source_author_product_and_policy_are_bound(self):
        original = copy.deepcopy(self.manifest["current_root_derivation"])
        for field in ("source", "independent_reference_author", "product", "policy"):
            self.manifest["current_root_derivation"] = copy.deepcopy(original)
            self.manifest["current_root_derivation"][field]["sha256"] = "f" * 64
            self.write_manifest()
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "current driver"):
                self.admit()

    def test_current_construction_cannot_claim_whole_cold_or_extra_trust_roots(self):
        cases = ((self.manifest["construction"], "whole_cold_qualified", True),
                 (self.manifest["construction"], "whole_native_delivery_qualified", True),
                 (self.manifest["construction"], "additional_trust_roots", 1),
                 (self.frontend, "whole_cold_qualified", True),
                 (self.frontend, "whole_native_distribution_qualified", True),
                 (self.frontend["construction"], "target_or_successor_compiler_used_for_compilation", True))
        for owner, key, value in cases:
            previous = owner[key]
            owner[key] = value
            self.write_manifest()
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "scope|claim|schema"):
                self.admit()
            owner[key] = previous

    def test_current_elves_and_unreplaced_original_root_pins_are_required(self):
        name = distribution.ROOT_NAMES[0]
        path = self.base / "bin" / name
        path.write_bytes(self.elf(b"different original trusted root"))
        self.manifest["executables"][name].update(self.row(path))
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "unreplaced original trust root"):
            self.admit()

    def test_frontend_rejects_foreign_machine_or_hosted_interpreter(self):
        path = self.front / "bin/hia-native-distribution"
        original = path.read_bytes()
        for offset, encoding, value in ((18, "<H", 183), (64, "<I", 3)):
            raw = bytearray(original)
            struct.pack_into(encoding, raw, offset, value)
            path.write_bytes(raw)
            self.frontend["executables"]["hia-native-distribution"].update(self.row(path))
            self.write_manifest()
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "ELF"):
                self.admit()

    def test_current_directories_reject_untracked_members_and_symbolic_or_hard_links(self):
        extra = self.front / "undeclared-empty-directory"
        extra.mkdir()
        with self.assertRaisesRegex(RuntimeError, "missing or undeclared"):
            self.admit()
        extra.rmdir()
        path = self.front / "bin/hia-native-distribution"
        outside = self.root / "outside"
        outside.write_bytes(path.read_bytes())
        outside.chmod(0o755)
        self.git(self.published, "update-index", "--assume-unchanged",
                 distribution.FRONTEND_PREFIX + "/bin/hia-native-distribution")
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "symbolic links"):
            self.admit()
        path.unlink()
        path.hardlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "file type or extent"):
            self.admit()

    def test_inherited_evidence_and_files_outside_thirteen_paths_are_immutable(self):
        (self.base / self.inherited_name).write_bytes(b"historical evidence rewritten as current success")
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "outside its thirteen"):
            self.admit()

    def test_current_parent_and_git_executable_modes_are_required(self):
        path = self.front / "bin/hia-native-distribution"
        path.chmod(0o644)
        self.write_manifest()
        with self.assertRaisesRegex(RuntimeError, "executable modes"):
            self.admit()
        path.chmod(0o755)
        self.write_manifest()
        self.git(self.published, "-c", "user.name=HIA custody fixture", "-c",
                 "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                 "commit", "--allow-empty", "-qm", "foreign generation")
        self.distribution_sha = self.git(self.published, "rev-parse", "HEAD")
        with self.assertRaisesRegex(RuntimeError, "direct child"):
            self.admit()


if __name__ == "__main__":
    unittest.main()
