#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic Git/source custody controls; no fixture is a native executable."""
from hashlib import sha256
import copy
import struct
from unittest import mock
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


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


class SourceDerivedBootstrapDistributionTests(unittest.TestCase):
    """Synthetic, non-executing custody fixtures for the current profile.

    Only the seven historical-image constants are substituted in this class.
    Git ancestry, all physical files, both manifests, binary tables and source
    contracts are validated by the real admission functions. Actual unmodified
    F/D distributions are exercised separately; these bytes are never executed.
    """
    git = staticmethod(NativeBootstrapDistributionTests.git)
    commit = NativeBootstrapDistributionTests.commit
    row = staticmethod(NativeBootstrapDistributionTests.row)
    write_json = staticmethod(NativeBootstrapDistributionTests.write_json)
    sha_source = "examples/hia_bootstrap/cold_sha256_nonalias.hepta"

    @staticmethod
    def binary_manifest(rows):
        out = bytearray(b"HIASXM01" + struct.pack("<QQQ", len(rows), 1, 0))
        for name, row in sorted(rows.items()):
            raw = name.encode("ascii")
            out += struct.pack("<QQ", len(raw), row["bytes"])
            out += bytes.fromhex(row["sha256"]) + raw
        return bytes(out)

    @staticmethod
    def image(label, prefix_size=128, tail=b""):
        # Valid class/machine labels with deliberately no executable code.
        raw = bytearray(prefix_size)
        raw[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<H", raw, 18, 62)
        raw[32:32+len(label)] = label.encode("ascii")
        return bytes(raw) + tail

    @staticmethod
    def pin_bytes(raw):
        return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.git(self.source, "init", "-q", "--template=", "--initial-branch=fixture")
        self.derived = distribution.derived
        self.front_sources = (set(self.derived.FRONT_NATIVE_SOURCES)
            - {"examples/hia_bootstrap/cold_sha256_nonalias.hepta"}) | {self.sha_source}
        self.names = sorted(distribution.REQUIRED_SOURCES
            | self.front_sources
            | {"docs/HIA_SELFHOST_CORE_SUPPORT.json",
               "examples/hia_bootstrap/cold_qualification_driver.hepta"})
        for name in self.names:
            p = self.source / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"explicit non-executing native source fixture: " + name.encode())
            p.chmod(0o644)
        self.write_json(self.source / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", {
            "schema": "hepta.hia.native-source-authority.v1", "paths": self.names})
        self.native = {
            "schema": "hepta.hia.selfhost-cold-replay.v2",
            "qualification_wall_limit_seconds": 180, "cleanup_wall_limit_seconds": 3,
            "checks": sorted(self.derived.COLD_CHECKS),
            "scheduler": {"archive_workers": 1, "max_pending_archives": 2,
                          "max_unsealed_phases": 4, "phase_workers": 2},
            "phase_plan_catalog": [{"id": "non-executing-fixture-" + str(i),
                "node_count": 479823 if i == 59 else 1,
                "plan_sha256": sha256(("non-executing-phase-"+str(i)).encode()).hexdigest()}
                for i in range(60)]}
        self.write_json(self.source / "docs/HIA_SELFHOST_CORE_SUPPORT.json", {
            "schema": "hepta.hia.selfhost-core-support.v1", "profile": "non-executing-current-custody-fixture",
            "native_cold_qualification": self.native,
            "source_identity": {"files": {name: self.row(self.source / name)["sha256"]
                for name in self.names if name != "docs/HIA_SELFHOST_CORE_SUPPORT.json"}}})
        author = self.source / "tools/generate_hia_cold_qualification_driver.py"
        author.parent.mkdir()
        author.write_text("# Explicit non-executing author identity fixture.\n")
        for name, mode in self.derived.DELIVERY.items():
            p = self.source / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"preceding inherited delivery fixture")
            p.chmod(0o755 if mode == "100755" else 0o644)
        for name in self.derived.HISTORICAL_EVIDENCE:
            p=self.source/name
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(b"explicit retained historical record, no current qualification")
        self.git(self.source, "add", ".")
        self.commit(self.source, "frozen source with preceding delivery fixture")
        self.source_sha = self.git(self.source, "rev-parse", "HEAD")
        self.source_tree = self.git(self.source, "rev-parse", "HEAD^{tree}")
        self.published = self.root / "published"
        subprocess.run(["git", "clone", "--no-hardlinks", "--template=", "--quiet",
                        str(self.source), str(self.published)], check=True)
        boot_prefix, front_prefix = self.derived.BOOT, self.derived.FRONT
        self.base = self.published / boot_prefix
        self.frontbase = self.published / front_prefix
        self.sha_flat = b"synthetic complete SHA policy; not native code"
        self.driver_policy = b"synthetic complete driver policy; not native code"
        self.front_policy = b"synthetic complete distribution policy; not native code"
        self.wheel_policy = b"synthetic complete subprocess policy; not native code"
        products = {name: self.image(name) for name in (*distribution.ROOT_NAMES, distribution.ENTRY)}
        products[self.derived.DRIVER] = self.image("current driver", tail=self.driver_policy+self.sha_flat)
        for name, raw in products.items():
            (self.base / "bin" / name).write_bytes(raw)
        self.historical = {name: self.pin_bytes(products[name]) for name in distribution.ROOT_NAMES}
        self.historical[self.derived.DRIVER] = self.pin_bytes(b"preceding independent driver fixture")
        patch = mock.patch.object(self.derived, "HISTORICAL_ROOTS", self.historical)
        patch.start()
        self.addCleanup(patch.stop)
        self.source_rows = {name: self.row(self.source/name) for name in self.names}
        origin = "/original-build-fixture"
        self.boot = {
            "schema": "hepta.hia.native-bootstrap-distribution.v1", "target": "linux-x86_64",
            "source": {"repository": "TrillionniumFoundation/Hepta",
                       "commit": self.source_sha, "tree": self.source_tree},
            "source_manifest": self.pin_bytes(self.binary_manifest(self.source_rows)),
            "executables": {name: {"path": "bin/"+name, **self.pin_bytes(raw)}
                            for name, raw in products.items()},
            "historical_initial_root_source": dict(self.derived.HISTORICAL_SOURCE),
            "historical_initial_root_inputs": copy.deepcopy(self.historical),
            "construction": {
                "scope": "original_seven_stage_native_construction_only", "original_root_count": 7,
                "bootstrap_executable_count": 8, "additional_trust_roots": 0,
                "eighth_entry_source_rebuilt_equal": True,
                "all_seven_current_roots_source_rebuilt_equal": True,
                "whole_cold_qualified": False, "whole_native_delivery_qualified": False,
                "reports": {name: {"path": origin+"/"+suffix,
                    **self.pin_bytes(("non-executing reference "+name).encode())}
                    for name, suffix in (("construction", "build/qualification.json"),
                        ("preparation", "preparation/report.json"), ("preseed", "preseed/report.json"))}},
            "current_root_derivation": {
                "name": self.derived.DRIVER,
                "source_path": "examples/hia_bootstrap/cold_qualification_driver.hepta",
                "source": self.source_rows["examples/hia_bootstrap/cold_qualification_driver.hepta"],
                "policy": self.pin_bytes(self.driver_policy), "sha256_flat": self.pin_bytes(self.sha_flat),
                "product": self.pin_bytes(products[self.derived.DRIVER]),
                "native_packer": {"path": origin+"/preseed/products/cold_qualification_driver_packer-v1.tool",
                                  **self.pin_bytes(b"non-executing packer reference")},
                "independent_reference_author": {"path": "/original-source/tools/generate_hia_cold_qualification_driver.py",
                                                 **self.row(author)},
                "independent_complete_byte_comparison": True, "whole_cold_qualification_claimed": False}}
        wheel = self.image("subprocess wheel", tail=self.wheel_policy)
        (self.frontbase/"bin/hia-subprocess-wheel").write_bytes(wheel)
        native_rows = {name: self.source_rows[name] for name in self.front_sources}
        sm = self.binary_manifest(native_rows)
        (self.frontbase/"sources.hiasxm").write_bytes(sm)
        order = [*distribution.ROOT_NAMES, distribution.ENTRY, "hia-subprocess-wheel"]
        pins = [self.boot["executables"][name]["sha256"] for name in order[:-1]] + [self.pin_bytes(wheel)["sha256"]]
        entry = bytearray(self.image("frontend entry", prefix_size=1152, tail=self.front_policy+self.sha_flat))
        entry[832:832+9*32] = b"".join(bytes.fromhex(x) for x in pins)
        (self.frontbase/"bin/hia-native-distribution").write_bytes(entry)
        self.front = {
            "schema": "hepta.hia.native-distribution-frontend.v1", "target": "linux-x86_64",
            "bootstrap": {"manifest": {}, "executables": {n: self.pin_bytes(b) for n,b in products.items()}},
            "entry_protocol": "hepta.hia.native-distribution-build.v1",
            "cold_only_protocol": "hepta.hia.native-distribution-cold.v1",
            "whole_cold_qualified": False, "whole_native_distribution_qualified": False,
            "construction": {
                "method": "seven-seed-native-assembly-projector-backend-packer",
                "root_names": list(distribution.ROOT_NAMES), "root_count": 7,
                "bootstrap_publication_count_unchanged": 8, "additional_trust_roots": 0,
                "independent_rebuilds": 2, "complete_product_bytes_equal": True,
                "native_packer_and_binder_executed": True, "source_and_inputs_unchanged": True,
                "target_or_successor_compiler_used_for_compilation": False,
                "receipts": [self.pin_bytes(b"non-executing receipt one"),
                             self.pin_bytes(b"non-executing receipt two")]},
            "executables": {name: {"path": "bin/"+name, "mode": 0o500,
                **self.row(self.frontbase/"bin"/name)}
                for name in ("hia-native-distribution", "hia-subprocess-wheel")},
            "entry_binding": {"order": order, "sha256": pins, "table_offset": 832},
            "source_manifest": {"path": "sources.hiasxm", **self.pin_bytes(sm)},
            "native_sources": native_rows, "native_policy": self.pin_bytes(self.front_policy),
            "native_sha": self.pin_bytes(self.sha_flat), "subprocess_policy": self.pin_bytes(self.wheel_policy)}
        self.write_manifests()
        self.original_boot = copy.deepcopy(self.boot)
        self.original_front = copy.deepcopy(self.front)
        self.original_payloads = {name: (self.published/name).read_bytes() for name in self.derived.DELIVERY}

    def write_manifests(self):
        self.write_json(self.base/"manifest.json", self.boot)
        self.front["bootstrap"]["manifest"] = self.row(self.base/"manifest.json")
        self.write_json(self.frontbase/"manifest.json", self.front)
        self.git(self.published, "add", ".")
        self.commit(self.published, "current source-derived custody fixture",
                    amend=self.git(self.published, "rev-parse", "HEAD") != self.source_sha)
        self.distribution_sha = self.git(self.published, "rev-parse", "HEAD")

    def reset_payloads(self):
        self.boot = copy.deepcopy(self.original_boot)
        self.front = copy.deepcopy(self.original_front)
        for name, raw in self.original_payloads.items():
            p = self.published/name
            p.write_bytes(raw)
            p.chmod(0o755 if self.derived.DELIVERY[name] == "100755" else 0o644)

    def admit(self):
        return distribution.admit_distribution(self.source, self.published,
                                               self.source_sha, self.distribution_sha)

    def test_complete_delivery_is_admitted_but_only_original_eight_are_staged(self):
        output = self.root/"staged"
        binding = distribution.stage_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, output)
        self.assertEqual(set(binding["delivered_files"]), set(self.derived.DELIVERY))
        self.assertEqual(binding["delivered_executable_count"], 10)
        self.assertEqual(binding["staging_execution_authority"]["executable_count"], 8)
        self.assertFalse(binding["construction_reference_files_read"])
        self.assertFalse(binding["fresh_native_cold_qualified"])
        self.assertFalse(binding["whole_native_qualified"])
        self.assertEqual(binding["native_source_manifest"], self.boot["source_manifest"])
        self.assertNotEqual(binding["source_manifest_sha256"], self.boot["source_manifest"]["sha256"])
        self.assertEqual({p.name for p in (output/"bootstrap").iterdir()}, set(distribution.ROOT_NAMES))
        again, rows = distribution.admit_staged_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, output)
        self.assertEqual(again, binding)
        self.assertEqual(set(rows), set(self.names))
        self.assertFalse((output/"native").exists())


    def test_retained_predecessor_evidence_cannot_change_or_serve_as_current_proof(self):
        self.assertEqual(len(self.admit()[0]["retained_historical_evidence"]), 6)
        self.assertFalse(self.admit()[0]["retained_history_is_current_construction_evidence"])
        name=sorted(self.derived.HISTORICAL_EVIDENCE)[0]
        (self.published/name).write_bytes(b"replacement old evidence")
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError,"outside the thirteen"):
            self.admit()

    def test_D_cannot_change_source_or_insert_an_extra_parent_generation(self):
        (self.published/"unrelated.txt").write_text("source changed outside fixed thirteen paths\n")
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError, "outside the thirteen"):
            self.admit()
        self.git(self.published, "-c", "user.name=HIA fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "extra parent")
        self.distribution_sha = self.git(self.published, "rev-parse", "HEAD")
        with self.assertRaisesRegex(RuntimeError, "direct child"):
            self.admit()

    def test_extra_tracked_delivery_and_untracked_directory_are_refused(self):
        (self.frontbase/"undeclared").mkdir()
        with self.assertRaisesRegex(RuntimeError, "undeclared delivery directory"):
            self.admit()
        (self.frontbase/"undeclared").rmdir()
        (self.frontbase/"extra").write_bytes(b"not one of thirteen")
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError, "unexpected delivery inventory"):
            self.admit()

    def test_both_manifests_bind_exact_F_and_all_source_manifest_bytes(self):
        for which in ("source", "bootstrap-binary", "frontend-binary", "frontend-source-row"):
            with self.subTest(which=which):
                self.reset_payloads()
                if which == "source":
                    self.boot["source"]["tree"] = "f"*40
                elif which == "bootstrap-binary":
                    self.boot["source_manifest"]["sha256"] = "f"*64
                elif which == "frontend-binary":
                    p = self.frontbase/"sources.hiasxm"
                    p.write_bytes(p.read_bytes()+b"trailing data")
                    self.front["source_manifest"].update(self.row(p))
                else:
                    first = sorted(self.front["native_sources"])[0]
                    self.front["native_sources"][first]["sha256"] = "f"*64
                self.write_manifests()
                with self.assertRaises(RuntimeError):
                    self.admit()

    def test_complete_native_sources_and_ten_ELFs_are_physically_bound_to_Git(self):
        for root, name in ((self.source, self.names[0]),
                           (self.published, self.derived.BOOT+"/bin/"+distribution.ROOT_NAMES[0]),
                           (self.published, self.derived.FRONT+"/bin/hia-native-distribution")):
            with self.subTest(path=name):
                p=root/name; old=p.read_bytes()
                self.git(root, "update-index", "--assume-unchanged", name)
                try:
                    p.write_bytes(old+b"hidden replacement")
                    self.assertEqual(self.git(root,"status","--porcelain","--untracked-files=no"), "")
                    with self.assertRaises(RuntimeError):
                        self.admit()
                finally:
                    p.write_bytes(old)
                    self.git(root,"update-index","--no-assume-unchanged",name)

    def test_executable_Git_mode_and_physical_protection_are_enforced(self):
        name = self.derived.FRONT+"/bin/hia-native-distribution"
        p=self.published/name
        p.chmod(0o775)
        with self.assertRaisesRegex(RuntimeError, "unsafe physical"):
            self.admit()
        p.chmod(0o644)
        self.git(self.published,"add",name)
        self.commit(self.published,"non-executable delivery mode",amend=True)
        self.distribution_sha=self.git(self.published,"rev-parse","HEAD")
        with self.assertRaisesRegex(RuntimeError,"Git mode"):
            self.admit()

    def test_hardlinks_and_symlinks_cannot_replace_a_delivered_payload(self):
        name=self.derived.FRONT+"/sources.hiasxm";p=self.published/name
        other=self.root/"copy";other.write_bytes(p.read_bytes())
        self.git(self.published,"update-index","--assume-unchanged",name)
        p.unlink();p.symlink_to(other)
        with self.assertRaisesRegex(RuntimeError,"symbolic links"):
            self.admit()
        p.unlink();p.hardlink_to(other)
        with self.assertRaisesRegex(RuntimeError,"file type or extent"):
            self.admit()

    def test_driver_source_author_policy_SHA_and_construction_origin_are_bound(self):
        for which in ("source", "product", "author", "policy", "sha256_flat", "packer-origin"):
            with self.subTest(which=which):
                self.reset_payloads()
                d=self.boot["current_root_derivation"]
                if which=="author":
                    d["independent_reference_author"]["sha256"]="f"*64
                elif which=="packer-origin":
                    d["native_packer"]["path"]="/foreign/preseed/products/cold_qualification_driver_packer-v1.tool"
                else:
                    d[which]["sha256"]="f"*64
                self.write_manifests()
                with self.assertRaises(RuntimeError):
                    self.admit()

    def test_current_construction_never_claims_whole_qualification_or_more_trust_roots(self):
        variants = [("whole_cold_qualified", True), ("whole_native_delivery_qualified", True),
                    ("additional_trust_roots", 1), ("original_root_count", True),
                    ("bootstrap_executable_count", 9), ("all_seven_current_roots_source_rebuilt_equal", 1)]
        for field,value in variants:
            with self.subTest(field=field):
                self.reset_payloads();self.boot["construction"][field]=value
                self.write_manifests()
                with self.assertRaises(RuntimeError):
                    self.admit()
        self.reset_payloads()
        self.boot["construction"]["reports"]["preseed"]["path"]="/foreign/preseed/report.json"
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError,"report roots differ"):
            self.admit()

    def test_frontend_actual_nine_role_table_is_checked_after_outer_pins_match(self):
        p=self.frontbase/"bin/hia-native-distribution"
        b=bytearray(p.read_bytes());b[832]^=1;p.write_bytes(b)
        self.front["executables"]["hia-native-distribution"].update(self.row(p))
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError,"actual entry table"):
            self.admit()
        self.reset_payloads();self.front["entry_binding"]["table_offset"]=833
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError,"order, pins or offset"):
            self.admit()

    def test_frontend_embedded_policies_all_source_rows_and_receipts_remain_strict(self):
        variants = [("native_policy","sha256","f"*64), ("native_sha","sha256","f"*64),
                    ("subprocess_policy","sha256","f"*64)]
        for section,field,value in variants:
            with self.subTest(section=section):
                self.reset_payloads();self.front[section][field]=value;self.write_manifests()
                with self.assertRaises(RuntimeError):
                    self.admit()
        self.reset_payloads()
        self.front["construction"]["receipts"][1]=copy.deepcopy(self.front["construction"]["receipts"][0])
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError,"duplicate frontend"):
            self.admit()

    def test_unknown_hybrid_profile_cannot_enter_either_admission_domain(self):
        self.boot["source_files"]={}
        self.write_manifests()
        with self.assertRaises(RuntimeError):
            self.admit()

    def test_native_contract_keeps_original_180_3_14_60_and_479882_boundaries(self):
        self.derived.native_contract({"native_cold_qualification":self.native})
        mutations = [
            lambda n:n.update(qualification_wall_limit_seconds=181),
            lambda n:n.update(cleanup_wall_limit_seconds=True),
            lambda n:n["checks"].pop(),
            lambda n:n["phase_plan_catalog"].pop(),
            lambda n:n["phase_plan_catalog"][0].update(node_count=True),
            lambda n:n["phase_plan_catalog"][0].update(node_count=2),
            lambda n:n["scheduler"].update(archive_workers=True),
            lambda n:n["scheduler"].update(max_unsealed_phases=5)]
        for i, change in enumerate(mutations):
            with self.subTest(change=i):
                n=copy.deepcopy(self.native);change(n)
                with self.assertRaises(RuntimeError):
                    self.derived.native_contract({"native_cold_qualification":n})

    def test_current_staged_readmission_refuses_modified_source_or_added_frontend(self):
        out=self.root/"staged"
        distribution.stage_distribution(self.source,self.published,self.source_sha,self.distribution_sha,out)
        p=out/"source"/self.names[0];p.chmod(0o600);p.write_bytes(b"replaced");p.chmod(0o400)
        with self.assertRaisesRegex(RuntimeError,"staged native source"):
            distribution.admit_staged_distribution(self.source,self.published,self.source_sha,self.distribution_sha,out)
        p.chmod(0o600);p.write_bytes((self.source/self.names[0]).read_bytes());p.chmod(0o400)
        (out/"hia-native-distribution").write_bytes(b"undeclared executor")
        with self.assertRaisesRegex(RuntimeError,"undeclared paths"):
            distribution.admit_staged_distribution(self.source,self.published,self.source_sha,self.distribution_sha,out)


class RollingShaSourceDerivedBootstrapDistributionTests(SourceDerivedBootstrapDistributionTests):
    """Run the unchanged complete custody controls in the rolling-source domain."""
    sha_source = "examples/hia_bootstrap/cold_sha256_nonalias_rolling.hepta"

    def rewrite_front_source_manifest(self):
        path = self.frontbase / "sources.hiasxm"
        path.write_bytes(self.binary_manifest(self.front["native_sources"]))
        self.front["source_manifest"].update(self.row(path))
        self.write_manifests()

    def test_rolling_profile_is_explicit_and_does_not_grant_execution_qualification(self):
        binding, _ = self.admit()
        self.assertEqual(binding["frontend_native_source_profile"], "rolling-nonalias-sha256-v1")
        self.assertEqual(len(self.front["native_sources"]), 14)
        self.assertFalse(binding["fresh_native_cold_qualified"])
        self.assertFalse(binding["whole_native_qualified"])

    def test_hybrid_missing_and_unknown_source_inventory_are_refused(self):
        expanded = "examples/hia_bootstrap/cold_sha256_nonalias.hepta"
        for change in ("both", "neither", "unknown"):
            with self.subTest(change=change):
                self.reset_payloads()
                row = self.front["native_sources"][self.sha_source]
                if change == "both":
                    self.front["native_sources"][expanded] = dict(row)
                else:
                    del self.front["native_sources"][self.sha_source]
                    if change == "unknown":
                        self.front["native_sources"]["examples/hia_bootstrap/unreviewed_sha.hepta"] = dict(row)
                self.rewrite_front_source_manifest()
                with self.assertRaisesRegex(RuntimeError, "frontend native sources fields differ"):
                    self.admit()

    def test_outer_pins_cannot_relabel_or_substitute_the_rolling_source(self):
        for change in ("relabel", "digest"):
            with self.subTest(change=change):
                self.reset_payloads()
                if change == "relabel":
                    row = self.front["native_sources"].pop(self.sha_source)
                    self.front["native_sources"]["examples/hia_bootstrap/cold_sha256_nonalias.hepta"] = row
                else:
                    self.front["native_sources"][self.sha_source]["sha256"] = "f" * 64
                self.rewrite_front_source_manifest()
                with self.assertRaisesRegex(RuntimeError, "frontend native source differs"):
                    self.admit()

    def test_rolling_source_cannot_hide_changed_physical_bytes(self):
        self.git(self.source, "update-index", "--assume-unchanged", self.sha_source)
        path = self.source / self.sha_source
        path.write_bytes(path.read_bytes() + b"hidden rolling source replacement")
        self.assertEqual(self.git(self.source, "status", "--porcelain", "--untracked-files=no"), "")
        with self.assertRaises(RuntimeError):
            self.admit()


if __name__ == "__main__":
    unittest.main()
