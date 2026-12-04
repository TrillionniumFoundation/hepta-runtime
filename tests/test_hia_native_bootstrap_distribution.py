#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic Git/source custody controls; no fixture is a native executable."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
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


class CurrentNativeDistributionTests(unittest.TestCase):
    """Current transport fixtures contain inert bytes and never execute them."""

    git = staticmethod(NativeBootstrapDistributionTests.git)
    commit = NativeBootstrapDistributionTests.commit
    row = staticmethod(NativeBootstrapDistributionTests.row)
    write_json = staticmethod(NativeBootstrapDistributionTests.write_json)
    write_manifest = NativeBootstrapDistributionTests.write_manifest
    admit = NativeBootstrapDistributionTests.admit

    def setUp(self):
        NativeBootstrapDistributionTests.setUp(self)
        added = {"examples/hia_bootstrap/" + name + ".hepta" for name in (
            "cold_qualification_driver", "native_distribution_entry", "native_distribution_entry_packer",
            "native_distribution_entry_bind", "subprocess_wheel", "subprocess_wheel_packer")}
        self.names = sorted(set(self.names) | added)
        for name in added:
            (self.source / name).write_bytes(b"inert source fixture: " + name.encode())
        self.write_json(self.source / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", {
            "schema": "hepta.hia.native-source-authority.v1", "paths": self.names})
        self.write_json(self.source / "docs/HIA_SELFHOST_CORE_SUPPORT.json", {
            "schema": "hepta.hia.selfhost-core-support.v1", "profile": "current-custody-fixture",
            "native_cold_qualification": {"schema": "hepta.hia.selfhost-cold-replay.v2"},
            "source_identity": {"files": {name: sha256((self.source / name).read_bytes()).hexdigest()
                                for name in self.names if name != "docs/HIA_SELFHOST_CORE_SUPPORT.json"}}})
        self.write_delivery(self.source, self.source_sha, self.source_tree, b"old cold fixture")
        self.git(self.source, "add", ".")
        self.commit(self.source, "current source and previous inert distribution")
        self.source_sha = self.git(self.source, "rev-parse", "HEAD")
        self.source_tree = self.git(self.source, "rev-parse", "HEAD^{tree}")
        self.git(self.published, "reset", "--hard", self.source_sha)
        self.manifest, self.frontend = self.write_delivery(
            self.published, self.source_sha, self.source_tree, b"new cold fixture")
        self.write_manifest()

    def write_delivery(self, target, head, tree, cold):
        bootstrap = target / distribution.PREFIX
        frontend = target / distribution.FRONTEND_PREFIX
        for root in (bootstrap, frontend):
            (root / "bin").mkdir(parents=True, exist_ok=True)
        for name in distribution.RETAINED_BOOTSTRAP_EVIDENCE:
            path = bootstrap / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"retained historical inert fixture: " + name.encode())
        contents = {name: b"inert root fixture " + name.encode() for name in distribution.ROOT_NAMES}
        contents[distribution.ENTRY] = cold
        for name, raw in contents.items():
            path = bootstrap / "bin" / name
            path.write_bytes(raw)
            path.chmod(0o755)
        pin = lambda raw: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        rows = {name: self.row(self.source / name) for name in self.names}
        manifest = {
            "schema": "hepta.hia.native-bootstrap-distribution.v1", "target": "linux-x86_64",
            "source": {"repository": "TrillionniumFoundation/Hepta", "commit": head, "tree": tree},
            "source_manifest": pin(distribution.source_manifest_bytes(rows)),
            "executables": {name: {"path": "bin/" + name, **pin(raw)} for name, raw in contents.items()},
            "historical_initial_root_source": {"repository": "TrillionniumFoundation/Hepta",
                "commit": "5622dafbcfa10ad0c6f99214994ee7dcf71523e0",
                "tree": "3987d656b5baf0138abe2ad8500f798a72bd45f5"},
            "historical_initial_root_inputs": {name: pin(contents[name]) for name in distribution.ROOT_NAMES},
            "current_root_derivation": {"name": "hia-cold-qualification-driver",
                "source_path": "examples/hia_bootstrap/cold_qualification_driver.hepta",
                "source": rows["examples/hia_bootstrap/cold_qualification_driver.hepta"],
                "product": pin(contents["hia-cold-qualification-driver"]),
                "whole_cold_qualification_claimed": False},
            "construction": {"scope": "original_seven_stage_native_construction_only",
                "original_root_count": 7, "bootstrap_executable_count": 8, "additional_trust_roots": 0,
                "all_seven_current_roots_source_rebuilt_equal": True, "eighth_entry_source_rebuilt_equal": True,
                "whole_cold_qualified": False, "whole_native_delivery_qualified": False},
        }
        self.write_json(bootstrap / "manifest.json", manifest)
        helper = b"inert helper " + b"helper policy fixture"
        digests = [sha256(contents[name]).hexdigest() for name in (*distribution.ROOT_NAMES, distribution.ENTRY)]
        digests.append(sha256(helper).hexdigest())
        policy, native_sha = b"native policy fixture", b"native SHA fixture"
        entry = (b"inert non-executable frontend".ljust(832, b"\0")
                 + b"".join(bytes.fromhex(value) for value in digests) + policy + native_sha)
        products = {distribution.FRONTEND_ENTRY: entry, distribution.FRONTEND_HELPER: helper}
        for name, raw in products.items():
            path = frontend / "bin" / name
            path.write_bytes(raw)
            path.chmod(0o755)
        front_names = {"examples/hia_bootstrap/" + name + ".hepta" for name in (
            "native_distribution_entry", "native_distribution_entry_packer", "native_distribution_entry_bind",
            "subprocess_wheel", "subprocess_wheel_packer")}
        native_sources = {name: rows[name] for name in sorted(front_names)}
        table = distribution.source_manifest_bytes(native_sources)
        (frontend / "sources.hiasxm").write_bytes(table)
        front = {
            "schema": "hepta.hia.native-distribution-frontend.v1", "target": "linux-x86_64",
            "entry_protocol": "hepta.hia.native-distribution-build.v1",
            "cold_only_protocol": "hepta.hia.native-distribution-cold.v1",
            "whole_cold_qualified": False, "whole_native_distribution_qualified": False,
            "bootstrap": {"manifest": self.row(bootstrap / "manifest.json"),
                          "executables": {name: pin(raw) for name, raw in contents.items()}},
            "construction": {"method": "seven-seed-native-assembly-projector-backend-packer",
                "root_names": list(distribution.ROOT_NAMES), "root_count": 7,
                "bootstrap_publication_count_unchanged": 8, "additional_trust_roots": 0,
                "independent_rebuilds": 2, "complete_product_bytes_equal": True,
                "native_packer_and_binder_executed": True, "source_and_inputs_unchanged": True,
                "target_or_successor_compiler_used_for_compilation": False},
            "executables": {name: {"path": "bin/" + name, "mode": 0o500, **pin(raw)}
                            for name, raw in products.items()},
            "entry_binding": {"order": [*distribution.ROOT_NAMES, distribution.ENTRY, distribution.FRONTEND_HELPER],
                              "sha256": digests, "table_offset": 832},
            "native_policy": pin(policy), "native_sha": pin(native_sha),
            "subprocess_policy": pin(b"helper policy fixture"),
            "native_sources": native_sources, "source_manifest": {"path": "sources.hiasxm", **pin(table)},
        }
        self.write_json(frontend / "manifest.json", front)
        return manifest, front

    def refresh_published(self):
        self.write_json(self.published / distribution.FRONTEND_PREFIX / "manifest.json", self.frontend)
        self.write_manifest()

    def bind_current_bootstrap(self):
        self.write_json(self.base / "manifest.json", self.manifest)
        self.frontend["bootstrap"]["manifest"] = self.row(self.base / "manifest.json")
        self.refresh_published()

    def test_current_four_file_renewal_stages_and_rechecks_all_frozen_sources(self):
        staging = self.root / "staged"
        value = distribution.stage_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, staging)
        self.assertEqual(value["distribution_profile"], "four-file-current-renewal-v1")
        self.assertFalse(value["construction_receipts_read"])
        self.assertFalse(value["native_executed"])
        self.assertEqual(value["evidence"], {})
        retained = value["retained_historical_evidence"]
        self.assertEqual(set(retained["files"]), set(distribution.RETAINED_BOOTSTRAP_EVIDENCE))
        self.assertFalse(retained["current_construction_evidence"])
        self.assertFalse(retained["historical_pass_relabelled"])
        self.assertEqual(retained["source"], value["source"])
        observed, _ = distribution.admit_staged_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, staging)
        self.assertEqual(observed, value)
        for name in self.names:
            self.assertEqual((staging / "source" / name).read_bytes(), (self.source / name).read_bytes())

    def test_extra_source_change_and_changed_trust_root_are_refused(self):
        for name in ("examples/hia_bootstrap/cold_build_entry.hepta",
                     distribution.PREFIX + "/bin/" + distribution.ROOT_NAMES[0]):
            with self.subTest(name=name):
                original = (self.published / name).read_bytes()
                (self.published / name).write_bytes(original + b"changed")
                self.refresh_published()
                with self.assertRaisesRegex(RuntimeError, "exactly its four"):
                    self.admit()
                (self.published / name).write_bytes(original)
                self.refresh_published()

    def test_mixed_old_cold_entry_and_changed_path_domain_are_refused(self):
        name = distribution.PREFIX + "/bin/" + distribution.ENTRY
        (self.published / name).write_bytes((self.source / name).read_bytes())
        self.refresh_published()
        with self.assertRaisesRegex(RuntimeError, "exactly its four"):
            self.admit()
        (self.published / "new-unrelated-file").write_bytes(b"unrelated")
        self.refresh_published()
        with self.assertRaisesRegex(RuntimeError, "exactly its four"):
            self.admit()

    def test_full_source_manifest_pin_and_source_identity_are_required(self):
        original = self.manifest["source_manifest"]["sha256"]
        self.manifest["source_manifest"]["sha256"] = "a" * 64
        self.bind_current_bootstrap()
        with self.assertRaisesRegex(RuntimeError, "source manifest differs"):
            self.admit()
        self.manifest["source_manifest"]["sha256"] = original
        self.manifest["source"]["tree"] = "0" * 40
        self.bind_current_bootstrap()
        with self.assertRaisesRegex(RuntimeError, "exact frozen source"):
            self.admit()

    def test_frontend_must_bind_the_current_complete_bootstrap(self):
        self.frontend["bootstrap"]["manifest"]["sha256"] = "a" * 64
        self.refresh_published()
        with self.assertRaisesRegex(RuntimeError, "another bootstrap"):
            self.admit()

    def test_frontend_actual_nine_input_table_is_read(self):
        path = self.published / distribution.FRONTEND_PREFIX / "bin" / distribution.FRONTEND_ENTRY
        raw = bytearray(path.read_bytes())
        raw[832] ^= 1
        path.write_bytes(raw)
        self.frontend["executables"][distribution.FRONTEND_ENTRY].update(self.row(path))
        self.refresh_published()
        with self.assertRaisesRegex(RuntimeError, "complete nine-input"):
            self.admit()

    def test_frontend_complete_policy_bytes_are_read(self):
        path = self.published / distribution.FRONTEND_PREFIX / "bin" / distribution.FRONTEND_ENTRY
        raw = bytearray(path.read_bytes())
        raw[-1] ^= 1
        path.write_bytes(raw)
        self.frontend["executables"][distribution.FRONTEND_ENTRY].update(self.row(path))
        self.refresh_published()
        with self.assertRaisesRegex(RuntimeError, "policy bytes"):
            self.admit()

    def test_frontend_native_source_and_table_domains_are_required(self):
        name = sorted(self.frontend["native_sources"])[0]
        self.frontend["native_sources"][name]["sha256"] = "a" * 64
        self.refresh_published()
        with self.assertRaisesRegex(RuntimeError, "sources differ"):
            self.admit()

    def test_import_flags_cannot_hide_frontend_byte_or_mode_drift(self):
        relative = distribution.FRONTEND_PREFIX + "/bin/" + distribution.FRONTEND_ENTRY
        path = self.published / relative
        original = path.read_bytes()
        self.git(self.published, "update-index", "--assume-unchanged", relative)
        path.write_bytes(original + b"hidden drift")
        with self.assertRaisesRegex(RuntimeError, "file differs"):
            self.admit()
        path.write_bytes(original)
        path.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "physical mode"):
            self.admit()

    def test_extra_untracked_frontend_member_is_refused(self):
        (self.published / distribution.FRONTEND_PREFIX / "unexpected").write_bytes(b"not declared")
        with self.assertRaisesRegex(RuntimeError, "missing or undeclared"):
            self.admit()

    def test_construction_claim_cannot_be_upgraded_to_cold_qualification(self):
        self.manifest["construction"]["whole_cold_qualified"] = True
        self.bind_current_bootstrap()
        with self.assertRaisesRegex(RuntimeError, "qualification scope"):
            self.admit()


    def test_terminal_reread_refuses_same_length_source_and_product_changes(self):
        for source_side in (True, False):
            with self.subTest(source_side=source_side):
                root = self.source if source_side else self.published
                name = ("examples/hia_bootstrap/cold_build_entry.hepta" if source_side
                        else distribution.PREFIX + "/bin/" + distribution.ENTRY)
                path = root / name
                original = path.read_bytes()
                self.git(root, "update-index", "--assume-unchanged", name)
                delegate = distribution.admit_current_frontend
                calls = []

                def mutate_after_read(*args):
                    result = delegate(*args)
                    if not calls:
                        path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                    calls.append(True)
                    return result

                try:
                    with mock.patch.object(distribution, "admit_current_frontend", side_effect=mutate_after_read):
                        with self.assertRaisesRegex(RuntimeError, "differs|changed"):
                            self.admit()
                finally:
                    path.write_bytes(original)
                    self.git(root, "update-index", "--no-assume-unchanged", name)

    def test_terminal_reread_refuses_changed_selected_head(self):
        delegate = distribution.admit_current_frontend
        changed = []

        def change_head(*args):
            result = delegate(*args)
            if not changed:
                self.git(self.published, "update-ref", "HEAD", self.source_sha)
            changed.append(True)
            return result

        with mock.patch.object(distribution, "admit_current_frontend", side_effect=change_head):
            with self.assertRaisesRegex(RuntimeError, "checked-out source"):
                self.admit()


    def test_historical_evidence_cannot_be_changed_removed_or_extended(self):
        name = distribution.RETAINED_BOOTSTRAP_EVIDENCE[0]
        path = self.base / name
        original = path.read_bytes()
        for action in ("modify", "remove", "extra"):
            with self.subTest(action=action):
                extra = self.base / "evidence/unreviewed.json"
                if action == "modify":
                    path.write_bytes(original + b"changed")
                elif action == "remove":
                    path.unlink()
                else:
                    extra.write_bytes(b"new evidence cannot replace retained evidence")
                self.refresh_published()
                with self.assertRaisesRegex(RuntimeError, "exactly its four"):
                    self.admit()
                path.write_bytes(original)
                if extra.exists():
                    extra.unlink()
                self.refresh_published()

    def test_assume_unchanged_cannot_hide_retained_evidence_drift(self):
        name = distribution.RETAINED_BOOTSTRAP_EVIDENCE[0]
        path = self.base / name
        relative = distribution.PREFIX + "/" + name
        self.git(self.published, "update-index", "--assume-unchanged", relative)
        path.write_bytes(path.read_bytes() + b"hidden historical change")
        with self.assertRaisesRegex(RuntimeError, "predecessor bytes"):
            self.admit()


if __name__ == "__main__":
    unittest.main()

