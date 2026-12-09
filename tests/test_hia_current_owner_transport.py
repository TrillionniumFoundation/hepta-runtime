#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real Git/physical custody controls using explicitly non-executing fixtures.

Only reviewed identity constants are replaced for the synthetic fixture tuple.
The actual public F/D bytes are checked separately by the unchanged admission
entry point; none of these fixtures establish native derivation or execution.
"""
import copy
from hashlib import sha1, sha256
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "owner_transport_custody_fixtures", ROOT / "test_hia_native_bootstrap_distribution.py")
fixtures = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixtures)
distribution = fixtures.distribution
reader = distribution.derived


class CustodyFixtureMethods:
    git = staticmethod(fixtures.NativeBootstrapDistributionTests.git)
    commit = fixtures.NativeBootstrapDistributionTests.commit
    row = staticmethod(fixtures.NativeBootstrapDistributionTests.row)
    write_json = staticmethod(fixtures.NativeBootstrapDistributionTests.write_json)
    binary_manifest = staticmethod(fixtures.SourceDerivedBootstrapDistributionTests.binary_manifest)
    image = staticmethod(fixtures.SourceDerivedBootstrapDistributionTests.image)
    pin_bytes = staticmethod(fixtures.SourceDerivedBootstrapDistributionTests.pin_bytes)
    sha_source = fixtures.SourceDerivedBootstrapDistributionTests.sha_source
    reset_payloads = fixtures.SourceDerivedBootstrapDistributionTests.reset_payloads
    admit = fixtures.SourceDerivedBootstrapDistributionTests.admit

    def write_manifests(self):
        fixtures.SourceDerivedBootstrapDistributionTests.write_manifests(self)
        if hasattr(self, "plan"):
            # A test may authorize a new synthetic D to exercise a deeper byte
            # check. No production authority or public F/D is modified here.
            self.plan["distribution"] = {
                "commit": self.distribution_sha,
                "tree": self.git(self.published, "rev-parse", "HEAD^{tree}")}

    def replace_owner(self, raw):
        (self.base / "bin" / reader.OWNER).write_bytes(raw)
        pin = self.pin_bytes(raw)
        self.boot["executables"][reader.OWNER] = {"path": "bin/" + reader.OWNER, **pin}
        self.front["bootstrap"]["executables"][reader.OWNER] = pin
        index = self.front["entry_binding"]["order"].index(reader.OWNER)
        self.front["entry_binding"]["sha256"][index] = pin["sha256"]
        path = self.frontbase / "bin/hia-native-distribution"
        entry = bytearray(path.read_bytes())
        entry[832 + index * 32:832 + (index + 1) * 32] = bytes.fromhex(pin["sha256"])
        path.write_bytes(entry)
        self.front["executables"]["hia-native-distribution"].update(self.row(path))


class LegacyOwnerInvariantTests(CustodyFixtureMethods, unittest.TestCase):
    setUp = fixtures.SourceDerivedBootstrapDistributionTests.setUp

    def test_legacy_profile_still_requires_the_historical_owner_bytes(self):
        self.replace_owner(self.image("unreviewed owner replacement", tail=b"changed"))
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError, "unchanged initial-root bytes differ: hia-cold-process-owner"):
            self.admit()


class CurrentOwnerTransportTests(CustodyFixtureMethods, unittest.TestCase):
    def setUp(self):
        fixtures.SourceDerivedBootstrapDistributionTests.setUp(self)
        self.owner_spec = copy.deepcopy(reader.CURRENT_OWNER_TRANSPORT)
        for name in self.owner_spec["source_files"]:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"# explicit non-executing reviewed-source fixture: " + name.encode() + b"\n")
        self.names = sorted(set(self.names) | {
            "tools/hia_cold_replay_owner_syscalls.S",
            "examples/hia_bootstrap/cold_replay_owner.hepta",
            "examples/hia_bootstrap/cold_replay_owner_packer.hepta"})
        authority = self.source / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json"
        self.write_json(authority, {"schema": "hepta.hia.native-source-authority.v1", "paths": self.names})
        original_contract = json.loads((ROOT / "fixtures/hia_cold_plan_catalogs_v95.json").read_bytes())
        current = original_contract["profiles"]["current_479890"]
        contract = self.source / "docs/HIA_SELFHOST_CORE_SUPPORT.json"
        self.write_json(contract, {
            "schema": "hepta.hia.selfhost-core-support.v1", "profile": current["profile"],
            "native_cold_qualification": copy.deepcopy(current["native_cold_qualification"]),
            "source_identity": {"files": {name: self.row(self.source / name)["sha256"]
                for name in self.names if name != "docs/HIA_SELFHOST_CORE_SUPPORT.json"}}})
        self.git(self.source, "add", ".")
        self.commit(self.source, "non-executing reviewed owner fixture source")
        self.source_sha = self.git(self.source, "rev-parse", "HEAD")
        self.source_tree = self.git(self.source, "rev-parse", "HEAD^{tree}")
        self.git(self.published, "fetch", "--quiet", str(self.source), self.source_sha)
        self.git(self.published, "reset", "--hard", "--quiet", self.source_sha)
        for name, raw in self.original_payloads.items():
            path = self.published / name
            path.write_bytes(raw)
            path.chmod(0o755 if reader.DELIVERY[name] == "100755" else 0o644)
        self.source_rows = {name: self.row(self.source / name) for name in self.names}
        self.boot["source"].update(commit=self.source_sha, tree=self.source_tree)
        self.boot["source_manifest"] = self.pin_bytes(self.binary_manifest(self.source_rows))
        for name in self.front["native_sources"]:
            self.front["native_sources"][name] = self.source_rows[name]
        front_manifest = self.frontbase / "sources.hiasxm"
        front_manifest.write_bytes(self.binary_manifest(self.front["native_sources"]))
        self.front["source_manifest"].update(self.row(front_manifest))

        def fixed_source(name):
            raw = (self.source / name).read_bytes()
            return {**self.pin_bytes(raw),
                    "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

        self.owner_spec["source_contract"] = fixed_source("docs/HIA_SELFHOST_CORE_SUPPORT.json")
        for name in self.owner_spec["source_files"]:
            self.owner_spec["source_files"][name] = fixed_source(name)
        prefix = bytearray(self.image("non-executing capsule fixture", prefix_size=734))
        self.owner_spec["capsule"] = self.pin_bytes(prefix)
        policy = b"explicit non-executing owner policy fixture"
        self.owner_spec["policy"] = self.pin_bytes(policy)
        raw = prefix + policy
        struct.pack_into("<Q", raw, 96, len(raw))
        struct.pack_into("<Q", raw, 104, len(raw))
        struct.pack_into("<I", raw, 426, len(prefix) - 426 - 4)
        self.owner_spec["product"] = self.pin_bytes(raw)
        self.replace_owner(raw)
        base = "/original-build-fixture/preseed/products/"
        author_names = ("tools/hia_cold_owner_source_root.py",
                        "tools/generate_hia_cold_replay_owner.py",
                        "tools/hia_cold_replay_owner_syscalls.S")
        labels = ["cold_replay_owner" + suffix for suffix in ("-core", "-project", "-flat-v1")]
        labels += ["cold_replay_owner_packer" + suffix
                   for suffix in ("-core", "-project", "-flat-v1", "-v1-filter")]
        labels.append("current-process-owner")
        self.boot["current_owner_root_derivation"] = {
            "schema": "hepta.hia.current-owner-root-derivation.v1", "native_profile": "v1",
            "authoring_inputs": {name: {"path": "/original-source/" + name,
                                        **self.row(self.source / name)} for name in author_names},
            "preseed_predecessor": copy.deepcopy(self.owner_spec["preseed_predecessor"]),
            "sources": {name: self.source_rows[name] for name in (
                "examples/hia_bootstrap/cold_replay_owner.hepta",
                "examples/hia_bootstrap/cold_replay_owner_packer.hepta")},
            "policy": copy.deepcopy(self.owner_spec["policy"]),
            "product": copy.deepcopy(self.owner_spec["product"]),
            "native_packer": {"path": base + "cold_replay_owner_packer-v1.tool",
                              **self.owner_spec["native_packer_reference"]},
            "reference_capsule": {"path": base + "current-process-owner-capsule.bin",
                                  "policy_hole": 426, **self.owner_spec["capsule"]},
            "invocation_labels": labels, "policy_source_generation_equal": True,
            "unchanged_packer_source": True, "independent_complete_byte_comparison": True,
            "historical_complete_byte_comparison": True, "native_stdout_selected": True,
            "helper_git_blob": self.owner_spec["source_files"][author_names[0]]["git_blob"],
            "helper_source_head": self.source_sha, "whole_cold_qualification_claimed": False}
        self.write_manifests()
        self.plan = copy.deepcopy(reader.CURRENT_OWNER_COLD_PLAN)
        self.plan["source"] = {"commit": self.source_sha, "tree": self.source_tree}
        self.plan["distribution"] = {"commit": self.distribution_sha,
                                    "tree": self.git(self.published, "rev-parse", "HEAD^{tree}")}
        self.plan["owner_transport"] = self.owner_spec
        self.plan["native_source_authority"] = {**self.row(authority), "paths": len(self.names)}
        registry = mock.patch.object(reader, "CURRENT_COLD_PLANS", (*reader.CURRENT_COLD_PLANS, self.plan))
        registry.start()
        self.addCleanup(registry.stop)
        self.original_boot = copy.deepcopy(self.boot)
        self.original_front = copy.deepcopy(self.front)
        self.original_payloads = {name: (self.published / name).read_bytes() for name in reader.DELIVERY}

    def test_admission_and_staged_readback_preserve_transport_scope_and_eight_authorities(self):
        output = self.root / "staged-current-owner"
        report = distribution.stage_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, output)
        again, _ = distribution.admit_staged_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, output)
        self.assertEqual(report, again)
        self.assertEqual(report["distribution_profile"], "reviewed-current-owner-transport-v1")
        self.assertEqual(report["staging_execution_authority"]["executable_count"], 8)
        self.assertEqual({p.name for p in (output / "bootstrap").iterdir()}, set(reader.ROOT_NAMES))
        observed = report["owner_transport"]
        self.assertTrue(observed["static_source_and_image_bound"])
        self.assertTrue(observed["capsule_image_reconstruction_equal"])
        for name in ("native_invocations_read", "native_derivation_observed", "source_generation_observed",
                     "historical_owner_image_read", "native_packer_image_read", "construction_reference_files_read"):
            self.assertIs(observed[name], False)
        for name in ("construction_reference_files_read", "fresh_native_cold_qualified", "whole_native_qualified"):
            self.assertIs(report[name], False)

    def test_missing_extra_and_legacy_downgrade_fields_are_refused(self):
        for field in reader.OWNER_DERIVATION_FIELDS:
            with self.subTest(missing=field):
                self.reset_payloads()
                del self.boot["current_owner_root_derivation"][field]
                self.write_manifests()
                with self.assertRaisesRegex(RuntimeError, "current owner derivation fields differ"):
                    self.admit()
        for mode in ("extra", "whole-record", "hybrid"):
            with self.subTest(mode=mode):
                self.reset_payloads()
                if mode == "extra":
                    self.boot["current_owner_root_derivation"]["unreviewed"] = True
                elif mode == "whole-record":
                    del self.boot["current_owner_root_derivation"]
                else:
                    self.boot["source_files"] = {}
                self.write_manifests()
                with self.assertRaisesRegex(RuntimeError, "fields differ"):
                    self.admit()

    def test_manifest_success_booleans_do_not_accept_equal_integers_or_qualification(self):
        fields = ("policy_source_generation_equal", "unchanged_packer_source",
                  "independent_complete_byte_comparison", "historical_complete_byte_comparison",
                  "native_stdout_selected", "whole_cold_qualification_claimed")
        for field in fields:
            values = (True, 0, 1) if field == "whole_cold_qualification_claimed" else (False, 0, 1)
            for value in values:
                with self.subTest(field=field, value=value):
                    self.reset_payloads()
                    self.boot["current_owner_root_derivation"][field] = value
                    self.write_manifests()
                    with self.assertRaisesRegex(RuntimeError, "declaration domain differs"):
                        self.admit()

    def test_helper_source_identity_and_native_source_pins_are_independent_requirements(self):
        for mode in ("helper-head", "helper-blob", "author-pin", "hia-pin", "preseed-reference",
                     "extra-author", "missing-hia", "mixed-author-origin", "unknown-profile"):
            with self.subTest(mode=mode):
                self.reset_payloads()
                d = self.boot["current_owner_root_derivation"]
                if mode.startswith("helper-"):
                    d["helper_source_head" if mode == "helper-head" else "helper_git_blob"] = "a" * 40
                elif mode == "author-pin":
                    d["authoring_inputs"]["tools/generate_hia_cold_replay_owner.py"]["sha256"] = "a" * 64
                elif mode == "hia-pin":
                    d["sources"]["examples/hia_bootstrap/cold_replay_owner.hepta"]["sha256"] = "a" * 64
                elif mode == "preseed-reference":
                    d["preseed_predecessor"]["sha256"] = "a" * 64
                elif mode == "extra-author":
                    d["authoring_inputs"]["tools/other.py"] = {}
                elif mode == "missing-hia":
                    del d["sources"]["examples/hia_bootstrap/cold_replay_owner.hepta"]
                elif mode == "mixed-author-origin":
                    d["authoring_inputs"]["tools/generate_hia_cold_replay_owner.py"]["path"] = "/foreign/tools/generate_hia_cold_replay_owner.py"
                else:
                    d["native_profile"] = "v2"
                self.write_manifests()
                with self.assertRaises(RuntimeError):
                    self.admit()

    def test_physical_author_and_hia_bytes_cannot_be_hidden_from_git_checks(self):
        for name in self.owner_spec["source_files"]:
            with self.subTest(name=name):
                path = self.source / name
                raw = path.read_bytes()
                self.git(self.source, "update-index", "--assume-unchanged", name)
                try:
                    path.write_bytes(raw + b"unreviewed change")
                    self.assertEqual(self.git(self.source, "status", "--porcelain", "--untracked-files=no"), "")
                    with self.assertRaises(RuntimeError):
                        self.admit()
                finally:
                    path.write_bytes(raw)
                    self.git(self.source, "update-index", "--no-assume-unchanged", name)

    def test_changed_owner_cannot_authorize_itself_by_repinning_both_manifests(self):
        raw = bytearray((self.base / "bin" / reader.OWNER).read_bytes())
        raw[-1] ^= 1
        self.replace_owner(raw)
        self.boot["current_owner_root_derivation"]["product"] = self.pin_bytes(raw)
        self.boot["current_owner_root_derivation"]["policy"] = self.pin_bytes(raw[734:])
        self.write_manifests()
        with self.assertRaisesRegex(RuntimeError, "complete reviewed image or policy extent differs"):
            self.admit()

    def test_capsule_reconstruction_independently_checks_all_three_restored_fields(self):
        for offset, fmt in ((96, "<Q"), (104, "<Q"), (426, "<I")):
            with self.subTest(offset=offset):
                self.reset_payloads()
                raw = bytearray((self.base / "bin" / reader.OWNER).read_bytes())
                struct.pack_into(fmt, raw, offset, 0)
                self.replace_owner(raw)
                product = self.pin_bytes(raw)
                self.owner_spec["product"] = product
                self.boot["current_owner_root_derivation"]["product"] = product
                self.write_manifests()
                with self.assertRaisesRegex(RuntimeError, "capsule reconstruction differs"):
                    self.admit()

    def test_policy_and_capsule_are_checked_as_complete_bytes(self):
        for index, error in ((740, "policy bytes differ"), (500, "normalized capsule differs")):
            with self.subTest(index=index):
                self.reset_payloads()
                raw = bytearray((self.base / "bin" / reader.OWNER).read_bytes())
                raw[index] ^= 1
                self.replace_owner(raw)
                product = self.pin_bytes(raw)
                self.owner_spec["product"] = product
                self.boot["current_owner_root_derivation"]["product"] = product
                self.write_manifests()
                with self.assertRaisesRegex(RuntimeError, error):
                    self.admit()

    def test_capsule_bounds_origins_and_declared_invocation_inventory_are_strict(self):
        for mode in ("extent", "hole", "hole-type", "capsule-pin", "capsule-origin", "packer-pin", "packer-origin",
                     "missing-call", "duplicate-call", "reordered-call"):
            with self.subTest(mode=mode):
                self.reset_payloads()
                d = self.boot["current_owner_root_derivation"]
                if mode == "extent": d["reference_capsule"]["bytes"] -= 1
                elif mode == "hole": d["reference_capsule"]["policy_hole"] += 1
                elif mode == "hole-type": d["reference_capsule"]["policy_hole"] = 426.0
                elif mode == "capsule-pin": d["reference_capsule"]["sha256"] = "a" * 64
                elif mode == "capsule-origin": d["reference_capsule"]["path"] = "/foreign/preseed/products/current-process-owner-capsule.bin"
                elif mode == "packer-pin": d["native_packer"]["sha256"] = "a" * 64
                elif mode == "packer-origin": d["native_packer"]["path"] = "/foreign/preseed/products/cold_replay_owner_packer-v1.tool"
                elif mode == "missing-call": d["invocation_labels"].pop()
                elif mode == "duplicate-call": d["invocation_labels"][-1] = d["invocation_labels"][0]
                else: d["invocation_labels"].reverse()
                self.write_manifests()
                with self.assertRaises(RuntimeError):
                    self.admit()

    def test_other_initial_roots_cannot_use_the_owner_exception(self):
        for name in set(reader.ROOT_NAMES) - {reader.DRIVER, reader.OWNER}:
            with self.subTest(name=name):
                self.reset_payloads()
                path = self.base / "bin" / name
                raw = path.read_bytes() + b"unreviewed replacement"
                path.write_bytes(raw)
                self.boot["executables"][name].update(self.pin_bytes(raw))
                self.write_manifests()
                with self.assertRaisesRegex(RuntimeError, "unchanged initial-root bytes differ"):
                    self.admit()


class PublicOwnerTupleTests(unittest.TestCase):
    def test_only_the_complete_reviewed_pair_selects_the_owner_transport_profile(self):
        plan = reader.CURRENT_OWNER_COLD_PLAN
        self.assertIs(reader.current_cold_plan(plan["source"], plan["distribution"]), plan)
        for endpoint in ("source", "distribution"):
            for field in ("commit", "tree"):
                for mutation in ("missing", "unknown", "old"):
                    args = {name: copy.deepcopy(plan[name]) for name in ("source", "distribution")}
                    if mutation == "missing": del args[endpoint][field]
                    elif mutation == "unknown": args[endpoint][field] = "a" * 40
                    else: args[endpoint][field] = reader.SERVICE_SOURCE_COLD_PLAN[endpoint][field]
                    with self.subTest(endpoint=endpoint, field=field, mutation=mutation), \
                            self.assertRaisesRegex(RuntimeError, "both complete public"):
                        reader.current_cold_plan(**args)
        self.assertIsNone(reader.current_cold_plan(
            {"commit": "1" * 40, "tree": "2" * 40}, {"commit": "3" * 40, "tree": "4" * 40}))

    def test_exact_owner_pair_binds_the_complete_cold_contract_and_original_budgets(self):
        fixture = json.loads((ROOT / "fixtures/hia_cold_plan_catalogs_v95.json").read_bytes())
        contract = copy.deepcopy(fixture["profiles"]["current_479890"])
        plan = reader.CURRENT_OWNER_COLD_PLAN
        reader.native_contract(contract, source=plan["source"], distribution=plan["distribution"])
        for key, value in (("qualification_wall_limit_seconds", 181),
                           ("cleanup_wall_limit_seconds", 4), ("all_input_correctness_proved", True)):
            changed = copy.deepcopy(contract)
            changed["native_cold_qualification"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                reader.native_contract(changed, source=plan["source"], distribution=plan["distribution"])
        changed = copy.deepcopy(contract)
        rows = changed["native_cold_qualification"]["phase_plan_catalog"]
        rows[0]["node_count"] += 1
        rows[1]["node_count"] -= 1
        with self.assertRaisesRegex(RuntimeError, "complete reviewed native contract"):
            reader.native_contract(changed, source=plan["source"], distribution=plan["distribution"])


if __name__ == "__main__":
    unittest.main()
