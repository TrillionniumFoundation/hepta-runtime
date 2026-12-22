#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Offline custody/refusal controls; fixture payloads are never machine executed."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import package_private_release as base
import package_hia_release_pair as pair


class ReleaseControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hia-private-release-control-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        self.commit = "a" * 40
        self.tree = "b" * 40

    def file(self, root, name, raw=b"fixture\n", mode=0o644):
        base.write_new(root / name, raw, mode)
        return root / name

    def fixture(self):
        self.file(self.runtime, "Cargo.lock")
        self.file(self.runtime, "deploy/example.py", b"# fixture, not a real product\n")
        files = {}
        for name in ("Cargo.lock", "deploy/example.py"):
            raw, info = base.capture(self.runtime / name)
            files[name] = {"mode": "100644", "blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                           "sha256": info["sha256"], "bytes": info["bytes"]}
        snapshot = {"schema": "hepta.runtime.release-source.v1", "commit": self.commit, "tree": self.tree, "files": files}
        build = self.root / "build"
        build.mkdir()
        receipt = {"schema": "hepta.runtime.private-release-build.v1", "status": "PASS", "returncode": 0,
            "command": base.BUILD_ARGV, "source_commit": self.commit, "source_tree": self.tree,
            "source_snapshot_sha256": base.sha256(base.canonical(snapshot)), "binaries": {},
            "rustc_version": "fixture only", "cargo_version": "fixture only", "production_activated": False}
        for name in base.BINARIES:
            path = self.file(self.runtime, "target/release/" + name, b"NONEXECUTED-FIXTURE:" + name.encode(), 0o755)
            receipt["binaries"][name] = base.capture(path)[1]
        for name in ("source-before.json", "source-after.json"):
            base.write_json(build / name, snapshot)
        base.write_json(build / "build-receipt.json", receipt)
        self.file(build, "build.stdout", b"")
        self.file(build, "build.stderr", b"")
        return snapshot, build, receipt

    def archive(self):
        snapshot, build, receipt = self.fixture()
        output = self.root / "packaged"
        with mock.patch.object(base, "source_snapshot", return_value=snapshot):
            manifest = base.package_runtime(self.runtime, output, build, self.commit)
        return snapshot, output, receipt, manifest

    def unpack(self, snapshot, output):
        with mock.patch.object(base, "source_snapshot", return_value=snapshot):
            return pair.unpack_runtime(output / "hepta-runtime-release.tar.gz", output / "manifest.json",
                                       self.root / "unpacked", self.runtime, self.commit)

    def rewrite_archive(self, output, transform):
        path = output / "hepta-runtime-release.tar.gz"
        with tarfile.open(path, "r:gz") as archive:
            members = [(item, archive.extractfile(item).read() if item.isfile() else None) for item in archive]
        with tarfile.open(path, "w:gz") as archive:
            for item, raw in transform(members):
                archive.addfile(item, None if raw is None else io.BytesIO(raw))

    def test_v1_roundtrip_retains_real_fixture_bytes_and_executable_modes(self):
        snapshot, output, receipt, manifest = self.archive()
        self.assertEqual(manifest["schema"], "hepta-runtime-release-manifest-v1")
        self.assertEqual(self.unpack(snapshot, output), receipt)
        for name in base.BINARIES:
            path = self.root / "unpacked/bin" / name
            self.assertEqual(base.capture(path)[1], receipt["binaries"][name])
        self.assertEqual(base.document((self.root / "unpacked/download-verification.json").read_bytes())["status"], "PASS")

    def test_changed_build_binary_is_not_repackaged_under_original_receipt(self):
        snapshot, build, _ = self.fixture()
        (self.runtime / "target/release/hepta-runtime").write_bytes(b"different")
        with mock.patch.object(base, "source_snapshot", return_value=snapshot), self.assertRaisesRegex(ValueError, "receipt"):
            base.package_runtime(self.runtime, self.root / "bad", build, self.commit)

    def test_boolean_returncode_is_not_a_successful_build(self):
        snapshot, build, receipt = self.fixture()
        receipt["returncode"] = False
        (build / "build-receipt.json").write_bytes(base.canonical(receipt))
        with mock.patch.object(base, "source_snapshot", return_value=snapshot), self.assertRaises(ValueError):
            base.admit_build(self.runtime, build, self.commit)

    def test_source_tree_or_cargo_lock_drift_rejects_original_build(self):
        snapshot, build, _ = self.fixture()
        for mutation in (lambda x: x.update(tree="c" * 40),
                         lambda x: x["files"]["Cargo.lock"].update(sha256="0" * 64)):
            changed = copy.deepcopy(snapshot)
            mutation(changed)
            with self.subTest(changed=changed), mock.patch.object(base, "source_snapshot", return_value=changed), self.assertRaises(ValueError):
                base.admit_build(self.runtime, build, self.commit)

    def test_downloaded_binary_tamper_rejected(self):
        snapshot, output, _, _ = self.archive()
        def altered(rows):
            for item, raw in rows:
                if item.name == "hepta-runtime/bin/hepta-runtime":
                    raw = b"X" + raw[1:]
                yield item, raw
        self.rewrite_archive(output, altered)
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            self.unpack(snapshot, output)

    def test_archive_duplicate_is_rejected(self):
        snapshot, output, _, _ = self.archive()
        def duplicate(rows):
            yield from rows
            yield next(row for row in rows if row[0].name.endswith("bin/hepta-runtime"))
        self.rewrite_archive(output, duplicate)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.unpack(snapshot, output)

    def test_archive_missing_binary_is_rejected(self):
        snapshot, output, _, _ = self.archive()
        self.rewrite_archive(output, lambda rows: (row for row in rows if not row[0].name.endswith("bin/hepta-runtime-jobctl")))
        with self.assertRaisesRegex(ValueError, "omitted"):
            self.unpack(snapshot, output)

    def test_archive_links_and_traversal_are_rejected(self):
        for name, kind in (("hepta-runtime/../escape", tarfile.REGTYPE),
                           ("hepta-runtime/bin/unlisted", tarfile.SYMTYPE),
                           ("hepta-runtime/bin/unlisted", tarfile.LNKTYPE)):
            with self.subTest(name=name, kind=kind):
                path = self.root / ("malformed-" + str(len(list(self.root.iterdir()))) + ".tar.gz")
                item = tarfile.TarInfo(name)
                item.type, item.linkname = kind, "/outside"
                with tarfile.open(path, "w:gz") as archive:
                    archive.addfile(item, io.BytesIO(b"") if kind == tarfile.REGTYPE else None)
                manifest = path.with_suffix(".json")
                base.write_json(manifest, {"schema": "hepta-runtime-release-manifest-v1", "source_commit": self.commit, "files": {}})
                with self.assertRaises(ValueError):
                    pair.unpack_runtime(path, manifest, path.with_suffix(".out"), self.runtime, self.commit)
        self.assertFalse((self.root / "escape").exists())

    def test_capture_refuses_symlink_or_other_writable_bytes(self):
        path = self.file(self.root, "ordinary")
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            base.capture(link)
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            base.capture(path)

    def test_capture_refusal_reports_actual_fstat_without_admitting_writers(self):
        path = self.file(self.root, "writable-diagnostic", b"original bytes")
        path.chmod(0o777)
        expected = path.stat()
        with self.assertRaisesRegex(ValueError, "bounded private ordinary file: ") as caught:
            base.capture(path)
        observed = json.loads(str(caught.exception).split(": ", 1)[1])
        self.assertEqual(observed["requirements"], {
            "regular": True, "within_bound": True, "protected_mode": False})
        self.assertEqual(observed["fstat"], {"device": expected.st_dev,
            "inode": expected.st_ino, "mode": format(expected.st_mode, "06o"),
            "uid": expected.st_uid, "gid": expected.st_gid, "links": expected.st_nlink,
            "bytes": expected.st_size})
        self.assertEqual(path.stat(), expected)
        self.assertEqual(path.read_bytes(), b"original bytes")

    def test_capture_size_refusal_remains_distinct_from_protected_mode(self):
        path = self.file(self.root, "bounded-diagnostic", b"12345")
        with self.assertRaisesRegex(ValueError, "bounded private ordinary file: ") as caught:
            base.capture(path, maximum=4)
        observed = json.loads(str(caught.exception).split(": ", 1)[1])
        self.assertEqual(observed["requirements"], {
            "regular": True, "within_bound": False, "protected_mode": True})
        self.assertEqual(observed["maximum_bytes"], 4)
        self.assertEqual(observed["fstat"]["bytes"], 5)

    def test_source_scan_checks_actual_bytes_even_when_git_status_is_clean(self):
        path = self.file(self.runtime, "source.py", b"original")
        raw = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        def git(root, *args):
            if args == ("rev-parse", "HEAD"):
                return (self.commit + "\n").encode()
            if args == ("rev-parse", self.commit + "^{tree}"):
                return (self.tree + "\n").encode()
            if args == ("status", "--porcelain", "--untracked-files=no"):
                return b""
            if args == ("ls-tree", "-r", "-z", self.commit):
                return ("100644 blob " + blob + "\tsource.py\0").encode()
            self.fail("unexpected Git call")
        with mock.patch.object(base, "git", side_effect=git):
            self.assertEqual(base.source_snapshot(self.runtime, self.commit)["files"]["source.py"]["sha256"], base.sha256(raw))
            path.write_bytes(b"hidden changed source")
            with self.assertRaisesRegex(ValueError, "differs from Git"):
                base.source_snapshot(self.runtime, self.commit)

    def test_json_rejects_duplicate_and_nonfinite_inputs(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                base.document(raw)

    def test_staged_mutation_cannot_publish_a_valid_manifest(self):
        stage = base.Stager(self.root / "stage")
        stage.bytes("bin/fixture", b"original", 0o500)
        target = stage.root / "bin/fixture"
        target.chmod(0o700)
        target.write_bytes(b"different")
        target.chmod(0o500)
        with self.assertRaisesRegex(ValueError, "staged bytes changed"):
            stage.finish(self.root, {"schema": "test-only"})
        self.assertFalse((self.root / "hepta-runtime-release.tar.gz").exists())

    def common(self):
        runtime = {"commit": "a" * 40, "tree": "b" * 40}
        hepta = {"commit": pair.HEPTA_SOURCE, "tree": pair.HEPTA_TREE}
        identities = dict(runtime_identity=runtime, hepta_identity=hepta, binary_sha256="1" * 64,
                          client_sha256="2" * 64, cold_sha256="3" * 64, catalog_sha256=pair.CATALOG_SHA256)
        report = {"schema": "hepta.runtime.hia-native-helper-integration.v1", "status": "PASS",
            "sources": {"runtime": runtime, "hepta": hepta}, "sources_after": {"runtime": runtime, "hepta": hepta},
            "runtime_binary_sha256": identities["binary_sha256"], "client_sha256": identities["client_sha256"],
            "cold_report_sha256": identities["cold_sha256"], "cleanup_errors": [],
            "checks": {name: True for name in pair.REQUIRED_CHECKS},
            "installation": {"catalog_sha256": pair.CATALOG_SHA256},
            "environment_profile": "github-disposable-ssh-v1",
            "environment_observation": {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
            "scope": {"native_helpers": [row[2] for row in pair.COMPONENTS], "worker_json_and_journal": "hosted_python",
                      "production_deployed": False, "whole_worker_native": False, "fresh_model_learning_test": False,
                      "net_optimization_benefit_proved": False}}
        return report, identities

    def test_exact_common_pair_is_admitted_without_installed_mcp_promotion(self):
        report, identities = self.common()
        self.assertIsNone(pair.admit_mcp(report, **identities))
        self.assertNotIn("installed_MCP_verified", report)

    def test_common_foreign_binary_source_client_cold_and_catalog_rejected(self):
        report, identities = self.common()
        mutations = [lambda r: r.update(runtime_binary_sha256="9" * 64),
            lambda r: r.update(client_sha256="9" * 64), lambda r: r.update(cold_report_sha256="9" * 64),
            lambda r: r["sources"]["runtime"].update(commit="c" * 40),
            lambda r: r["sources_after"]["hepta"].update(tree="c" * 40),
            lambda r: r["installation"].update(catalog_sha256="9" * 64)]
        for number, mutation in enumerate(mutations):
            changed = copy.deepcopy(report)
            mutation(changed)
            with self.subTest(number=number), self.assertRaises(ValueError):
                pair.admit_mcp(changed, **identities)

    def test_common_partial_false_bool_like_controls_and_cleanup_rejected(self):
        report, identities = self.common()
        mutations = [lambda r: r.update(status="HOLD"), lambda r: r.update(cleanup_errors=["unfinished owner"]),
            lambda r: r["checks"].pop(next(iter(pair.REQUIRED_CHECKS))),
            lambda r: r["checks"].update(fixed_candidate_source_preserved=1),
            lambda r: r["checks"].update(extra_negative_control=False),
            lambda r: r["scope"].update(production_deployed=0),
            lambda r: r.update(environment_profile="existing-dev-ssh-v1")]
        for number, mutation in enumerate(mutations):
            changed = copy.deepcopy(report)
            mutation(changed)
            with self.subTest(number=number), self.assertRaises(ValueError):
                pair.admit_mcp(changed, **identities)

    def author_fixture(self):
        inputs = {"tools/current_author.py": b"# nonexecuted captured author fixture\n",
                  "examples/first.hepta": b"NONEXECUTED-FIRST\n",
                  "examples/second.hepta": b"NONEXECUTED-SECOND\n",
                  "examples/supplemental.hepta": b"NONEXECUTED-SUPPLEMENTAL\n"}
        source = {name: {"sha256": base.sha256(raw), "bytes": len(raw), "mode": "100644"}
                  for name, raw in inputs.items()}
        roles = {"first": "examples/first.hepta", "first_alias": "examples/first.hepta",
                 "second": "examples/second.hepta"}
        supplemental = ["examples/supplemental.hepta"]
        absent = "hepta/_data/native/default/full_cost/pin.json"
        manifest = {"schema": "hepta.hia.mcp-current-author-sources.v1", "source_file_count": len(source),
            "files": {name: {"sha256": row["sha256"], "bytes": row["bytes"], "mode": 0o644}
                      for name, row in source.items()}, "absent_inputs": [absent],
            "author_closure": {"roles": roles, "canonical_role_count": len(roles),
                "canonical_unique_sources": len(set(roles.values())), "supplemental_sources": supplemental},
            "external_runtime_adapters": ["external-runtime-fixture"]}
        raw = base.canonical(manifest) + b"\n"
        generated = self.root / "author-generated"
        names = set(roles.values()) | set(supplemental)
        for name in names:
            self.file(generated, name, inputs[name], 0o600)
        public = ("fixture_describe", "fixture_read")
        report = {"schema": "hepta.hia.mcp-current-author-replay.v1", "status": "CURRENT_AUTHORS_REPRODUCED",
            "source_manifest": {"bytes": len(raw), "sha256": base.sha256(raw)}, "source_members": len(source),
            "canonical_roles": roles, "canonical_role_count": len(roles), "canonical_unique_source_count": 2,
            "supplemental_source_count": 1, "public_tools": list(public), "public_tool_count": len(public),
            "sources": {name: {"sha256": source[name]["sha256"], "bytes": source[name]["bytes"],
                               "schema": "nonexecuted-fixture", "operations": 1} for name in names},
            "loaded_sources": {"tools/current_author.py": {key: source["tools/current_author.py"][key]
                                                          for key in ("sha256", "bytes")}},
            "opened_inputs": ["tools/current_author.py", absent],
            "all_current_sources_rechecked": True, "all_materialized_inputs_rechecked": True,
            "all_outputs_complete_core_round_trip": True, "external_runtime_adapters": manifest["external_runtime_adapters"],
            "native_target_entries": 0, "native_compiler_qualified": False, "cold_qualified": False,
            "public_route_qualified": False, "default_route_enabled": False}
        return report, raw, source, public, generated

    def test_complete_current_author_replay_preserves_source_only_scope_and_original_outputs(self):
        report, manifest, source, public, generated = self.author_fixture()
        binding = pair.admit_current_authors(report, manifest, source, public, generated)
        self.assertEqual((binding["canonical_role_count"], binding["canonical_unique_source_count"],
                          binding["supplemental_source_count"]), (3, 2, 1))
        self.assertEqual(binding["native_target_entries"], 0)
        for key in ("native_compiler_qualified", "cold_qualified", "public_route_qualified", "default_route_enabled"):
            self.assertIs(binding[key], False)
        stage = base.Stager(self.root / "author-stage")
        pair.retain_current_author_outputs(stage, report, generated)
        for name in report["sources"]:
            self.assertEqual(base.capture(stage.root / "provenance/current-author/generated" / name),
                             base.capture(generated / name))

    def test_stale_current_author_contract_is_rejected_against_actual_source(self):
        report, manifest, source, public, generated = self.author_fixture()
        for field, value in (("bytes", source["tools/current_author.py"]["bytes"] + 1), ("sha256", "f" * 64)):
            changed = copy.deepcopy(source)
            changed["tools/current_author.py"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "actual fixed source"):
                pair.admit_current_authors(report, manifest, changed, public, generated)

    def test_current_author_foreign_report_manifest_roles_or_tool_catalog_rejected(self):
        report, manifest, source, public, generated = self.author_fixture()
        mutations = [lambda r: r.update(status="FAILED"),
            lambda r: r["source_manifest"].update(sha256="e" * 64),
            lambda r: r["canonical_roles"].pop("first_alias"),
            lambda r: r["public_tools"].__setitem__(0, "foreign_tool")]
        for number, mutation in enumerate(mutations):
            changed = copy.deepcopy(report)
            mutation(changed)
            with self.subTest(number=number), self.assertRaises(ValueError):
                pair.admit_current_authors(changed, manifest, source, public, generated)

    def test_current_author_partial_bool_like_counts_and_scope_escalation_rejected(self):
        report, manifest, source, public, generated = self.author_fixture()
        mutations = [("source_members", 1), ("canonical_role_count", 2), ("canonical_unique_source_count", 1),
            ("supplemental_source_count", 0), ("public_tool_count", 2.0), ("native_target_entries", False),
            ("all_current_sources_rechecked", 1), ("all_materialized_inputs_rechecked", False),
            ("all_outputs_complete_core_round_trip", False), ("native_compiler_qualified", True),
            ("cold_qualified", 0), ("public_route_qualified", True), ("default_route_enabled", True)]
        for field, value in mutations:
            changed = copy.deepcopy(report)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                pair.admit_current_authors(changed, manifest, source, public, generated)

    def test_current_author_report_must_include_canonical_and_supplemental_sources(self):
        report, manifest, source, public, generated = self.author_fixture()
        for name in ("examples/first.hepta", "examples/supplemental.hepta"):
            changed = copy.deepcopy(report)
            changed["sources"].pop(name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "omitted"):
                pair.admit_current_authors(changed, manifest, source, public, generated)

    def test_current_author_generated_missing_extra_or_link_is_rejected(self):
        report, manifest, source, public, generated = self.author_fixture()
        path, extra = generated / "examples/first.hepta", generated / "foreign.hepta"
        raw = path.read_bytes()
        for kind in ("missing", "extra", "link"):
            if kind == "extra":
                extra.write_bytes(b"foreign")
            else:
                path.unlink()
                if kind == "link":
                    path.symlink_to(generated / "examples/second.hepta")
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                pair.admit_current_authors(report, manifest, source, public, generated)
            if kind == "extra":
                extra.unlink()
            else:
                path.unlink(missing_ok=True)
                path.write_bytes(raw)

    def test_current_author_generated_bytes_cannot_be_relabelled_by_changing_report(self):
        report, manifest, source, public, generated = self.author_fixture()
        raw = b"DIFFERENT NONEXECUTED FIXTURE\n"
        (generated / "examples/first.hepta").write_bytes(raw)
        report["sources"]["examples/first.hepta"].update(bytes=len(raw), sha256=base.sha256(raw))
        with self.assertRaisesRegex(ValueError, "original source"):
            pair.admit_current_authors(report, manifest, source, public, generated)

    def test_current_author_loader_and_opened_input_binding_is_not_reporter_selected(self):
        report, manifest, source, public, generated = self.author_fixture()
        mutations = [lambda r: r.update(loaded_sources={}),
            lambda r: r["loaded_sources"].update({"foreign.py": {"bytes": 1, "sha256": "f" * 64}}),
            lambda r: r["loaded_sources"]["tools/current_author.py"].update(sha256="f" * 64),
            lambda r: r["opened_inputs"].append("foreign.py")]
        for number, mutation in enumerate(mutations):
            changed = copy.deepcopy(report)
            mutation(changed)
            with self.subTest(number=number), self.assertRaises(ValueError):
                pair.admit_current_authors(changed, manifest, source, public, generated)

    def test_current_author_declared_absent_input_is_allowed_but_cannot_appear(self):
        report, manifest, source, public, generated = self.author_fixture()
        pair.admit_current_authors(report, manifest, source, public, generated)
        hepta = self.root / "author-source"
        hepta.mkdir()
        pair.recheck_author_absence(hepta, manifest)
        name = base.document(manifest)["absent_inputs"][0]
        path = self.file(hepta, name, b"foreign optional authority")
        with self.assertRaisesRegex(ValueError, "required-absent"):
            pair.recheck_author_absence(hepta, manifest)
        source[name] = source["tools/current_author.py"]
        with self.assertRaisesRegex(ValueError, "required-absent"):
            pair.admit_current_authors(report, manifest, source, public, generated)
        path.unlink()
        path.symlink_to(self.root / "missing-target")
        with self.assertRaisesRegex(ValueError, "required-absent"):
            pair.recheck_author_absence(hepta, manifest)

    def test_current_author_output_mutation_after_admission_is_rejected_at_copy_time(self):
        report, manifest, source, public, generated = self.author_fixture()
        pair.admit_current_authors(report, manifest, source, public, generated)
        (generated / "examples/first.hepta").write_bytes(b"post-admission mutation")
        stage = base.Stager(self.root / "author-stage")
        with self.assertRaisesRegex(ValueError, "before retention"):
            pair.retain_current_author_outputs(stage, report, generated)

    def component_fixture(self):
        hepta, common = self.root / "hepta", self.root / "common"
        hepta.mkdir()
        common.mkdir()
        source_manifest, entries = {}, []
        compiler = "c" * 64
        for role, directory, selector, kind, source_name in pair.COMPONENTS:
            raw = b"NONEXECUTED HIA SOURCE FIXTURE:" + role.encode()
            self.file(hepta, source_name, raw)
            source_manifest[source_name] = base.sha256(raw)
        cold = {"source_manifest": source_manifest}
        for role, directory, selector, kind, source_name in pair.COMPONENTS:
            component = common / directory
            component.mkdir()
            image = b"NONEXECUTED MACHINE FIXTURE:" + role.encode()
            self.file(component, "image.bin", image, 0o400)
            value = {"schema": "hepta.hia." + kind + "-native.v1", "source_sha256": source_manifest[source_name],
                     "image_path": "image.bin", "image_sha256": base.sha256(image), "compiler_sha256": compiler}
            base.write_json(component / "manifest.json", value)
            raw = (component / "manifest.json").read_bytes()
            entries.append({"selector": selector, "manifest_path": str(component / "manifest.json"), "manifest_sha256": base.sha256(raw)})
            base.write_json(component / "build.json", {"status": "NATIVE_CANDIDATE_BUILT", "manifest": value,
                "source_manifest": source_manifest, "cold_report_sha256": "d" * 64})
        bundle = {"schema": "hepta.hia.native-helpers.v1", "target": "linux-x86_64-lp64", "abi": "hia-byte-six-argument-v1", "helpers": entries}
        base.write_json(common / "native-helpers.json", bundle)
        report = {"installation": {"native_helpers_sha256": base.sha256((common / "native-helpers.json").read_bytes())}, "cold_report_sha256": "d" * 64}
        return hepta, common, cold, compiler, report

    def test_relocation_keeps_every_original_component_manifest_and_image(self):
        hepta, common, cold, compiler, report = self.component_fixture()
        stage = base.Stager(self.root / "stage")
        result = pair.native_components(stage, common, hepta, cold, compiler, report)
        relocated = base.document((stage.root / "native/native-helpers.json").read_bytes())
        for role, directory, _, _, _ in pair.COMPONENTS:
            for name in ("manifest.json", "image.bin", "build.json"):
                self.assertEqual((stage.root / "native" / role / name).read_bytes(), (common / directory / name).read_bytes())
        self.assertTrue(all(not Path(row["manifest_path"]).is_absolute() for row in relocated["helpers"]))
        self.assertNotEqual(result["relocated_bundle_sha256"], result["original_bundle_sha256"])
        self.assertIs(result["relocated_bundle_qualifies_installed_MCP"], False)

    def test_changed_component_image_rejects_packaging(self):
        hepta, common, cold, compiler, report = self.component_fixture()
        path = common / "native-assembly-core/image.bin"
        path.chmod(0o600)
        path.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "image differs"):
            pair.native_components(base.Stager(self.root / "stage"), common, hepta, cold, compiler, report)

    def test_foreign_compiler_rejects_components(self):
        hepta, common, cold, _, report = self.component_fixture()
        with self.assertRaisesRegex(ValueError, "source/cold/compiler"):
            pair.native_components(base.Stager(self.root / "stage"), common, hepta, cold, "f" * 64, report)

    def wheel_fixture(self, *, omit=False, extra=False, changed=False):
        hepta = self.root / "wheel-source"
        hepta.mkdir()
        symbols = b"\n".join((name + " = " + ("('catalog.json',)" if name == "DISCOVERY_FILES" else "()" )).encode()
                              for name in pair.RESOURCE_SYMBOLS)
        inputs = {"hepta/__init__.py": b"# original\n", "hepta/hia_agent_contract.py": symbols, "docs/catalog.json": b"{}\n"}
        for name, raw in inputs.items():
            self.file(hepta, name, raw)
        source = {"files": {name: {"sha256": base.sha256(raw)} for name, raw in inputs.items()}}
        path = self.root / "hia_core-0.3.0-py3-none-any.whl"
        with zipfile.ZipFile(path, "w") as archive:
            for name, raw in inputs.items():
                if name.startswith("docs/"):
                    if omit:
                        continue
                    name = "hepta/_data/" + name
                if changed and name == "hepta/__init__.py":
                    raw = b"# foreign\n"
                archive.writestr(name, raw)
            archive.writestr("hia_core-0.3.0.dist-info/METADATA", b"Name: hia-core\nVersion: 0.3.0\n")
            if extra:
                archive.writestr("hepta/foreign.py", b"# injected\n")
        return path, hepta, source

    def test_wheel_exact_modules_and_all_resource_bytes_are_checked(self):
        path, hepta, source = self.wheel_fixture()
        result = pair.verify_wheel(path, hepta, source)
        self.assertEqual((result["module_count"], result["resource_count"]), (2, 1))

    def test_wheel_missing_resource_rejected(self):
        with self.assertRaisesRegex(ValueError, "omitted"):
            pair.verify_wheel(*self.wheel_fixture(omit=True))

    def test_wheel_injected_module_rejected(self):
        with self.assertRaisesRegex(ValueError, "differs"):
            pair.verify_wheel(*self.wheel_fixture(extra=True))

    def test_wheel_changed_module_rejected(self):
        with self.assertRaisesRegex(ValueError, "differs"):
            pair.verify_wheel(*self.wheel_fixture(changed=True))

    def installed_fixture(self):
        expected = {"hepta/unloaded.py": "a" * 64, "hepta/_data/docs/catalog.json": "b" * 64}
        files = {name: {"sha256": value, "bytes": 10, "mode": "0644"} for name, value in expected.items()}
        files.update({name: {"sha256": "c" * 64, "bytes": 10, "mode": mode} for name, mode in (
            ("bin/hia", "0755"), ("hia_core-0.3.0.dist-info/RECORD", "0644"),
            ("z3_solver-4.15.4.0.dist-info/RECORD", "0644"))})
        return {"source_owned_files": expected}, files

    def test_installed_unloaded_module_and_resources_must_match_wheel(self):
        wheel, files = self.installed_fixture()
        self.assertEqual(len(pair.verify_installed_files(wheel, files)), 3)
        files["hepta/unloaded.py"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "installed modules/resources"):
            pair.verify_installed_files(wheel, files)

    def test_installed_extra_python_payload_or_missing_record_rejected(self):
        wheel, files = self.installed_fixture()
        extra = copy.deepcopy(files)
        extra["hepta/foreign.py"] = extra["hepta/unloaded.py"]
        with self.assertRaisesRegex(ValueError, "installed modules/resources"):
            pair.verify_installed_files(wheel, extra)
        files.pop("hia_core-0.3.0.dist-info/RECORD")
        with self.assertRaisesRegex(ValueError, "RECORD"):
            pair.verify_installed_files(wheel, files)

    def test_solver_wheel_version_and_duplicate_metadata_are_not_relabelled(self):
        for number, version in enumerate(("4.15.4.0", "4.15.3.0")):
            path = self.root / (str(number) + ".whl")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("z3_solver-" + version + ".dist-info/METADATA",
                                 "Name: z3-solver\nVersion: " + version + "\n")
            if number == 0:
                self.assertEqual(pair.dependency_wheel(path)["version"], version)
            else:
                with self.assertRaisesRegex(ValueError, "pinned solver"):
                    pair.dependency_wheel(path)

    def test_current_twelve_tool_catalog_matches_its_original_validator(self):
        catalog = pair.load_module("private_release_catalog_control", ROOT / "deploy/hia_mcp_catalog.py")
        frozen = base.document((ROOT / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        self.assertEqual(base.sha256((ROOT / "src/mcp/hia_tool_catalog.json").read_bytes()), pair.CATALOG_SHA256)
        self.assertEqual(len(catalog.TOOL_NAMES), 12)
        self.assertEqual(base.canonical(frozen), base.canonical(catalog.freeze()))
        catalog.verify_native({"tools": catalog.registered_tools()})

    def test_new_wheel_owner_records_only_its_explicit_private_environment(self):
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "NONSECRET-FIXTURE", "ACTIONS_RUNTIME_TOKEN": "NONSECRET-FIXTURE",
                "HEPTA_HIA_ASSEMBLY_CORE_MANIFEST": "/foreign", "PYTHONPATH": "/foreign", "PIP_INDEX_URL": "https://example.invalid"}):
            value = pair.wheel_environment("/task/python/bin/python", self.root / "home", self.root / "tmp")
        self.assertEqual(set(value), {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ", "PYTHONDONTWRITEBYTECODE",
                                     "PIP_CONFIG_FILE", "PIP_NO_INPUT", "PIP_NO_INDEX", "PIP_DISABLE_PIP_VERSION_CHECK"})
        self.assertEqual(value["PATH"], "/task/python/bin:/usr/bin:/bin")
        self.assertEqual(value["HOME"], str(self.root / "home"))
        self.assertEqual(value["TMPDIR"], str(self.root / "tmp"))
        self.assertEqual(value["PIP_CONFIG_FILE"], os.devnull)
        self.assertEqual(value["PIP_NO_INDEX"], "1")
        self.assertNotIn("NONSECRET-FIXTURE", json.dumps(value))

    def test_only_new_wheel_chain_uses_the_minimal_environment(self):
        import ast
        source = (ROOT / "deploy/package_hia_release_pair.py").read_text()
        tree = ast.parse(source)
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        self.assertEqual(sum(isinstance(node.func, ast.Name) and node.func.id == "wheel_environment" for node in calls), 1)
        self.assertFalse(any(isinstance(node.func, ast.Attribute) and node.func.attr == "clean_environment" for node in calls))
        self.assertIn("qualification_seconds=60, cleanup_seconds=3", source)

    def test_workflow_keeps_original_gate_and_automatic_private_packaging(self):
        source = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("  pull_request:\n    paths:", source)
        self.assertNotIn("pull_request_target", source)
        self.assertIn("  contents: read", source)
        self.assertNotIn("contents: write", source)
        self.assertIn("timeout-minutes: 90", source)
        self.assertIn("timeout-minutes: 45", source)
        self.assertIn("cargo +1.95.0 nextest run --locked --all-targets --all-features", source)
        self.assertIn("--test-threads 1 --retries 0 --no-fail-fast", source)
        self.assertIn("python3 tests/file_capabilities.py", source)
        self.assertIn("needs: verify-release", source)
        self.assertIn("actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093", source)
        self.assertIn('--runtime "$RUNNER_TEMP/hia-pair-runtime/bin/hepta-runtime"', source)
        self.assertIn("--native-assembly-core --native-assembly-renderer", source)
        self.assertIn("python -I -B tools/qualify_hia_mcp_author_closure.py --check-contract", source)
        self.assertIn('python -I -B tools/qualify_hia_mcp_author_closure.py --output "$RUNNER_TEMP/hia-pair-authors"', source)
        self.assertIn('--author-report "$RUNNER_TEMP/hia-pair-authors"', source)
        self.assertIn("AUTHORS_OUTCOME: ${{ steps.authors.outcome }}", source)
        self.assertIn("${{ runner.temp }}/hia-pair-authors/", source)
        self.assertIn("HEPTA_SOURCE_SHA: '" + pair.HEPTA_SOURCE + "'", source)
        self.assertIn("hepta-hia-private-pair.tar.gz", source)
        self.assertNotIn("workflow_dispatch:", source.split("  pull_request:", 1)[1].split("permissions:", 1)[0])
        self.assertNotIn("gh release", source)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ReleaseControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not result.skipped else 1)
