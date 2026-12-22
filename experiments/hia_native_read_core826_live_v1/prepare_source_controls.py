"""Complete plan preparation against explicit synthetic release/source inputs.

The ELF-shaped fixture buffers are only read; Runtime, SSH, native code, system
managers and leases are never invoked. Original retained subject/staging bytes
and the actual catalog/Core row inventories are used as source data.
"""
import argparse
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.dont_write_bytecode = True
TARGET = FIXTURES = RELEASE_FIXTURES = None


class CompletePreparation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="live-prepare-source-", dir=os.environ["TMPDIR"])
        self.root = Path(self.temp.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir(mode=0o700)
        names = {"config": "runtime-config.json", "staging": "STAGING.json",
                 "success_manifest": "success-manifest.original.json",
                 "artifacts": "ARTIFACTS.json", "core_rows": "CORE_SOURCE_ROWS.json"}
        for name, relative in target.LOCAL.items():
            path = self.inputs / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((FIXTURES / names.get(name, name + ".json")).read_bytes())

        business_rows = p.decode((FIXTURES / "BUSINESS_CORE_SOURCE_ROWS.json").read_bytes())
        material = fixture.fixture(RELEASE_FIXTURES,
            business_core={**p.BUSINESS_SOURCE["core"], "files": business_rows})
        catalog = (FIXTURES / "hia_tool_catalog.json").read_bytes()
        self.assertEqual(p.pin(catalog), {"bytes": 451842, "sha256": p.CATALOG})
        members = gate.archive_members(material["archive"])
        source = p.decode(members["source-before.json"])
        runtime = source["sources"]["runtime"]
        for row in runtime["files"]:
            if row["path"] == "src/mcp/hia_tool_catalog.json":
                row.update(git_blob=capture.git_blob(catalog), **p.pin(catalog))
        runtime["tree"] = capture.tree_hash([
            {"path": row["path"], "mode": row["mode"], "blob": row["git_blob"], "bytes": row["bytes"]}
            for row in runtime["files"]])
        before = p.wire(source, True)
        build = p.decode(members["build.json"])
        build["source"] = source
        build["source_before"] = p.pin(before)
        members["source-before.json"] = before
        members["build.json"] = p.wire(build, True)
        material["archive"] = fixture.zip_members(members)
        artifact = p.decode(material["artifact"])
        artifact.update(size_in_bytes=len(material["archive"]), digest="sha256:" + p.sha(material["archive"]))
        material["artifact"] = p.wire(artifact)

        runtime_root = self.root / "runtime-source"
        runtime_root.mkdir(mode=0o700)
        mapping = {"builder": "scripts/hia_release_bundle.py", "release_workflow": ".github/workflows/release.yml",
                   "ci_workflow": ".github/workflows/ci.yml", "start_test": "src/mcp/runtime/hia_native_read_sources_tests.rs",
                   "manager_test": "src/mcp/runtime/hia_release_terminal_profile_tests.rs",
                   "success_contract": "src/mcp/runtime/hia_native_read_success_contract.rs",
                   "cargo_lock": "Cargo.lock", "pair_contract": "deploy/contracts/hia-release-pair.json"}
        source_material = {path: material[key] for key, path in mapping.items()}
        source_material["src/mcp/hia_tool_catalog.json"] = catalog
        for name, raw in source_material.items():
            path = runtime_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)

        release = self.root / "release-fixture"
        release.mkdir(mode=0o700)
        selected = {}
        for name, raw in material.items():
            path = release / (name + ".bin")
            path.write_bytes(raw)
            selected[name] = {"path": str(path), **p.pin(raw)}
        for name in ("hepta-runtime", "hepta-runtime-jobctl"):
            path = release / name
            path.write_bytes(members[name])
            path.chmod(0o755)
        manifest = release / "inputs.json"
        manifest.write_bytes(p.wire({"schema": "hepta.native-read-release-gate-inputs.v1", "files": selected}, True))
        self.args = SimpleNamespace(inputs=str(self.inputs), runtime_source=str(runtime_root),
            binary=str(release / "hepta-runtime"), jobctl=str(release / "hepta-runtime-jobctl"),
            release_inputs=str(manifest), output=str(self.root / "plan.json"),
            runtime_rows=None, build_report=None, prior_report=None, prior_receipt=None, prior_exit=None,
            prior_started=None, collection="/source-fixture-only/explicit-read-set.hiaset")

    def tearDown(self):
        self.temp.cleanup()

    def prepare(self):
        with mock.patch.object(transport, "Session", side_effect=AssertionError("source fixture started Runtime")), \
             mock.patch.object(transport, "readonly_ssh", side_effect=AssertionError("source fixture contacted a host")):
            result = target.prepare(self.args)
        self.assertFalse(result["runtime_binary_executed"])
        self.assertFalse(result["live_qualified"])
        raw = Path(self.args.output).read_bytes()
        self.assertEqual(p.pin(raw), {key: result[key] for key in ("bytes", "sha256")})
        return p.decode(raw)

    def subject(self):
        return p.decode((self.inputs / target.LOCAL["subject"]).read_bytes())

    def test_complete_prepare_binds_explicit_collection_without_subject_path(self):
        subject = self.subject()
        self.assertNotIn("path", subject["collection"])
        plan = self.prepare()
        matches = [row for row in plan["remote_inputs"] if row["path"] == self.args.collection]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["expected"], {key: subject["collection"][key] for key in ("bytes", "sha256")})
        self.assertEqual(matches[0]["maximum"], 64 << 20)
        self.assertFalse(matches[0]["retain"])
        self.assertEqual(plan["scope"], p.SCOPE)
        self.assertEqual(plan["qualification_seconds"], 150)
        self.assertEqual(plan["cleanup_seconds"], 3)
        self.assertEqual(plan["helper_core"], target.CORE)

    def test_collection_locator_is_required(self):
        self.args.collection = None
        with self.assertRaises(p.Refusal):
            self.prepare()

    def test_noncanonical_collection_locator_refused(self):
        self.args.collection = "relative/read-set.hiaset"
        with self.assertRaises(p.Refusal):
            self.prepare()

    def test_collection_inside_installation_is_refused(self):
        self.args.collection = self.subject()["installation"]["root"] + "/collection.hiaset"
        with self.assertRaises(p.Refusal):
            self.prepare()

    def test_collection_cannot_alias_capsule(self):
        self.args.collection = self.subject()["capsule"]["path"]
        with self.assertRaises(p.Refusal):
            self.prepare()

    def drift_selection(self, name):
        profile_path = self.inputs / target.LOCAL["profile"]
        config_path = self.inputs / target.LOCAL["config"]
        profile = p.decode(profile_path.read_bytes())
        profile["selection"][name]["sha256"] = "f" * 64
        config = p.decode(config_path.read_bytes())
        config["hia_native_read"] = copy.deepcopy(profile)
        profile_path.write_bytes(p.wire(profile, True))
        config_path.write_bytes(p.wire(config, True))

    def test_selected_subject_pin_is_not_silently_rebound(self):
        self.drift_selection("subject")
        with self.assertRaises(p.Refusal):
            self.prepare()

    def test_selected_ledger_pin_is_not_silently_rebound(self):
        self.drift_selection("ledger")
        with self.assertRaises(p.Refusal):
            self.prepare()

    def test_alternate_explicit_locator_remains_separate_from_subject_identity(self):
        self.args.collection = "/source-fixture-only/another-explicit-read-set.hiaset"
        original_subject = (self.inputs / target.LOCAL["subject"]).read_bytes()
        plan = self.prepare()
        row = next(row for row in plan["remote_inputs"] if row["path"] == self.args.collection)
        self.assertEqual(row["expected"]["sha256"], self.subject()["collection"]["sha256"])
        self.assertEqual((self.inputs / target.LOCAL["subject"]).read_bytes(), original_subject)

    def test_complete_prepare_rejects_foreign_staging_helper_before_live(self):
        path=self.inputs / target.LOCAL["staging"]
        staging=p.decode(path.read_bytes());staging["helper_core"]=copy.deepcopy(p.NATIVE_SEED_SOURCE)
        path.write_bytes(p.wire(staging,True))
        with self.assertRaisesRegex(p.Refusal,"seed domains differ"):
            self.prepare()


def main():
    global TARGET, FIXTURES, RELEASE_FIXTURES, target, p, capture, transport, gate, fixture
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--driver-root", required=True)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--release-fixtures", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--original-red", action="store_true")
    args = parser.parse_args()
    TARGET, FIXTURES, RELEASE_FIXTURES = map(Path, (args.driver_root, args.fixtures, args.release_fixtures))
    sys.path.insert(0, str(TARGET))
    import prepare_live_plan as target
    import live_read_protocol as p
    import live_read_capture as capture
    import live_read_transport as transport
    import live_read_release_gate as gate
    import live_read_release_fixtures as fixture
    if args.original_red:
        suite = unittest.TestSuite([CompletePreparation("test_complete_prepare_binds_explicit_collection_without_subject_path")])
    else:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(CompletePreparation)
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    report = {"schema": "hepta.native-read-complete-plan-source-controls.v1", "tests_run": result.testsRun,
              "failures": [{"test": test.id(), "traceback": trace} for test, trace in result.failures],
              "errors": [{"test": test.id(), "traceback": trace} for test, trace in result.errors],
              "skips": len(result.skipped), "passed": result.wasSuccessful() and not result.skipped,
              "native_target_entries": 0, "runtime_binary_executed": False, "manager_invoked": False,
              "lease_acquired": False, "live_qualified": False, "original_red": args.original_red,
              "fixture_authority": "synthetic release and ELF buffers, original source data; never execution authority"}
    transport.save(args.output, p.wire(report, True))
    print(p.wire(report).decode(), flush=True)
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
