"""Explicit catalog admission controls with inert artifact and CI fixtures."""
import argparse
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "hia_native_read_declared_live_v1"))
import declared_live_input_contract as contract
import live_read_capture as capture
import live_read_protocol as p
import live_read_release_gate as gate
import live_read_release_fixtures as fixtures
import live_read_transport as transport
import prepare_live_plan as prepare
import qualify_live_read as live

FIXTURES = None


def selected_material(source_digest=None, row_digest=None):
    material = fixtures.fixture(FIXTURES)
    if source_digest is None and row_digest is None:
        return material
    members = gate.archive_members(material["archive"])
    source = p.decode(members["source-before.json"])
    source["catalog"] = {"bytes": contract.CATALOG["bytes"], "sha256": source_digest}
    for row in source["sources"]["runtime"]["files"]:
        if row["path"] == "src/mcp/hia_tool_catalog.json":
            row.update(bytes=contract.CATALOG["bytes"], sha256=row_digest)
    rows = [{"path": row["path"], "mode": row["mode"], "blob": row["git_blob"], "bytes": row["bytes"]}
            for row in source["sources"]["runtime"]["files"]]
    source["sources"]["runtime"]["tree"] = capture.tree_hash(rows)
    before = p.wire(source, True)
    build = p.decode(members["build.json"])
    build.update(source=source, source_before=p.pin(before))
    members.update({"source-before.json": before, "build.json": p.wire(build, True)})
    material["archive"] = fixtures.zip_members(members)
    artifact = p.decode(material["artifact"])
    artifact.update(size_in_bytes=len(material["archive"]), digest="sha256:" + p.sha(material["archive"]))
    material["artifact"] = p.wire(artifact)
    return material


class StopAtAdmission(RuntimeError):
    pass


class ExplicitCatalogControls(unittest.TestCase):
    def test_new_catalog_retains_full_gate_and_old_default_refuses(self):
        old = p.CATALOG
        selected = contract.CATALOG["sha256"]
        material = selected_material(selected, selected)
        report, members = gate.admit_for_catalog(material, selected)
        self.assertTrue(report["both_feature_digest_equality_golden"])
        self.assertFalse(report["whole_release_qualified"] or report["live_qualified"])
        self.assertEqual(set(members), set(gate.BINARIES) | {"build.json", "source-before.json"})
        self.assertEqual(report["original_materials"], {k: p.pin(v) for k, v in material.items()})
        with self.assertRaisesRegex(p.Refusal, "current catalog source differs"):
            gate.admit(material)
        self.assertEqual(p.CATALOG, old)

    def test_old_default_entry_has_identical_admission_and_members(self):
        material = selected_material()
        self.assertEqual(gate.admit(material), gate.admit_for_catalog(material, p.CATALOG))

    def test_independent_catalog_and_both_complete_source_views_are_required(self):
        selected = contract.CATALOG["sha256"]
        for source, row, expected in ((selected, p.CATALOG, selected),
                (p.CATALOG, selected, selected), (selected, selected, p.CATALOG)):
            with self.subTest(source=source, row=row, expected=expected), self.assertRaises(p.Refusal):
                gate.admit_for_catalog(selected_material(source, row), expected)
        for invalid in (None, 0, {}, "z" * 64, "0" * 64, selected.upper()):
            with self.subTest(expected=invalid), self.assertRaises(p.Refusal):
                gate.admit_for_catalog(selected_material(selected, selected), invalid)

    def test_original_ci_and_artifact_boundaries_remain_closed(self):
        selected = contract.CATALOG["sha256"]
        for field, value in (("head_sha", "f" * 40), ("run_attempt", 2),
                             ("conclusion", "failure"), ("status", "in_progress")):
            material = selected_material(selected, selected)
            job = p.decode(material["ci_job"])
            job[field] = value
            material["ci_job"] = p.wire(job)
            with self.subTest(field=field), self.assertRaises(p.Refusal):
                gate.admit_for_catalog(material, selected)
        material = selected_material(selected, selected)
        material["ci_log"] = material["ci_log"].replace(b"--retries 0", b"--retries 1")
        with self.assertRaises(p.Refusal):
            gate.admit_for_catalog(material, selected)
        material = selected_material(selected, selected)
        fixtures.edit_build(material, lambda build: build["files"]["hepta-runtime"].update(sha256="0" * 64))
        with self.assertRaises(p.Refusal):
            gate.admit_for_catalog(material, selected)

    def test_actual_preparation_forwards_independently_selected_catalog(self):
        with tempfile.TemporaryDirectory(prefix="declared-release-catalog-") as temp:
            root = Path(temp)
            binary = root / "inert-elf"
            raw = bytearray(64)
            raw[:6] = b"\x7fELF\x02\x01"
            raw[18:20] = b"\x3e\0"
            binary.write_bytes(raw)
            binary.chmod(0o400)
            selection = root / "RELEASE_INPUTS.json"
            selection.write_bytes(p.wire({"schema": "hepta.native-read-release-gate-inputs.v1", "files": {}}))
            selection.chmod(0o400)
            args = SimpleNamespace(collection=str(root / "collection"), inputs=str(root),
                binary=str(binary), release_inputs=str(selection), build_report=None,
                runtime_rows=None, jobctl=str(binary), prior_report=None, prior_receipt=None,
                prior_exit=None, prior_started=None)
            context = SimpleNamespace(core={}, business_core=contract.CORE,
                catalog=contract.CATALOG["sha256"], local={})
            with mock.patch.object(gate, "admit_for_catalog", side_effect=StopAtAdmission) as called, \
                    mock.patch.object(gate, "admit", side_effect=AssertionError("legacy fallback")):
                with self.assertRaises(StopAtAdmission):
                    prepare.prepare_selected(args, context)
            called.assert_called_once_with({}, contract.CATALOG["sha256"])
            self.assertEqual(binary.read_bytes(), bytes(raw))

    def test_actual_runtime_gate_forwards_independently_selected_catalog(self):
        pair = {"schema": "hepta.runtime.release-pair.v1", "profile": "linux-x86_64-core-runtime.v1",
                "core": {"repository": "TrillionniumFoundation/Hepta", **contract.CORE}}
        q = SimpleNamespace(catalog=contract.CATALOG["sha256"], business_core=contract.CORE,
            local_raw={"runtime_pair_contract": p.wire(pair),
                "release_inputs": p.wire({"schema": "hepta.native-read-release-gate-inputs.v1", "files": {}})},
            check_business_pair=lambda raw: p.check_business_pair_for_core(raw, contract.CORE))
        with mock.patch.object(gate, "admit_for_catalog", side_effect=StopAtAdmission) as called, \
                mock.patch.object(gate, "admit", side_effect=AssertionError("legacy fallback")):
            with self.assertRaises(StopAtAdmission):
                live.runtime_gate(q)
        called.assert_called_once_with({}, contract.CATALOG["sha256"])


def main():
    global FIXTURES
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    FIXTURES = Path(args.fixtures)
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ExplicitCatalogControls))
    report = {"schema": "hepta.native-read.explicit-release-catalog-controls.v1",
        "passed": result.wasSuccessful() and not result.skipped, "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors), "skips": len(result.skipped),
        "synthetic_artifact_and_ci_inputs": True, "runtime_executed": False,
        "native_executed": False, "root_helper_executed": False, "live_qualified": False}
    transport.save(args.output, p.wire(report, True))
    print(p.wire(report, True).decode(), end="")
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
