"""Offline counterexamples for complete original-artifact report readback."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import struct
import tempfile
import unittest
import warnings
import zipfile


SPEC = importlib.util.spec_from_file_location("artifact_reader", Path(__file__).with_name("read_hia_native_artifact.py"))
reader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reader)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def fixture():
    # These are transport controls, never production qualification evidence.
    payload = b"opaque retained Unix archive control\x00" * 256
    diagnostics = {
        "result.json": reader.encode({"schema": "offline-control", "status": "CONTROL"}),
        "historical-public-source.json": reader.encode({"schema": "offline-source-control", "files": {}}),
        "native.stderr": b"",
    }
    rows = {name: {"complete": True, "destination": "diagnostics/" + name, "copy": pin(raw)}
            for name, raw in diagnostics.items()}
    manifest = {"schema": "hepta.runtime.native-evidence-zstd.v1", "status": "COMPLETE",
                "diagnostics_complete": True, "diagnostic_scan_error": None, "diagnostics": rows,
                "archive": {"complete": True, "archive": pin(payload)}}
    return {reader.PAYLOAD: payload, "manifest.json": reader.encode(manifest),
            "diagnostics.json": reader.encode({"files": rows, "scan_error": None}),
            **{"diagnostics/" + name: raw for name, raw in diagnostics.items()}}


class ReadbackControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-artifact-controls-")
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def package(self, files=None, extra=None):
        path = self.root / "control.zip"
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_STORED) as archive:
            for name, raw in (fixture() if files is None else files).items():
                archive.writestr(name, raw)
            if extra is not None:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    archive.writestr(*extra)
        return path

    def read(self, path, **kwargs):
        output = self.root / "reports"
        output.mkdir()
        return reader.read_archive(path, output, pin(path.read_bytes()), **kwargs)

    def test_full_payload_crc_sha_and_exact_report_bytes(self):
        files = fixture()
        report = self.read(self.package(files))
        self.assertTrue(report["all_zip_members_read"])
        self.assertEqual(len(report["entries"]), len(files))
        self.assertFalse(report["large_payload_exported"])
        self.assertFalse(report["original_qualification_rerun"])
        self.assertFalse(report["qualification_transferred_to_observer_source"])
        for row in report["entries"]:
            self.assertEqual({key: row[key] for key in ("bytes", "sha256")}, pin(files[row["member"]]))
            destination = self.root / "reports/files" / row["member"]
            if row['member'] not in reader.EXPORTED_REPORTS:
                self.assertFalse(destination.exists())
            else:
                self.assertEqual(destination.read_bytes(), files[row["member"]])

    def test_large_unselected_diagnostic_still_fully_read_and_manifest_bound(self):
        files = fixture()
        raw = b'complete raw diagnostic stream' * 10000
        files['diagnostics/large.stdout'] = raw
        manifest = json.loads(files['manifest.json'])
        manifest['diagnostics']['large.stdout'] = {
            'complete': True, 'destination': 'diagnostics/large.stdout', 'copy': pin(raw)}
        files['manifest.json'] = reader.encode(manifest)
        files['diagnostics.json'] = reader.encode({'files': manifest['diagnostics'], 'scan_error': None})
        report = self.read(self.package(files), report_limit=10000, bundle_limit=10000)
        actual = next(row for row in report['entries'] if row['member'] == 'diagnostics/large.stdout')
        self.assertEqual({key: actual[key] for key in ('bytes', 'sha256')}, pin(raw))
        self.assertFalse(actual['retained_complete'])
        self.assertEqual(actual['export_selection'], 'not_selected_by_report_allowlist')
        self.assertFalse((self.root / 'reports/files/diagnostics/large.stdout').exists())

    def test_wrong_whole_archive_digest_rejected(self):
        path = self.package()
        output = self.root / "reports"
        output.mkdir()
        with self.assertRaisesRegex(ValueError, "whole ZIP identity"):
            reader.read_archive(path, output, {"bytes": path.stat().st_size, "sha256": "0" * 64})

    def test_bad_member_crc_rejected_even_with_matching_whole_zip_pin(self):
        path = self.package()
        raw = bytearray(path.read_bytes())
        name_length, extra_length = struct.unpack_from("<HH", raw, 26)
        raw[30 + name_length + extra_length] ^= 1
        path.write_bytes(raw)
        with self.assertRaises(zipfile.BadZipFile):
            self.read(path)

    def test_duplicate_member_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate ZIP"):
            self.read(self.package(extra=("manifest.json", fixture()["manifest.json"])))

    def test_path_traversal_rejected_without_external_write(self):
        with self.assertRaisesRegex(ValueError, "unsafe ZIP"):
            self.read(self.package(extra=("../escaped", b"must not be written")))
        self.assertFalse((self.root / "escaped").exists())

    def test_symlink_member_rejected(self):
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaisesRegex(ValueError, "special ZIP"):
            self.read(self.package(extra=(info, b"/outside")))

    def test_complete_report_bounds_reject_without_truncation(self):
        with self.assertRaisesRegex(ValueError, "per-file export bound"):
            self.read(self.package(), report_limit=8)
        self.assertFalse((self.root / "reports/files/manifest.json").exists())

    def test_aggregate_bound_rejects(self):
        with self.assertRaisesRegex(ValueError, "aggregate export bound"):
            self.read(self.package(), bundle_limit=8)

    def test_required_source_binding_cannot_be_omitted(self):
        files = fixture()
        del files["diagnostics/historical-public-source.json"]
        with self.assertRaisesRegex(ValueError, "source binding is missing"):
            self.read(self.package(files))

    def test_original_diagnostic_pin_cannot_be_replaced(self):
        files = fixture()
        files["diagnostics/result.json"] = reader.encode({"schema": "changed", "status": "CONTROL"})
        with self.assertRaisesRegex(ValueError, "diagnostic pin differs"):
            self.read(self.package(files))

    def test_original_unix_archive_pin_cannot_be_replaced(self):
        files = fixture()
        files[reader.PAYLOAD] += b"different full member"
        with self.assertRaisesRegex(ValueError, "Unix archive pin differs"):
            self.read(self.package(files))

    def test_duplicate_and_nonfinite_json_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            reader.strict_json(b'{"x":1,"x":2}')
        with self.assertRaisesRegex(ValueError, "nonfinite JSON"):
            reader.strict_json(b'{"x":NaN}')

    def test_source_and_attempt_binding_cannot_be_transferred(self):
        artifact = {"id": reader.ARTIFACT_ID, "name": reader.ARTIFACT_NAME,
                    "size_in_bytes": reader.ARTIFACT_SIZE,
                    "digest": "sha256:" + reader.ARTIFACT_SHA256, "expired": False,
                    "workflow_run": {"id": reader.ORIGINAL_RUN, "head_sha": reader.ORIGINAL_HEAD,
                                     "repository_id": reader.REPOSITORY_ID,
                                     "head_repository_id": reader.REPOSITORY_ID}}
        run = {"id": reader.ORIGINAL_RUN, "head_sha": reader.ORIGINAL_HEAD,
               "head_commit": {"tree_id": reader.ORIGINAL_TREE},
               "repository": {"id": reader.REPOSITORY_ID},
               "head_repository": {"id": reader.REPOSITORY_ID}, "run_attempt": 1,
               "status": "completed", "conclusion": "success",
               "path": ".github/workflows/hia-runtime-native.yml"}
        reader.verify_api_binding(artifact, run)
        for key, value in (("head_sha", "f" * 40), ("run_attempt", 2), ("conclusion", "failure")):
            altered = {**run, key: value}
            with self.assertRaisesRegex(ValueError, "workflow API identity differs"):
                reader.verify_api_binding(artifact, altered)


if __name__ == "__main__":
    unittest.main()
