"""Offline counterexamples for complete original-artifact report readback."""
from __future__ import annotations

import hashlib
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest import mock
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
            destination = self.root / "reports/files" / (row["member"] + ".gz")
            if row['member'] not in reader.EXPORTED_REPORTS:
                self.assertFalse(destination.exists())
            else:
                self.assertEqual(gzip.decompress(destination.read_bytes()), files[row["member"]])
                self.assertEqual(row["transport"]["retained"], pin(destination.read_bytes()))
        self.assertTrue(report["all_report_bytes_losslessly_roundtripped"])
        self.assertTrue(report["result_json_fully_stream_validated"])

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

    def test_parent_path_swap_cannot_decode_an_unpinned_zip_descriptor(self):
        # Exchanging directories leaves the original leaf inode/ctime intact.
        # The old path-open reader decoded B but reported the before/after pin
        # of A. The fixed reader gives ZipFile the already admitted A descriptor.
        current = self.root / "current"
        replacement = self.root / "replacement"
        parked = self.root / "parked"
        current.mkdir()
        replacement.mkdir()
        original_files = fixture()
        other_files = fixture()
        changed = reader.encode({"schema": "other-control", "status": "OTHER"})
        other_files["diagnostics/result.json"] = changed
        manifest = json.loads(other_files["manifest.json"])
        manifest["diagnostics"]["result.json"]["copy"] = pin(changed)
        other_files["manifest.json"] = reader.encode(manifest)
        other_files["diagnostics.json"] = reader.encode({"files": manifest["diagnostics"], "scan_error": None})
        original_zip = zipfile.ZipFile
        for folder, files in ((current, original_files), (replacement, other_files)):
            with original_zip(folder / "control.zip", "x", compression=zipfile.ZIP_STORED) as archive:
                for name, raw in files.items():
                    archive.writestr(name, raw)
        path = current / "control.zip"
        original_pin = pin(path.read_bytes())
        original_identity = reader.identity(path.lstat())
        output = self.root / "reports"
        output.mkdir()

        def exchanged_open(file, *args, **kwargs):
            current.rename(parked)
            replacement.rename(current)
            try:
                return original_zip(file, *args, **kwargs)
            finally:
                current.rename(replacement)
                parked.rename(current)

        with mock.patch.object(reader.zipfile, "ZipFile", side_effect=exchanged_open):
            report = reader.read_archive(path, output, original_pin)
        self.assertEqual(reader.identity(path.lstat()), original_identity)
        self.assertEqual(report["original_result_status"], "CONTROL")
        for row in report["entries"]:
            self.assertEqual({key: row[key] for key in ("bytes", "sha256")}, pin(original_files[row["member"]]))

    def test_allowlisted_optional_absence_is_explicit_without_claiming_eight_reports(self):
        report = self.read(self.package())
        self.assertEqual(report["required_report_paths"], sorted(reader.REQUIRED_REPORTS))
        self.assertEqual(report["exported_report_paths"], sorted(reader.REQUIRED_REPORTS))
        self.assertEqual(report["optional_allowlisted_reports_absent"],
                         sorted(reader.EXPORTED_REPORTS - reader.REQUIRED_REPORTS))

    def test_result_interpretation_cannot_reopen_a_different_encoded_report(self):
        path = self.package()
        output = self.root / "reports"
        output.mkdir()
        report_directory = output / "files/diagnostics"
        result_path = report_directory / "result.json.gz"
        replacement = self.root / "other-reports"
        replacement.mkdir()
        (replacement / "result.json.gz").write_bytes(gzip.compress(
            reader.encode({"schema": "other-control", "status": "OTHER"}), mtime=0))
        parked = self.root / "original-reports"
        original_gzip = gzip.GzipFile
        result_reads = 0
        swapped = False

        def exchanged_decode(*args, **kwargs):
            nonlocal result_reads, swapped
            mode = kwargs.get("mode", args[1] if len(args) > 1 else None)
            candidate = kwargs.get("fileobj")
            matched = False
            if mode == "rb" and result_path.exists():
                if candidate is not None and hasattr(candidate, "fileno"):
                    matched = os.fstat(candidate.fileno()).st_ino == result_path.stat().st_ino
                elif args and isinstance(args[0], (str, os.PathLike)):
                    matched = Path(args[0]) == result_path
            if not matched:
                return original_gzip(*args, **kwargs)
            result_reads += 1
            if result_reads != 2:
                return original_gzip(*args, **kwargs)
            original_identity = reader.identity(result_path.lstat())
            report_directory.rename(parked)
            replacement.rename(report_directory)
            try:
                decoded = original_gzip(*args, **kwargs)
            finally:
                report_directory.rename(replacement)
                parked.rename(report_directory)
            self.assertEqual(reader.identity(result_path.lstat()), original_identity)
            swapped = True
            return decoded

        with mock.patch.object(reader.gzip, "GzipFile", side_effect=exchanged_decode):
            report = reader.read_archive(path, output, pin(path.read_bytes()))
        self.assertTrue(swapped)
        self.assertEqual(result_reads, 2)
        self.assertEqual(report["original_result_status"], "CONTROL")
        self.assertEqual(gzip.decompress(result_path.read_bytes()), fixture()["diagnostics/result.json"])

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
        with self.assertRaisesRegex(ValueError, "per-file encoded export bound"):
            self.read(self.package(), report_limit=8)
        self.assertFalse((self.root / "reports/files/manifest.json.gz").exists())
        inventory = json.loads((self.root / "reports/all-member-readback.json").read_bytes())
        self.assertTrue(inventory["all_zip_members_read"])
        self.assertEqual(len(inventory["entries"]), len(fixture()))
        self.assertTrue(inventory["export_failures"])
        for row in inventory["entries"]:
            self.assertEqual({key: row[key] for key in ("bytes", "sha256")}, pin(fixture()[row["member"]]))
            if "transport" in row:
                self.assertFalse(row["transport"]["complete"])
                self.assertTrue(row["transport"]["path"].endswith(".partial"))

    def test_aggregate_bound_rejects(self):
        with self.assertRaisesRegex(ValueError, "aggregate encoded export bound"):
            self.read(self.package(), bundle_limit=8)
        inventory = json.loads((self.root / "reports/all-member-readback.json").read_bytes())
        self.assertTrue(inventory["all_zip_members_read"])
        self.assertLessEqual(inventory["retained_encoded_bytes"], 8)

    def test_large_complete_result_uses_lossless_encoding_not_raw_truncation(self):
        files = fixture()
        raw = reader.encode({"schema": "offline-control", "status": "CONTROL",
                             "observations": [{"complete": True, "count": 18446744073709551615}] * 20000})
        files["diagnostics/result.json"] = raw
        manifest = json.loads(files["manifest.json"])
        manifest["diagnostics"]["result.json"]["copy"] = pin(raw)
        files["manifest.json"] = reader.encode(manifest)
        files["diagnostics.json"] = reader.encode({"files": manifest["diagnostics"], "scan_error": None})
        self.assertGreater(len(raw), 1000000)
        report = self.read(self.package(files), report_limit=20000, bundle_limit=30000)
        self.assertEqual(report["original_result_status"], "CONTROL")
        row = next(row for row in report["entries"] if row["member"] == "diagnostics/result.json")
        recovered = gzip.decompress((self.root / "reports" / row["transport"]["path"]).read_bytes())
        self.assertEqual(recovered, raw)
        self.assertEqual(row["bytes"], len(raw))
        self.assertLessEqual(row["transport"]["retained"]["bytes"], 20000)

    def test_stream_parser_rejects_nested_duplicate_malformed_or_incomplete_json(self):
        counterexamples = [b'{"a":[{"x":1,"x":2}]}', b'{"x":NaN}', b'{"x":Infinity}',
                           b'{"x":01}', b'{"x":"\xff"}', b'{"x":[1,2]', b'{} {}',
                           b'{/*comment*/"x":1}', b'[]', b'{"status":{}}', b'{"schema":[]}']
        for raw in counterexamples:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reader.result_summary(io.BytesIO(raw))

    def test_stream_parser_keeps_top_level_identity_and_full_integer_domain(self):
        raw = b'{"schema":"outer","status":"CONTROL","nested":{"schema":"inner","status":"not-authority"},"values":[18446744073709551615,1e400]}'
        self.assertEqual(reader.result_summary(io.BytesIO(raw)), {"schema": "outer", "status": "CONTROL"})

    def test_escaped_filesystem_surrogates_preserve_full_original_json_values(self):
        raw = b'{"schema":"control","status":"CONTROL","path":"before\\udc80after","keys":{"\\ud800":1,"?":2}}'
        self.assertEqual(reader.result_summary(io.BytesIO(raw)),
                         {"schema": "control", "status": "CONTROL"})
        events = list(reader.ijson_python.basic_parse(io.BytesIO(raw), use_float=False))
        self.assertIn(("string", "before\udc80after"), events)
        self.assertIn(("map_key", "\ud800"), events)
        self.assertIn(("map_key", "?"), events)

    def test_escaped_surrogate_keys_still_reject_exact_duplicates(self):
        for raw in (b'{"nested":{"\\udc80":1,"\\udc80":2}}',
                    b'{"nested":{"\\ud800":1,"\\ud800":2}}',
                    b'{"nested":{"\\ud800\\udc00":1,"\xf0\x90\x80\x80":2}}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "duplicate JSON"):
                reader.result_summary(io.BytesIO(raw))

    def test_raw_surrogate_utf8_bytes_and_incomplete_escapes_remain_refused(self):
        for raw in (b'{"path":"\xed\xa0\x80"}', b'{"path":"\xed\xb2\x80"}',
                    b'{"path":"\\udc8"}', b'{"path":"\\udc80}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reader.result_summary(io.BytesIO(raw))

    def test_lossless_transport_corruption_cannot_be_adopted(self):
        path = self.root / "retained.gz"
        original = b"complete original bytes" * 1024
        path.write_bytes(gzip.compress(original, mtime=0))
        reader.gzip_roundtrip(path, pin(original))
        wrong = original[:-1] + b"X"
        path.write_bytes(gzip.compress(wrong, mtime=0))
        with self.assertRaisesRegex(ValueError, "complete original bytes"):
            reader.gzip_roundtrip(path, pin(original))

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
