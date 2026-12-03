"""Actual ZIP/FD controls for preserving one original failed aggregate."""
from __future__ import annotations

import copy
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("failed_native_artifact", ROOT / "read_hia_failed_native_artifact.py")
profile = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(profile)
reader = profile.load_original()
SPEC = importlib.util.spec_from_file_location("original_artifact_controls", ROOT / "test_read_hia_native_artifact.py")
original_controls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(original_controls)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def failed_fixture():
    files = original_controls.fixture()
    manifest = json.loads(files["manifest.json"])
    manifest["status"] = "INCOMPLETE"
    manifest["archive"] = {"complete": False, "error": {"type": "CONTROL", "message": "original incomplete archive"}}
    files["manifest.json"] = reader.encode(manifest)
    return files


class FailedArchiveControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-failed-artifact-controls-")
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def package(self, files):
        path = self.root / "control.zip"
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_STORED) as archive:
            for name, raw in files.items():
                archive.writestr(name, raw)
        return path

    def read(self, path):
        output = self.root / "reports"
        output.mkdir(mode=0o700)
        return profile.read_failed_archive(reader, path, output, pin(path.read_bytes()))

    def test_complete_failure_custody_does_not_reclassify_the_original(self):
        files = failed_fixture()
        result = self.read(self.package(files))
        self.assertEqual(result["status"], "FAILED_ORIGINAL_ARTIFACT_CUSTODY_COMPLETE")
        self.assertEqual(result["original_archive_status"], "INCOMPLETE")
        for name in ("original_archive_complete", "retained_payload_inner_archive_complete",
                     "original_failure_reclassified", "original_qualification_rerun",
                     "qualification_transferred_to_observer_source"):
            self.assertIs(result[name], False)
        self.assertEqual(result["retained_payload_if_present"], pin(files[reader.PAYLOAD]))
        for name in result["exported_report_paths"]:
            self.assertEqual(gzip.decompress((self.root / "reports/files" / (name + ".gz")).read_bytes()), files[name])

    def test_successful_archive_cannot_enter_failure_profile(self):
        with self.assertRaisesRegex(ValueError, "cannot relabel"):
            self.read(self.package(original_controls.fixture()))

    def test_original_archive_exception_is_preserved_without_inventing_a_process_receipt(self):
        files = failed_fixture()
        manifest = json.loads(files["manifest.json"])
        manifest["archive"] = None
        manifest["archive_error"] = {"type": "CONTROL", "message": "original admission failure"}
        files["manifest.json"] = reader.encode(manifest)
        result = self.read(self.package(files))
        self.assertEqual(result["original_archive_failure"],
                         {"archive": None, "archive_error": manifest["archive_error"]})
        self.assertIs(result["original_archive_complete"], False)

    def test_absent_archive_without_original_failure_record_is_refused(self):
        files = failed_fixture()
        manifest = json.loads(files["manifest.json"])
        manifest["archive"] = None
        files["manifest.json"] = reader.encode(manifest)
        with self.assertRaisesRegex(ValueError, "classification differs"):
            self.read(self.package(files))

    def test_successful_original_reader_predicate_is_unchanged(self):
        path = self.package(failed_fixture())
        output = self.root / "old-reader"
        output.mkdir()
        with self.assertRaisesRegex(ValueError, profile.EXPECTED_REFUSAL):
            reader.read_archive(path, output, pin(path.read_bytes()))
        raw = (ROOT / "read_hia_native_artifact.py").read_bytes()
        self.assertEqual(pin(raw), {k: profile.ORIGINAL_READER[k] for k in ("bytes", "sha256")})

    def test_changed_diagnostic_pin_is_not_hidden_by_archive_failure(self):
        files = failed_fixture()
        files["diagnostics/native.stderr"] = b"replacement original stderr"
        with self.assertRaisesRegex(ValueError, "diagnostic pin differs"):
            self.read(self.package(files))

    def test_unreferenced_diagnostic_cannot_be_omitted_from_failure_custody(self):
        files = failed_fixture()
        files["diagnostics/unbound.stdout"] = b"must have an original manifest row"
        with self.assertRaisesRegex(ValueError, "unbound diagnostic"):
            self.read(self.package(files))

    def test_wrong_diagnostic_classification_is_refused(self):
        files = failed_fixture()
        manifest = json.loads(files["manifest.json"])
        manifest["diagnostics_complete"] = False
        files["manifest.json"] = reader.encode(manifest)
        with self.assertRaisesRegex(ValueError, "classification differs"):
            self.read(self.package(files))

    def test_missing_original_report_is_not_the_expected_archive_failure(self):
        files = failed_fixture()
        del files["diagnostics/historical-public-source.json"]
        with self.assertRaisesRegex(ValueError, "before the expected archive failure"):
            self.read(self.package(files))

    def test_late_exported_report_replacement_is_refused(self):
        path = self.package(failed_fixture())
        real_read = reader.read_archive
        def replaced(*args, **kwargs):
            try:
                return real_read(*args, **kwargs)
            finally:
                target = args[1] / "files/manifest.json.gz"
                target.write_bytes(gzip.compress(b'{"status":"other"}', mtime=0))
        with mock.patch.object(reader, "read_archive", side_effect=replaced), self.assertRaises(ValueError):
            self.read(path)

    def test_crc_corruption_of_unexported_payload_is_still_refused(self):
        path = self.package(failed_fixture())
        raw = bytearray(path.read_bytes())
        body = raw.index(failed_fixture()[reader.PAYLOAD][:40])
        raw[body] ^= 1
        path.write_bytes(raw)
        with self.assertRaises(zipfile.BadZipFile):
            self.read(path)


class ExactFailedApiControls(unittest.TestCase):
    def test_only_exact_original_failed_run_job_and_artifact_are_admitted(self):
        artifact = {"id": profile.ARTIFACT_ID, "name": profile.ARTIFACT_NAME,
            "size_in_bytes": profile.ARTIFACT_SIZE, "digest": "sha256:" + profile.ARTIFACT_SHA256,
            "expired": False, "workflow_run": {"id": profile.ORIGINAL_RUN, "head_sha": profile.ORIGINAL_HEAD,
                "repository_id": profile.REPOSITORY_ID, "head_repository_id": profile.REPOSITORY_ID}}
        run = {"id": profile.ORIGINAL_RUN, "head_sha": profile.ORIGINAL_HEAD,
            "head_commit": {"tree_id": profile.ORIGINAL_TREE}, "repository": {"id": profile.REPOSITORY_ID},
            "head_repository": {"id": profile.REPOSITORY_ID}, "run_attempt": 1,
            "status": "completed", "conclusion": "failure", "path": ".github/workflows/hia-runtime-native.yml"}
        job = {"id": profile.ORIGINAL_JOB, "run_id": profile.ORIGINAL_RUN, "run_attempt": 1,
            "head_sha": profile.ORIGINAL_HEAD, "status": "completed", "conclusion": "failure"}
        profile.verify_failed_api(artifact, run, job)
        for index, key, value in ((0, "id", 1), (0, "digest", "sha256:" + "0" * 64),
                                  (0, "expired", True), (1, "head_sha", "0" * 40),
                                  (1, "run_attempt", 2), (1, "run_attempt", True), (1, "conclusion", "success"),
                                  (2, "id", 1), (2, "run_attempt", True), (2, "conclusion", "success")):
            with self.subTest(index=index, key=key):
                items = copy.deepcopy([artifact, run, job]); items[index][key] = value
                with self.assertRaises(ValueError):
                    profile.verify_failed_api(*items)


if __name__ == "__main__":
    unittest.main(verbosity=2)
