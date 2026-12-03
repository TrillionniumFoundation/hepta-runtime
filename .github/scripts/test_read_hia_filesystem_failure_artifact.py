"""Offline full-byte and refusal controls for the R483 failure-only profile.

Copyright (c) 2026 Muvon Un Limited.
These fixtures are observer controls, not native qualification evidence.
"""
from __future__ import annotations

import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock
import zipfile

SPEC = importlib.util.spec_from_file_location(
    "filesystem_failure_reader", Path(__file__).with_name("read_hia_filesystem_failure_artifact.py"))
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)
reader = observer.load_original()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True) + "\n").encode()


def failed_check():
    return {"name": observer.FAILED_CHECK, "timed_out": True, "exit_code": -9,
            "timeout_seconds": 180, "start_error": None, "stdout_bytes": 0, "stderr_bytes": 0,
            "stdout_sha256": observer.EMPTY_SHA256, "stderr_sha256": observer.EMPTY_SHA256}


def tar_fixture(extra=None):
    output = io.BytesIO()
    files = {
        "filesystem-public/original-controls-plan.json":
            encoded({"schema": "offline-plan", "u64": (1 << 64) - 1}),
        "filesystem-public/original-controls/BASELINE.json":
            encoded({"status": "OFFLINE", "escaped": "\udc00"}),
        "filesystem-public/original-controls/controls/control-1/REFUSAL.json":
            encoded({"status": "OFFLINE_REFUSAL"}),
        "unselected/full-payload.bin": b"complete binary\x00\xff" * 8192,
    }
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as tar:
        root = tarfile.TarInfo(".")
        root.type, root.mode = tarfile.DIRTYPE, 0o700
        tar.addfile(root)
        for name, raw in files.items():
            member = tarfile.TarInfo("./" + name)
            member.size, member.mode = len(raw), 0o400
            tar.addfile(member, io.BytesIO(raw))
        for name, kind, target in (
            ("filesystem-public/original-controls/control-link/RESULT.json",
             tarfile.SYMTYPE, "/must/not/be/read"),
            ("hard-link", tarfile.LNKTYPE, "unselected/full-payload.bin"),
            ("pipe", tarfile.FIFOTYPE, ""),
            ("device", tarfile.CHRTYPE, ""),
        ):
            member = tarfile.TarInfo("./" + name)
            member.type, member.linkname, member.mode = kind, target, 0o600
            tar.addfile(member)
        if extra is not None:
            extra(tar)
    return output.getvalue(), files


def archive_fixture(payload=b"offline complete compressed payload"):
    empty = pin(b"")
    diag = {
        "result.json": encoded({"schema": "offline-result", "status": "FAIL",
                               "u64": (1 << 64) - 1, "checks": [failed_check()]}),
        "historical-public-source.json": encoded({"schema": "offline-source", "qualified": False}),
        observer.FAILED_CHECK + ".stdout": b"",
        observer.FAILED_CHECK + ".stderr": b"",
    }
    rows = {name: {"complete": True, "error": None, "destination": "diagnostics/" + name,
                   "copy": pin(raw)} for name, raw in diag.items()}
    counts = {"tar_members": 9, "symlink_members": 1, "fifo_members": 1,
              "hardlink_members": 1, "regular_members": 4,
              "regular_logical_bytes": sum(len(v) for v in tar_fixture()[1].values())}
    record = {"schema": "hepta.runtime.archive-stream-copy.v1", "complete": True,
              "error": None, "archive": reader.PAYLOAD, "pid": 111, **pin(payload)}
    archive = {
        "complete": True, "timed_out": False, "error": None, "interrupted_signal": None,
        "source_links_dereferenced": False, "fixture_permissions_changed": False,
        "retained_archive_matches_decoded_stream": True,
        "exit_code": 0, "compressor_exit_code": 0, "stream_copy_exit_code": 0,
        "stream_copy_pid": 111, "archive": {"path": reader.PAYLOAD, **pin(payload)},
        "stream_copy": {"record": record},
        "readback": {"complete": True, "timed_out": False, "error": None,
                     "exit_code": 0, "reader_exit_code": 0,
                     "stderr": empty, "reader_stderr": empty, **counts},
        "stderr": empty, "compressor_stderr": empty, "stream_copy_stderr": empty,
        "tool": {"offline": 1}, "tool_after": {"offline": 1},
        "compressor_tool": {"offline": 2}, "compressor_tool_after": {"offline": 2},
        "stream_copy_tool": {"offline": 3}, "stream_copy_tool_after": {"offline": 3},
        **counts,
    }
    streams = {key: {"complete": True, "retained_path": "diagnostics/" + observer.FAILED_CHECK + "." + key,
                     "recorded_hash_matches": True, "recorded_size_matches": True, **empty}
               for key in ("stdout", "stderr")}
    manifest = {
        "schema": "hepta.runtime.native-failure-evidence.v1", "status": "COMPLETE",
        "diagnostics_complete": True, "diagnostic_scan_error": None, "diagnostics": rows,
        "source_snapshot_guaranteed": False, "source_links_dereferenced": False,
        "fixture_permissions_changed": False, "original_failure_reclassified_as_pass": False,
        "archive": archive,
        "failed_checks": [{"source_report": "result.json", "check": observer.FAILED_CHECK,
                          "timed_out": True, "exit_code": -9, "start_error": None,
                          "streams": streams}],
    }
    return {reader.PAYLOAD: payload, "manifest.json": encoded(manifest),
            "diagnostics.json": encoded({"files": rows, "scan_error": None}),
            "tar.process.json": encoded(archive), "archive-stream-copy.json": encoded(record),
            **{"diagnostics/" + name: raw for name, raw in diag.items()}}


def change_diagnostic(files, name, raw):
    files["diagnostics/" + name] = raw
    manifest = json.loads(files["manifest.json"])
    manifest["diagnostics"][name]["copy"] = pin(raw)
    files["manifest.json"] = encoded(manifest)
    files["diagnostics.json"] = encoded({"files": manifest["diagnostics"], "scan_error": None})


class FailureReadbackControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-fs-failure-controls-")
        self.root = Path(self.temporary.name).resolve()
        self.sequence = 0

    def tearDown(self):
        self.temporary.cleanup()

    def new_output(self):
        self.sequence += 1
        result = self.root / ("output-" + str(self.sequence))
        result.mkdir(mode=0o700)
        return result

    def package(self, files):
        self.sequence += 1
        path = self.root / ("archive-" + str(self.sequence) + ".zip")
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_STORED) as archive:
            for name, raw in files.items():
                archive.writestr(name, raw)
        return path

    def scan(self, raw, **kwargs):
        output = self.new_output()
        result = observer.scan_tar(reader, io.BytesIO(raw), output, [0],
                                   time.monotonic() + 5, **kwargs)
        return result, output

    def test_original_reader_and_24_tests_full_bytes_unchanged(self):
        observer.exact_source(Path(reader.__file__), observer.ORIGINAL_READER)
        observer.exact_source(Path(__file__).with_name("test_read_hia_native_artifact.py"),
                              observer.ORIGINAL_TESTS)

    def test_complete_failure_profile_accepts_only_after_original_expected_refusal(self):
        files = archive_fixture()
        archive, output = self.package(files), self.new_output()
        result = observer.original_reports(reader, archive, output, pin(archive.read_bytes()))
        self.assertTrue(result["all_zip_member_crc_sha256_readback"])
        self.assertTrue(result["original_archive_complete"])
        self.assertEqual(result["original_failure"]["failed_check"], failed_check())
        self.assertEqual(result["payload"], pin(files[reader.PAYLOAD]))
        for name in reader.REQUIRED_REPORTS:
            self.assertEqual(gzip.decompress((output / ("files/" + name + ".gz")).read_bytes()), files[name])

    def test_earlier_wrong_payload_crc_cannot_be_schema_refusal_success(self):
        archive = self.package(archive_fixture())
        raw = bytearray(archive.read_bytes())
        position = raw.index(b"offline complete compressed payload")
        raw[position] ^= 1
        archive.write_bytes(raw)
        with self.assertRaises((ValueError, zipfile.BadZipFile)):
            observer.original_reports(reader, archive, self.new_output(), pin(raw))

    def test_wrong_whole_zip_pin_refuses_before_profile(self):
        archive = self.package(archive_fixture())
        with self.assertRaises(ValueError):
            observer.original_reports(reader, archive, self.new_output(),
                                      {"bytes": archive.stat().st_size, "sha256": "0" * 64})

    def test_incomplete_or_legacy_success_schema_never_qualifies_this_profile(self):
        for schema, status in (("hepta.runtime.native-failure-evidence.v1", "INCOMPLETE"),
                               ("hepta.runtime.native-evidence-zstd.v1", "COMPLETE")):
            with self.subTest(schema=schema, status=status):
                files = archive_fixture()
                value = json.loads(files["manifest.json"])
                value.update(schema=schema, status=status)
                files["manifest.json"] = encoded(value)
                archive = self.package(files)
                with self.assertRaises(ValueError):
                    observer.original_reports(reader, archive, self.new_output(), pin(archive.read_bytes()))

    def test_checks_object_or_nonobject_array_item_is_not_a_check_array(self):
        for malformed in ({"item": failed_check()}, [failed_check(), 7]):
            with self.subTest(malformed_type=type(malformed).__name__):
                files = archive_fixture()
                result = json.loads(files["diagnostics/result.json"])
                result["checks"] = malformed
                change_diagnostic(files, "result.json", encoded(result))
                archive = self.package(files)
                with self.assertRaisesRegex(ValueError, "array|object"):
                    observer.original_reports(reader, archive, self.new_output(), pin(archive.read_bytes()))

    def test_fixed_original_failure_fields_have_no_budget_or_outcome_fallback(self):
        controls = (("name", "other"), ("timed_out", False), ("exit_code", 0),
                    ("exit_code", -15), ("timeout_seconds", 181), ("timeout_seconds", 180.0),
                    ("start_error", "missing executable"), ("stdout_bytes", 1),
                    ("stderr_sha256", "0" * 64))
        for key, value in controls:
            with self.subTest(key=key, value=value):
                row = failed_check()
                row[key] = value
                with self.assertRaises(ValueError):
                    observer.validate_failure_check(row)

    def test_second_failed_check_is_refused_after_complete_json_validation(self):
        files = archive_fixture()
        result = json.loads(files["diagnostics/result.json"])
        result["checks"].append({**failed_check(), "name": "another"})
        change_diagnostic(files, "result.json", encoded(result))
        archive = self.package(files)
        with self.assertRaisesRegex(ValueError, "another failed check"):
            observer.original_reports(reader, archive, self.new_output(), pin(archive.read_bytes()))

    def test_late_duplicate_key_is_not_hidden_by_selective_failure_reader(self):
        files = archive_fixture()
        raw = encoded({"schema": "offline", "checks": [failed_check()]})[:-2]
        raw += b',"last":{"duplicate":1,"duplicate":2}}\n'
        change_diagnostic(files, "result.json", raw)
        archive = self.package(files)
        with self.assertRaises(ValueError):
            observer.original_reports(reader, archive, self.new_output(), pin(archive.read_bytes()))

    def test_full_u64_and_escaped_lone_code_unit_stay_original_bytes(self):
        files = archive_fixture()
        row = json.loads(files["diagnostics/result.json"])
        row["escaped"] = "\udc00"
        change_diagnostic(files, "result.json", encoded(row))
        archive, output = self.package(files), self.new_output()
        observer.original_reports(reader, archive, output, pin(archive.read_bytes()))
        actual = gzip.decompress((output / "files/diagnostics/result.json.gz").read_bytes())
        self.assertEqual(actual, files["diagnostics/result.json"])
        self.assertEqual(json.loads(actual)["u64"], (1 << 64) - 1)

    def test_complete_manifest_cannot_hide_changed_or_unbound_diagnostic(self):
        for operation in ("copy-pin", "extra", "false-complete", "boolean-count"):
            with self.subTest(operation=operation):
                files = archive_fixture()
                manifest = json.loads(files["manifest.json"])
                if operation == "copy-pin":
                    manifest["diagnostics"]["result.json"]["copy"]["sha256"] = "0" * 64
                elif operation == "extra":
                    files["diagnostics/unbound.stdout"] = b"not bound"
                elif operation == "false-complete":
                    manifest["archive"]["complete"] = False
                else:
                    manifest["archive"]["symlink_members"] = True
                files["manifest.json"] = encoded(manifest)
                archive = self.package(files)
                with self.assertRaises(ValueError):
                    observer.original_reports(reader, archive, self.new_output(), pin(archive.read_bytes()))

    def test_all_tar_regular_bytes_hashes_modes_and_nonfollowed_types(self):
        raw, files = tar_fixture()
        result, output = self.scan(raw)
        self.assertTrue(result["all_tar_members_read"])
        self.assertTrue(result["all_physical_headers_and_payloads_read"])
        self.assertEqual(result["decoded_tar"], pin(raw))
        self.assertEqual(result["counts"]["tar_members"], 9)
        self.assertEqual(result["counts"]["regular_members"], len(files))
        self.assertEqual(result["counts"]["regular_logical_bytes"], sum(map(len, files.values())))
        inventory = [json.loads(x) for x in gzip.decompress(
            (output / "tar-members.jsonl.gz").read_bytes()).splitlines()]
        for member in inventory:
            if member["regular"]:
                self.assertEqual(member["sha256"], pin(files[member["member"]])["sha256"])
                self.assertEqual(member["size"], len(files[member["member"]]))
                self.assertEqual(member["mode"], 0o400)
        self.assertEqual(len(result["selected_reports"]), 3)
        for report in result["selected_reports"]:
            self.assertEqual(gzip.decompress((output / report["path"]).read_bytes()), files[report["member"]])
        self.assertEqual(len(result["selected_nonregular_members"]), 1)
        self.assertFalse((output / "filesystem-public").exists())
        self.assertFalse((output / "pipe").exists())

    def test_link_to_real_file_and_fifo_are_inventory_only_not_opened(self):
        sentinel = self.root / "sentinel"
        sentinel.write_bytes(b"must never enter the report")
        def extra(tar):
            member = tarfile.TarInfo("./absolute-target")
            member.type, member.linkname = tarfile.SYMTYPE, str(sentinel)
            tar.addfile(member)
        raw, _ = tar_fixture(extra)
        with mock.patch.object(tarfile.TarFile, "extract", side_effect=AssertionError("extract forbidden")), \
                mock.patch.object(tarfile.TarFile, "extractall", side_effect=AssertionError("extract forbidden")), \
                mock.patch.object(tarfile.TarFile, "extractfile", side_effect=AssertionError("link read forbidden")):
            result, output = self.scan(raw)
        self.assertEqual(result["counts"]["symlink_members"], 2)
        self.assertEqual(sentinel.read_bytes(), b"must never enter the report")
        self.assertNotIn(b"must never enter the report",
                         gzip.decompress((output / "tar-members.jsonl.gz").read_bytes()))

    def test_pax_long_names_and_raw_unicode_are_fully_bound(self):
        name = "filesystem-public/original-controls/" + "long-" * 30 + "/RESULT.json"
        content = encoded({"schema": "long-name", "value": (1 << 64) - 1})
        def extra(tar):
            member = tarfile.TarInfo("./" + name)
            member.size, member.mode, member.mtime = len(content), 0o600, 1.25
            tar.addfile(member, io.BytesIO(content))
        raw, _ = tar_fixture(extra)
        result, output = self.scan(raw)
        item = next(row for row in result["selected_reports"] if row["member"] == name)
        self.assertEqual(gzip.decompress((output / item["path"]).read_bytes()), content)
        self.assertGreater(result["physical_header_inventory"]["rows"], result["counts"]["tar_members"])

    def test_full_unselected_payload_mutation_changes_complete_digest(self):
        raw, files = tar_fixture()
        changed = bytearray(raw)
        position = changed.index(files["unselected/full-payload.bin"])
        changed[position + 10000] ^= 1
        result, output = self.scan(bytes(changed))
        self.assertNotEqual(result["decoded_tar"], pin(raw))
        inventory = [json.loads(x) for x in gzip.decompress(
            (output / "tar-members.jsonl.gz").read_bytes()).splitlines()]
        actual = next(row for row in inventory if row["member"] == "unselected/full-payload.bin")
        self.assertNotEqual(actual["sha256"], pin(files["unselected/full-payload.bin"])["sha256"])

    def test_header_checksum_truncation_end_markers_and_trailing_bytes_refuse(self):
        raw, files = tar_fixture()
        data_end = raw.index(files["unselected/full-payload.bin"]) + len(files["unselected/full-payload.bin"])
        bad_header = bytearray(raw)
        bad_header[4] ^= 1
        for variant in (bytes(bad_header), raw[:data_end - 1], raw[:-1], raw + b"nonzero"):
            with self.subTest(size=len(variant)):
                with self.assertRaises(ValueError):
                    self.scan(variant)

    def test_unknown_type_and_parent_escape_are_not_silently_skipped(self):
        for name, kind in (("./unknown", b"Z"), ("../escape", tarfile.REGTYPE)):
            with self.subTest(name=name):
                output = io.BytesIO()
                with tarfile.open(fileobj=output, mode="w") as tar:
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    tar.addfile(member)
                with self.assertRaises(ValueError):
                    self.scan(output.getvalue())

    def test_duplicate_member_and_duplicate_pax_keys_refuse(self):
        def duplicate(tar):
            member = tarfile.TarInfo("./hard-link")
            tar.addfile(member)
        with self.assertRaises(ValueError):
            self.scan(tar_fixture(duplicate)[0])
        def record(key, value):
            body = key + b"=" + value + b"\n"
            length = len(body) + 2
            while len(str(length)) + 1 + len(body) != length:
                length = len(str(length)) + 1 + len(body)
            return str(length).encode() + b" " + body
        with self.assertRaisesRegex(ValueError, "duplicate PAX"):
            observer.pax_fields(record(b"path", b"one") + record(b"path", b"two"))

    def test_encoded_bounds_do_not_discard_all_member_readback(self):
        raw, _ = tar_fixture()
        output = self.new_output()
        with self.assertRaisesRegex(ValueError, "encoded bounds"):
            observer.scan_tar(reader, io.BytesIO(raw), output, [0], time.monotonic() + 5,
                              report_limit=32, bundle_limit=64)
        receipt = json.loads((output / "tar-readback.json").read_bytes())
        self.assertTrue(receipt["all_tar_members_read"])
        self.assertEqual(receipt["decoded_tar"], pin(raw))
        self.assertFalse(receipt["member_inventory"]["complete"])
        self.assertLessEqual(receipt["retained_encoded_bytes"], 64)

    def test_logical_bound_and_expired_deadline_refuse(self):
        raw, _ = tar_fixture()
        with self.assertRaisesRegex(ValueError, "logical|16-GiB"):
            self.scan(raw, logical_limit=1024)
        with self.assertRaisesRegex(ValueError, "deadline"):
            observer.scan_tar(reader, io.BytesIO(raw), self.new_output(), [0], time.monotonic() - 1)

    def test_same_full_payload_copy_and_wrong_pin_refusal(self):
        files = archive_fixture()
        archive = self.package(files)
        copied = self.root / "payload"
        observer.copy_complete_payload(reader, archive, pin(archive.read_bytes()), copied,
                                       pin(files[reader.PAYLOAD]), time.monotonic() + 5)
        self.assertEqual(copied.read_bytes(), files[reader.PAYLOAD])
        with self.assertRaises(ValueError):
            observer.copy_complete_payload(reader, archive, pin(archive.read_bytes()),
                self.root / "wrong-payload", {"bytes": len(files[reader.PAYLOAD]), "sha256": "0" * 64},
                time.monotonic() + 5)

    def test_original_process_receipt_and_manifest_must_be_identical(self):
        files = archive_fixture()
        process = json.loads(files["tar.process.json"])
        process["exit_code"] = 1
        files["tar.process.json"] = encoded(process)
        archive = self.package(files)
        with self.assertRaisesRegex(ValueError, "process receipt"):
            observer.original_reports(reader, archive, self.new_output(), pin(archive.read_bytes()))

    def test_fixed_api_binding_and_scope_reject_counterfeits(self):
        artifact = {"id": observer.ARTIFACT_ID, "name": observer.ARTIFACT_NAME,
            "size_in_bytes": observer.ARTIFACT_SIZE, "digest": "sha256:" + observer.ARTIFACT_SHA256,
            "expired": False, "workflow_run": {"id": observer.ORIGINAL_RUN,
            "head_sha": observer.ORIGINAL_HEAD, "repository_id": observer.REPOSITORY_ID,
            "head_repository_id": observer.REPOSITORY_ID}}
        run = {"id": observer.ORIGINAL_RUN, "head_sha": observer.ORIGINAL_HEAD,
            "head_commit": {"tree_id": observer.ORIGINAL_TREE},
            "repository": {"id": observer.REPOSITORY_ID}, "head_repository": {"id": observer.REPOSITORY_ID},
            "run_attempt": 1, "status": "completed", "conclusion": "failure",
            "path": observer.ORIGINAL_WORKFLOW}
        job = {"id": observer.ORIGINAL_JOB, "run_id": observer.ORIGINAL_RUN,
            "head_sha": observer.ORIGINAL_HEAD, "run_attempt": 1,
            "status": "completed", "conclusion": "failure"}
        observer.verify_api(artifact, run, job)
        for index, key, value in ((0, "digest", "sha256:" + "0" * 64),
                                 (1, "conclusion", "success"), (1, "run_attempt", 2),
                                 (1, "path", ".github/workflows/hia-runtime-native.yml"),
                                 (2, "id", observer.ORIGINAL_JOB + 1)):
            objects = copy.deepcopy([artifact, run, job])
            objects[index][key] = value
            with self.assertRaises(ValueError):
                observer.verify_api(*objects)

    def test_cleanup_visits_share_one_absolute_three_second_budget_and_close_stdout(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.returncode = None
        process.wait.side_effect = subprocess.TimeoutExpired("offline-owned-child", 3)
        receipt = {"owned_child_killed": False, "owned_child_reaped": False}
        cleanup = {"deadline": None}
        with mock.patch.object(observer.time, "monotonic", side_effect=[100.0, 100.0, 103.01]):
            observer.reap_owned_decoder(process, receipt, cleanup)
            observer.reap_owned_decoder(process, receipt, cleanup)
        self.assertEqual(cleanup["deadline"], 103.0)
        self.assertEqual([call.kwargs["timeout"] for call in process.wait.call_args_list], [3.0, 0])
        self.assertEqual(process.kill.call_count, 1)
        self.assertEqual(process.stdout.close.call_count, 2)
        self.assertFalse(receipt["owned_child_reaped"])
        broken = mock.Mock()
        broken.poll.return_value = None
        broken.returncode = None
        broken.kill.side_effect = OSError("offline cleanup failure")
        with self.assertRaises(OSError):
            observer.reap_owned_decoder(broken, {"owned_child_killed": False}, {"deadline": None})
        broken.stdout.close.assert_called_once()

    @unittest.skipUnless(observer.ZSTD.is_file(), "requires the actual /usr/bin/zstd decoder")
    def test_actual_owned_zstd_full_payload_eof_exit_and_no_extraction(self):
        raw, _ = tar_fixture()
        compressed = subprocess.run([str(observer.ZSTD), "--quiet", "--compress", "--stdout"],
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=True).stdout
        path = self.root / "actual.zst"
        path.write_bytes(compressed)
        output = self.new_output()
        counts = json.loads(archive_fixture()["manifest.json"])["archive"]
        counts = {key: counts[key] for key in ("tar_members", "symlink_members", "fifo_members",
                  "hardlink_members", "regular_members", "regular_logical_bytes")}
        actual = observer.decode_payload(reader, path, pin(compressed), output, [0], counts,
                                          time.monotonic() + 10)
        self.assertEqual(actual["status"], "COMPLETE_UNIX_READBACK")
        self.assertEqual(actual["exit_code"], 0)
        self.assertTrue(actual["owned_child_reaped"])
        self.assertFalse(actual["owned_child_killed"])
        self.assertEqual(actual["readback"]["decoded_tar"], pin(raw))
        self.assertFalse((output / "filesystem-public").exists())

    @unittest.skipUnless(observer.ZSTD.is_file(), "requires the actual /usr/bin/zstd decoder")
    def test_actual_truncated_zstd_refuses_and_reaps_owned_child(self):
        raw, _ = tar_fixture()
        compressed = subprocess.run([str(observer.ZSTD), "--quiet", "--compress", "--stdout"],
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=True).stdout[:-5]
        path = self.root / "truncated.zst"
        path.write_bytes(compressed)
        output = self.new_output()
        with self.assertRaises((ValueError, subprocess.TimeoutExpired)):
            observer.decode_payload(reader, path, pin(compressed), output, [0], {},
                                      time.monotonic() + 10)
        receipt = json.loads((output / "zstd-readback.json").read_bytes())
        self.assertNotEqual(receipt["status"], "COMPLETE_UNIX_READBACK")
        self.assertTrue(receipt["owned_child_reaped"])
        self.assertIsNotNone(receipt["exit_code"])


if __name__ == "__main__":
    unittest.main()
