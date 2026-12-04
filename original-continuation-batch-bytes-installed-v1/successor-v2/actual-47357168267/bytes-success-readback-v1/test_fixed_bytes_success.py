# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Data-only ZIP fixtures; no archived source, native program, or Rust is executed."""
from __future__ import annotations
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fixed_bytes_reader", HERE / "read_fixed_bytes_success.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
helper, _, _ = reader.load_helper(HERE / "transport_original_artifact.py")

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def bundle(*, status="ORIGINAL_SHARD_PASS"):
    files, checks, processes = {}, [], {}
    for key in reader.RECIPES:
        name = key + "-original-fixture"
        processes[key] = [name]
        checks.append({"name": name, "command": ["fixture-data-only"],
                       "exit_code": 0, "timed_out": False, "timeout_seconds": 180})
        files[name + ".stdout"] = ("data-only " + key + "\n").encode()
        files[name + ".stderr"] = b""
    files["unselected/nested/complete.bin"] = bytes(range(256)) * 17
    files["original-continuation/fixture.json"] = b'{"fixture":true}\n'
    binding = {"group": "bytes", "invocation": reader.NATIVE_INVOCATION,
               "native_sha256": reader.NATIVE_SHA256, "recipes": list(reader.RECIPES)}
    result = {"status": status, "phase": "original_shard_complete",
              "rust_comparison_status": "PARTIAL", "original_shard": binding,
              "original_rust_comparisons": {key: {"status": "PASS"} for key in reader.RECIPES},
              "production_activated": False, "whole_runtime_replaced": False,
              "old_stack_removal_qualified": False, "rust_recipe_processes": processes,
              "checks": checks, "original_shard_elapsed_seconds": 2.5}
    result_raw = encoded(result)
    seal = {"schema": "hepta.runtime.original-shard.v1", "binding": binding,
            "files": {name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "mode": 0o600}
                      for name, raw in files.items()},
            "directories": ["original-continuation", "unselected", "unselected/nested"],
            "report_sha256": hashlib.sha256(result_raw).hexdigest()}
    seal_raw = encoded(seal)
    members = {reader.SEAL: seal_raw, reader.RESULT: result_raw}
    members.update(("data/" + name, raw) for name, raw in files.items())
    return members, hashlib.sha256(seal_raw).hexdigest()

def zip_bytes(members, attrs=None, duplicate=False):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as z:
        for name, raw in members.items():
            item = zipfile.ZipInfo(name)
            item.create_system = 3
            item.external_attr = (attrs.get(name, stat.S_IFREG | 0o644) if attrs else stat.S_IFREG | 0o644) << 16
            z.writestr(item, raw)
        if duplicate:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                z.writestr(next(iter(members)), next(iter(members.values())))
    return out.getvalue()

class ReadbackControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-bytes-readback-controls-")
        self.root = Path(self.temporary.name)
    def tearDown(self):
        self.temporary.cleanup()
    def scan(self, members=None, *, seal_sha=None, raw=None, attrs=None, duplicate=False):
        if members is None:
            members, actual_seal_sha = bundle()
            seal_sha = seal_sha or actual_seal_sha
        if raw is None:
            raw = zip_bytes(members, attrs, duplicate)
        path = self.root / "original.zip"
        path.write_bytes(raw)
        report = {}
        with mock.patch.object(reader, "SEAL_SHA256", seal_sha):
            reader.scan_zip(helper, path, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
                            self.root / "selected", reader.Budget(reader.time.monotonic_ns()), report)
        return report
    def test_complete_every_member_crc_sha_and_selected_independent_readback(self):
        members, seal = bundle()
        report = self.scan(members, seal_sha=seal)
        self.assertEqual(len(members), report["member_count"])
        self.assertEqual(sum(map(len, members.values())), report["logical_bytes"])
        self.assertTrue(report["all_zip_members_crc_sha_and_namespace_checked"])
        self.assertTrue(report["selected_readback"]["independent_complete_leaf_sha_and_exact_namespace"])
        self.assertEqual(set(reader.RECIPES), set(report["original_recipe_statuses"]))
        self.assertFalse((self.root / "selected/data/unselected").exists())
        inventory = {x["name"]: x for x in report["inventory"]}
        for name, raw in members.items():
            self.assertEqual(hashlib.sha256(raw).hexdigest(), inventory[name]["sha256"])
    def test_regular_member_changed_with_valid_new_zip_crc_is_refused_by_original_seal(self):
        members, seal = bundle()
        members["data/unselected/nested/complete.bin"] = b"x" * len(members["data/unselected/nested/complete.bin"])
        with self.assertRaisesRegex(ValueError, "payload pin differs"):
            self.scan(members, seal_sha=seal)
    def test_additional_member_is_refused(self):
        members, seal = bundle(); members["data/extra"] = b"extra"
        with self.assertRaisesRegex(ValueError, "omits or adds"):
            self.scan(members, seal_sha=seal)
    def test_missing_member_is_refused(self):
        members, seal = bundle(); del members["data/unselected/nested/complete.bin"]
        with self.assertRaisesRegex(ValueError, "omits or adds"):
            self.scan(members, seal_sha=seal)
    def test_symlink_zip_member_is_never_followed_or_materialized(self):
        members, seal = bundle()
        name = "data/unselected/nested/complete.bin"
        with self.assertRaisesRegex(ValueError, "special"):
            self.scan(members, seal_sha=seal, attrs={name: stat.S_IFLNK | 0o777})
        self.assertFalse((self.root / "selected").exists())
    def test_fifo_zip_member_is_refused_without_opening(self):
        members, seal = bundle()
        with self.assertRaisesRegex(ValueError, "special"):
            self.scan(members, seal_sha=seal, attrs={reader.SEAL: stat.S_IFIFO | 0o644})
    def test_traversal_member_does_not_create_an_external_leaf(self):
        members, seal = bundle(); members["../escape"] = b"no"
        with self.assertRaises(ValueError):
            self.scan(members, seal_sha=seal)
        self.assertFalse((self.root.parent / "escape").exists())
    def test_duplicate_member_is_refused(self):
        members, seal = bundle()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.scan(members, seal_sha=seal, duplicate=True)
    def test_corrupted_raw_member_crc_is_refused(self):
        members, seal = bundle()
        raw = bytearray(zip_bytes(members))
        needle = members["data/unselected/nested/complete.bin"]
        start = raw.find(needle)
        self.assertGreaterEqual(start, 0)
        raw[start + 500] ^= 1
        with self.assertRaises(zipfile.BadZipFile):
            self.scan(members, seal_sha=seal, raw=bytes(raw))
    def test_complete_seal_pin_cannot_drift_with_report_and_payload(self):
        members, seal = bundle()
        with self.assertRaisesRegex(ValueError, "stdout-bound shard seal"):
            self.scan(members, seal_sha="0" * 64)
    def test_nonpass_report_is_not_promoted_by_successful_zip_read(self):
        members, seal = bundle(status="FAIL")
        with self.assertRaisesRegex(ValueError, "complete group"):
            self.scan(members, seal_sha=seal)
    def test_original_job_success_and_failed_parent_are_separate(self):
        artifact = dict(id=reader.ARTIFACT["id"], name=reader.ARTIFACT["name"],
            size_in_bytes=reader.ARTIFACT["bytes"], digest="sha256:" + reader.ARTIFACT["sha256"],
            expired=False, workflow_run={"id": reader.RUN, "head_sha": reader.HEAD})
        run = dict(id=reader.RUN, run_attempt=1, head_sha=reader.HEAD, status="completed",
                   conclusion="failure", repository={"full_name": reader.REPOSITORY})
        job = dict(id=reader.JOB, run_id=reader.RUN, run_attempt=1, head_sha=reader.HEAD,
                   name=reader.JOB_NAME, status="completed", conclusion="success",
                   started_at="2026-12-04T15:06:19Z", completed_at="2026-12-04T15:34:10Z",
                   steps=[dict(name=name, status="completed", conclusion="success") for name in (
                       "Execute every complete original recipe in this group",
                       "Retain complete successful original process and corpus evidence",
                       "Retain complete explicit continuation implementation and deployment receipt")])
        jobs = {"total_count": 1, "jobs": [job]}
        commit = {"sha": reader.HEAD, "tree": {"sha": reader.TREE}}
        self.assertTrue(reader.verify_api(run, jobs, artifact, commit)["parent_failure_preserved"])
        job["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "job terminal"):
            reader.verify_api(run, jobs, artifact, commit)
    def test_selected_complete_byte_capacity_is_not_silently_extended(self):
        members, seal = bundle()
        with mock.patch.object(reader, "MAX_RETAINED_ENCODED", 32):
            with self.assertRaisesRegex(ValueError, "128 MiB"):
                self.scan(members, seal_sha=seal)
    def test_final_save_and_flush_cannot_hide_late_hold(self):
        class Late:
            deadline = 123
            started = 0
            count = 0
            def clock(self):
                return 1
            def remaining(self):
                self.count += 1
                if self.count == 2:
                    raise TimeoutError("late fixed deadline")
                return 1
        report = {"status": "COMPLETE_FIXED_SUCCESS_ARCHIVE_READBACK", "error": None}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(reader.final_receipt(helper, self.root, report, Late()))
        self.assertEqual(report, helper.strict_json((self.root / "report.json").read_bytes()))
        terminal = helper.strict_json((self.root / "terminal-hold.json").read_bytes())
        self.assertFalse(terminal["completed_within_budget"])
        self.assertEqual("TimeoutError", terminal["terminal_error"]["type"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
