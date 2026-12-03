"""Counterexamples for the fixed R5 collector read-only custody profile.

Copyright (c) 2026 Muvon Un Limited.
"""
import copy
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tarfile
import tempfile
import time
import unittest
import zipfile

PATH = Path(__file__).absolute().with_name("read_hia_r5_collector_failure.py")
spec = importlib.util.spec_from_file_location("r5_collector_reader_under_test", PATH)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def originals():
    target = copy.deepcopy(m.ARTIFACTS[0])
    artifact = {"id": target["id"], "name": target["name"], "size_in_bytes": target["bytes"],
                "digest": "sha256:" + target["sha256"], "expired": False,
                "workflow_run": {"id": m.ORIGINAL_RUN, "head_sha": m.ORIGINAL_HEAD,
                                 "repository_id": m.REPOSITORY_ID,
                                 "head_repository_id": m.REPOSITORY_ID}}
    run = {"id": m.ORIGINAL_RUN, "head_sha": m.ORIGINAL_HEAD,
           "head_commit": {"tree_id": m.ORIGINAL_TREE}, "repository": {"id": m.REPOSITORY_ID},
           "head_repository": {"id": m.REPOSITORY_ID}, "run_attempt": 1,
           "path": m.ORIGINAL_WORKFLOW, "status": "completed", "conclusion": "cancelled"}
    rows = [
        (14, "Admit current scheduling and actual wait before historical collection", "success"),
        (15, "Verify complete source-bound native evidence", "success"),
        (16, "Seal unchanged full native evidence for original groups", "cancelled"),
        (17, "Package every admitted byte using its retained original artifact backing", "skipped"),
        (18, "Retain current owner admission separately from historical evidence", "success"),
        (21, "Capture native collection failure diagnostics", "success"),
        (22, "Retain native collection failure diagnostics", "success"),
    ]
    job = {"id": m.ORIGINAL_JOB, "run_id": m.ORIGINAL_RUN, "head_sha": m.ORIGINAL_HEAD,
           "run_attempt": 1, "status": "completed", "conclusion": "cancelled",
           "steps": [{"number": n, "name": name, "status": "completed", "conclusion": result}
                     for n, name, result in rows]}
    return artifact, run, job, target

class FixedCollectorControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.core, cls.reader = m.load_frozen()

    def reject(self, mutate):
        values = originals()
        mutate(*values)
        with self.assertRaises(ValueError):
            m.verify_api(*values)

    def test_fixed_cancelled_job_and_completed_native_stage_are_bound(self):
        result = m.verify_api(*originals())
        self.assertEqual(result["15"]["conclusion"], "success")
        self.assertEqual(result["16"]["conclusion"], "cancelled")

    def test_other_artifact_or_digest_is_refused(self):
        for key, value in (("id", 1), ("digest", "sha256:" + "0" * 64),
                           ("size_in_bytes", 640874425), ("name", "other"), ("expired", True)):
            with self.subTest(key=key):
                self.reject(lambda a, r, j, t: a.__setitem__(key, value))

    def test_other_source_tree_and_run_are_refused(self):
        for change in (
            lambda a, r, j, t: r.__setitem__("head_sha", "0" * 40),
            lambda a, r, j, t: r["head_commit"].__setitem__("tree_id", "0" * 40),
            lambda a, r, j, t: a["workflow_run"].__setitem__("id", m.ORIGINAL_RUN + 1),
            lambda a, r, j, t: j.__setitem__("id", m.ORIGINAL_JOB + 1),
        ):
            self.reject(change)

    def test_missing_wrong_or_duplicate_original_stage_is_refused(self):
        self.reject(lambda a, r, j, t: j["steps"].pop())
        self.reject(lambda a, r, j, t: j["steps"][2].__setitem__("conclusion", "success"))
        self.reject(lambda a, r, j, t: j["steps"].append(dict(j["steps"][0])))

    def test_nonexact_attempt_type_and_changed_origin_are_refused(self):
        self.reject(lambda a, r, j, t: r.__setitem__("run_attempt", True))
        self.reject(lambda a, r, j, t: j.__setitem__("run_attempt", True))
        self.reject(lambda a, r, j, t: a["workflow_run"].__setitem__("head_repository_id", 1))

    def test_original_cancellation_cannot_be_promoted_to_success(self):
        self.reject(lambda a, r, j, t: r.__setitem__("conclusion", "success"))
        self.reject(lambda a, r, j, t: j.__setitem__("conclusion", "success"))

    def test_private_scanner_uses_identical_complete_code(self):
        scan = m.selected_scanner(self.core)
        self.assertIs(scan.__code__, self.core.scan_tar.__code__)
        self.assertIs(scan.__globals__["selected_report"], m.selected_report)
        self.assertIsNot(self.core.selected_report, m.selected_report)
        self.assertEqual(scan.__kwdefaults__, self.core.scan_tar.__kwdefaults__)

    def test_selection_keeps_root_seals_and_explicit_profiles_only(self):
        for name in ("result.json", "original-native-report.json", "original-native.json",
                     "a/filesystem-profile.json", "b/view-fixture-profile.json"):
            self.assertTrue(m.selected_report(name), name)
        for name in ("nested/result.json", "unrelated.py", "secret.key", "a/other.json"):
            self.assertFalse(m.selected_report(name), name)

    def scan(self, raw):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            result = m.selected_scanner(self.core)(self.reader, io.BytesIO(raw),
                          root, [0], time.monotonic() + 10)
            inventories = []
            for key in ("member_inventory", "physical_header_inventory"):
                row = result[key]
                path = root / row["path"]
                with gzip.open(path, "rb") as stream:
                    inventories.append(stream.read())
            return result, inventories

    @staticmethod
    def tar(entries):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, content, kind, link in entries:
                info = tarfile.TarInfo(name)
                info.mode = 0o600
                info.type = kind
                info.linkname = link
                if kind == tarfile.REGTYPE:
                    info.size = len(content)
                    archive.addfile(info, io.BytesIO(content))
                else:
                    info.size = 0
                    archive.addfile(info)
        return output.getvalue()

    def test_all_unselected_bytes_are_read_and_hashed(self):
        raw = self.tar([
            ("original-native-report.json", b'{"status":"NATIVE_COMPONENTS_PASS"}', tarfile.REGTYPE, ""),
            ("unselected.bin", b"x" * 8193, tarfile.REGTYPE, ""),
        ])
        result, inventories = self.scan(raw)
        self.assertTrue(result["all_tar_members_read"])
        self.assertTrue(result["all_physical_headers_and_payloads_read"])
        self.assertEqual(result["counts"]["regular_members"], 2)
        self.assertIn(hashlib.sha256(b"x" * 8193).hexdigest().encode(), inventories[0])
        presence = m.phase_presence(result)
        self.assertTrue(presence["original-native-report.json"]["present"])
        self.assertEqual(presence["original-native.json"], {"present": False})

    def test_link_and_fifo_selected_members_are_never_followed(self):
        raw = self.tar([
            ("original-native-report.json", b"", tarfile.SYMTYPE, "/must-not-read"),
            ("original-native.json", b"", tarfile.FIFOTYPE, ""),
            ("other-link", b"", tarfile.LNKTYPE, "original-native-report.json"),
        ])
        result, _ = self.scan(raw)
        self.assertFalse(result["links_followed"])
        self.assertFalse(result["filesystem_members_extracted"])
        self.assertEqual(result["selected_reports"], [])
        for row in m.phase_presence(result).values():
            self.assertTrue(row["present"])
            self.assertFalse(row["regular"])
            self.assertFalse(row["link_followed"])

    def test_truncated_last_member_is_not_partial_success(self):
        raw = self.tar([("unselected.bin", b"x" * 8193, tarfile.REGTYPE, "")])
        with self.assertRaises(ValueError):
            self.scan(raw[:900])

    def test_member_namespace_traversal_is_refused(self):
        raw = self.tar([("../original-native.json", b"{}", tarfile.REGTYPE, "")])
        with self.assertRaises(ValueError):
            self.scan(raw)

    def owner_zip(self, entries, *, bad_sha=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path, output = root / "owners.zip", root / "reports"
            output.mkdir()
            with zipfile.ZipFile(path, "w") as z:
                for name, value in entries:
                    z.writestr(name, value)
            expected = self.reader.pin_file(path)
            if bad_sha:
                expected["sha256"] = "0" * 64
            result = m.read_owners(self.core, self.reader, path, expected,
                                    output, [0], time.monotonic() + 10)
            complete = []
            for row in result["entries"]:
                with gzip.open(output / row["path"], "rb") as stream:
                    complete.append(stream.read())
            return result, complete

    def test_owner_every_member_roundtrips_raw_large_integer_and_stream(self):
        raw = b'{"native_integer":18446744073709551615,"same_wait":true}'
        result, complete = self.owner_zip([
            ("hia-native-partition-owner-admission.json", raw),
            ("owner/wait.stdout", b"original wait\n"),
            ("owner/wait.stderr", b""),
        ])
        self.assertEqual(complete, [raw, b"original wait\n", b""])
        self.assertEqual(result["member_count"], 3)
        self.assertTrue(result["original_owner_predicates_not_reinterpreted"])

    def test_owner_whole_zip_pin_is_required(self):
        with self.assertRaises(ValueError):
            self.owner_zip([("hia-native-partition-owner-admission.json", b"{}")], bad_sha=True)

    def test_owner_admission_cannot_be_omitted(self):
        with self.assertRaises(ValueError):
            self.owner_zip([("owner/wait.stdout", b"original wait\n")])

    def test_unsafe_owner_member_is_refused(self):
        with self.assertRaises(ValueError):
            self.owner_zip([("../hia-native-partition-owner-admission.json", b"{}")])

    def test_original_byte_and_time_limits_are_unchanged(self):
        self.assertEqual(self.reader.REPORT_LIMIT, 64 << 20)
        self.assertEqual(self.reader.BUNDLE_LIMIT, 128 << 20)
        self.assertEqual(self.core.TAR_LOGICAL_LIMIT, 16 << 30)
        self.assertEqual(m.DOWNLOAD_SECONDS, 900)
        self.assertEqual(m.OBSERVER_SECONDS, 1200)
        with self.assertRaises(ValueError):
            m.remaining(time.monotonic() - 0.001)

if __name__ == "__main__":
    unittest.main(verbosity=2)
