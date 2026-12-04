"""Offline refusal controls; never execute downloaded artifact members."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
import warnings
import zipfile


path = Path(__file__).with_name("hia_original_artifact_report.py")
spec = importlib.util.spec_from_file_location("original_artifact_report", path)
reader = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), reader.__dict__)


def archive_bytes(entries):
    value = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(value, "w", compression=zipfile.ZIP_STORED) as archive:
        warnings.simplefilter("ignore", UserWarning)
        for name, raw in entries:
            archive.writestr(name, raw)
    return value.getvalue()


class OriginalArtifactControls(unittest.TestCase):
    def test_full_stream_refuses_digest_truncation_and_extra_bytes(self):
        raw = b"complete-original-zip"
        digest = hashlib.sha256(raw).hexdigest()
        for supplied, size, expected in ((raw[:-1], len(raw), digest),
                                         (raw + b"x", len(raw), digest),
                                         (raw, len(raw), "0" * 64)):
            with self.subTest(size=size, supplied=len(supplied), expected=expected):
                with self.assertRaises(ValueError):
                    reader.copy_verified(io.BytesIO(supplied), io.BytesIO(), size, expected)

    def test_complete_stream_has_bounded_memory_and_preserves_every_byte(self):
        raw = bytes(range(256)) * 9000
        class Observed(io.BytesIO):
            sizes = []
            def read(self, size=-1):
                self.sizes.append(size)
                return super().read(size)
        source, destination = Observed(raw), io.BytesIO()
        expected = hashlib.sha256(raw).hexdigest()
        self.assertEqual(reader.copy_verified(source, destination, len(raw), expected),
                         {"bytes": len(raw), "sha256": expected})
        self.assertEqual(destination.read(), raw)
        self.assertTrue(all(0 < size <= reader.CHUNK_BYTES for size in source.sizes))

    def test_original_hold_is_copied_unchanged_and_code_is_not_executed(self):
        original = b'{"status":"HOLD","error":{"message":"original native failure"}}\n'
        raw = archive_bytes([(reader.ROOT_REPORT, original),
                             ("hia-current-rust-native/execute.py", b"raise AssertionError('must not execute')")])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            records = reader.export_reports(io.BytesIO(raw), output)
            self.assertEqual(len(records), 1)
            self.assertEqual((output / records[0]["output"]).read_bytes(), original)
            self.assertEqual(records[0]["sha256"], hashlib.sha256(original).hexdigest())
            self.assertEqual(records[0]["original_name"], reader.ROOT_REPORT)

    def test_selected_member_crc_corruption_is_refused(self):
        original = b"unmodified original report payload"
        raw = archive_bytes([(reader.ROOT_REPORT, original)])
        position = raw.index(original)
        corrupt = raw[:position] + b"X" + raw[position + 1:]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(zipfile.BadZipFile):
                reader.export_reports(io.BytesIO(corrupt), Path(directory))

    def test_exact_original_control_names_are_copied_without_execution_or_general_glob(self):
        names = sorted(reader.ORIGINAL_CONTROL_MEMBERS)
        payloads = {name: b"original control bytes\x00\xff" + bytes([index])
                    for index, name in enumerate(names)}
        omitted = "hia-current-rust-native/unrelated/native-control-1.stdout"
        raw = archive_bytes([(reader.ROOT_REPORT, b'{"status":"HOLD"}\n'),
                             *payloads.items(), (omitted, b"not selected")])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            records = reader.export_reports(io.BytesIO(raw), output)
            self.assertEqual({row["original_name"] for row in records},
                             {reader.ROOT_REPORT, *names})
            for row in records:
                if row["original_name"] in payloads:
                    original = payloads[row["original_name"]]
                    self.assertEqual((output / row["output"]).read_bytes(), original)
                    self.assertEqual(row["sha256"], hashlib.sha256(original).hexdigest())

    def test_duplicate_traversal_and_symlink_members_are_refused(self):
        symlink = zipfile.ZipInfo("hia-current-rust-native/link")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        cases = [(reader.ROOT_REPORT, b"duplicate"), ("../escape", b"data"),
                 ("/absolute", b"data"), ("folder\\report.json", b"data"),
                 (symlink, b"target")]
        for entry in cases:
            with self.subTest(name=str(entry[0])):
                raw = archive_bytes([(reader.ROOT_REPORT, b"{}"), entry])
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    with self.assertRaises(ValueError):
                        reader.report_members(archive)

    def test_nested_success_cannot_replace_missing_original_outer_report(self):
        raw = archive_bytes([("hia-current-rust-native/native/report.json", b'{"status":"PASS"}')])
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            with self.assertRaisesRegex(ValueError, "outer report is absent"):
                reader.report_members(archive)

    def test_report_byte_bounds_are_checked_before_extraction(self):
        info = zipfile.ZipInfo(reader.ROOT_REPORT)
        info.file_size = reader.MEMBER_BYTES + 1
        info.CRC = 0
        class Inventory:
            def infolist(self):
                return [info]
        with self.assertRaisesRegex(ValueError, "member byte bound"):
            reader.report_members(Inventory())

    def test_original_artifact_run_head_size_and_digest_are_bound(self):
        args = SimpleNamespace(artifact=123, expected_run=456, expected_head="a" * 40,
                               expected_size=100, expected_sha256="b" * 64)
        original = {"id": 123, "expired": False, "workflow_run": {"id": 456, "head_sha": "a" * 40},
                    "size_in_bytes": 100, "digest": "sha256:" + "b" * 64}
        self.assertEqual(reader.verify_metadata(json.dumps(original).encode(), args), original)
        for field, value in (("id", 124), ("expired", True), ("size_in_bytes", 99),
                             ("digest", "sha256:" + "c" * 64),
                             ("workflow_run", {"id": 456, "head_sha": "c" * 40}),
                             ("workflow_run", {"id": 457, "head_sha": "a" * 40})):
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValueError):
                    reader.verify_metadata(json.dumps({**original, field: value}).encode(), args)

    def test_ambiguous_and_nonfinite_metadata_are_refused(self):
        for raw in (b'{"id":123,"id":456}', b'{"id":NaN}', b'{"id":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reader.strict_json(raw)


class Installed9eOriginalArtifactControls(unittest.TestCase):
    def test_fixed_profile_preserves_original_hold_and_ignores_code_and_legacy_paths(self):
        original = b'{"status":"HOLD","checks":{}}\n'
        raw = archive_bytes([(reader.INSTALLED_9E_ROOT_REPORT, original),
            (reader.ROOT_REPORT, b'{"status":"PASS"}'),
            ("hia-current-campaign/execute.py", b"raise AssertionError('must not execute')"),
            ("hia-current-campaign/private/report.json", b"private"),
            ("hia-current-campaign/unselected/report.json", b"unselected")])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rows = reader.export_reports(io.BytesIO(raw), output, installed_9e=True)
            self.assertEqual([row["original_name"] for row in rows], [reader.INSTALLED_9E_ROOT_REPORT])
            self.assertEqual((output / rows[0]["output"]).read_bytes(), original)

    def test_fixed_profile_retains_complete_binary_owner_receipt_bytes(self):
        name = "hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/cold/process-owner.receipt"
        original = bytes(range(256)) + b"\x00\xfforiginal-owned-terminal"
        raw = archive_bytes([(reader.INSTALLED_9E_ROOT_REPORT, b'{}'), (name, original)])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            rows = reader.export_reports(io.BytesIO(raw), output, installed_9e=True)
            row = next(row for row in rows if row["original_name"] == name)
            self.assertEqual((output / row["output"]).read_bytes(), original)
            self.assertEqual(row["sha256"], hashlib.sha256(original).hexdigest())

    def test_fixed_profile_refuses_legacy_or_nested_success_without_its_outer_report(self):
        for name in (reader.ROOT_REPORT, "hia-current-campaign/acceptance/report.json"):
            with self.subTest(name=name), zipfile.ZipFile(io.BytesIO(archive_bytes([(name, b'{"status":"PASS"}')]))) as archive:
                with self.assertRaisesRegex(ValueError, "outer report is absent"):
                    reader.report_members(archive, installed_9e=True)

    def test_fixed_profile_rejects_changed_selected_member_crc(self):
        original = b"complete-original-installed-campaign"
        raw = archive_bytes([(reader.INSTALLED_9E_ROOT_REPORT, original)])
        position = raw.index(original)
        corrupt = raw[:position] + b"X" + raw[position + 1:]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(zipfile.BadZipFile):
                reader.export_reports(io.BytesIO(corrupt), Path(directory), installed_9e=True)

    def test_fixed_profile_keeps_member_byte_bound_before_extraction(self):
        info = zipfile.ZipInfo(reader.INSTALLED_9E_ROOT_REPORT)
        info.file_size = reader.MEMBER_BYTES + 1
        info.CRC = 0
        class Inventory:
            def infolist(self):
                return [info]
        with self.assertRaisesRegex(ValueError, "member byte bound"):
            reader.report_members(Inventory(), installed_9e=True)

    def test_fixed_profile_binds_every_original_artifact_identity_field(self):
        original = reader.INSTALLED_9E_IDENTITY
        reader.require_installed_9e_identity(SimpleNamespace(**original))
        for key, old in original.items():
            changed = old + 1 if type(old) is int else old + "x"
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "one fixed original artifact"):
                reader.require_installed_9e_identity(SimpleNamespace(**{**original, key: changed}))

    def test_fixed_allowlist_is_bounded_and_excludes_sources_private_data_and_stdin(self):
        self.assertLessEqual(len(reader.INSTALLED_9E_MEMBERS), reader.MAX_SELECTED_MEMBERS)
        self.assertIn(reader.INSTALLED_9E_ROOT_REPORT, reader.INSTALLED_9E_MEMBERS)
        for name in reader.INSTALLED_9E_MEMBERS:
            self.assertTrue(name.startswith("hia-current-campaign/"))
            self.assertFalse(any(part in ("private", "source", "source-export", "source-rebuild")
                                 for part in name.split("/")))
            self.assertFalse(name.endswith((".stdin", ".py", ".hepta", ".rs", ".hiapack")))

    def test_fixed_profile_does_not_change_legacy_selection(self):
        raw = archive_bytes([(reader.ROOT_REPORT, b'{"status":"HOLD"}'),
                             (reader.INSTALLED_9E_ROOT_REPORT, b'{"status":"PASS"}')])
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            _, rows = reader.report_members(archive)
        self.assertEqual([row.filename for row in rows], [reader.ROOT_REPORT])



class Final7aeOriginalArtifactControls(unittest.TestCase):
    def required_entries(self):
        return [(name, b'{"status":"PASS","scope":"original-historical-only"}\n')
                for name in sorted(reader.FINAL_7AE_REQUIRED)]

    def test_fixed_profile_binds_every_original_identity_field(self):
        original = reader.FINAL_7AE_IDENTITY
        reader.require_final_7ae_identity(SimpleNamespace(**original))
        for key, value in original.items():
            changed = value + 1 if type(value) is int else value + "x"
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "one fixed original artifact"):
                reader.require_final_7ae_identity(SimpleNamespace(**{**original, key: changed}))

    def test_complete_original_reports_preserved_without_tar_or_code_execution(self):
        entries = self.required_entries()
        ignored = [(reader.ROOT_REPORT, b'{"status":"HOLD"}'),
                   (reader.INSTALLED_9E_ROOT_REPORT, b'{"status":"HOLD"}'),
                   ("failure-evidence.tar.zst", b"retained compressed archive, not decoded"),
                   ("diagnostics/execute.py", b"raise AssertionError('must not execute')"),
                   ("private/result.json", b"not selected")]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            records = reader.export_reports(io.BytesIO(archive_bytes(entries + ignored)), output, final_7ae=True)
            self.assertEqual({row["original_name"] for row in records}, reader.FINAL_7AE_REQUIRED)
            for row in records:
                original = dict(entries)[row["original_name"]]
                self.assertEqual((output / row["output"]).read_bytes(), original)
                self.assertEqual(row["sha256"], hashlib.sha256(original).hexdigest())

    def test_each_required_original_report_is_required(self):
        for missing in sorted(reader.FINAL_7AE_REQUIRED):
            entries = [(name, raw) for name, raw in self.required_entries() if name != missing]
            with self.subTest(missing=missing), zipfile.ZipFile(io.BytesIO(archive_bytes(entries))) as archive:
                with self.assertRaisesRegex(ValueError, "original.*absent"):
                    reader.report_members(archive, final_7ae=True)

    def test_profiles_are_mutually_exclusive(self):
        with zipfile.ZipFile(io.BytesIO(archive_bytes(self.required_entries()))) as archive:
            with self.assertRaisesRegex(ValueError, "mutually exclusive"):
                reader.report_members(archive, installed_9e=True, final_7ae=True)

    def test_selected_final_report_crc_corruption_is_refused(self):
        original = b"complete-original-final-result-payload"
        entries = [(name, original if name == "diagnostics/result.json" else raw)
                   for name, raw in self.required_entries()]
        raw = archive_bytes(entries)
        position = raw.index(original)
        corrupt = raw[:position] + b"X" + raw[position + 1:]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(zipfile.BadZipFile):
                reader.export_reports(io.BytesIO(corrupt), Path(directory), final_7ae=True)

    def test_final_profile_keeps_existing_member_bound(self):
        infos = []
        for name in sorted(reader.FINAL_7AE_REQUIRED):
            info = zipfile.ZipInfo(name)
            info.CRC = 0
            info.file_size = reader.MEMBER_BYTES + 1 if name == "diagnostics/result.json" else 0
            infos.append(info)
        class Inventory:
            def infolist(self):
                return infos
        with self.assertRaisesRegex(ValueError, "member byte bound"):
            reader.report_members(Inventory(), final_7ae=True)

    def test_final_allowlist_is_bounded_and_has_no_payload_or_source_members(self):
        self.assertLessEqual(len(reader.FINAL_7AE_MEMBERS), reader.MAX_SELECTED_MEMBERS)
        self.assertTrue(reader.FINAL_7AE_REQUIRED <= reader.FINAL_7AE_MEMBERS)
        for name in reader.FINAL_7AE_MEMBERS:
            self.assertFalse(any(part in ("private", "source", "source-export", "source-rebuild")
                                 for part in name.split("/")))
            self.assertFalse(name.endswith((".stdin", ".py", ".hepta", ".rs", ".zst", ".hiapack")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
