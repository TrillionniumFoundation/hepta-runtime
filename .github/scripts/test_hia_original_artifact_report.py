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


class Final7aeChunkedOriginalArtifactControls(unittest.TestCase):
    def required_entries(self, payload=b"{}"):
        return [(name, payload if name == "diagnostics/result.json" else b"")
                for name in sorted(reader.FINAL_7AE_REQUIRED)]

    def fixed_arguments(self, output, changes=None):
        identity = {**reader.FINAL_7AE_IDENTITY, **(changes or {})}
        args = []
        for name, value in identity.items():
            args.extend(["--" + name.replace("_", "-"), str(value)])
        return args + ["--output", str(output), "--final-7ae-chunks"]


    def test_measured_chunk_budget_keeps_original_profile_bounds_and_exact_overflow(self):
        self.assertEqual(reader.TOTAL_SELECTED_BYTES, 128 * 1024 * 1024)
        self.assertEqual(reader.MEMBER_BYTES, 16 * 1024 * 1024)
        self.assertEqual(reader.FINAL_7AE_CHUNK_SELECTED_BYTES, 161_390_763)
        remaining, infos = reader.FINAL_7AE_CHUNK_SELECTED_BYTES, []
        for name in sorted(reader.FINAL_7AE_MEMBERS):
            info = zipfile.ZipInfo(name)
            info.CRC = 0
            info.file_size = min(reader.MEMBER_BYTES, remaining)
            remaining -= info.file_size
            infos.append(info)
        self.assertEqual(remaining, 0)
        self.assertTrue(all(info.file_size <= reader.MEMBER_BYTES for info in infos))
        class Inventory:
            def infolist(self):
                return infos
            def open(self, *_args, **_kwargs):
                raise AssertionError("budget preflight opened a payload")
        with self.assertRaisesRegex(ValueError, "aggregate byte bound"):
            reader.report_members(Inventory(), final_7ae=True)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            chosen = reader.final_7ae_chunk_members(Inventory(), output)
            bounds = json.loads((output / "selection-bounds.json").read_bytes())
            self.assertEqual({info.filename for info in chosen}, reader.FINAL_7AE_MEMBERS)
            self.assertEqual(bounds["selected_total_bytes"], 161_390_763)
            self.assertEqual(bounds["aggregate_byte_limit"], 161_390_763)
            self.assertEqual(bounds["aggregate_excess_bytes"], 0)
            self.assertIsNone(bounds["first_aggregate_crossing"])
            self.assertEqual(bounds["selected_payloads_opened_at_preflight"], 0)
            self.assertFalse((output / "selected").exists())
        infos[-1].file_size += 1
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with self.assertRaisesRegex(ValueError, "aggregate byte bound"):
                reader.final_7ae_chunk_members(Inventory(), output)
            bounds = json.loads((output / "selection-bounds.json").read_bytes())
            self.assertEqual(bounds["selected_total_bytes"], 161_390_764)
            self.assertEqual(bounds["aggregate_excess_bytes"], 1)
            self.assertEqual(bounds["selected_payloads_opened_at_preflight"], 0)
            self.assertFalse((output / "selected").exists())

    def test_chunk_boundaries_stream_full_hashes_small_records_and_no_nested_reads(self):
        from unittest import mock
        chunk_limit = 65536 + 3
        original_zip = zipfile.ZipFile
        for length in (2 * chunk_limit, 2 * chunk_limit + 5):
            payload = bytes(range(256)) * (length // 256) + bytes(range(length % 256))
            ignored = [("failure-evidence.tar.zst", b"not a tar and never decoded"),
                       ("diagnostics/execute.py", b"raise AssertionError('must not execute')")]
            raw = archive_bytes(self.required_entries(payload) + ignored)
            opened, reads = [], []
            class ObservedMember:
                def __init__(self, original):
                    self.original = original
                def read(self, size=-1):
                    reads.append(size)
                    if not 0 < size <= 65536:
                        raise AssertionError("unbounded selected-member read")
                    return self.original.read(size)
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    self.original.close()
            class ObservedArchive(original_zip):
                def open(self, name, *args, **kwargs):
                    opened.append(name.filename if isinstance(name, zipfile.ZipInfo) else name)
                    return ObservedMember(super().open(name, *args, **kwargs))
            with self.subTest(length=length), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                with mock.patch.object(reader, "MEMBER_BYTES", chunk_limit), \
                        mock.patch.object(reader.zipfile, "ZipFile", ObservedArchive):
                    records = reader.export_final_7ae_chunks(io.BytesIO(raw), output)
                self.assertEqual(set(opened), reader.FINAL_7AE_REQUIRED)
                self.assertTrue(reads and all(size == 65536 for size in reads))
                large = next(row for row in records if row["original_name"] == "diagnostics/result.json")
                self.assertNotIn("output", large)
                self.assertEqual(large["bytes"], len(payload))
                self.assertEqual(large["sha256"], hashlib.sha256(payload).hexdigest())
                offset, copied = 0, []
                for index, chunk in enumerate(large["chunks"]):
                    data = (output / chunk["output"]).read_bytes()
                    self.assertEqual((chunk["index"], chunk["offset"]), (index, offset))
                    self.assertEqual(chunk["bytes"], len(data))
                    self.assertTrue(0 < len(data) <= chunk_limit)
                    self.assertEqual(chunk["sha256"], hashlib.sha256(data).hexdigest())
                    copied.append(data)
                    offset += len(data)
                self.assertEqual(b"".join(copied), payload)
                self.assertEqual(len(large["chunks"]), 2 if length == 2 * chunk_limit else 3)
                for row in records:
                    if row is not large:
                        self.assertEqual(set(row), {"original_name", "output", "bytes", "sha256", "zip_crc32"})
                        self.assertEqual((output / row["output"]).read_bytes(), b"")

    def test_late_crc_failure_removes_unverified_member_chunks(self):
        from unittest import mock
        payload = bytes(range(256)) * 512 + b"unique-final-byte"
        raw = archive_bytes(self.required_entries(payload))
        position = raw.index(payload) + len(payload) - 1
        corrupt = raw[:position] + bytes([raw[position] ^ 1]) + raw[position + 1:]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with mock.patch.object(reader, "MEMBER_BYTES", 65536), self.assertRaises(zipfile.BadZipFile):
                reader.export_final_7ae_chunks(io.BytesIO(corrupt), output)
            self.assertTrue((output / "central-directory.json").is_file())
            self.assertFalse(any("result.json" in path.name for path in (output / "selected").iterdir()))

    def test_aggregate_refusal_preserves_full_index_and_exact_sizes_before_payload_reads(self):
        infos = []
        for name in sorted(reader.FINAL_7AE_REQUIRED):
            info = zipfile.ZipInfo(name)
            info.CRC = 0
            info.file_size = (reader.FINAL_7AE_CHUNK_SELECTED_BYTES // 2 if name == "diagnostics.json" else
                              reader.FINAL_7AE_CHUNK_SELECTED_BYTES - reader.FINAL_7AE_CHUNK_SELECTED_BYTES // 2 + 1 if name == "diagnostics/result.json" else 0)
            infos.append(info)
        ignored = zipfile.ZipInfo("failure-evidence.tar.zst")
        ignored.CRC = 0
        ignored.file_size = 4 * 1024**3
        infos.append(ignored)
        class Inventory:
            def infolist(self):
                return infos
            def open(self, *_args, **_kwargs):
                raise AssertionError("aggregate refusal opened a payload")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with self.assertRaisesRegex(ValueError, "aggregate byte bound"):
                reader.final_7ae_chunk_members(Inventory(), output)
            index = json.loads((output / "central-directory.json").read_bytes())
            bounds = json.loads((output / "selection-bounds.json").read_bytes())
            self.assertEqual({row["name"] for row in index}, {info.filename for info in infos})
            self.assertEqual(bounds["selected_total_bytes"], reader.FINAL_7AE_CHUNK_SELECTED_BYTES + 1)
            self.assertEqual(bounds["aggregate_excess_bytes"], 1)
            self.assertEqual(bounds["first_aggregate_crossing"]["original_name"], "diagnostics/result.json")
            self.assertEqual({row["original_name"]: row["bytes"] for row in bounds["selected_members"]},
                             {info.filename: info.file_size for info in infos if info.filename in reader.FINAL_7AE_MEMBERS})
            self.assertEqual(bounds["selected_payloads_opened_at_preflight"], 0)
            self.assertFalse((output / "selected").exists())

    def test_profile_combinations_and_changed_identity_refuse_before_token_or_network(self):
        from unittest import mock
        original_get = reader.os.environ.get
        def observed_get(name, default=None):
            if name == "GITHUB_TOKEN":
                raise AssertionError("invalid profile consulted the token")
            return original_get(name, default)
        changes = [{"repository": "Other/Repository"}, {"artifact": reader.FINAL_7AE_IDENTITY["artifact"] + 1},
                   {"expected_run": reader.FINAL_7AE_IDENTITY["expected_run"] + 1},
                   {"expected_head": "0" * 40}, {"expected_size": reader.FINAL_7AE_IDENTITY["expected_size"] + 1},
                   {"expected_sha256": "0" * 64}]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "not-created"
            cases = [(self.fixed_arguments(output) + flags, "mutually exclusive") for flags in
                     (["--final-7ae"], ["--installed-9e"], ["--installed-9e", "--final-7ae"])]
            cases += [(self.fixed_arguments(output, change), "one fixed original artifact") for change in changes]
            for arguments, message in cases:
                with self.subTest(arguments=arguments), \
                        mock.patch.object(reader.os.environ, "get", side_effect=observed_get), \
                        mock.patch.object(reader.urllib.request, "build_opener", side_effect=AssertionError("network opener")), \
                        mock.patch.object(reader.urllib.request, "urlopen", side_effect=AssertionError("network request")), \
                        self.assertRaisesRegex(ValueError, message):
                    reader.main(arguments)
                self.assertFalse(output.exists())

    def test_stream_length_and_live_aggregate_bounds_refuse_incomplete_members(self):
        from unittest import mock
        for declared, payload, previous, message in (
                (5, b"123456", 0, "member grew"),
                (7, b"123456", 0, "length differs"),
                (6, b"123456", reader.FINAL_7AE_CHUNK_SELECTED_BYTES - 5, "live aggregate")):
            info = zipfile.ZipInfo("diagnostics/result.json")
            info.file_size, info.CRC = declared, 0
            class Original:
                def open(self, _info):
                    return io.BytesIO(payload)
            with self.subTest(declared=declared, previous=previous), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                selected = output / "selected"
                selected.mkdir()
                with mock.patch.object(reader, "MEMBER_BYTES", 4), self.assertRaisesRegex(ValueError, message):
                    reader.copy_original_member_chunks(Original(), info, output, selected, 0, previous)
                self.assertEqual(list(selected.iterdir()), [])

    def test_missing_required_and_unsafe_directory_are_refused_without_member_reads(self):
        def infos_for(names):
            infos = []
            for name in names:
                info = name if isinstance(name, zipfile.ZipInfo) else zipfile.ZipInfo(name)
                info.CRC = 0
                infos.append(info)
            return infos
        symlink = zipfile.ZipInfo("diagnostics/link")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        names = sorted(reader.FINAL_7AE_REQUIRED)
        cases = [(infos_for([name for name in names if name != missing]), "original.*absent")
                 for missing in names]
        cases += [(infos_for(names + [extra]), message) for extra, message in
                  (("../escape", "unsafe"), (names[0], "duplicate"), (symlink, "symlink"))]
        for infos, message in cases:
            class Inventory:
                def infolist(self):
                    return infos
                def open(self, *_args, **_kwargs):
                    raise AssertionError("invalid directory opened a payload")
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ValueError, message):
                    reader.final_7ae_chunk_members(Inventory(), Path(directory))

    def test_writer_and_close_failures_preserve_primary_error_and_attempt_all_cleanup(self):
        from unittest import mock
        import errno
        payload = b"abcdefghij"
        raw = archive_bytes([("diagnostics/result.json", payload)])
        real_open, real_unlink = Path.open, Path.unlink
        for unlink_failure in (False, True):
            with self.subTest(unlink_failure=unlink_failure), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                selected = output / "selected"
                selected.mkdir()
                complete = selected / "000-result.json.chunk-000"
                partial = selected / "000-result.json.chunk-001"
                write_error = OSError(errno.ENOSPC, "simulated selected chunk write failure")
                close_error = OSError(errno.EIO, "simulated selected chunk close failure")
                unlink_error = OSError(errno.EACCES, "simulated first chunk unlink refusal")
                attempted, observations = [], []

                class FailingWriter:
                    def __init__(self, destination):
                        self.destination = destination
                    def write(self, piece):
                        self.destination.write(piece[:1])
                        self.destination.flush()
                        observations.append((complete.read_bytes(), partial.read_bytes()))
                        raise write_error
                    def close(self):
                        self.destination.close()
                        raise close_error

                def opening(path, mode="r", *args, **kwargs):
                    destination = real_open(path, mode, *args, **kwargs)
                    return FailingWriter(destination) if path == partial and mode == "xb" else destination

                def unlinking(path, *args, **kwargs):
                    attempted.append(path)
                    if unlink_failure and path == complete:
                        raise unlink_error
                    return real_unlink(path, *args, **kwargs)

                with zipfile.ZipFile(io.BytesIO(raw)) as original, \
                        mock.patch.object(reader, "MEMBER_BYTES", 4), \
                        mock.patch.object(Path, "open", opening), \
                        mock.patch.object(Path, "unlink", unlinking), \
                        self.assertRaises(OSError) as raised:
                    reader.copy_original_member_chunks(original, original.getinfo("diagnostics/result.json"),
                                                       output, selected, 0, 0)
                self.assertIs(raised.exception, write_error)
                self.assertEqual(observations, [(b"abcd", b"e")])
                self.assertEqual(attempted, [complete, partial])
                notes = getattr(raised.exception, "__notes__", [])
                self.assertTrue(any("close failed" in note and "simulated selected chunk close failure" in note
                                    for note in notes))
                self.assertFalse(partial.exists())
                if unlink_failure:
                    self.assertEqual(list(selected.iterdir()), [complete])
                    self.assertTrue(any("unlink failed" in note and complete.name in note
                                        and "simulated first chunk unlink refusal" in note for note in notes))
                else:
                    self.assertEqual(list(selected.iterdir()), [])
                    self.assertEqual(len(notes), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
