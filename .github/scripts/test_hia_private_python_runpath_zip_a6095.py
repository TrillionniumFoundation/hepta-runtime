"""Synthetic Source controls for the disabled retained-ZIP byte wrapper."""
from __future__ import annotations
import argparse
from contextlib import redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
import zlib

HERE = Path(__file__).absolute().parent
METHOD = HERE / "hia_private_python_runpath_zip_a6095.py"
m = types.ModuleType("fixed_zip_byte_wrapper_source_controls")
m.__file__ = str(METHOD)
exec(compile(METHOD.read_bytes(), str(METHOD), "exec"), m.__dict__)


def archive(entries, *, descriptor=False, signed=True, gap=b"", needed=20):
    """Build small synthetic ZIP records, never actual ELF or retained payload bytes."""
    local, central = bytearray(), bytearray()
    offsets = []
    for name, raw, method in entries:
        name_bytes = name.encode("utf-8")
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        if method == 8:
            compressor = zlib.compressobj(wbits=-15)
            body = compressor.compress(raw) + compressor.flush()
        else:
            body = raw
        offset = len(local)
        offsets.append(offset)
        flags = 0x800 | (8 if descriptor else 0)
        local_values = (0, 0, 0) if descriptor else (crc, len(body), len(raw))
        local += struct.pack("<I5H3I2H", 0x04034B50, needed, flags, method, 0, 0,
                             *local_values, len(name_bytes), 0) + name_bytes + body
        if descriptor:
            local += (b"PK\x07\x08" if signed else b"") + struct.pack("<III", crc, len(body), len(raw))
        local += gap
        central += struct.pack("<I6H3I5H2I", 0x02014B50, 0x0314, needed, flags, method,
                               0, 0, crc, len(body), len(raw), len(name_bytes), 0, 0,
                               0, 0, (stat.S_IFREG | 0o600) << 16, offset) + name_bytes
    central_at = len(local)
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries),
                      len(central), central_at, 0)
    return bytes(local + central + end), central_at, offsets


def open_fixture(raw):
    file = tempfile.TemporaryFile()
    file.write(raw)
    file.flush()
    return file


def active_unit_plan():
    """A synthetic parser input only; never an approved plan or a call to main/run."""
    return {"schema": m.PLAN_SCHEMA, "enabled": True, "method": m.pin(b"method-fixture"),
            "archive": copy.deepcopy(m.ARCHIVE), "fixed_index": copy.deepcopy(m.INDEX_PIN),
            "component_disabled": copy.deepcopy(m.COMPONENT_DISABLED_PIN),
            "active_component": copy.deepcopy(m.COMPONENT_ACTIVE_PREVIEW_PIN),
            "source20_observation": copy.deepcopy(m.SOURCE20),
            "component_limits": copy.deepcopy(m.COMPONENT_LIMITS),
            "zip_limits": copy.deepcopy(m.ZIP_LIMITS),
            "data_stage_review": {"receipt": m.pin(b"fictional-review"),
                                  "scope": "fixed-retained-5526-archive-byte-only"},
            "qualification": False, "runtime_usable": False,
            "approved_environment": None, "resolved_dependency_files": None}


class ZipByteSourceTests(unittest.TestCase):
    def test_default_disabled_does_not_read_archive_or_load_component(self):
        argv = ["--method-sha256", "0" * 64, "--plan", "/fictional/plan",
                "--plan-sha256", "0" * 64, "--review-receipt", "/fictional/review",
                "--component", "/fictional/component", "--fixed-index", "/fictional/index",
                "--archive", "/fictional/archive", "--evidence", "/fictional/evidence"]
        stream = io.StringIO()
        with mock.patch.object(m, "run", side_effect=AssertionError("must not enter")) as run:
            with redirect_stdout(stream):
                self.assertEqual(m.main(argv), 2)
            run.assert_not_called()
        value = json.loads(stream.getvalue())
        self.assertEqual(value["status"], "DISABLED")
        self.assertIs(value["runtime_usable"], False)
        self.assertIsNone(value["approved_environment"])

    def test_review_binding_and_numeric_types_are_not_self_approved(self):
        plan = active_unit_plan()
        m.require_plan(plan, m.pin(b"method-fixture"))
        for key, replacement in (("data_stage_review", None), ("approved_environment", False),
                                 ("qualification", 0), ("method", m.pin(b"other"))):
            wrong = copy.deepcopy(plan)
            wrong[key] = replacement
            with self.assertRaises(m.Refusal):
                m.require_plan(wrong, m.pin(b"method-fixture"))
        for value in (120.0, True):
            wrong = copy.deepcopy(plan)
            wrong["component_limits"]["seconds"] = value
            with self.assertRaises(m.Refusal):
                m.require_plan(wrong, m.pin(b"method-fixture"))

    def test_open_checks_include_nonblocking_before_type_observation(self):
        captured = {}
        def refuse(path, flags):
            captured["flags"] = flags
            raise OSError("synthetic unopened file")
        with mock.patch.object(m.os, "open", side_effect=refuse):
            with self.assertRaises(OSError):
                m.open_regular(Path("/fictional/nonexistent-input"), 10)
        self.assertTrue(captured["flags"] & os.O_NONBLOCK)
        self.assertTrue(captured["flags"] & os.O_NOFOLLOW)

    def test_complete_archive_hash_precedes_directory_parsing(self):
        raw = b"ordinary synthetic bytes"
        with open_fixture(raw) as file:
            actual = m.complete_hash(file.fileno(), len(raw), time.monotonic() + 10)
        self.assertEqual(actual, {"bytes": len(raw), "sha256": m.sha256(raw).hexdigest()})
        # Exercise the real sequencing path up to the exact archive-SHA refusal.
        method_raw = b"method-fixture"
        plan = active_unit_plan()
        plan["method"] = m.pin(method_raw)
        review = {"scope": "fixed-retained-5526-archive-byte-only", "wrapper": m.pin(method_raw),
                  "source20_observation": m.SOURCE20, "active_component": m.COMPONENT_ACTIVE_PREVIEW_PIN,
                  "fixed_index": m.INDEX_PIN, "archive": m.ARCHIVE,
                  "qualification": False, "runtime_usable": False, "approved_environment": None}
        review_raw = m.wire(review)
        plan["data_stage_review"]["receipt"] = m.pin(review_raw)
        plan_raw, index_raw = m.wire(plan), b"index-fixture"
        args = types.SimpleNamespace(plan=Path("/fictional/plan"), component=Path("/fictional/component"),
                                     fixed_index=Path("/fictional/index"), archive=Path("/fictional/archive"),
                                     evidence=Path("/fictional/new-evidence"), review_receipt=Path("/fictional/review"),
                                     method_sha256=m.sha256(method_raw).hexdigest(),
                                     plan_sha256=m.sha256(plan_raw).hexdigest())
        def read(path, maximum, deadline):
            by_name = {"plan": plan_raw, "component": b"component-fixture",
                       "index": index_raw, "review": review_raw}
            return by_name.get(path.name, method_raw), {}
        component = types.SimpleNamespace(load_index=lambda _raw: {"rows": []})
        original_pin = m.pin
        def fixture_pin(raw):
            return m.INDEX_PIN if raw == index_raw else original_pin(raw)
        with mock.patch.object(m, "read_small", side_effect=read), \
             mock.patch.object(m, "pin", side_effect=fixture_pin), \
             mock.patch.object(m, "load_component", return_value=component), \
             mock.patch.object(m, "open_regular", return_value=(7, {"size": m.ARCHIVE["bytes"]})), \
             mock.patch.object(m, "complete_hash", return_value={"bytes": m.ARCHIVE["bytes"], "sha256": "0" * 64}), \
             mock.patch.object(m.os, "close"), \
             mock.patch.object(m, "read_directory", side_effect=AssertionError("must not parse")) as directory:
            with self.assertRaisesRegex(m.Refusal, "complete original archive SHA"):
                m.run(args, time.monotonic() + 10, {}, {})
            directory.assert_not_called()

    def test_stored_and_deflated_members_have_complete_crc_and_bytes(self):
        values = [b"", b"small ordinary text", b"abcd" * 70000]
        for method in (0, 8):
            for expected in values:
                raw, _, _ = archive([("safe/data.txt", expected, method)])
                with open_fixture(raw) as file:
                    directory = m.read_directory(file.fileno(), len(raw), time.monotonic() + 10, 1)
                    actual = b"".join(m.inflate_chunks(file.fileno(), directory["rows"][0],
                                                       len(raw), time.monotonic() + 10))
                self.assertEqual(actual, expected)
                self.assertFalse(directory["all_payload_crc_verified"])

    def test_signed_and_unsigned_descriptors_bind_to_directory(self):
        for signed in (False, True):
            raw, _, _ = archive([("data", b"descriptor text", 8)], descriptor=True, signed=signed)
            with open_fixture(raw) as file:
                directory = m.read_directory(file.fileno(), len(raw), time.monotonic() + 10, 1)
                self.assertEqual(b"".join(m.inflate_chunks(file.fileno(), directory["rows"][0],
                                                           len(raw), time.monotonic() + 10)),
                                 b"descriptor text")
            broken = bytearray(raw)
            marker = directory["rows"][0]["data_offset"] + directory["rows"][0]["compressed_bytes"]
            broken[marker + (4 if signed else 0)] ^= 1
            with open_fixture(bytes(broken)) as file:
                with self.assertRaises(m.Refusal):
                    m.read_directory(file.fileno(), len(broken), time.monotonic() + 10, 1)

    def test_needed_version_and_unsupported_extensions_fail_closed(self):
        for method, descriptor in ((8, False), (0, True)):
            raw, _, _ = archive([("data", b"ordinary", method)], descriptor=descriptor, needed=10)
            with open_fixture(raw) as file:
                with self.assertRaisesRegex(m.Refusal, "version-needed"):
                    m.read_directory(file.fileno(), len(raw), time.monotonic() + 10, 1)
        for tag in (1, 0x7075, 0x9901):
            with self.assertRaises(m.Refusal):
                m.extra_fields(struct.pack("<HH", tag, 0))

    def test_duplicate_unsafe_names_and_file_parent_aliases_are_rejected(self):
        for names in (("same", "same"), ("../escape", "safe"), ("/absolute", "safe"),
                      ("a", "a/b"), ("a//b", "safe"), ("C:drive", "safe")):
            raw, _, _ = archive([(name, b"ordinary", 0) for name in names])
            with open_fixture(raw) as file:
                with self.assertRaises(m.Refusal):
                    m.read_directory(file.fileno(), len(raw), time.monotonic() + 10, 2)

    def test_local_mismatch_gaps_and_special_types_are_rejected(self):
        raw, central, _ = archive([("one", b"ordinary", 0)])
        mutations = []
        wrong_name = bytearray(raw)
        wrong_name[30] ^= 1
        mutations.append(bytes(wrong_name))
        special = bytearray(raw)
        struct.pack_into("<I", special, central + 38, (stat.S_IFLNK | 0o777) << 16)
        mutations.append(bytes(special))
        gap, _, _ = archive([("one", b"ordinary", 0)], gap=b"x")
        mutations.append(gap)
        zip64 = bytearray(raw)
        struct.pack_into("<I", zip64, central + 20, 0xFFFFFFFF)
        mutations.append(bytes(zip64))
        for wrong in mutations:
            with open_fixture(wrong) as file:
                with self.assertRaises(m.Refusal):
                    m.read_directory(file.fileno(), len(wrong), time.monotonic() + 10, 1)

    def test_selected_crc_truncation_trailing_data_and_expansion_are_rejected(self):
        payload = b"ordinary repeated data " * 5000
        compressor = zlib.compressobj(wbits=-15)
        compressed = compressor.compress(payload) + compressor.flush()
        row = {"method": 8, "data_offset": 0, "compressed_bytes": len(compressed),
               "bytes": len(payload), "crc32": zlib.crc32(payload) & 0xFFFFFFFF}
        cases = [(compressed, dict(row, crc32=row["crc32"] ^ 1)),
                 (compressed[:-1], dict(row, compressed_bytes=len(compressed) - 1)),
                 (compressed + b"x", dict(row, compressed_bytes=len(compressed) + 1)),
                 (compressed, dict(row, bytes=len(payload) - 1))]
        for body, wrong in cases:
            with open_fixture(body) as file:
                with self.assertRaises((m.Refusal, zlib.error)):
                    b"".join(m.inflate_chunks(file.fileno(), wrong, len(body), time.monotonic() + 10))

    def test_fixed_selection_requires_one_common_observed_prefix(self):
        index_rows, rows = [], []
        for number in range(81):
            size = 60688904 - 80 if number == 0 else 1
            name = "synthetic/%02d.txt" % number
            index_rows.append({"path": name, "original_pin": {"bytes": size}, "original_crc32": number})
            rows.append({"name": "observed/python-elf-originals/" + name, "directory": False,
                         "bytes": size, "crc32": number})
        selected, prefix = m.select_originals({"rows": rows}, {"rows": index_rows})
        self.assertEqual((len(selected), prefix), (81, "observed/"))
        mixed = copy.deepcopy(rows)
        mixed[0]["name"] = "another/" + mixed[0]["name"]
        for wrong in (mixed, rows[1:]):
            with self.assertRaises(m.Refusal):
                m.select_originals({"rows": wrong}, {"rows": index_rows})
        extra = rows + [{"name": "observed/python-elf-originals/extra", "directory": False,
                         "bytes": 0, "crc32": 0}]
        with self.assertRaises(m.Refusal):
            m.select_originals({"rows": extra}, {"rows": index_rows})

    def test_original_deadline_applies_before_reads_and_during_inflate(self):
        with mock.patch.object(m.time, "monotonic", return_value=20), \
             mock.patch.object(m.os, "pread", side_effect=AssertionError("late read")) as read:
            with self.assertRaises(m.Refusal):
                m.complete_hash(5, 100, 20)
            row = {"method": 0, "compressed_bytes": 1, "data_offset": 0, "bytes": 1, "crc32": 0}
            with self.assertRaises(m.Refusal):
                list(m.inflate_chunks(5, row, 1, 20))
            read.assert_not_called()

    def test_outer_ledger_includes_archive_definitions_evidence_and_streams(self):
        limit = m.COMPONENT_LIMITS["evidence_bytes"]
        actual = m.outer_ledger({"totals": {"bytes": limit - 100}}, 70, 30)
        self.assertEqual(actual["combined_reserved_bytes"], limit)
        self.assertTrue(actual["not_a_final_artifact_size"])
        with self.assertRaises(m.Refusal):
            m.outer_ledger({"totals": {"bytes": limit - 99}}, 70, 30)
        with self.assertRaises(m.Refusal):
            m.outer_ledger({"totals": {"bytes": 0}}, False, 30)

    def test_partial_extraction_is_retained_without_retry_or_cleanup_delete(self):
        def blocks(*_args):
            yield b"abc"
            raise m.Refusal("synthetic interrupted input")
        component = types.SimpleNamespace(make_member_parent=lambda root, name: root / name,
                                           regular=m.regular)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            row = {"bytes": 6}
            record = {"path": "partial", "original_pin": m.pin(b"abcdef")}
            with mock.patch.object(m, "inflate_chunks", side_effect=blocks):
                with self.assertRaisesRegex(m.Refusal, "interrupted"):
                    m.write_extracted(7, 1, row, record, root, component, {"bytes": 0}, time.monotonic() + 10)
            self.assertEqual((root / "partial").read_bytes(), b"abc")

    def test_failure_retention_cannot_renew_an_expired_deadline(self):
        component = mock.Mock()
        with mock.patch.object(m.time, "monotonic", return_value=20):
            result = m.preserve_failure(types.SimpleNamespace(evidence=Path("/fictional")),
                                        {"evidence_created": True},
                                        {"component": component, "input_bytes": 1},
                                        m.Refusal("original failure"), 20)
        self.assertFalse(result)
        component.snapshot.assert_not_called()
        component.write_new.assert_not_called()

    def test_native_loading_and_child_audit_events_are_rejected(self):
        for event in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.exec",
                      "os.fork", "ctypes.dlopen", "ctypes.dlsym", "mmap.__new__"):
            with self.assertRaises(m.Refusal):
                m.audit_refusals(event, ())
        m.audit_refusals("open", ())


def main():
    audit = {"child": 0, "library": 0, "mmap": 0}
    def hook(event, _args):
        if event.startswith(("subprocess.", "os.exec", "os.spawn", "os.fork", "os.posix_spawn")) or event == "os.system":
            audit["child"] += 1
            raise AssertionError("Source controls cannot launch a child")
        if event in ("ctypes.dlopen", "ctypes.dlsym"):
            audit["library"] += 1
            raise AssertionError("Source controls cannot load a native library")
        if event == "mmap.__new__":
            audit["mmap"] += 1
            raise AssertionError("Source controls cannot mmap")
    sys.addaudithook(hook)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ZipByteSourceTests)
    expected = [test.id() for test in suite]
    started = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {"schema": "hepta.audit.private-python-zip-byte-source.v1",
              "tests_run": result.testsRun, "expected_ids": expected,
              "successful": result.wasSuccessful(), "errors": len(result.errors),
              "failures": len(result.failures), "skips": len(result.skipped),
              "audit": audit, "elapsed_seconds": time.monotonic() - started,
              "actual_original_archive_reads": 0, "actual_original_ELF_reads": 0,
              "actual_original_ELF_transforms": 0, "copied_runtime_executed": False,
              "synthetic_data_and_mocked_interfaces_only": True,
              "qualification": False, "runtime_usable": False, "approved_environment": None}
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if result.wasSuccessful() and not any(audit.values()) and len(expected) == result.testsRun == 16 else 1


if __name__ == "__main__":
    raise SystemExit(main())
