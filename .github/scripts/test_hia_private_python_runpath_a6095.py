"""Offline byte/file controls for the disabled fixed RUNPATH candidate method.

Synthetic ELF metadata below is inert test data. No inspected/created ELF is
loaded or executed, and no real environment or dependency is approved.
"""
from __future__ import annotations
import ast
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
METHOD = HERE / "hia_private_python_runpath_a6095.py"
INDEX = HERE / "hia_private_python_runpath_a6095_index.json"
spec = importlib.util.spec_from_file_location("_runpath_candidate_method", METHOD)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def fixture(path="bin/python3.14", *, needed_alias=False, symbol_alias=False,
            version_alias=False, executable=False, rpath=False, unknown_tag=False,
            unknown_section=False):
    """Produce only ELF metadata and zero filler; no machine-code payload."""
    strings = b"\0libc.so.6\0fixture_symbol\0" + m.OLD + b"\0"
    symbol_name = 11
    old_offset = strings.index(m.OLD)
    base, dyn_at, str_at, sym_at, ver_at, sh_at = 0x400000, 192, 512, 704, 800, 1024
    tags = [(1, old_offset + 1 if needed_alias else 1),
            (5, base + str_at), (10, len(strings)), (29, old_offset),
            (6, base + sym_at), (11, 24)]
    if rpath:
        tags.append((15, old_offset))
    if unknown_tag:
        tags.append((0x60000001, 0))
    if version_alias:
        tags.extend(((0x6ffffffe, base + ver_at), (0x6fffffff, 1)))
    tags.append((0, 0))
    shnum = 5 if version_alias else 4
    raw = bytearray(sh_at + shnum * 64)
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 3, 62, 1, 0, 64,
                     sh_at, 0, 64, 56, 2, 64, shnum, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5 if executable else 4, 0,
                     base, base, len(raw), len(raw), 4096)
    struct.pack_into("<IIQQQQQQ", raw, 120, 2, 4, dyn_at, base + dyn_at,
                     base + dyn_at, len(tags) * 16, len(tags) * 16, 8)
    for n, (tag, value) in enumerate(tags):
        struct.pack_into("<qQ", raw, dyn_at + n * 16, tag, value)
    raw[str_at:str_at + len(strings)] = strings
    struct.pack_into("<IBBHQQ", raw, sym_at + 24,
                     old_offset + 1 if symbol_alias else symbol_name, 0, 0, 0, 0, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, sh_at + 64, 0, 3, 2, base + str_at,
                     str_at, len(strings), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, sh_at + 128, 0, 6, 3, base + dyn_at,
                     dyn_at, len(tags) * 16, 1, 0, 8, 16)
    struct.pack_into("<IIQQQQIIQQ", raw, sh_at + 192, 0, 12 if unknown_section else 11,
                     2, base + sym_at, sym_at, 48, 1, 0, 8, 24)
    if version_alias:
        struct.pack_into("<HHIII", raw, ver_at, 1, 1, 1, 16, 0)
        struct.pack_into("<IHHII", raw, ver_at + 16, 0, 0, 0, old_offset + 1, 0)
        struct.pack_into("<IIQQQQIIQQ", raw, sh_at + 256, 0, 0x6ffffffe, 2,
                         base + ver_at, ver_at, 32, 1, 0, 8, 0)
    raw = bytes(raw)
    meta = m.elf_dynamic(raw)
    rp = dict(meta["runpath"][0])
    lo = rp["string_file_offset"]
    rp.update(old_including_nul_bytes=44, proposed_affected_file_span=[lo, lo + 44],
              candidate_literal=m.fixed_replacement(path).decode(),
              candidate_literal_bytes=len(m.fixed_replacement(path)),
              known_dynamic_string_reference_overlap=False, executable_LOAD_overlap=False)
    return raw, {"path": path, "original_pin": m.pin(raw), "kind": 3, "machine": 62,
                 "interpreter": None, "needed": [r["value"] for r in meta["needed"]],
                 "binary_modified": False, "executed": False, "runpath": rp}


class RunpathCandidateSourceTests(unittest.TestCase):
    def test_01_exact_index_is_closed_and_any_changed_index_is_refused(self):
        raw = INDEX.read_bytes()
        index = m.load_index(raw)
        self.assertEqual(len(index["rows"]), 81)
        self.assertEqual(sum(row["runpath"] is not None for row in index["rows"]), 80)
        for changed in (raw + b" ", raw.replace(b'"planned_only": true', b'"planned_only": false', 1)):
            with self.subTest(kind="changed exact wire"), self.assertRaises(m.Refusal):
                m.load_index(changed)

    def test_02_three_allowed_replacements_are_exact_and_all_other_bytes_equal(self):
        for name, expected in (("bin/python3.14", b"$ORIGIN/../lib"),
                               ("lib/libpython3.so", b"$ORIGIN"),
                               ("lib/python3.14/lib-dynload/fixture.so", b"$ORIGIN/../..")):
            with self.subTest(name=name):
                raw, row = fixture(name)
                after, receipt = m.transform_member(raw, row)
                lo, hi = row["runpath"]["proposed_affected_file_span"]
                oracle = raw[:lo] + expected + b"\0" * (44 - len(expected)) + raw[hi:]
                self.assertEqual(after, oracle)
                self.assertEqual(len(after), len(raw))
                self.assertTrue(receipt["all_other_bytes_equal"])
                self.assertFalse(receipt["runtime_usable"])

    def test_03_original_identity_precedes_transform(self):
        raw, row = fixture()
        with patch.object(m, "elf_dynamic", side_effect=AssertionError("must not parse changed bytes")):
            with self.assertRaisesRegex(m.Refusal, "pin differs"):
                m.transform_member(raw[:-1] + bytes([raw[-1] ^ 1]), row)

    def test_04_outside_byte_or_zero_tail_tampering_is_refused(self):
        raw, row = fixture()
        after, _ = m.transform_member(raw, row)
        lo, hi = m.fixed_span(row)
        for pos in (0, lo - 1, hi, len(after) - 1, hi - 1):
            corrupt = bytearray(after)
            corrupt[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(m.Refusal):
                m.verify_byte_diff(raw, bytes(corrupt), row)

    def test_05_needed_symbol_and_version_string_aliases_are_refused(self):
        for option in ("needed_alias", "symbol_alias", "version_alias"):
            raw, row = fixture(**{option: True})
            with self.subTest(option=option), self.assertRaisesRegex(m.Refusal, "alias"):
                m.transform_member(raw, row)

    def test_06_executable_span_rpath_and_unreviewed_metadata_are_refused(self):
        for option in ("executable", "rpath", "unknown_tag", "unknown_section"):
            raw, row = fixture(**{option: True})
            with self.subTest(option=option), self.assertRaises(m.Refusal):
                m.transform_member(raw, row)

    def test_07_width_path_and_literal_are_closed(self):
        raw, row = fixture()
        variants = []
        for key, value in (("string_bytes", 42), ("old_including_nul_bytes", 45),
                           ("candidate_literal", "$ORIGIN:")):
            other = copy.deepcopy(row)
            other["runpath"][key] = value
            variants.append(other)
        other = copy.deepcopy(row)
        other["path"] = "outside/python"
        variants.append(other)
        other = copy.deepcopy(row)
        other["runpath"]["string_file_offset"] = True
        variants.append(other)
        for other in variants:
            with self.subTest(row=other["path"]), self.assertRaises(m.Refusal):
                m.transform_member(raw, other)

    def test_08_et_rel_is_identical_and_is_not_a_dynamic_member(self):
        raw = bytearray(64)
        struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0,
                         b"\x7fELF\x02\x01\x01" + b"\0" * 9, 1, 62, 1,
                         0, 0, 0, 0, 64, 0, 0, 0, 0, 0)
        raw = bytes(raw)
        row = {"path": m.UNCHANGED, "original_pin": m.pin(raw), "kind": 1,
               "runpath": None, "binary_modified": False, "executed": False}
        after, receipt = m.transform_member(raw, row)
        self.assertEqual(after, raw)
        self.assertFalse(receipt["changed"])

    def test_09_symlink_hardlink_and_writable_inputs_are_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "original"
            target.write_bytes(b"ordinary Source file")
            target.chmod(0o600)
            link = root / "symlink"
            link.symlink_to(target)
            with self.assertRaises(m.Refusal):
                m.read_regular(link, 128, time.monotonic() + 5, owned=True)
            hard = root / "hardlink"
            os.link(target, hard)
            with self.assertRaises(m.Refusal):
                m.read_regular(target, 128, time.monotonic() + 5, owned=True)
            hard.unlink()
            target.chmod(0o666)
            with self.assertRaises(m.Refusal):
                m.read_regular(target, 128, time.monotonic() + 5, owned=True)
            target.chmod(0o600)
            original_open = m.os.open
            seen_flags = []
            def observed_open(path, flags, *args, **kwargs):
                seen_flags.append(flags)
                return original_open(path, flags, *args, **kwargs)
            with patch.object(m.os, "open", side_effect=observed_open):
                raw, _ = m.read_regular(target, 128, time.monotonic() + 5, owned=True)
            self.assertEqual(raw, b"ordinary Source file")
            self.assertTrue(seen_flags and all(flags & os.O_NONBLOCK for flags in seen_flags))

    def test_10_outputs_are_create_only_and_original_ordinary_bytes_survive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "candidate"
            ledger = {"bytes": 0}
            result = m.write_new(target, b"ordinary candidate", ledger, time.monotonic() + 5)
            self.assertEqual(result, m.pin(b"ordinary candidate"))
            with self.assertRaises(FileExistsError):
                m.write_new(target, b"replacement forbidden", ledger, time.monotonic() + 5)
            self.assertEqual(target.read_bytes(), b"ordinary candidate")

    def test_11_partial_write_stays_visible_and_is_never_retried(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "partial"
            calls = []
            original_write = os.write
            def broken(fd, data):
                calls.append(len(data))
                if len(calls) == 1:
                    return original_write(fd, data[:2])
                raise OSError("controlled write refusal")
            with patch.object(m.os, "write", side_effect=broken):
                with self.assertRaisesRegex(OSError, "controlled"):
                    m.write_new(target, b"ordinary bytes", {"bytes": 0}, time.monotonic() + 5)
            self.assertEqual(target.read_bytes(), b"or")
            self.assertEqual(len(calls), 2)

    def test_12_late_fsync_and_cap_refuse_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(m.Refusal):
                m.write_new(root / "cap", b"abc", {"bytes": m.LIMITS["evidence_bytes"]}, time.monotonic() + 5)
            self.assertFalse((root / "cap").exists())
            deadline = time.monotonic() + 5
            real_fsync = os.fsync
            late = False
            def flushed(fd):
                nonlocal late
                real_fsync(fd)
                late = True
            real_time = time.monotonic
            with patch.object(m.os, "fsync", side_effect=flushed), \
                 patch.object(m.time, "monotonic", side_effect=lambda: deadline if late else real_time()):
                with self.assertRaisesRegex(m.Refusal, "deadline"):
                    m.write_new(root / "late", b"ordinary bytes", {"bytes": 0}, deadline)
            self.assertEqual((root / "late").read_bytes(), b"ordinary bytes")

            expired = time.monotonic() - 1
            failure_target = root / "failure-after-deadline"
            capture = io.StringIO()
            with patch.object(m.sys, "stderr", capture), \
                 patch.object(m, "write_new", wraps=m.write_new) as attempted:
                self.assertFalse(m.retain_failure(failure_target, {"status": "FAILURE"},
                                                  {"bytes": 0}, expired))
            self.assertEqual(attempted.call_count, 1)
            self.assertEqual(attempted.call_args.args[-1], expired)
            self.assertFalse(failure_target.exists())
            self.assertTrue(json.loads(capture.getvalue())["failure_retention_failed"])

        class ControlledEntries:
            def __init__(self, count):
                self.count, self.seen = count, 0
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def __iter__(self):
                for number in range(self.count):
                    self.seen += 1
                    yield type("Entry", (), {"name": str(number)})
        exact = ControlledEntries(2)
        with patch.object(m.os, "scandir", return_value=exact):
            self.assertEqual(m.bounded_names(123, 2, time.monotonic() + 5), ["0", "1"])
        for available in (0, 2):
            overflow = ControlledEntries(100000)
            with self.subTest(remaining=available), \
                 patch.object(m.os, "scandir", return_value=overflow):
                with self.assertRaisesRegex(m.Refusal, "before allocation"):
                    m.bounded_names(123, available, time.monotonic() + 5)
            self.assertEqual(overflow.seen, available + 1)
        late_entries = ControlledEntries(2)
        with patch.object(m.os, "scandir", return_value=late_entries):
            with self.assertRaisesRegex(m.Refusal, "deadline"):
                m.bounded_names(123, 2, time.monotonic() - 1)
        self.assertEqual(late_entries.seen, 1)

    def test_13_disabled_entry_cannot_touch_an_input_or_issue_approval(self):
        self.assertIs(m.POLICY["enabled"], False)
        self.assertIs(m.POLICY["qualification"], False)
        self.assertIs(m.POLICY["runtime_usable"], False)
        self.assertIsNone(m.POLICY["approved_environment"])
        with patch.object(m, "read_regular", side_effect=AssertionError("disabled read")):
            with self.assertRaisesRegex(m.Refusal, "disabled"):
                m.prepare_candidates(Path("/unused"), Path("/unused-index"), time.monotonic() + 5)

    def test_14_source_imports_and_call_sites_have_no_loader_or_child(self):
        tree = ast.parse(METHOD.read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertFalse(imported & {"subprocess", "ctypes", "mmap", "socket", "importlib"})
        forbidden = {"Popen", "system", "fork", "forkpty", "execv", "execve",
                     "posix_spawn", "dlopen", "CDLL", "PyDLL", "mmap"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, forbidden)


def main():
    audit = {"child": 0, "library": 0, "mmap": 0}
    def guard(event, _args):
        if event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.exec", "os.posix_spawn"):
            audit["child"] += 1
            raise AssertionError("Source child execution refused")
        if event in ("ctypes.dlopen", "ctypes.dlsym"):
            audit["library"] += 1
            raise AssertionError("Source library loading refused")
        if event == "mmap.__new__":
            audit["mmap"] += 1
            raise AssertionError("Source image mapping refused")
    sys.addaudithook(guard)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(RunpathCandidateSourceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"schema": "hepta.audit.runpath-candidate-source-controls.v1",
                      "tests_run": result.testsRun, "successful": result.wasSuccessful(),
                      "audit": audit, "synthetic_metadata_only": True,
                      "actual_81_images_transformed": False,
                      "runtime_usable": False, "qualification": False}, sort_keys=True), flush=True)
    return 0 if result.wasSuccessful() and not any(audit.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
