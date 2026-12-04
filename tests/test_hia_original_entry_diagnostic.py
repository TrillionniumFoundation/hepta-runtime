"""Finite file/wire controls only; no native role, SSH or systemd execution."""
from pathlib import Path
import hashlib
import json
import os
import py_compile
import struct
import tempfile
import types
import unittest
from unittest import mock
import zipfile

SOURCE = Path(__file__).with_name("hia_original_entry_diagnostic.py")
module = types.ModuleType("_original_entry_diagnostic_controls")
module.__file__ = str(SOURCE)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), module.__dict__)


class Controls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_complete_file_reads_empty_and_full_bytes(self):
        for raw in (b"", bytes(range(256)) * 8193):
            path = self.root / ("empty" if not raw else "full")
            path.write_bytes(raw)
            actual, pin = module.complete_file(path)
            self.assertEqual(actual, raw)
            self.assertEqual(pin["bytes"], len(raw))
            self.assertEqual(pin["sha256"], hashlib.sha256(raw).hexdigest())

    def test_linked_input_rejected(self):
        target = self.root / "target"
        target.write_bytes(b"same")
        alias = self.root / "alias"
        alias.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "ordinary literal"):
            module.complete_file(alias)

    def test_source_mode_and_full_byte_pin_before_execution(self):
        path = self.root / "source.py"
        raw = b"raise AssertionError('must not execute')\n"
        path.write_bytes(raw)
        path.chmod(0o644)
        pin = (len(raw), "0" * 64, "0" * 40)
        with self.assertRaisesRegex(RuntimeError, "identity or mode"):
            module.captured(path, pin, "refused")

    def test_valid_timestamp_pyc_is_not_executed(self):
        path = self.root / "source.py"
        good = b"VALUE = 'safe'\n"
        evil = b"VALUE = 'evil'\n"
        self.assertEqual(len(good), len(evil))
        path.write_bytes(evil)
        path.chmod(0o644)
        py_compile.compile(str(path), doraise=True)
        stamp = path.stat()
        path.write_bytes(good)
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        pin = (len(good), hashlib.sha256(good).hexdigest(),
               hashlib.sha1(b"blob " + str(len(good)).encode() + b"\0" + good).hexdigest())
        loaded, _ = module.captured(path, pin, "captured")
        self.assertEqual(loaded.VALUE, "safe")

    def test_source_replacement_during_import_rejected(self):
        path = self.root / "source.py"
        raw = b"VALUE = 1\n"
        path.write_bytes(raw)
        path.chmod(0o644)
        real = module.complete_file
        count = 0
        def changed(*args, **kwargs):
            nonlocal count
            count += 1
            if count == 2:
                other = self.root / "replacement"
                other.write_bytes(raw)
                other.chmod(0o644)
                os.replace(other, path)
            return real(*args, **kwargs)
        pin = (len(raw), hashlib.sha256(raw).hexdigest(),
               hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        with mock.patch.object(module, "complete_file", changed):
            with self.assertRaisesRegex(RuntimeError, "source changed"):
                module.captured(path, pin, "captured")

    def test_saved_intent_is_exclusive(self):
        path = self.root / "intent"
        module.save(path, b"original")
        with self.assertRaises(FileExistsError):
            module.save(path, b"replacement")
        self.assertEqual(path.read_bytes(), b"original")

    def test_request_declares_only_new_harmless_identity_and_fixed_native_flags(self):
        request = module.request_for(self.root, self.root / "wrapper", "123456")
        self.assertEqual(request["executable"], "/usr/bin/true")
        self.assertEqual(request["args"], [])
        self.assertFalse(request["allow_detached_fallback"])
        self.assertEqual((request["cpu_quota_percent"], request["memory_max_bytes"], request["nice"]),
                         (100, 1073741824, 0))
        self.assertEqual(request["timeout_seconds"], 20)
        self.assertEqual(request["job_id"], "entry-diag-123456")
        self.assertTrue(all(request[name] is True for name in module.FLAGS))
        self.assertNotEqual(request["job_id"], "1a241b0d8ea-17bd6-1")

    def test_run_identity_shape_refused(self):
        for value in ("", "123/a", "1a241b0d8ea-17bd6-1", "１", "1" * 33):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                module.request_for(self.root, self.root / "wrapper", value)

    def test_full_public_frame_order_and_whole_image_hashes(self):
        names = ("hia-worker-prepare", "hia-job-receipt", "hia-job-supervisor", "hia-job-launch", "hia-job-submit")
        # Deliberately labelled wire fixtures, never executed as images.
        images = {name: ("wire-fixture:" + name).encode() * 4 for name in names}
        request = module.request_for(self.root, self.root / "wrapper", "123")
        raw, bound = module.native_frame(request, images, b"stdin-fixture")
        magic, operation, image_size, payload_size = struct.unpack("<8s3Q", raw[:32])
        self.assertEqual((magic, operation, image_size), (b"HIAJEX01", 1, len(images[names[-1]])))
        self.assertEqual(raw[32:96], hashlib.sha256(images[names[-1]]).hexdigest().encode())
        self.assertEqual(raw[96:96 + image_size], images[names[-1]])
        inner = raw[96 + image_size:]
        self.assertEqual(len(inner), payload_size)
        fields = struct.unpack("<8s7Q", inner[:64])
        self.assertEqual(fields[0], b"HIAJSB01")
        self.assertEqual(fields[2], len(b"stdin-fixture"))
        metadata = json.loads(inner[64:64 + fields[1]])
        self.assertEqual(metadata, bound)
        at = 64 + fields[1]
        for size, name in zip(fields[3:7], names[:4]):
            self.assertEqual(size, len(images[name]))
            self.assertEqual(inner[at:at + size], images[name])
            at += size
        self.assertEqual(inner[at:], b"stdin-fixture")
        self.assertEqual(bound["hia_terminal_publisher"]["encoder"], hashlib.sha256(images[names[0]]).hexdigest())

    def test_trace_wrapper_quotes_paths_and_preserves_all_native_arguments(self):
        raw = module.trace_wrapper(self.root / "entry with ' quote", self.root / "trace with ' quote")
        self.assertIn(b"/usr/bin/timeout --signal=TERM --kill-after=3s 40s", raw)
        self.assertIn(b"/usr/bin/strace --kill-on-exit -f", raw)
        self.assertTrue(raw.endswith(b' "$@"\n'))
        self.assertNotIn(b"eval", raw)

    def test_wrong_archive_refused_before_any_role_output(self):
        path = self.root / "wrong.zip"
        path.write_bytes(b"not-the-original-archive")
        output = self.root / "roles"
        with self.assertRaisesRegex(RuntimeError, "original archive bytes differ"):
            module.original_roles(path, output)
        self.assertFalse(output.exists())

    def test_state_metadata_rejects_symlink(self):
        state = self.root / "state"
        state.mkdir()
        target = self.root / "other"
        target.write_bytes(b"ordinary")
        (state / "request.json").symlink_to(target)
        with self.assertRaises(RuntimeError):
            module.metadata_tree(state)


if __name__ == "__main__":
    unittest.main(verbosity=2)
