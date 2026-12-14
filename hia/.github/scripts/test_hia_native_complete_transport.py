"""Exercise complete native archive transport and refusal boundaries."""
from __future__ import annotations
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_complete_transport as transport

ROOT = Path(__file__).resolve().parents[2]


class CompleteNativeTransport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "native"
        self.source.mkdir(mode=0o700)
        (self.source / "data").mkdir(mode=0o750)
        (self.source / "empty").mkdir(mode=0o711)
        payloads = {"data/input.bin": b"\x00\xffnative\r\npayload\x00",
                    "data/a:b\nname": b"Unix member name\n",
                    ".hidden": b"retained hidden input\n",
                    "runner": b"#!/bin/sh\nexit 0\n", "zero": b"",
                    transport.BASELINE: b'{"status":"NATIVE_COMPONENTS_PASS","whole_runtime_replaced":false}\n'}
        for name, raw in payloads.items():
            path = self.source / name
            path.write_bytes(raw)
            path.chmod(0o500 if name == "runner" else 0o640)
        os.link(self.source / "data/input.bin", self.source / "data/hardlink")
        (self.source / transport.RESULT).write_bytes(payloads[transport.BASELINE])
        (self.source / transport.RESULT).chmod(0o600)
        files = {}
        for path in self.source.rglob("*"):
            if path.is_file() and path.name != transport.RESULT:
                raw = path.read_bytes()
                files[path.relative_to(self.source).as_posix()] = {
                    "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                    "mode": stat.S_IMODE(path.stat().st_mode)}
        value = {"schema": "hepta.runtime.original-native.v1",
                 "context": {"invocation": "same-original-invocation", "output": str(self.source)},
                 "files": files, "directories": ["data", "empty"], "groups": {"test": ["complete"]}}
        self.raw_native = transport.json_bytes(value)
        self.native_sha = hashlib.sha256(self.raw_native).hexdigest()
        (self.source / transport.NATIVE).write_bytes(self.raw_native)
        (self.source / transport.NATIVE).chmod(0o600)
        self.entries = []
        for path in [self.source, *sorted(self.source.rglob("*"))]:
            name = "." if path == self.source else "./" + path.relative_to(self.source).as_posix()
            info = tarfile.TarInfo(name)
            info.mode = stat.S_IMODE(path.stat().st_mode)
            info.type = tarfile.DIRTYPE if path.is_dir() else tarfile.REGTYPE
            raw = None if path.is_dir() else path.read_bytes()
            info.size = 0 if raw is None else len(raw)
            self.entries.append((info, raw))

    def tearDown(self):
        self.temp.cleanup()

    def archive(self, entries=None):
        destination = self.root / "probe.tar.zst"
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for member, body in self.entries if entries is None else entries:
                tar.addfile(member, None if body is None else io.BytesIO(body))
        result = subprocess.run([str(transport.archive_owner.ZSTD), "--quiet", "--fast=1", "--stdout"],
                                input=raw.getvalue(), capture_output=True, check=True)
        self.assertEqual(result.stderr, b"")
        destination.write_bytes(result.stdout)
        return destination

    def inspect(self, entries=None, invocation="same-original-invocation", digest=None):
        return transport.inspect_archive(self.archive(entries), digest or self.native_sha,
                                         invocation, self.source)

    def changed(self, name, transform):
        rows = []
        for item, body in self.entries:
            if item.name == "./" + name:
                item = tarfile.TarInfo.frombuf(item.tobuf(), "utf-8", "surrogateescape")
                item, body = transform(item, body)
            rows.append((item, body))
        return rows

    def test_complete_actual_writer_roundtrip_preserves_every_member(self):
        artifact = self.root / "transport"
        digest = transport.pack(self.source, artifact, ROOT, self.native_sha, "same-original-invocation")
        before = {p.relative_to(self.source).as_posix(): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
                  for p in self.source.rglob("*") if p.is_file()}
        self.source.rename(self.root / "retained-original")
        result = transport.restore(artifact, self.source, digest, self.native_sha, "same-original-invocation")
        after = {p.relative_to(self.source).as_posix(): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
                 for p in self.source.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertEqual(result["status"], "RESTORED")
        self.assertTrue(result["original_reader_required"])
        self.assertFalse(result["whole_runtime_replaced"])
        self.assertTrue((self.source / "empty").is_dir())
        self.assertEqual(stat.S_IMODE((self.source / "data").stat().st_mode), 0o750)
        self.assertEqual(stat.S_IMODE((self.source / "empty").stat().st_mode), 0o711)
        self.assertEqual((self.source / "data/input.bin").stat().st_ino,
                         (self.source / "data/hardlink").stat().st_ino)

    def test_full_payload_inspection(self):
        row = self.inspect()
        self.assertEqual(row["file_count"], 9)
        self.assertEqual(row["directory_count"], 3)
        self.assertTrue(row["all_original_file_bytes_paths_modes_equal"])

    def test_wrong_native_seal_refused(self):
        with self.assertRaisesRegex(ValueError, "original native seal differs"):
            self.inspect(digest="0" * 64)

    def test_wrong_invocation_refused(self):
        with self.assertRaisesRegex(ValueError, "invocation or location"):
            self.inspect(invocation="unrelated")

    def test_duplicate_member_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.inspect(self.entries + [self.entries[-1]])

    def test_parent_escape_refused(self):
        item = tarfile.TarInfo("../outside")
        with self.assertRaisesRegex(ValueError, "escapes"):
            self.inspect([(item, b""), *self.entries])
        self.assertFalse((self.root / "outside").exists())

    def test_absolute_member_refused(self):
        item = tarfile.TarInfo("/absolute")
        with self.assertRaisesRegex(ValueError, "escapes"):
            self.inspect([(item, b""), *self.entries])

    def test_symbolic_link_refused(self):
        item = tarfile.TarInfo("./redirect")
        item.type, item.linkname = tarfile.SYMTYPE, "data"
        with self.assertRaisesRegex(ValueError, "non-regular"):
            self.inspect([*self.entries, (item, None)])

    def test_fifo_refused(self):
        item = tarfile.TarInfo("./fifo")
        item.type = tarfile.FIFOTYPE
        with self.assertRaisesRegex(ValueError, "non-regular"):
            self.inspect([*self.entries, (item, None)])

    def test_unknown_hardlink_refused(self):
        item = tarfile.TarInfo("./link")
        item.type, item.linkname = tarfile.LNKTYPE, "./missing"
        with self.assertRaisesRegex(ValueError, "hardlink"):
            self.inspect([*self.entries, (item, None)])

    def test_changed_body_refused(self):
        rows = self.changed(".hidden", lambda item, raw: (item, b"x" * len(raw)))
        with self.assertRaisesRegex(ValueError, "bytes or modes"):
            self.inspect(rows)

    def test_changed_mode_refused(self):
        def change(item, raw):
            item.mode = 0o600
            return item, raw
        with self.assertRaisesRegex(ValueError, "bytes or modes"):
            self.inspect(self.changed("runner", change))

    def test_missing_member_refused(self):
        rows = [(item, raw) for item, raw in self.entries if item.name != "./zero"]
        with self.assertRaisesRegex(ValueError, "path domain"):
            self.inspect(rows)

    def test_extra_cache_member_refused(self):
        item = tarfile.TarInfo("./undeclared-cache")
        with self.assertRaisesRegex(ValueError, "path domain"):
            self.inspect([*self.entries, (item, b"")])

    def test_missing_empty_directory_refused(self):
        rows = [(item, raw) for item, raw in self.entries if item.name != "./empty"]
        with self.assertRaisesRegex(ValueError, "path domain"):
            self.inspect(rows)

    def test_mutable_report_cannot_replace_completed_snapshot(self):
        rows = self.changed(transport.RESULT, lambda item, raw: (item, b"x" * len(raw)))
        with self.assertRaisesRegex(ValueError, "snapshot"):
            self.inspect(rows)

    def test_special_file_mode_refused(self):
        def change(item, raw):
            item.mode |= 0o4000
            return item, raw
        with self.assertRaisesRegex(ValueError, "special permission"):
            self.inspect(self.changed("runner", change))

    def test_duplicate_native_json_refused(self):
        raw = self.raw_native.rstrip()[:-1] + b',"schema":"duplicate"}\n'
        with self.assertRaisesRegex(ValueError, "duplicate"):
            transport.validate_native(raw, hashlib.sha256(raw).hexdigest(),
                                      "same-original-invocation", self.source)

    def test_existing_restore_root_is_not_overwritten(self):
        with self.assertRaisesRegex(ValueError, "fresh"):
            transport.restore(self.root, self.source, "0" * 64,
                              self.native_sha, "same-original-invocation")
        self.assertEqual((self.source / transport.NATIVE).read_bytes(), self.raw_native)


if __name__ == "__main__":
    unittest.main()
