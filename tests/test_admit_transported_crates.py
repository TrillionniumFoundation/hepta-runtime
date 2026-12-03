"""Focused archive/FD/publication controls plus the actual fixed 360-crate input."""
from pathlib import Path
import hashlib
import importlib.util
import io
import json
import os
import stat
import tarfile
import tempfile
import time
import unittest
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.environ["FIXED_CARGO_TRANSPORT_ROOT"])
DEADLINE = float(os.environ["FIXED_CARGO_TEST_DEADLINE"])
ACTUAL_REPORTS = {}


def load(name, path):
    from types import ModuleType
    relative = path.relative_to(ROOT).as_posix()
    raw = PINNED_SOURCES[relative]
    module = ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


helper = load("fixed_cargo_admission", ROOT / "scripts/admit_transported_crates.py")
config = load("original_cargo_config", ROOT / "inputs/original_config.py")
cache_author = load("original_cargo_cache", ROOT / "inputs/original_cache.py")


def remaining():
    return DEADLINE - time.monotonic()


def fixed_pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def make_tar(rows):
    out = io.BytesIO()
    packages = []
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, version, body in rows:
            info = tarfile.TarInfo(name + "-" + version + ".crate")
            info.size, info.mode, info.uid, info.gid, info.mtime = len(body), 0o400, 0, 0, 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(body))
            packages.append({"name": name, "version": version, "checksum": hashlib.sha256(body).hexdigest()})
    return out.getvalue(), packages


def edit_header(raw, start, field, value):
    out = bytearray(raw)
    out[start + field:start + field + len(value)] = value
    out[start + 148:start + 156] = b"        "
    checksum = sum(out[start:start + 512])
    out[start + 148:start + 156] = ("%06o\0 " % checksum).encode()
    return bytes(out)


class ArchiveControls(unittest.TestCase):
    def setUp(self):
        self.raw, self.packages = make_tar([("first", "1.0.0", b"actual first bytes"),
                                           ("second", "2.0.0", b"actual second bytes")])

    def test_ordinary_complete_member_bytes_and_order(self):
        rows, total = helper._tar_members(self.raw, self.packages, remaining)
        self.assertEqual([r["path"] for r in rows], ["first-1.0.0.crate", "second-2.0.0.crate"])
        self.assertEqual(total, len(b"actual first bytesactual second bytes"))
        self.assertEqual([r["mode"] for r in rows], [0o400, 0o400])
        for row in rows:
            self.assertEqual(fixed_pin(self.raw[row["offset"]:row["offset"] + row["bytes"]]),
                             {k: row[k] for k in ("bytes", "sha256")})

    def test_corrupted_member_refused(self):
        changed = bytearray(self.raw)
        changed[512] ^= 1
        with self.assertRaises(ValueError):
            helper._tar_members(bytes(changed), self.packages, remaining)

    def test_nonzero_member_padding_refused(self):
        changed = bytearray(self.raw)
        changed[512 + len(b"actual first bytes")] = 1
        with self.assertRaises(ValueError):
            helper._tar_members(bytes(changed), self.packages, remaining)

    def test_wrong_member_mode_refused(self):
        changed = edit_header(self.raw, 0, 100, b"0000600\0")
        with self.assertRaises(ValueError):
            helper._tar_members(changed, self.packages, remaining)

    def test_member_ownership_and_time_refused(self):
        for field in (108, 116, 136):
            with self.subTest(field=field):
                width = 12 if field == 136 else 8
                value = (("%0*o" % (width - 1, 1)) + "\0").encode()
                with self.assertRaises(ValueError):
                    helper._tar_members(edit_header(self.raw, 0, field, value), self.packages, remaining)

    def test_symlink_and_pax_member_types_refused(self):
        for kind in (b"2", b"x"):
            with self.subTest(kind=kind):
                with self.assertRaises(ValueError):
                    helper._tar_members(edit_header(self.raw, 0, 156, kind), self.packages, remaining)

    def test_duplicate_and_traversal_names_refused(self):
        for start, name in ((1024, b"first-1.0.0.crate"), (0, b"../first-1.0.0.crate")):
            with self.subTest(name=name):
                changed = edit_header(self.raw, start, 0, name + b"\0" * (100 - len(name)))
                with self.assertRaises(ValueError):
                    helper._tar_members(changed, self.packages, remaining)

    def test_extra_and_missing_members_refused(self):
        for packages in (self.packages[:1], self.packages + [dict(self.packages[0], name="third")]):
            with self.subTest(count=len(packages)):
                with self.assertRaises(ValueError):
                    helper._tar_members(self.raw, packages, remaining)

    def test_truncated_and_nonzero_suffix_refused(self):
        changed = bytearray(self.raw)
        changed[-1] = 1
        for raw in (self.raw[:-1], self.raw[:2048], bytes(changed)):
            with self.subTest(bytes=len(raw)):
                with self.assertRaises(ValueError):
                    helper._tar_members(raw, self.packages, remaining)

    def test_header_checksum_and_binary_size_refused(self):
        changed = bytearray(self.raw)
        changed[148] ^= 1
        for raw in (bytes(changed), edit_header(self.raw, 0, 124, b"\x80" + b"\0" * 11)):
            with self.assertRaises(ValueError):
                helper._tar_members(raw, self.packages, remaining)

    def test_duplicate_json_and_nonfinite_refused(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.assertRaises(ValueError):
                helper._json(raw)


class ActualInputAndPublicationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index_raw = config.read_or_snapshot(DATA / "index.json", 1 << 20)[1]
        cls.index = helper._json(cls.index_raw)
        cls.packages = cls.index["packages"]
        cls.tar_raw = config.read_or_snapshot(DATA / "locked-crates.tar", 130 << 20)[1]
        cls.metadata_raw = config.read_or_snapshot(DATA / "metadata.zip", 8 << 20)[1]
        cls.rows, cls.total = helper._tar_members(cls.tar_raw, cls.packages, remaining)
        assert fixed_pin(cls.index_raw) == helper.INDEX_PIN
        assert fixed_pin(cls.tar_raw) == cls.index["items"]["locked-crates.tar"]
        assert fixed_pin(cls.metadata_raw) == cls.index["items"]["metadata.zip"]

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="fixed-cargo-control-", dir=os.environ["TMPDIR"])
        self.root = Path(self.temp.name)
        self.home = self.root / "cargo-home"
        self.home.mkdir(mode=0o700)
        cache_author.CARGO_HOME = self.home
        self.cache = self.home / "registry/cache/index.crates.io-1949cf8c6b5b557f"
        with cache_author.private_directory(self.cache):
            pass
        self.report = {}
        self.writes = []

    def tearDown(self):
        self.temp.cleanup()

    def writer(self, path, raw, mode):
        cache_author.private_write(path, raw, mode)
        self.writes.append((str(path), len(raw), mode))

    def admit(self, missing=None, *, config_value=config, index_path=None, tick=remaining, writer=None):
        return helper.admit_transported_crates(
            config_value, self.packages, self.cache, self.packages if missing is None else missing,
            self.report, index_path=DATA / "index.json" if index_path is None else index_path,
            tar_path=DATA / "locked-crates.tar", metadata_path=DATA / "metadata.zip",
            expected_index_pin=helper.INDEX_PIN, remaining=tick,
            private_write=self.writer if writer is None else writer)

    def test_actual_all_360_missing_then_all_existing(self):
        self.assertEqual(self.admit(), [])
        self.assertEqual(len(self.writes), 360)
        self.assertEqual({name for name in os.listdir(self.cache)},
                         {r["path"] for r in self.rows})
        first = self.report
        before = {p.name: (p.stat().st_dev, p.stat().st_ino, p.stat().st_mtime_ns,
                           p.stat().st_ctime_ns, p.stat().st_mode) for p in self.cache.iterdir()}
        self.report = {}
        self.writes.clear()
        self.assertEqual(self.admit(missing=[]), [])
        self.assertEqual(self.writes, [])
        after = {p.name: (p.stat().st_dev, p.stat().st_ino, p.stat().st_mtime_ns,
                          p.stat().st_ctime_ns, p.stat().st_mode) for p in self.cache.iterdir()}
        self.assertEqual(before, after)
        self.assertEqual(first["transported_archives"]["status"], "FIXED_TRANSPORT_ADMITTED_NOT_CONFIGURED")
        self.assertEqual(self.report["transported_archives"]["status"], "FIXED_TRANSPORT_ADMITTED_NOT_CONFIGURED")
        ACTUAL_REPORTS["all_missing"] = first
        ACTUAL_REPORTS["all_existing"] = self.report

    def test_bad_existing_whole_bytes_refused_before_publication(self):
        row = self.rows[0]
        cache_author.private_write(self.cache / row["path"], b"wrong whole bytes", 0o400)
        with self.assertRaises(ValueError):
            self.admit(missing=self.packages[1:])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.report["transported_archives"]["status"], "HOLD")
        self.assertEqual(set(os.listdir(self.cache)), {row["path"]})

    def test_existing_wrong_mode_refused_before_publication(self):
        row = self.rows[0]
        body = self.tar_raw[row["offset"]:row["offset"] + row["bytes"]]
        cache_author.private_write(self.cache / row["path"], body, 0o600)
        with self.assertRaises(ValueError):
            self.admit(missing=self.packages[1:])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.report["transported_archives"]["status"], "HOLD")

    def test_existing_symlink_refused_before_publication(self):
        row = self.rows[0]
        target = self.root / "outside.crate"
        target.write_bytes(self.tar_raw[row["offset"]:row["offset"] + row["bytes"]])
        os.chmod(target, 0o400)
        (self.cache / row["path"]).symlink_to(target)
        with self.assertRaises((OSError, ValueError)):
            self.admit(missing=self.packages[1:])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.report["transported_archives"]["status"], "HOLD")

    def test_missing_set_mismatch_refused_before_publication(self):
        with self.assertRaises(ValueError):
            self.admit(missing=[])
        self.assertEqual(self.writes, [])
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_actual_held_reader_parent_alias_and_hardlink_refused(self):
        real = self.root / "real"
        real.mkdir(mode=0o700)
        leaf = real / "index.json"
        leaf.write_bytes(self.index_raw)
        os.chmod(leaf, 0o600)
        alias = self.root / "alias"
        alias.symlink_to(real, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            self.admit(index_path=alias / "index.json")
        linked = self.root / "linked.json"
        os.link(leaf, linked)
        with self.assertRaises((OSError, ValueError)):
            self.admit(index_path=linked)
        self.assertEqual(self.writes, [])

    def test_wrong_fixed_index_refused_without_read(self):
        class NeverRead:
            def read_or_snapshot(self, *args, **kwargs):
                raise AssertionError("unexpected read before fixed selection refusal")
        with self.assertRaises(ValueError):
            helper.admit_transported_crates(NeverRead(), self.packages, self.cache, self.packages,
                self.report, index_path=DATA / "index.json", tar_path=DATA / "locked-crates.tar",
                metadata_path=DATA / "metadata.zip", expected_index_pin={"bytes": 1, "sha256": "0" * 64},
                remaining=remaining, private_write=self.writer)
        self.assertEqual(self.writes, [])

    def test_deadline_expired_before_io_refused(self):
        with self.assertRaises(ValueError):
            self.admit(tick=lambda: 0.0)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.report["transported_archives"]["status"], "HOLD")

    def test_deadline_after_first_publication_stays_hold(self):
        def tick():
            return 0.0 if self.writes else remaining()
        with self.assertRaises(ValueError):
            self.admit(tick=tick)
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(len(os.listdir(self.cache)), 1)
        self.assertEqual(self.report["transported_archives"]["status"], "HOLD")

    def test_input_changed_after_complete_read_stays_hold(self):
        copied = self.root / "index.json"
        copied.write_bytes(self.index_raw)
        os.chmod(copied, 0o600)
        calls = 0
        class ChangedInput:
            def read_or_snapshot(inner, path, maximum):
                nonlocal calls
                if Path(path) == copied:
                    calls += 1
                    if calls == 2:
                        copied.write_bytes(self.index_raw + b"\n")
                return config.read_or_snapshot(path, maximum)
        with self.assertRaises(ValueError):
            self.admit(config_value=ChangedInput(), index_path=copied)
        self.assertEqual(self.report["transported_archives"]["status"], "HOLD")
        self.assertEqual(len(self.writes), 360)
        self.assertEqual(config.read_or_snapshot(DATA / "index.json", 1 << 20)[1], self.index_raw)

    def test_complete_metadata_crc_corruption_refused(self):
        changed = bytearray(self.metadata_raw)
        with zipfile.ZipFile(io.BytesIO(self.metadata_raw)) as archive:
            info = archive.infolist()[0]
            offset = info.header_offset
            nl = int.from_bytes(changed[offset + 26:offset + 28], "little")
            xl = int.from_bytes(changed[offset + 28:offset + 30], "little")
            start = offset + 30 + nl + xl
            changed[start + info.compress_size // 2] ^= 1
        with self.assertRaises((ValueError, OSError, zipfile.BadZipFile, zlib.error, EOFError)):
            helper._metadata(bytes(changed), self.index, self.packages, self.rows, self.total, remaining)


if __name__ == "__main__":
    unittest.main(verbosity=2)
