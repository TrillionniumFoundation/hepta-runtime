"""Finite data-capsule controls; no HIA/Rust or read-only semantic qualification."""
from __future__ import annotations
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock
import readonly_capsule as cap


class CapsuleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-capsule-control-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.source = self.base / "input.bin"
        self.source.write_bytes(b"actual producer prefix\x00and complete tail\xcc")
        self.source.chmod(0o600)

    def make(self, suffix=""):
        collector = cap.Collector(self.base / ("capture" + suffix))
        collector.add(self.source, "producer/full-output.bin")
        result = collector.seal({"case": "data-only", "qualification": False})
        return collector, result["source"]["sha256"]

    def outer_rebind(self, root):
        path = root / cap.CAPTURE
        document = cap.document(path.read_bytes())
        for name in document["files"]:
            raw, stamp = cap.regular(root / name)
            document["files"][name] = cap.file_row(raw, stamp)
        path.write_bytes(cap.encode(document))

    def replace_same(self, path):
        raw, mode = path.read_bytes(), path.stat().st_mode & 0o777
        other = path.with_name(path.name + ".replacement")
        other.write_bytes(raw)
        other.chmod(mode)
        os.replace(other, path)

    def in_thread(self, action):
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(action).result(timeout=3)

    def test_complete_raw_copy_has_independent_inode(self):
        self.source.write_bytes(b"P" * (1 << 20) + b"\x00actual final tail\xcc")
        collector, seal = self.make()
        reader = cap.Capsule(collector.root, seal)
        self.assertEqual(reader.read("producer/full-output.bin"), self.source.read_bytes())
        self.assertNotEqual(self.source.stat().st_ino,
                            (collector.root / "producer/full-output.bin").stat().st_ino)
        origin = reader.origins[str(self.source)]
        self.assertEqual(origin["bytes"], (1 << 20) + 19)
        self.assertFalse(reader.source["metadata"]["qualification"])
        collector.finish()

    def test_offline_reader_never_opens_an_original_path(self):
        collector, seal = self.make()
        original = cap.regular
        opened = []
        def only_capsule(path):
            actual = Path(path).absolute()
            self.assertTrue(actual.is_relative_to(collector.root))
            opened.append(actual)
            return original(actual)
        with mock.patch.object(cap, "regular", side_effect=only_capsule):
            reader = cap.Capsule(collector.root, seal)
            reader.recheck()
        self.assertTrue(opened)
        collector.finish()

    def test_raw_tail_change_and_rebound_outer_capture_is_rejected(self):
        collector, seal = self.make()
        path = collector.root / "producer/full-output.bin"
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + b"\xcd")
        self.outer_rebind(collector.root)
        with self.assertRaisesRegex(ValueError, "inner complete producer"):
            cap.Capsule(collector.root, seal)

    def test_inventory_change_and_outer_rebinding_cannot_replace_source_seal(self):
        collector, seal = self.make()
        path = collector.root / cap.ARTIFACTS
        body = cap.document(path.read_bytes())
        body["files"]["producer/full-output.bin"]["sha256"] = "0" * 64
        path.write_bytes(cap.encode(body))
        self.outer_rebind(collector.root)
        with self.assertRaisesRegex(ValueError, "inner producer or physical-origin"):
            cap.Capsule(collector.root, seal)

    def test_physical_origin_change_and_outer_rebinding_is_rejected(self):
        collector, seal = self.make()
        path = collector.root / cap.ORIGINS
        body = cap.document(path.read_bytes())
        body["files"][str(self.source)]["identity"][1] += 1
        path.write_bytes(cap.encode(body))
        self.outer_rebind(collector.root)
        with self.assertRaisesRegex(ValueError, "inner producer or physical-origin"):
            cap.Capsule(collector.root, seal)

    def test_rebound_source_and_container_do_not_change_external_root(self):
        collector, seal = self.make()
        path = collector.root / cap.SOURCE
        source = cap.document(path.read_bytes())
        source["metadata"]["qualification"] = True
        path.write_bytes(cap.encode(source))
        outer = collector.root / cap.CAPTURE
        body = cap.document(outer.read_bytes())
        body["source_contract_sha256"] = cap.pin(path.read_bytes())["sha256"]
        outer.write_bytes(cap.encode(body))
        self.outer_rebind(collector.root)
        with self.assertRaisesRegex(ValueError, "fixed external SOURCE"):
            cap.Capsule(collector.root, seal)

    def test_all_metadata_same_bytes_inode_replacement_is_rejected_at_finish(self):
        for number, name in enumerate(sorted(cap.RESERVED)):
            with self.subTest(name=name):
                collector, seal = self.make(str(number))
                reader = cap.Capsule(collector.root, seal)
                self.replace_same(collector.root / name)
                with self.assertRaisesRegex(ValueError, "physical identity"):
                    reader.recheck()
                with self.assertRaisesRegex(ValueError, "physical identity"):
                    collector.finish()
                self.assertTrue(collector.closed)

    def test_artifact_same_bytes_inode_replacement_is_rejected(self):
        collector, seal = self.make()
        reader = cap.Capsule(collector.root, seal)
        self.replace_same(collector.root / "producer/full-output.bin")
        with self.assertRaisesRegex(ValueError, "physical identity"):
            reader.recheck()
        with self.assertRaisesRegex(ValueError, "copy changed"):
            collector.finish()

    def test_original_same_bytes_inode_replacement_is_rejected(self):
        collector, _ = self.make()
        self.replace_same(self.source)
        with self.assertRaisesRegex(ValueError, "live physical origin"):
            collector.finish()
        self.assertTrue(collector.closed)

    def test_original_late_same_length_write_is_rejected(self):
        collector, _ = self.make()
        raw = self.source.read_bytes()
        self.source.write_bytes(raw[:-1] + b"\xcd")
        with self.assertRaisesRegex(ValueError, "live physical origin"):
            collector.finish()
        self.assertTrue(collector.closed)

    def test_late_directory_membership_change_is_rejected(self):
        collector, seal = self.make()
        reader = cap.Capsule(collector.root, seal)
        (collector.root / "unclaimed").write_bytes(b"new file")
        with self.assertRaisesRegex(ValueError, "membership"):
            reader.recheck()
        with self.assertRaisesRegex(ValueError, "membership"):
            collector.finish()

    def test_mode_change_is_rejected_even_when_bytes_are_equal(self):
        collector, seal = self.make()
        reader = cap.Capsule(collector.root, seal)
        (collector.root / "producer/full-output.bin").chmod(0o644)
        with self.assertRaisesRegex(ValueError, "physical identity"):
            reader.recheck()

    def test_relative_names_reject_noncanonical_components(self):
        for name in ("", ".", "/", "/absolute", "a/../b", "../b", "./a",
                     "a//b", "a/", "a\\b", "a\0b"):
            with self.subTest(name=repr(name)):
                with self.assertRaises(ValueError):
                    cap.relative(name)
        self.assertEqual(cap.relative("producer/full-output.bin"), "producer/full-output.bin")

    def test_duplicate_json_keys_are_rejected(self):
        for raw in (b'{"files":{},"files":{}}',
                    b'{"files":{"a":{"sha256":"x","sha256":"y"}}}'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    cap.document(raw)

    def test_symlink_hardlink_and_fifo_are_not_regular_origins(self):
        symlink = self.base / "symlink"
        symlink.symlink_to(self.source)
        with self.assertRaises(ValueError):
            cap.regular(symlink)
        hardlink = self.base / "hardlink"
        os.link(self.source, hardlink)
        with self.assertRaisesRegex(ValueError, "single-link"):
            cap.regular(hardlink)
        hardlink.unlink()
        fifo = self.base / "fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaisesRegex(ValueError, "single-link"):
            cap.regular(fifo)

    def test_aliased_destination_parent_is_rejected_before_publication(self):
        collector = cap.Collector(self.base / "capture")
        outside = self.base / "outside"
        outside.mkdir()
        (collector.root / "aliased").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "destination parent"):
            collector.add(self.source, "aliased/output.bin")
        self.assertFalse((outside / "output.bin").exists())

    def test_closed_collector_rejects_before_read_or_publication(self):
        collector, _ = self.make()
        collector.finish()
        with mock.patch.object(cap, "regular", side_effect=AssertionError("must not read")):
            with mock.patch.object(cap, "publish", side_effect=AssertionError("must not publish")):
                for operation in (lambda: collector.add(self.source, "new"),
                                  collector.recheck, collector.finish,
                                  lambda: collector.seal({})):
                    with self.subTest(operation=operation):
                        with self.assertRaisesRegex(ValueError, "closed"):
                            operation()

    def test_cross_thread_collector_rejects_before_read_or_publication(self):
        collector, _ = self.make()
        with mock.patch.object(cap, "regular", side_effect=AssertionError("must not read")):
            with mock.patch.object(cap, "publish", side_effect=AssertionError("must not publish")):
                for operation in (lambda: collector.add(self.source, "new"),
                                  collector.recheck, collector.finish):
                    with self.subTest(operation=operation):
                        with self.assertRaisesRegex(ValueError, "another thread"):
                            self.in_thread(operation)
        collector.finish()

    def test_cross_thread_reader_rejects_before_path_io(self):
        collector, seal = self.make()
        reader = cap.Capsule(collector.root, seal)
        with mock.patch.object(cap, "regular", side_effect=AssertionError("must not read")):
            with mock.patch.object(cap, "membership", side_effect=AssertionError("must not scan")):
                with self.assertRaisesRegex(ValueError, "another thread"):
                    self.in_thread(reader.recheck)
                with self.assertRaisesRegex(ValueError, "another thread"):
                    self.in_thread(lambda: reader.read("producer/full-output.bin"))
        collector.finish()

    def test_duplicate_equal_origins_are_explicit_and_failed_collision_is_atomic(self):
        second = self.base / "second.bin"
        second.write_bytes(self.source.read_bytes())
        second.chmod(0o600)
        wrong = self.base / "wrong.bin"
        wrong.write_bytes(b"wrong")
        wrong.chmod(0o600)
        collector = cap.Collector(self.base / "capture")
        collector.add(self.source, "full.bin")
        collector.add(second, "full.bin")
        with self.assertRaisesRegex(ValueError, "colliding"):
            collector.add(wrong, "full.bin")
        self.assertNotIn(str(wrong), collector.origins)
        result = collector.seal({})
        self.assertEqual(result["artifacts"], 1)
        self.assertEqual(result["physical_origins"], 2)
        reader = cap.Capsule(collector.root, result["source"]["sha256"])
        origins = cap.document(reader.read(cap.ORIGINS))
        self.assertEqual(origins["copies"]["full.bin"], sorted((str(self.source), str(second))))
        collector.finish()

    def test_fresh_relocated_copy_has_same_content_without_original_inode_claim(self):
        collector, seal = self.make()
        original = cap.Capsule(collector.root, seal)
        clone = self.base / "clone"
        shutil.copytree(collector.root, clone)
        recovered = cap.Capsule(clone, seal)
        self.assertEqual(recovered.source, original.source)
        self.assertEqual(recovered.read("producer/full-output.bin"),
                         original.read("producer/full-output.bin"))
        self.assertNotEqual(recovered.stamps["producer/full-output.bin"][1],
                            original.stamps["producer/full-output.bin"][1])
        origins = cap.document(recovered.read(cap.ORIGINS))
        self.assertIs(origins["original_physical_identities_claimed_for_copies"], False)
        collector.finish()

    def test_unclaimed_file_prevents_sealing(self):
        collector = cap.Collector(self.base / "capture")
        collector.add(self.source, "full.bin")
        (collector.root / "unknown.bin").write_bytes(b"unknown")
        with self.assertRaisesRegex(ValueError, "unclaimed"):
            collector.seal({})

    def test_sealed_collector_rejects_new_artifact_before_io(self):
        collector, _ = self.make()
        with mock.patch.object(cap, "regular", side_effect=AssertionError("must not read")):
            with self.assertRaisesRegex(ValueError, "sealed capsule"):
                collector.add(self.source, "new.bin")
        collector.finish()

    def test_external_source_pin_is_required_and_canonical(self):
        collector, seal = self.make()
        for value in (None, "", seal.upper(), "0" * 63, "x" * 64):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    cap.Capsule(collector.root, value)
        collector.finish()


if __name__ == "__main__":
    unittest.main()
