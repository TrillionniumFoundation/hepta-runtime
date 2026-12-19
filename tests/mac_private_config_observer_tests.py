#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Temporary-file fault controls; the process and lsof records are synthetic.

Real descriptor locks are used. Bounded-reader controls start only small Python
output/timeout fixtures; no controller or Mac service starts.
"""
import copy
import ctypes
import errno
import fcntl
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import mac_private_config_observer as O


class SyntheticProcess:
    native = False

    def __init__(self, fixture):
        self.fixture, self.calls, self.change = fixture, 0, None

    def process(self, pid):
        self.calls += 1
        result = copy.deepcopy(self.fixture.process)
        if self.change == "pid_reuse" and self.calls > 1:
            result["start_identity"]["microseconds"] += 1
        return result

    def files(self, pid, paths):
        rows = [f"p{pid}\0\n".encode()]
        for index, path in enumerate(paths):
            info = pathlib.Path(path).stat()
            inode = info.st_ino + (1 if self.change == "image_inode" and index == 0 else 0)
            fd = "txt" if index == 0 else str(20 + index)
            row = f"f{fd}\0D0x{info.st_dev:x}\0i{inode}\0n{path}\0\n".encode()
            if not (self.change == "missing_owner_fd" and index == 1):
                rows.append(row)
            if self.change == "duplicate_image" and index == 0:
                rows.append(row)
        if self.change == "config_replaced":
            self.fixture.config.write_bytes(b'{"changed":true}\n')
        if self.change == "lock_replaced":
            path = self.fixture.state / "controller.owner.lock"
            path.unlink()
            path.write_bytes(b"")
            path.chmod(0o600)
        return b"".join(rows)


class PrivateConfigObservation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hia-config-observer-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name).resolve()
        self.root.chmod(0o700)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.receipts = self.state / "startup-receipts"
        self.receipts.mkdir(mode=0o700)
        self.binary = self.put(self.root / "inert-image", b"THIS IS NOT AN EXECUTABLE\n", 0o700)
        self.config = self.put(self.root / "config.json", json.dumps({"state_dir": str(self.state)}).encode())
        seconds = int(time.time()) - 2
        self.process = {"pid": 12345, "euid": os.geteuid(), "ruid": os.getuid(),
                        "start_identity": {"kind": "darwin_proc_bsdinfo", "seconds": seconds,
                                           "microseconds": 321},
                        "loaded_path": str(self.binary)}
        self.receipt = self.receipts / ("config-12345-" + "a" * 32 + ".json")
        self.value = {"schema": "hepta.runtime.private-config-startup.v1",
                      "stage": "configuration_initialized",
                      "raw_input": {"byte_len": self.config.stat().st_size,
                                    "sha256": O.digest(self.config.read_bytes())},
                      "installed_config_encoding": "serde_json::to_vec(RuntimeConfig)",
                      "installed_config_sha256": "b" * 64,
                      "process": {"pid": 12345, "euid": os.geteuid(), "instance_id": "a" * 32,
                                  "receipt_created_unix_ns": time.time_ns() - 1000000}}
        self.lock_fds = []
        for key, name in O.LOCKS.items():
            path = self.put(self.state / name, b"")
            fd = os.open(path, os.O_RDWR)
            self.lock_fds.append(fd)
            self.addCleanup(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            self.value[key] = {"device": info.st_dev, "inode": info.st_ino}
        self.save_receipt()
        self.backend = SyntheticProcess(self)
        patch = mock.patch.object(O.subprocess, "run", side_effect=AssertionError("native execution in fixture"))
        patch.start()
        self.addCleanup(patch.stop)

    def put(self, path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def save_receipt(self):
        self.put(self.receipt, json.dumps(self.value, separators=(",", ":")).encode() + b"\n")

    def observe(self, **changes):
        params = dict(pid=12345, binary=str(self.binary), binary_sha256=O.digest(self.binary.read_bytes()),
                      config=str(self.config), config_sha256=self.value["raw_input"]["sha256"],
                      state=str(self.state), receipt=str(self.receipt), backend=self.backend)
        params.update(changes)
        return O.observe(**params)

    def test_original_subjects_and_locks_remain_unchanged(self):
        paths = [self.binary, self.config, self.receipt, *(self.state / n for n in O.LOCKS.values())]
        before = {str(p): (p.read_bytes(), O.metadata(p.stat())) for p in paths}
        result = self.observe()
        self.assertFalse(result["native_os_observation"])
        self.assertTrue(result["raw_configuration_bytes_bound"])
        self.assertFalse(result["mcp_readiness_qualified"])
        self.assertFalse(result["production_activation_authorized"])
        self.assertEqual(result["original_receipt"], self.value)
        self.assertEqual({str(p): (p.read_bytes(), O.metadata(p.stat())) for p in paths}, before)
        self.assertEqual(self.backend.calls, 2)

    def test_exact_byte_pins_are_required(self):
        for name in ("binary_sha256", "config_sha256"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "bytes changed"):
                self.observe(**{name: "f" * 64})

    def test_stale_and_future_receipts_refused(self):
        for stamp in (self.process["start_identity"]["seconds"] * 1000000000,
                      time.time_ns() + 100000000000):
            self.value["process"]["receipt_created_unix_ns"] = stamp
            self.save_receipt()
            with self.subTest(stamp=stamp), self.assertRaisesRegex(ValueError, "predates.*or is in the future"):
                self.observe()

    def test_receipt_filename_and_pid_are_bound(self):
        original = self.receipt
        self.receipt = self.receipts / original.name.replace("12345", "12346")
        self.save_receipt()
        with self.assertRaisesRegex(ValueError, "receipt instance"):
            self.observe()

    def test_ambiguous_json_and_boolean_integer_refused(self):
        self.receipt.write_bytes(b'{"schema":"a","schema":"b"}\n')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.observe()
        self.value["process"]["pid"] = True
        self.save_receipt()
        with self.assertRaisesRegex(ValueError, "receipt instance"):
            self.observe()

    def test_loaded_image_and_both_original_descriptors_required(self):
        for change in ("image_inode", "missing_owner_fd", "duplicate_image"):
            self.backend.change = change
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.observe()

    def test_pid_reuse_within_one_second_refused(self):
        self.backend.change = "pid_reuse"
        with self.assertRaisesRegex(ValueError, "process exited or changed"):
            self.observe()

    def test_config_replacement_during_os_observation_refused(self):
        self.backend.change = "config_replaced"
        with self.assertRaisesRegex(ValueError, "subject changed"):
            self.observe()

    def test_replaced_lock_path_refused(self):
        self.backend.change = "lock_replaced"
        with self.assertRaisesRegex(ValueError, "lock file differs"):
            self.observe()

    def test_unheld_lock_is_not_success_and_probe_releases_it(self):
        fcntl.flock(self.lock_fds[0], fcntl.LOCK_UN)
        with self.assertRaisesRegex(ValueError, "lock is not held"):
            self.observe()
        fcntl.flock(self.lock_fds[0], fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_io_error_does_not_mean_lock_held(self):
        with mock.patch.object(O.fcntl, "flock", side_effect=OSError(errno.EIO, "synthetic failure")):
            with self.assertRaisesRegex(ValueError, "without a lock conflict"):
                self.observe()

    def test_unsafe_receipt_modes_and_links_refused(self):
        self.receipt.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "permissions"):
            self.observe()
        self.receipt.chmod(0o600)
        os.link(self.receipt, self.receipts / "alias")
        with self.assertRaisesRegex(ValueError, "single-link"):
            self.observe()

    def test_parent_and_final_symlinks_refused(self):
        alias = self.root / "alias-state"
        alias.symlink_to(self.state, target_is_directory=True)
        with self.assertRaises(OSError):
            O.snapshot(alias / "startup-receipts" / self.receipt.name, 4096, True)
        alias.unlink()
        alias.symlink_to(self.receipt)
        with self.assertRaises(OSError):
            O.snapshot(alias, 4096, True)

    def test_lsof_strict_process_and_complete_file_records(self):
        for raw in (b"p9\0\nftxt\0D0x1\0i2\0n/x\0\n", b"p12345\0\nftxt\0n/x\0\n",
                    b"p12345\0\nftxt\0D0x1\0i2\0i3\0n/x\0\n", b"p12345\0\nftxt\0n/x"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                O.parse_lsof(raw, 12345)

    def test_native_backend_is_not_a_linux_fallback(self):
        with mock.patch.object(O.sys, "platform", "linux"):
            with self.assertRaisesRegex(ValueError, "Mac login"):
                O.DarwinProcess()
        self.assertEqual(ctypes.sizeof(O.BsdInfo), 136)
        self.assertEqual(O.BsdInfo.start_seconds.offset, 120)
        self.assertEqual(O.BsdInfo.start_microseconds.offset, 128)

    def test_image_hashing_does_not_retain_image_bytes(self):
        raw = b"bounded-image-chunk" * 200000
        self.binary.write_bytes(raw)
        observed, info = O.snapshot(self.binary, len(raw), executable=True, retain_bytes=False)
        self.assertIsNone(observed)
        self.assertEqual(info["bytes"], len(raw))
        self.assertEqual(info["sha256"], O.digest(raw))

    def test_private_report_publication_is_exclusive(self):
        output = self.root / "observation.json"
        original_umask = os.umask(0o777)
        try:
            result = O.publish_report(output, b'{"fixture":true}\n')
        finally:
            os.umask(original_umask)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(result["sha256"], O.digest(output.read_bytes()))
        with self.assertRaises(FileExistsError):
            O.publish_report(output, b"replacement")
        self.assertEqual(output.read_bytes(), b'{"fixture":true}\n')

    def test_output_parent_rebinding_never_reports_success(self):
        parent, retained = self.root / "publish", self.root / "retained"
        parent.mkdir(mode=0o700)
        output = parent / "observation.json"
        original_fsync, changed = O.os.fsync, []
        def rebound(fd):
            if not changed:
                parent.rename(retained)
                parent.mkdir(mode=0o700)
                changed.append(True)
            return original_fsync(fd)
        with mock.patch.object(O.os, "fsync", side_effect=rebound):
            with self.assertRaisesRegex(ValueError, "parent pathname was rebound"):
                O.publish_report(output, b"original private observation")
        self.assertFalse(output.exists())
        self.assertEqual((retained / output.name).read_bytes(), b"original private observation")


class BoundedOSOutput(unittest.TestCase):
    def test_both_original_streams_are_retained_inside_limit(self):
        raw, error = O.bounded_output([sys.executable, "-B", "-c",
            "import sys; sys.stdout.write('out'); sys.stderr.write('err')"], timeout=3)
        self.assertEqual((raw, error), (b"out", b"err"))

    def test_either_stream_cannot_grow_past_limit(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream), self.assertRaisesRegex(ValueError, "byte limit"):
                O.bounded_output([sys.executable, "-B", "-c",
                    "import sys; sys." + stream + ".buffer.write(b'x' * 131072)"], timeout=3)

    def test_deadline_kills_and_reaps_only_the_owned_probe(self):
        original, children = O.subprocess.Popen, []
        def launch(*args, **kwargs):
            child = original(*args, **kwargs)
            children.append(child)
            return child
        with mock.patch.object(O.subprocess, "Popen", side_effect=launch):
            with self.assertRaises(TimeoutError):
                O.bounded_output([sys.executable, "-B", "-c", "import time; time.sleep(30)"], timeout=2)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode)


if __name__ == "__main__":
    unittest.main()
