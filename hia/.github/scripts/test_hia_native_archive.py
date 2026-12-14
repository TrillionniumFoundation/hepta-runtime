#!/usr/bin/env python3
"""Actual Unix archive controls; never qualifies a failed runtime recipe."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/hia_native_failure_evidence.py"
spec = importlib.util.spec_from_file_location("hia_failure_evidence", SCRIPT)
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            result.update(chunk)
    return result.hexdigest()


def source_records(root):
    records = {}
    for path in sorted(root.rglob("*")):
        value = path.lstat()
        row = {"mode": value.st_mode, "size": value.st_size, "inode": value.st_ino,
               "device": value.st_dev, "nlink": value.st_nlink,
               "mtime_ns": value.st_mtime_ns, "ctime_ns": value.st_ctime_ns}
        if stat.S_ISREG(value.st_mode):
            row["sha256"] = digest(path)
        elif stat.S_ISLNK(value.st_mode):
            row["link"] = os.readlink(path)
        records[path.relative_to(root).as_posix()] = row
    return records


class CompleteArchiveControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-complete-archive-")
        self.base = Path(self.temp.name)
        self.source, self.output = self.base / "source", self.base / "output"
        self.source.mkdir()
        self.original_deadline = evidence.ARCHIVE_TIMEOUT_SECONDS
        self.original_compressor = evidence.COMPRESSION_TOOL

    def tearDown(self):
        evidence.ARCHIVE_TIMEOUT_SECONDS = self.original_deadline
        evidence.COMPRESSION_TOOL = self.original_compressor
        self.temp.cleanup()

    def assert_reaped(self, result):
        pids = [result.get("pid"), result.get("compressor_pid"), result.get("stream_copy_pid"),
                (result.get("readback") or {}).get("pid"),
                (result.get("readback") or {}).get("reader_pid")]
        for pid in (pid for pid in pids if pid is not None):
            with self.subTest(pid=pid):
                self.assertFalse(Path("/proc", str(pid)).exists())
                with self.assertRaises(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)

    def sparse(self, size):
        path = self.source / "sparse.bin"
        with path.open("wb") as stream:
            stream.write(b"first-byte\0")
            stream.seek(size - 8)
            stream.write(b"end-byte")
        return path

    def compressor(self, text):
        path = self.base / "compressor"
        path.write_text("#!/usr/bin/python3\n" + text)
        path.chmod(0o755)
        evidence.COMPRESSION_TOOL = path

    def test_complete_logical_bytes_modes_names_links_and_fifo_round_trip(self):
        self.assertEqual(evidence.ARCHIVE_TIMEOUT_SECONDS, 120)
        names = ["colon:pipe|star*question?quote\"back\\slash\n", os.fsdecode(b"raw-\xff")]
        for index, name in enumerate(names):
            path = self.source / name
            path.write_bytes(bytes(range(256)) * 1024 + str(index).encode())
            path.chmod(0o640 + index)
        zero = self.sparse(32 * 1024 * 1024 + 7)
        zero.chmod(0o750)
        nested = self.source / ".hidden"
        nested.mkdir(mode=0o751)
        (nested / "--remove-files").write_bytes(b"literal filename")
        os.link(zero, self.source / "hard-link")
        outside = self.base / "outside"
        outside.write_bytes(b"outside target must not be archived")
        (self.source / "symbolic-link").symlink_to(outside)
        os.mkfifo(self.source / "fifo")
        before = source_records(self.source)
        report = evidence.retain(self.source, self.output)
        result = report["archive"]
        self.assertEqual(report["status"], "COMPLETE")
        self.assertFalse(report["original_failure_reclassified_as_pass"])
        self.assertFalse(report["source_snapshot_guaranteed"])
        self.assertEqual(source_records(self.source), before)
        self.assertLess(result["duration_ns"], 120 * 10**9)
        self.assertEqual(result["compressor_exit_code"], 0)
        self.assertEqual(result["readback"]["exit_code"], 0)
        self.assertEqual(result["readback"]["reader_exit_code"], 0)
        self.assertEqual(result["stream_copy_exit_code"], 0)
        self.assertTrue(result["retained_archive_matches_decoded_stream"])
        self.assertEqual(result["fifo_members"], 1)
        self.assertEqual(result["symlink_members"], 1)
        raw = subprocess.run(["/usr/bin/zstd", "--quiet", "--decompress", "--stdout",
                              str(self.output / result["archive"]["path"])],
                             capture_output=True, check=True, timeout=10).stdout
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as retained:
            members = {}
            for member in retained.getmembers():
                name = member.name[2:] if member.name.startswith("./") else member.name
                if name != ".":
                    members[name] = member
            self.assertEqual(set(members), set(before))
            for name, row in before.items():
                member = members[name]
                self.assertEqual(member.mode, stat.S_IMODE(row["mode"]))
                if stat.S_ISREG(row["mode"]):
                    content = retained.extractfile(member).read()
                    self.assertEqual(len(content), row["size"])
                    self.assertEqual(hashlib.sha256(content).hexdigest(), row["sha256"])
                elif stat.S_ISLNK(row["mode"]):
                    self.assertTrue(member.issym())
                    self.assertEqual(member.linkname, row["link"])
                elif stat.S_ISFIFO(row["mode"]):
                    self.assertTrue(member.isfifo())
        self.assert_reaped(result)

    def test_socket_warning_keeps_archive_incomplete(self):
        connection = socket.socket(socket.AF_UNIX)
        try:
            connection.bind(str(self.source / "socket"))
            self.output.mkdir()
            result = evidence.archive(self.source, self.output)
        finally:
            connection.close()
        self.assertFalse(result["complete"])
        self.assertGreater(result["stderr"]["bytes"], 0)
        self.assertIn(b"socket ignored", (self.output / "tar.stderr").read_bytes())
        self.assert_reaped(result)

    def test_deadline_reaps_all_live_pipeline_stages_and_retains_partial_frame(self):
        self.sparse(32 * 1024**3)
        self.output.mkdir()
        # Allow the real interpreter-based stream owner to start. The large
        # logical input still forces the shared deadline during active work.
        evidence.ARCHIVE_TIMEOUT_SECONDS = 0.5
        result = evidence.archive(self.source, self.output)
        self.assertFalse(result["complete"])
        self.assertTrue(result["timed_out"])
        self.assertIsInstance(result["pid"], int)
        self.assertIsInstance(result["compressor_pid"], int)
        self.assertIsInstance(result["stream_copy_pid"], int)
        self.assertIsInstance(result["readback"]["pid"], int)
        self.assertIsInstance(result["readback"]["reader_pid"], int)
        self.assertIsNotNone(result["archive"])
        self.assertLess(result["duration_ns"], 3 * 10**9)
        self.assert_reaped(result)

    def test_failed_compressor_closes_pipe_and_reaps_tar(self):
        self.sparse(4 * 1024**3)
        self.output.mkdir()
        self.compressor("import sys\nsys.stderr.write('physical compressor failure\\n')\nsys.exit(17)\n")
        evidence.ARCHIVE_TIMEOUT_SECONDS = 2
        result = evidence.archive(self.source, self.output)
        self.assertFalse(result["complete"])
        self.assertFalse(result["timed_out"])
        self.assertEqual(result["compressor_exit_code"], 17)
        self.assertNotEqual(result["exit_code"], 0)
        self.assert_reaped(result)

    def test_decoder_uses_same_deadline_and_is_reaped(self):
        (self.source / "data").write_bytes(b"real lossless compressed bytes\n" * 1024)
        self.output.mkdir()
        self.compressor("import os,sys,time\n"
                        "if '--decompress' in sys.argv:\n    time.sleep(60)\n"
                        "else:\n    os.execv('/usr/bin/zstd', ['/usr/bin/zstd', *sys.argv[1:]])\n")
        evidence.ARCHIVE_TIMEOUT_SECONDS = 0.2
        result = evidence.archive(self.source, self.output)
        self.assertFalse(result["complete"])
        self.assertTrue(result["timed_out"])
        self.assertTrue(result["readback"]["timed_out"])
        self.assertLess(result["duration_ns"], 3 * 10**9)
        self.assert_reaped(result)

    def test_retained_file_must_match_the_compressed_stream_that_was_decoded(self):
        (self.source / "data").write_bytes(bytes(range(256)) * 4096)
        self.output.mkdir()
        result = evidence.archive(self.source, self.output)
        self.assertTrue(result["complete"])
        archive = self.output / result["archive"]["path"]
        with archive.open("r+b") as stream:
            stream.seek(-1, os.SEEK_END)
            value = stream.read(1)
            stream.seek(-1, os.SEEK_END)
            stream.write(bytes([value[0] ^ 1]))
        with self.assertRaisesRegex(ValueError, "retained archive differs"):
            evidence.verify_stream_copy(archive, self.output, time.monotonic() + 2,
                                        result["stream_copy_pid"])
        self.assert_reaped(result)

    def test_truncated_compressed_frame_fails_complete_member_readback(self):
        (self.source / "data").write_bytes(bytes(range(256)) * 4096)
        self.output.mkdir()
        result = evidence.archive(self.source, self.output)
        self.assertTrue(result["complete"])
        archive = self.output / result["archive"]["path"]
        archive.write_bytes(archive.read_bytes()[:-8])
        check = self.base / "corrupt-readback"
        check.mkdir()
        rejected = evidence.inspect_archive(archive, check, result["environment"],
                                            time.monotonic() + 2)
        self.assertFalse(rejected["complete"])
        self.assertNotEqual(rejected["exit_code"], 0)
        self.assertFalse(Path("/proc", str(rejected["pid"])).exists())
        self.assertFalse(Path("/proc", str(rejected["reader_pid"])).exists())
        self.assert_reaped(result)

    def test_signal_cancellation_reaps_real_children_and_cannot_emit_complete(self):
        self.sparse(1024**4)
        command = [sys.executable, "-I", "-B", str(SCRIPT),
                   "--source", str(self.source), "--output", str(self.output)]
        child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            until = time.monotonic() + 5
            target = self.output / "failure-evidence.tar.zst"
            while not (target.exists() and target.stat().st_size > 0):
                self.assertIsNone(child.poll())
                self.assertLess(time.monotonic(), until)
                time.sleep(0.01)
            child.send_signal(signal.SIGTERM)
            stdout, stderr = child.communicate(timeout=5)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
        self.assertEqual(child.returncode, 1, (stdout, stderr))
        result = json.loads((self.output / "tar.process.json").read_bytes())
        self.assertFalse(result["complete"])
        self.assertEqual(result["interrupted_signal"], signal.SIGTERM)
        self.assertEqual(json.loads((self.output / "manifest.json").read_bytes())["status"], "INCOMPLETE")
        self.assert_reaped(result)


if __name__ == "__main__":
    unittest.main()
