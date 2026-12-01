"""Real compressed-tar preservation, refusal and process-ownership controls."""
from decimal import Decimal
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/hia_native_archive.py"
spec = importlib.util.spec_from_file_location("current_archive", SCRIPT)
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def snapshot(root):
    result = {}
    for path in [root, *sorted(root.rglob("*"))]:
        value = path.lstat()
        row = {"type": stat.S_IFMT(value.st_mode), "mode": stat.S_IMODE(value.st_mode),
               "uid": value.st_uid, "gid": value.st_gid, "mtime_ns": value.st_mtime_ns,
               "inode": value.st_ino, "nlink": value.st_nlink}
        if stat.S_ISREG(value.st_mode):
            row.update(bytes=value.st_size, sha256=sha(path))
        elif stat.S_ISLNK(value.st_mode):
            row["linkname"] = os.readlink(path)
        result[path.relative_to(root).as_posix()] = row
    return result


class ArchiveControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-archive-controls-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)
        self.legacy = archive.load_retention(ROOT)

    def test_complete_unix_members_and_full_payloads(self):
        original_result = b'{"status":"FAIL","checks":[]}\n'
        (self.source / "result.json").write_bytes(original_result)
        regular = self.source / "line\nbreak:literal?.bin"
        regular.write_bytes(bytes(range(256)) * 257)
        regular.chmod(0o640)
        os.utime(regular, ns=(1234567890123456789, 1234567890123456789))
        os.link(regular, self.source / "hardlink")
        (self.source / "empty dir").mkdir(mode=0o750)
        (self.source / ("long-" + "x" * 190)).write_bytes(b"long ordinary member")
        descriptor = os.open(os.fsencode(self.source) + b"/nonutf8-\xff", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(b"raw Unix filename payload")
        outside = self.root / "external"
        outside.write_bytes(b"sentinel outside the owned artifact tree")
        (self.source / "outside-link").symlink_to(outside)
        (self.source / "dangling").symlink_to("../absent")
        os.mkfifo(self.source / "pipe", 0o600)
        before = snapshot(self.source)
        report = archive.retain(self.source, self.root / "packed", ROOT)
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(snapshot(self.source), before)
        self.assertEqual((self.root / "packed/diagnostics/result.json").read_bytes(), original_result)
        self.assertFalse(report["original_failure_reclassified_as_pass"])
        target = self.root / "packed/failure-evidence.tar.zst"
        reader = subprocess.Popen([str(archive.ZSTD), "-dq", "--stdout", str(target)], stdout=subprocess.PIPE)
        seen, regular_pins, links = {}, {}, {}
        with reader.stdout as stream, tarfile.open(fileobj=stream, mode="r|") as retained:
            for member in retained:
                name = Path(member.name).as_posix()
                self.assertNotIn(name, seen)
                self.assertIn(name, before)
                old = before[name]
                self.assertEqual((member.mode, member.uid, member.gid), (old["mode"], old["uid"], old["gid"]))
                mtime = Decimal(member.pax_headers.get("mtime", str(member.mtime)))
                self.assertEqual(int(mtime * 1_000_000_000), old["mtime_ns"])
                if member.isfile():
                    with retained.extractfile(member) as payload:
                        digest = hashlib.file_digest(payload, "sha256").hexdigest()
                    self.assertEqual((member.size, digest), (old["bytes"], old["sha256"]))
                    regular_pins[name] = digest
                elif member.islnk():
                    links[name] = Path(member.linkname).as_posix()
                elif member.issym():
                    self.assertEqual(member.linkname, old["linkname"])
                else:
                    self.assertTrue(member.isdir() or member.isfifo())
                seen[name] = True
            while stream.read(1 << 20):
                pass
        self.assertEqual(reader.wait(timeout=3), 0)
        self.assertEqual(set(seen), set(before))
        self.assertEqual(len(links), 1)
        for name, target_name in links.items():
            self.assertEqual(before[name]["sha256"], regular_pins[target_name])
        member = report["archive"]["member_readback"]
        self.assertEqual((member["tar_members"], member["symlink_members"], member["fifo_members"], member["hardlink_members"]),
                         (len(before), 2, 1, 1))

    def test_large_sparse_logical_bytes_are_retained(self):
        path = self.source / "large-logical.bin"
        with path.open("wb") as stream:
            stream.write(bytes(range(256)) * (256 << 10))
            stream.seek((3 << 30) - 16)
            stream.write(b"terminal-payload")
        before = sha(path)
        report = archive.retain(self.source, self.root / "packed", ROOT)
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["archive"]["member_readback"]["regular_logical_bytes"], 3 << 30)
        self.assertEqual(sha(path), before)
        reader = subprocess.Popen([str(archive.ZSTD), "-dq", "--stdout", str(self.root / "packed/failure-evidence.tar.zst")],
                                  stdout=subprocess.PIPE)
        with reader.stdout as stream, tarfile.open(fileobj=stream, mode="r|") as retained:
            files = 0
            for member in retained:
                if member.isfile():
                    with retained.extractfile(member) as payload:
                        self.assertEqual(hashlib.file_digest(payload, "sha256").hexdigest(), before)
                    self.assertEqual(member.size, 3 << 30)
                    files += 1
            while stream.read(1 << 20):
                pass
        self.assertEqual(files, 1)
        self.assertEqual(reader.wait(timeout=3), 0)

    def test_socket_omission_remains_incomplete(self):
        endpoint = None
        try:
            endpoint = socket.socket(socket.AF_UNIX)
            endpoint.bind(str(self.source / "socket"))
        except PermissionError:
            if endpoint is not None:
                endpoint.close()
            if os.environ.get("HIA_ARCHIVE_REQUIRE_SOCKET") == "1":
                raise
            self.skipTest("executor denies Unix sockets; CI requires this actual warning control")
        with endpoint:
            report = archive.retain(self.source, self.root / "packed", ROOT)
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["archive"]["creation"]["complete"])
        self.assertGreater(report["archive"]["creation"]["stderr"]["bytes"], 0)

    def test_truncated_frame_is_refused_by_real_reader(self):
        (self.source / "payload").write_bytes(b"complete frame content" * 1024)
        report = archive.retain(self.source, self.root / "packed", ROOT)
        self.assertEqual(report["status"], "COMPLETE")
        raw = (self.root / "packed/failure-evidence.tar.zst").read_bytes()
        broken = self.root / "truncated.zst"
        broken.write_bytes(raw[:-3])
        evidence = self.root / "reader"
        evidence.mkdir()
        row = archive.execute("readback", [sys.executable, "-I", "-B", str(SCRIPT),
                                          "--read-zstd", str(broken)], evidence, 5, self.legacy)
        self.assertFalse(row["complete"])
        self.assertNotEqual(row["exit_code"], 0)
        self.assertTrue(row["cleanup"]["complete"])

    def test_timeout_reaps_descendant_compressor_sessions(self):
        evidence = self.root / "deadline"
        evidence.mkdir()
        ready = evidence / "descendant-ready.json"
        descendant = "import json,os,signal,sys,time\nfrom pathlib import Path\nsignal.signal(signal.SIGTERM,signal.SIG_IGN)\nPath(sys.argv[1]).write_text(json.dumps({'pid':os.getpid(),'sid':os.getsid(0),'ppid':os.getppid()}))\ntime.sleep(30)"
        code = "import os,signal,subprocess,sys,time\nsignal.signal(signal.SIGTERM,signal.SIG_IGN)\nsubprocess.Popen([sys.executable,'-I','-B','-c'," + repr(descendant) + "," + repr(str(ready)) + "],start_new_session=True)\ntime.sleep(30)"
        row = archive.execute("tar", [sys.executable, "-I", "-B", "-c", code], evidence, .3, self.legacy)
        actual = json.loads(ready.read_bytes())
        self.assertEqual(actual["ppid"], row["pid"])
        self.assertEqual(actual["sid"], actual["pid"])
        self.assertNotEqual(actual["pid"], row["pid"])
        reaped = {event["pid"]: event["returncode"] for event in row["events"] if event["kind"] == "reaped"}
        self.assertEqual({pid: reaped[pid] for pid in (row["pid"], actual["pid"])},
                         {row["pid"]: -9, actual["pid"]: -9})
        self.assertTrue(row["timed_out"])
        self.assertFalse(row["complete"])
        self.assertTrue(row["cleanup"]["complete"])
        self.assertTrue(row["cleanup"]["observed_echild"])
        self.assertLess(row["duration_ns"], 3_300_000_000)
        print("HIA_ARCHIVE_TIMEOUT_CONTROL " + json.dumps(
            {"descendant_ready": actual, "actual_reaped": reaped,
             "deadline_seconds": row["deadline_seconds"], "cleanup": row["cleanup"]},
            sort_keys=True), flush=True)



class CanonicalArchiveIdentityControls(unittest.TestCase):
    def test_canonical_archive_complete_source_drift_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="hia-canonical-archive-source-") as temporary:
            root = Path(temporary)
            path = root / archive.CURRENT_ARCHIVE
            path.parent.mkdir(parents=True)
            current = (ROOT / archive.CURRENT_ARCHIVE).read_bytes()
            path.write_bytes(current)
            self.assertEqual(archive.load_current(root).ARCHIVE_TIMEOUT_SECONDS, 120)
            path.write_bytes(current + b"\n# actual unreviewed source byte\n")
            with self.assertRaisesRegex(ValueError, "canonical complete archive source"):
                archive.load_current(root)

    def test_canonical_writer_and_reader_share_original_budget(self):
        self.assertEqual(archive.ARCHIVE_SECONDS, 120)
        self.assertFalse(hasattr(archive, "READBACK_SECONDS"))
        self.assertEqual(archive.load_current().ARCHIVE_TIMEOUT_SECONDS, 120)


if __name__ == "__main__":
    unittest.main(verbosity=2)
