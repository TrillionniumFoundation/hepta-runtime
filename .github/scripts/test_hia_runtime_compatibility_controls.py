"""Real process ownership and source-read controls for the additive prefix."""
from pathlib import Path
import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / ".github/scripts/hia_runtime_compatibility_controls.py"
spec = importlib.util.spec_from_file_location("fixed_parallel_prefix", HELPER)
prefix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prefix)

LOADER = (
    "import importlib.util,json,os,pathlib,signal,subprocess,sys,time\n"
    "path=pathlib.Path(sys.argv[1]);base=pathlib.Path(sys.argv[2])\n"
    "spec=importlib.util.spec_from_file_location('owned_prefix_fixture',path)\n"
    "m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)\n"
)


def command(code, *args):
    return [sys.executable, "-I", "-B", "-c", code, *map(str, args)]


WAIT = (
    "def wait(path):\n"
    " end=time.monotonic()+3\n"
    " while not path.exists():\n"
    "  if time.monotonic()>=end:raise TimeoutError(str(path))\n"
    "  time.sleep(.005)\n"
)
COMMON = "import json,os,pathlib,signal,subprocess,sys,time\nbase=pathlib.Path(sys.argv[1])\n" + WAIT
DETACHED = (
    "import json,os,pathlib,signal,sys,time\n"
    "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
    "raw=pathlib.Path('/proc/self/stat').read_text();tail=raw[raw.rfind(')')+2:].split()\n"
    "pathlib.Path(sys.argv[1]).write_text(json.dumps({'pid':os.getpid(),'start_ticks':int(tail[19])}))\n"
    "while True:time.sleep(.05)\n"
)


class ParallelOwnerControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-parallel-prefix-control-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    def joined(self, added, original, *, seconds=5, cancel=False):
        commands = {"added": added, "original": original}
        code = LOADER + (
            "commands=json.loads(sys.argv[3]);seconds=float(sys.argv[4])\n"
            "(base/'parent-ready').write_text(str(os.getpid()))\n"
            "r=m.run_join(commands,base/'join',time.monotonic()+seconds,cwd=base,env=dict(os.environ))\n"
            "(base/'RESULT.json').write_text(json.dumps(r))\n"
        )
        with (self.base / "fixture.log").open("wb") as log:
            child = subprocess.Popen(command(code, HELPER, self.base, json.dumps(commands), seconds),
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            if cancel:
                end = time.monotonic() + 4
                while not all((self.base / name).exists() for name in ("added.pid", "original.pid")):
                    if child.poll() is not None or time.monotonic() >= end:
                        child.kill()
                        child.wait()
                        self.fail("both real descendant fixtures did not become ready")
                    time.sleep(.005)
                child.send_signal(signal.SIGINT)
            self.assertEqual(child.wait(timeout=10), 0, (self.base / "fixture.log").read_text())
        result = json.loads((self.base / "RESULT.json").read_bytes())
        self.assertTrue(result["cleanup"]["complete"])
        self.assertTrue(result["cleanup"]["observed_echild"])
        self.assertEqual(result["cleanup"]["remaining_direct_children"], [])
        self.assertLessEqual(result["cleanup"]["elapsed_seconds"], 3)
        return result

    def sequence(self, steps):
        code = LOADER + (
            "steps=json.loads(sys.argv[3])\n"
            "r=m.run_sequence(steps,base/'sequence',time.monotonic()+4,cwd=base,env=dict(os.environ))\n"
            "raise SystemExit(0 if r['passed'] else 1)\n"
        )
        return command(code, HELPER, self.base, json.dumps(steps))

    def detached(self, label, *, exit_after=False):
        code = COMMON + (
            "label=sys.argv[2];dest=base/(label+'.pid')\n"
            "child=subprocess.Popen([sys.executable,'-I','-B','-c',sys.argv[3],str(dest)],start_new_session=True)\n"
            "wait(dest)\n"
        )
        if not exit_after:
            code += "while True:time.sleep(.05)\n"
        return command(code, self.base, label, DETACHED)

    def absent_original_identity(self, name):
        original = json.loads((self.base / name).read_bytes())
        path = Path("/proc") / str(original["pid"]) / "stat"
        try:
            raw = path.read_text()
        except FileNotFoundError:
            return
        start = int(raw[raw.rfind(")") + 2:].split()[19])
        self.assertNotEqual(start, original["start_ticks"], "original owned process remains live")

    def test_original_prefix_remains_sequential_and_added_arm_overlaps(self):
        first = command(COMMON + (
            "(base/'first-start').write_text(str(time.monotonic_ns()))\n"
            "wait(base/'added-start')\n"
            "(base/'first-end').write_text(str(time.monotonic_ns()))\n"), self.base)
        second = command(COMMON + (
            "(base/'second-start').write_text(str(time.monotonic_ns()))\n"
            "wait(base/'added-end')\n"
            "(base/'second-end').write_text(str(time.monotonic_ns()))\n"), self.base)
        added = command(COMMON + (
            "(base/'added-start').write_text(str(time.monotonic_ns()))\n"
            "wait(base/'second-start')\n"
            "(base/'added-end').write_text(str(time.monotonic_ns()))\n"), self.base)
        result = self.joined(added, self.sequence([("first", first, None), ("second", second, None)]))
        self.assertTrue(result["passed"])
        stamps = {name: int((self.base / name).read_text()) for name in (
            "first-start", "first-end", "second-start", "second-end", "added-start", "added-end")}
        self.assertLess(stamps["first-start"], stamps["first-end"])
        self.assertLess(stamps["first-end"], stamps["second-start"])
        self.assertLess(stamps["added-start"], stamps["first-end"])
        self.assertLess(stamps["second-start"], stamps["added-end"])
        self.assertLess(stamps["added-end"], stamps["second-end"])
        self.assertEqual(result["cleanup"]["live_children_killed"], [])
        seq = json.loads((self.base / "sequence/ARM_RESULT.json").read_bytes())
        self.assertTrue(seq["passed"])
        self.assertEqual([row["label"] for row in seq["steps"]], ["first", "second"])
        self.assertTrue(all(row["process_ownership"]["complete"] for row in seq["steps"]))

    def test_failed_added_arm_cancels_entire_tree(self):
        added = command(COMMON + "wait(base/'original.pid')\nraise SystemExit(7)\n", self.base)
        result = self.joined(added, self.detached("original"))
        self.assertFalse(result["passed"])
        self.assertEqual(result["arms"]["added"]["exit_code"], 7)
        self.assertTrue(result["cleanup"]["live_children_killed"])
        self.absent_original_identity("original.pid")

    def test_failed_original_first_step_never_starts_second(self):
        first = command(COMMON + "(base/'first-failed').write_text('yes')\nraise SystemExit(9)\n", self.base)
        second = command(COMMON + "(base/'forbidden-second').write_text('bad')\n", self.base)
        added = command(COMMON + "wait(base/'first-failed')\nwhile True:time.sleep(.05)\n", self.base)
        result = self.joined(added, self.sequence([("first", first, None), ("second", second, None)]))
        self.assertFalse(result["passed"])
        self.assertFalse((self.base / "forbidden-second").exists())
        seq = json.loads((self.base / "sequence/ARM_RESULT.json").read_bytes())
        self.assertFalse(seq["passed"])
        self.assertEqual(len(seq["steps"]), 1)
        self.assertEqual(seq["steps"][0]["exit_code"], 9)
        self.assertTrue(seq["cleanup"]["complete"])

    def test_timeout_cleans_both_session_trees_without_extending_execution(self):
        result = self.joined(self.detached("added"), self.detached("original"), seconds=.8)
        self.assertFalse(result["passed"])
        self.assertEqual(result["error"]["type"], "TimeoutExpired")
        self.assertTrue(result["cleanup"]["live_children_killed"])
        self.assertLessEqual((result["finished_ns"] - result["started_ns"]) / 1e9, 3.8)
        self.absent_original_identity("added.pid")
        self.absent_original_identity("original.pid")

    def test_sigint_closes_both_arms_before_reporting(self):
        result = self.joined(self.detached("added"), self.detached("original"), cancel=True)
        self.assertFalse(result["passed"])
        self.assertEqual(result["error"]["type"], "WorkflowInterrupted")
        self.assertEqual(result["cleanup"]["interrupted_signals"], [signal.SIGINT])
        self.absent_original_identity("added.pid")
        self.absent_original_identity("original.pid")

    def test_unregistered_child_left_by_successful_arm_is_a_failure(self):
        original = command(COMMON + "wait(base/'added.pid')\ntime.sleep(.05)\n", self.base)
        result = self.joined(self.detached("added", exit_after=True), original)
        self.assertFalse(result["passed"])
        self.assertEqual({row["exit_code"] for row in result["arms"].values()}, {0})
        self.assertTrue(result["cleanup"]["live_children_killed"])
        self.absent_original_identity("added.pid")


class SourceCaptureControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-parallel-source-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.file = self.root / "member"
        self.file.write_bytes(b"fixed-source\n")

    def test_fifo_replacement_after_metadata_is_rejected_without_blocking(self):
        opened, real_open = [], os.open
        def changed(name, flags, *args, **kwargs):
            if name == "member" and kwargs.get("dir_fd") is not None:
                opened.append(flags)
                self.file.unlink()
                os.mkfifo(self.file)
            return real_open(name, flags, *args, **kwargs)
        with mock.patch.object(prefix.os, "open", side_effect=changed):
            with self.assertRaises(ValueError):
                prefix.source_capture(self.root)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0] & os.O_NOFOLLOW)
        self.assertTrue(opened[0] & os.O_NONBLOCK)

    def test_hardlinks_and_symlinks_are_rejected(self):
        alias = self.root / "alias"
        os.link(self.file, alias)
        with self.assertRaises(ValueError):
            prefix.source_capture(self.root)
        alias.unlink()
        alias.symlink_to(self.file)
        with self.assertRaises((ValueError, OSError)):
            prefix.source_capture(self.root)

    def test_terminal_capture_detects_same_bytes_replaced_inode(self):
        before = prefix.source_capture(self.root)
        other = self.root / "replacement"
        other.write_bytes(self.file.read_bytes())
        other.chmod(stat.S_IMODE(self.file.stat().st_mode))
        os.replace(other, self.file)
        after = prefix.source_capture(self.root)
        self.assertEqual(before["files"]["member"]["sha256"], after["files"]["member"]["sha256"])
        self.assertNotEqual(before["files"]["member"]["physical"], after["files"]["member"]["physical"])
        self.assertNotEqual(before, after)

    def test_same_size_and_restored_mtime_never_replace_full_byte_read(self):
        before = prefix.source_capture(self.root)
        physical = self.file.stat()
        self.file.write_bytes(b"other-source\n")
        os.utime(self.file, ns=(physical.st_atime_ns, physical.st_mtime_ns))
        after = prefix.source_capture(self.root)
        self.assertEqual(before["files"]["member"]["bytes"], after["files"]["member"]["bytes"])
        self.assertEqual(before["files"]["member"]["physical"][5], after["files"]["member"]["physical"][5])
        self.assertNotEqual(before["files"]["member"]["sha256"], after["files"]["member"]["sha256"])


if __name__ == "__main__":
    unittest.main()
