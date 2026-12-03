#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute original launchers and supervisors against forward-only fence controls."""

import copy
import hashlib
import json
import os
import pathlib
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
JOBS = ROOT / "src/mcp/runtime/jobs.rs"
HELPER = ROOT / "src/mcp/runtime/job_launch_fence.py"
LEGACY = ROOT / "tests/fixtures/operator_launch_fence_legacy_0d649648.json"
LEGACY_SHA256 = "8acc5a518105adb083c9f190c78e1f9e3510da2c6670615a294d17434ba4bdea"


def literal(source, name):
    begin = 'const ' + name + ': &str = r#"'
    if source.count(begin) != 1:
        raise AssertionError("embedded source marker is not unique")
    value = source.split(begin, 1)[1].split('"#;', 1)[0]
    return value[1:] if value.startswith("\n") else value


CURRENT_SOURCE = JOBS.read_text()
CURRENT = {name: literal(CURRENT_SOURCE, name) for name in (
    "PRIVATE_DIRECTORY_CODE", "START_CODE", "BOUND_OBSERVATION_CODE", "STATUS_CODE", "CANCEL_CODE"
)}
legacy_raw = LEGACY.read_bytes()
if hashlib.sha256(legacy_raw).hexdigest() != LEGACY_SHA256:
    raise AssertionError("complete retained launcher fixture changed")
legacy = json.loads(legacy_raw)
if legacy["commit"] != "0d6496483b0119bc8a55ee08779ac4e4d4ec0366" or legacy["production_implementation"]:
    raise AssertionError("retained source domain changed")
SOURCES = {"current": CURRENT, "main-0d649648": legacy["literals"]}
SOURCE_CUSTODY = {path: (path.read_bytes(), path.stat().st_mode) for path in (JOBS, HELPER, LEGACY)}


def remote_source(parts, body):
    return "REMOTE_DIRECTORY_SOURCE = " + repr(parts["PRIVATE_DIRECTORY_CODE"]) + "\nexec(REMOTE_DIRECTORY_SOURCE)\n" + body


def invoke(parts, name, query):
    body = parts[name]
    if name in ("STATUS_CODE", "CANCEL_CODE"):
        body = parts["BOUND_OBSERVATION_CODE"] + "\n" + body
    return subprocess.run([sys.executable, "-I", "-S", "-c", remote_source(parts, body)],
                          input=json.dumps(query), text=True, capture_output=True, timeout=12)


def namespace():
    result = {"__name__": "launch_fence_control"}
    exec(CURRENT["PRIVATE_DIRECTORY_CODE"] + "\n" + HELPER.read_text(), result)
    return result


def write_private(path, value, mode=0o600):
    raw = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as output:
        output.write(raw)
    return raw


def await_file(path, child=None, timeout=5):
    deadline = time.monotonic() + timeout
    while not path.exists():
        if child is not None and child.poll() is not None:
            raise AssertionError("fixture process exited before its barrier")
        if time.monotonic() >= deadline:
            raise AssertionError("fixture barrier deadline exceeded")
        time.sleep(0.01)


class LaunchFenceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name).resolve()
        self.scope = namespace()
        self.fence = self.scope["inspect_operator_launch_fence"]

    def query(self, name="original-job"):
        return {"job_id": name, "job_dir": str(self.root / "state/jobs" / name),
                "unit": "hepta-runtime-job-" + name, "request_digest": "a" * 64,
                "grace_seconds": 1}

    def job(self, query):
        return pathlib.Path(query["job_dir"])

    def make_job(self, query):
        path = self.job(query)
        path.mkdir(parents=True, mode=0o700)
        for directory in (path, path.parent, path.parent.parent):
            directory.chmod(0o700)
        return path

    def snapshot(self, job):
        return {path.name: (path.read_bytes(), path.stat().st_mode, path.stat().st_ino)
                for path in job.iterdir() if path.is_file()}

    def request(self, query, marker, *, wait=False):
        payload = (
            "import pathlib,time;pathlib.Path(" + repr(str(marker)) + ").write_text('effect');"
            + ("time.sleep(2)" if wait else "")
        )
        return {**query, "request_fingerprint": query["request_digest"],
                "platform": "macos", "execution_mode": "operator",
                "executable": sys.executable, "args": ["-c", payload],
                "cwd": str(self.root), "env": {}, "stdin": "original input\n",
                "allowed_cwd_prefixes": [str(self.root)],
                "timeout_seconds": 3, "allow_job_network": True,
                "allow_detached_fallback": False}

    def stage(self, parts, query, marker):
        # The unchanged original launcher really refuses unavailable systemd
        # and disabled detached fallback. Its exact archived runner is then
        # exercised directly; no public launch success is claimed by this setup.
        result = invoke(parts, "START_CODE", self.request(query, marker))
        self.assertNotEqual(result.returncode, 0)
        job = self.job(query)
        stored = json.loads((job / "request.json").read_bytes())
        info = job.stat()
        binding = {"device": info.st_dev, "inode": info.st_ino,
                   "job_id": query["job_id"], "launch_nonce": stored["launch_nonce"],
                   "request_fingerprint": stored["request_fingerprint"]}
        return (job / "runner.py").read_text(), binding

    def run_runner(self, runner, query, binding):
        return subprocess.run([sys.executable, "-I", "-S", "-c", runner,
                               query["job_dir"], json.dumps(binding), "detached"],
                              capture_output=True, text=True, timeout=8)

    def assert_forward_only(self, result):
        self.assertEqual(result["result"], "launch_fenced")
        self.assertEqual(result["state"], "effect_unknown")
        self.assertEqual(result["outcome"], "unknown")
        self.assertEqual(result["past_effect_outcome"], "unknown")
        self.assertIs(result["status_authoritative"], False)
        self.assertIs(result["termination_confirmed"], False)
        self.assertIs(result["automatic_retry"], False)
        self.assertIs(result["current_directory_fenced"], True)
        raw = result["fence_bytes"].encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), result["fence_sha256"])

    def test_absent_directory_observation_is_unknown_and_has_no_effect(self):
        query = self.query()
        result = self.fence(query)
        self.assertEqual(result["state"], "launch_unknown")
        self.assertFalse(result["current_directory_fenced"])
        self.assertFalse(result["status_authoritative"])
        self.assertFalse(self.job(query).parent.parent.exists())

    def test_empty_directory_is_unpublished_not_failed_or_cancelled(self):
        query = self.query()
        job = self.make_job(query)
        self.assertEqual(self.fence(query)["reason"], "remote_request_unpublished")
        self.assertEqual(list(job.iterdir()), [])

    def test_fresh_fence_blocks_both_exact_late_launchers_without_inventing_nonce(self):
        for source, parts in SOURCES.items():
            with self.subTest(source=source):
                query = self.query(source)
                marker = self.root / (source + "-effect")
                result = self.fence(query, create=True)
                self.assert_forward_only(result)
                self.assertIsNone(result["original_launch_nonce"])
                job = self.job(query)
                self.assertEqual(set(path.name for path in job.iterdir()),
                                 {"launch.lock", "owner.lock", "owner-intent.json", "launch-fence.witness.json"})
                before = self.snapshot(job)
                late = invoke(parts, "START_CODE", self.request(query, marker))
                self.assertNotEqual(late.returncode, 0)
                self.assertIn("prior or uncertain job artifacts", late.stderr)
                self.assertFalse(marker.exists())
                self.assertEqual(before, self.snapshot(job))
                self.assertEqual(result, self.fence(query))
                self.assertEqual(result, self.fence(query, create=True))
                self.assertEqual(before, self.snapshot(job))
                self.assertFalse((job / "exit.json").exists())
                self.assertFalse((job / "exit.witness.json").exists())

    def test_original_supervisors_execute_the_control_payload_without_a_fence(self):
        for source, parts in SOURCES.items():
            with self.subTest(source=source):
                query = self.query(source)
                marker = self.root / (source + "-positive-effect")
                runner, binding = self.stage(parts, query, marker)
                result = self.run_runner(runner, query, binding)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(marker.read_text(), "effect")
                terminal = json.loads((self.job(query) / "exit.json").read_bytes())
                self.assertEqual(terminal["exit_code"], 0)
                self.assertEqual(terminal["launch_nonce"], binding["launch_nonce"])

    def test_existing_request_fence_preserves_nonce_and_all_original_files(self):
        for source, parts in SOURCES.items():
            with self.subTest(source=source):
                query = self.query(source)
                marker = self.root / (source + "-effect")
                runner, binding = self.stage(parts, query, marker)
                job = self.job(query)
                before = self.snapshot(job)
                result = self.fence(query, create=True)
                self.assert_forward_only(result)
                self.assertEqual(result["original_launch_nonce"], binding["launch_nonce"])
                after = self.snapshot(job)
                for name, value in before.items():
                    self.assertEqual(value, after[name])
                refused = self.run_runner(runner, query, binding)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("prior supervisor intent", refused.stderr)
                self.assertFalse(marker.exists())
                self.assertFalse((job / "exit.json").exists())
                self.assertFalse((job / "exit.witness.json").exists())
                self.assertEqual(after, self.snapshot(job))

    def test_live_original_owner_is_not_rewritten_or_called_cancelled(self):
        for source, parts in SOURCES.items():
            with self.subTest(source=source):
                query = self.query(source)
                marker = self.root / (source + "-started")
                request = self.request(query, marker, wait=True)
                request["allow_detached_fallback"] = True
                started = invoke(parts, "START_CODE", request)
                self.assertEqual(started.returncode, 0, started.stderr)
                await_file(marker)
                job = self.job(query)
                original_owner = (job / "owner-intent.json").read_bytes()
                self.assertIsNone(self.fence(query, create=True))
                self.assertEqual(original_owner, (job / "owner-intent.json").read_bytes())
                self.assertFalse((job / "launch-fence.witness.json").exists())
                cancellation = invoke(parts, "CANCEL_CODE", query)
                self.assertEqual(cancellation.returncode, 0, cancellation.stderr)
                await_file(job / "exit.witness.json")
                terminal = invoke(parts, "STATUS_CODE", query)
                self.assertEqual(terminal.returncode, 0, terminal.stderr)
                self.assertIn(json.loads(terminal.stdout)["state"], ("cancelled", "succeeded"))
                self.assertEqual(original_owner, (job / "owner-intent.json").read_bytes())

    def test_held_launch_lock_never_waits_indefinitely_or_writes_a_fence(self):
        query = self.query()
        job = self.make_job(query)
        ready = self.root / "lock-held"
        code = "import fcntl,os,pathlib,sys,time;f=os.open(sys.argv[1],os.O_RDWR|os.O_CREAT,0o600);fcntl.flock(f,fcntl.LOCK_EX);pathlib.Path(sys.argv[2]).touch();time.sleep(10)"
        child = subprocess.Popen([sys.executable, "-I", "-S", "-c", code,
                                  str(job / "launch.lock"), str(ready)])
        try:
            await_file(ready, child)
            started = time.monotonic()
            self.assertIsNone(self.fence(query, create=True))
            self.assertLess(time.monotonic() - started, 1)
            self.assertFalse((job / "owner-intent.json").exists())
        finally:
            child.terminate()
            child.wait(timeout=3)

    def test_digest_unit_and_path_rebinding_are_refused_without_overwriting(self):
        query = self.query()
        self.fence(query, create=True)
        job = self.job(query)
        before = self.snapshot(job)
        for key, value in (("request_digest", "b" * 64), ("unit", "different-unit"),
                           ("job_id", "different-job")):
            with self.subTest(key=key):
                changed = {**query, key: value}
                with self.assertRaises((ValueError, OSError, SystemExit)):
                    self.fence(changed, create=True)
                self.assertEqual(before, self.snapshot(job))

    def test_invalid_query_cannot_create_remote_state(self):
        for value in (None, "", "a" * 63, "A" * 64, "z" * 64):
            query = {**self.query(), "request_digest": value}
            with self.assertRaises(ValueError):
                self.fence(query, create=True)
            self.assertFalse(self.root.joinpath("state").exists())

    def test_existing_bound_request_mismatch_cannot_receive_a_marker(self):
        query = self.query()
        job = self.make_job(query)
        wrong = {**query, "request_digest": "b" * 64, "launch_nonce": "c" * 32}
        raw = write_private(job / "request.json", wrong)
        with self.assertRaises(ValueError):
            self.fence(query, create=True)
        self.assertEqual((job / "request.json").read_bytes(), raw)
        self.assertFalse((job / "owner-intent.json").exists())

    def test_missing_existing_nonce_is_not_invented(self):
        query = self.query()
        job = self.make_job(query)
        write_private(job / "request.json", query)
        with self.assertRaises(ValueError):
            self.fence(query, create=True)
        self.assertFalse((job / "owner-intent.json").exists())

    def test_native_owner_request_keeps_its_original_no_fallback_contract(self):
        query = self.query()
        job = self.make_job(query)
        write_private(job / "request.json", {**query, "launch_nonce": "c" * 32, "hia_native_job_owner": True})
        self.assertIsNone(self.fence(query, create=True))
        self.assertFalse((job / "owner-intent.json").exists())

    def test_unsafe_directory_symlink_and_permissions_cannot_redirect_a_fence(self):
        query = self.query()
        state = self.root / "state"
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        state.symlink_to(outside, target_is_directory=True)
        with self.assertRaises((OSError, ValueError, SystemExit)):
            self.fence(query, create=True)
        self.assertEqual(list(outside.iterdir()), [])
        state.unlink()
        state.mkdir(mode=0o755)
        with self.assertRaises((OSError, ValueError, SystemExit)):
            self.fence(query, create=True)
        self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o755)
        self.assertEqual(list(state.iterdir()), [])

    def test_hardlinked_or_symlinked_lock_is_refused_without_touching_target(self):
        for kind in ("hardlink", "symlink"):
            query = self.query(kind)
            job = self.make_job(query)
            target = self.root / (kind + "-target")
            write_private(target, b"unchanged")
            if kind == "hardlink":
                os.link(target, job / "launch.lock")
            else:
                (job / "launch.lock").symlink_to(target)
            with self.assertRaises((OSError, ValueError, SystemExit)):
                self.fence(query, create=True)
            self.assertEqual(target.read_bytes(), b"unchanged")
            self.assertFalse((job / "owner-intent.json").exists())

    def test_orphaned_effect_artifacts_are_retained_without_a_false_cancel(self):
        for name in ("started.json", "child.json", "stdout.log", "exit.json", "exit.witness.json"):
            query = self.query(name.replace(".", "-"))
            job = self.make_job(query)
            raw = write_private(job / name, b'{"existing":"unknown"}')
            self.assertIsNone(self.fence(query, create=True))
            self.assertEqual((job / name).read_bytes(), raw)
            self.assertFalse((job / "owner-intent.json").exists())
            self.assertFalse((job / "launch-fence.witness.json").exists())

    def test_legacy_owner_tombstones_keep_their_original_status_interpretation(self):
        for number, raw in enumerate((b"{torn", b"[]", b'{"original":"owner"}')):
            query = self.query("owner-" + str(number))
            job = self.make_job(query)
            write_private(job / "owner-intent.json", raw)
            self.assertIsNone(self.fence(query))
            self.assertIsNone(self.fence(query, create=True))
            self.assertEqual((job / "owner-intent.json").read_bytes(), raw)
            self.assertFalse((job / "launch-fence.witness.json").exists())

    def test_witness_loss_is_unconfirmed_until_same_marker_barriers_resume(self):
        query = self.query()
        original = self.fence(query, create=True)
        job = self.job(query)
        before = (job / "owner-intent.json").read_bytes()
        inode = (job / "owner-intent.json").stat().st_ino
        (job / "launch-fence.witness.json").unlink()
        observed = self.fence(query)
        self.assertFalse(observed["current_directory_fenced"])
        self.assertFalse(observed["status_authoritative"])
        continued = self.fence(query, create=True)
        self.assertEqual(original, continued)
        self.assertEqual(before, (job / "owner-intent.json").read_bytes())
        self.assertEqual(inode, (job / "owner-intent.json").stat().st_ino)

    def test_marker_sync_failure_is_not_acknowledged_and_retry_keeps_same_marker(self):
        query = self.query()
        real_sync = os.fsync
        failed = []
        def fail_marker(fd):
            if not failed and stat.S_ISREG(os.fstat(fd).st_mode):
                failed.append(True)
                raise OSError("injected marker fsync failure")
            return real_sync(fd)
        os.fsync = fail_marker
        try:
            with self.assertRaises(OSError):
                self.fence(query, create=True)
        finally:
            os.fsync = real_sync
        job = self.job(query)
        before = (job / "owner-intent.json").read_bytes()
        self.assertFalse((job / "launch-fence.witness.json").exists())
        result = self.fence(query, create=True)
        self.assert_forward_only(result)
        self.assertEqual(before, (job / "owner-intent.json").read_bytes())

    def test_corrupt_marker_or_relabelled_witness_cannot_be_rescued_by_rewrite(self):
        query = self.query()
        self.fence(query, create=True)
        job = self.job(query)
        proof = job / "launch-fence.witness.json"
        witness = json.loads(proof.read_bytes())
        witness["fence_sha256"] = "0" * 64
        proof.write_text(json.dumps(witness))
        before = self.snapshot(job)
        with self.assertRaises(ValueError):
            self.fence(query, create=True)
        self.assertEqual(before, self.snapshot(job))

    def test_absolute_directory_replacement_during_publication_cannot_receive_ack(self):
        query = self.query()
        original_create = self.scope["_fence_create"]
        moved = self.root / "moved-job"
        def replace(directory, name, value):
            raw = original_create(directory, name, value)
            if name == "launch-fence.witness.json":
                self.job(query).rename(moved)
                self.job(query).mkdir(mode=0o700)
            return raw
        self.scope["_fence_create"] = replace
        with self.assertRaises(ValueError):
            self.fence(query, create=True)
        self.assertEqual(list(self.job(query).iterdir()), [])
        self.assertTrue((moved / "owner-intent.json").exists())

    def test_lock_replacement_during_publication_cannot_receive_ack(self):
        query = self.query()
        original_create = self.scope["_fence_create"]
        def replace(directory, name, value):
            raw = original_create(directory, name, value)
            if name == "owner-intent.json":
                job = self.job(query)
                (job / "launch.lock").rename(job / "old-launch.lock")
                write_private(job / "launch.lock", b"")
            return raw
        self.scope["_fence_create"] = replace
        with self.assertRaises(ValueError):
            self.fence(query, create=True)
        self.assertTrue((self.job(query) / "old-launch.lock").exists())

    def test_old_pinned_directory_can_still_run_and_must_remain_effect_unknown(self):
        for source, parts in SOURCES.items():
            with self.subTest(source=source):
                query = self.query(source)
                marker = self.root / (source + "-past-effect")
                runner, binding = self.stage(parts, query, marker)
                ready = self.root / (source + "-pinned")
                release = self.root / (source + "-release")
                hook = (
                    "import pathlib,time\n"
                    "_fixture_bound=private_bound_job_directory\n"
                    "def private_bound_job_directory(path,binding):\n"
                    "    job=_fixture_bound(path,binding)\n"
                    "    pathlib.Path(" + repr(str(ready)) + ").touch()\n"
                    "    limit=time.monotonic()+5\n"
                    "    while not pathlib.Path(" + repr(str(release)) + ").exists():\n"
                    "        if time.monotonic()>limit: raise RuntimeError('fixture release deadline')\n"
                    "        time.sleep(.01)\n"
                    "    return job\n"
                )
                # Only the directory-return barrier is instrumented. The exact
                # original runner body, lock admission and real payload execute.
                boundary = runner.index("#!/usr/bin/env python3")
                instrumented = runner[:boundary] + hook + runner[boundary:]
                child = subprocess.Popen([sys.executable, "-I", "-S", "-c", instrumented,
                                          query["job_dir"], json.dumps(binding), "detached"],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    await_file(ready, child)
                    old_job = self.job(query)
                    old_job.rename(old_job.with_name(source + "-held-original"))
                    result = self.fence(query, create=True)
                    self.assert_forward_only(result)
                    self.assertIsNone(result["original_launch_nonce"])
                    release.touch()
                    output, errors = child.communicate(timeout=8)
                    self.assertEqual(child.returncode, 0, output + errors)
                    self.assertEqual(marker.read_text(), "effect")
                    self.assertFalse(result["status_authoritative"])
                    self.assertFalse(result["termination_confirmed"])
                    self.assertFalse((self.job(query) / "exit.json").exists())
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)

    @classmethod
    def tearDownClass(cls):
        for path, frozen in SOURCE_CUSTODY.items():
            if (path.read_bytes(), path.stat().st_mode) != frozen:
                raise AssertionError("control changed frozen source bytes or mode")


if __name__ == "__main__":
    unittest.main(verbosity=2)
