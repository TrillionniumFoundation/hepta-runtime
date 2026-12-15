# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Pure local fixtures; no SDK import, host/provider, numerical or child calls."""
import base64
import copy
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import colab_input_stage as m

class FakeContents:
    def __init__(self):
        self.dirs, self.files, self.puts = set(), {}, []
        self.fail_name = None
        self.fail_after_write = False
        self.before_mutation = None
    def list_dir(self, path):
        if path in self.dirs:
            return {"type": "directory", "content": [
                {"name": p.rsplit("/", 1)[1], "type": "file"}
                for p in sorted(self.files) if p.rsplit("/", 1)[0] == path]}
        if path in self.files:
            return {"type": "file", "size": len(self.files[path])}
        raise FileNotFoundError()
    def _request(self, method, path, params=None, json_data=None):
        if method == "GET":
            if path not in self.files:
                raise FileNotFoundError()
            return {"type": "file", "format": "base64",
                    "content": base64.b64encode(self.files[path]).decode()}
        if method != "PUT" or json_data != {"type": "directory"}:
            raise AssertionError("unexpected API")
        self.mutate("__directory__", path, None)
    def upload(self, local, remote):
        self.mutate(remote.rsplit("/", 1)[1], remote, Path(local).read_bytes())
    def mutate(self, name, path, raw):
        if self.before_mutation:
            self.before_mutation(name)
        self.puts.append((name, path))
        if name == self.fail_name and not self.fail_after_write:
            raise TimeoutError("fake bearer value must never be surfaced")
        if raw is None:
            if path in self.dirs:
                raise AssertionError("overwrite directory")
            self.dirs.add(path)
        else:
            if path in self.files:
                raise AssertionError("overwrite file")
            self.files[path] = raw
        if name == self.fail_name:
            raise TimeoutError("fake bearer value must never be surfaced")

class StageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="colab-input-fixture-")
        self.base = Path(self.tmp.name).resolve()
        os.chmod(self.base, 0o700)
        self.original = self.base / "source.bin"
        m.write_new(self.original, b"fixed original bytes\x00\xff")
        self.row = {"name": "inputs.tar", "path": str(self.original),
                    "bytes": self.original.stat().st_size,
                    "sha256": m.digest(self.original.read_bytes())}
        self.manifest = {"schema": "hepta-private-input-manifest-v1",
            "owning_task": "test-task", "is_private": True,
            "license_name": "user-private-research", "total_bytes": self.row["bytes"],
            "files": [self.row]}
        self.raw = m.canonical(self.manifest) + b"\n"
        self.mp = self.base / "original-manifest.json"
        m.write_new(self.mp, self.raw)
        self.context = {"task_id": "test-task", "manifest_sha256": m.digest(self.raw)}
        self.fake = FakeContents()
        self.stage = m.Stage(self.base / "stage", self.context, self.raw,
                             self.manifest, self.fake)
    def tearDown(self):
        self.tmp.cleanup()
    def read_manifest(self, obj):
        p = self.base / ("case-" + str(len(list(self.base.iterdir()))) + ".json")
        raw = m.canonical(obj) + b"\n"
        m.write_new(p, raw)
        return m.read_manifest(p, m.digest(raw), "test-task")

    def test_01_valid_manifest(self):
        raw, obj = m.read_manifest(self.mp, m.digest(self.raw), "test-task")
        self.assertEqual((raw, obj), (self.raw, self.manifest))
    def test_02_wrong_manifest_sha(self):
        with self.assertRaises(m.StageError):
            m.read_manifest(self.mp, "0" * 64, "test-task")
    def test_03_duplicate_names(self):
        v = copy.deepcopy(self.manifest); v["files"] *= 2
        v["total_bytes"] *= 2
        with self.assertRaises(m.StageError):
            self.read_manifest(v)
    def test_04_reserved_name(self):
        v = copy.deepcopy(self.manifest); v["files"][0]["name"] = "STATE.json"
        with self.assertRaises(m.StageError):
            self.read_manifest(v)
    def test_05_boolean_size(self):
        v = copy.deepcopy(self.manifest); v["files"][0]["bytes"] = True
        with self.assertRaises(m.StageError):
            self.read_manifest(v)
    def test_06_wrong_total(self):
        v = copy.deepcopy(self.manifest); v["total_bytes"] += 1
        with self.assertRaises(m.StageError):
            self.read_manifest(v)
    def test_07_byte_budget(self):
        v = copy.deepcopy(self.manifest)
        v["files"][0]["bytes"] = m.MAX_TOTAL + 1
        v["total_bytes"] = m.MAX_TOTAL + 1
        with self.assertRaises(m.StageError):
            self.read_manifest(v)
    def test_08_symlink_local(self):
        link = self.base / "link"; link.symlink_to(self.original)
        with self.assertRaises(m.StageError):
            m.read_regular(link, 1024)
    def test_09_hardlink_local(self):
        link = self.base / "hardlink"; os.link(self.original, link)
        with self.assertRaises(m.StageError):
            m.read_regular(self.original, 1024)
    def test_10_source_hash_before_any_put(self):
        self.manifest["files"][0]["sha256"] = "0" * 64
        with self.assertRaises(m.StageError):
            self.stage.advance()
        self.assertEqual(self.fake.puts, [])
    def test_11_valid_once_and_no_repeated_put(self):
        a = self.stage.advance()
        self.assertEqual(a["status"], "READY_FOR_EXECUTION")
        self.assertEqual(len(self.fake.puts), 3)
        self.assertFalse(a["remote_effect_unknown"])
        b = self.stage.advance()
        self.assertEqual(b["status"], "READY_FOR_EXECUTION")
        self.assertEqual(len(self.fake.puts), 3)
    def test_12_intent_durable_before_each_write(self):
        observed = []
        def check(name):
            s = m.parse(m.read_regular(self.stage.path, m.MAX_STATE))
            self.assertEqual(s["effects"][name]["status"], "started")
            self.assertEqual(s["effects"][name]["write_attempts"], 1)
            observed.append(name)
        self.fake.before_mutation = check
        self.stage.advance()
        self.assertEqual(observed, ["__directory__", "OWNER.json", "inputs.tar"])
    def test_13_existing_remote_directory_refused(self):
        self.fake.dirs.add(self.stage.remote)
        with self.assertRaises(m.StageError):
            self.stage.advance()
        self.assertEqual(self.fake.puts, [])
    def test_14_unknown_before_directory_write_never_replayed(self):
        self.fake.fail_name = "__directory__"
        self.assertEqual(self.stage.advance()["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(self.stage.advance()["status"], "RECONCILIATION_REQUIRED")
        self.stage.advance(observe_only=True)
        self.assertEqual(len(self.fake.puts), 1)
    def test_15_lost_reply_observe_no_new_write(self):
        self.fake.fail_name = "inputs.tar"; self.fake.fail_after_write = True
        self.assertEqual(self.stage.advance()["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(len(self.fake.puts), 3)
        result = self.stage.advance(observe_only=True)
        self.assertEqual(result["status"], "READY_FOR_EXECUTION")
        self.assertEqual(len(self.fake.puts), 3)
        self.assertNotIn("fake bearer", m.canonical(result).decode())

    def test_16_partial_remote_content_never_rewritten(self):
        self.fake.fail_name = "inputs.tar"; self.fake.fail_after_write = True
        self.stage.advance()
        self.fake.files[self.stage.remote + "/inputs.tar"] = b"partial"
        self.assertEqual(self.stage.advance(observe_only=True)["status"],
                         "RECONCILIATION_REQUIRED")
        self.assertEqual(self.stage.advance()["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(len(self.fake.puts), 3)
    def test_17_unexpected_remote_member(self):
        self.stage.advance()
        self.fake.files[self.stage.remote + "/unknown"] = b"x"
        with self.assertRaises(m.StageError):
            self.stage.advance(observe_only=True)
        self.assertEqual(len(self.fake.puts), 3)
    def test_18_observe_does_not_prepare_new_stage(self):
        with self.assertRaises(m.StageError):
            self.stage.advance(observe_only=True)
        self.assertFalse(self.stage.root.exists())
        self.assertEqual(self.fake.puts, [])
    def test_19_local_snapshot_change(self):
        self.fake.fail_name = "inputs.tar"
        self.stage.advance()
        (self.stage.root / "inputs.tar").write_bytes(b"changed")
        with self.assertRaises(m.StageError):
            self.stage.advance()
        self.assertEqual(len(self.fake.puts), 3)
    def test_20_partial_local_preparation_retained(self):
        self.stage.root.mkdir(mode=0o700)
        m.write_new(self.stage.root / "unexpected", b"keep")
        with self.assertRaises(m.StageError):
            self.stage.advance()
        self.assertEqual((self.stage.root / "unexpected").read_bytes(), b"keep")
        self.assertEqual(self.fake.puts, [])
    def test_21_invalid_json(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.assertRaises(m.StageError):
                m.parse(raw)
    def test_22_context_queued_identity(self):
        email = "fixture@example.invalid"
        p = SimpleNamespace(fingerprint="1" * 64, endpoint="endpoint",
                            kernel_id="kernel", session_id="session",
                            expected_account_email=email)
        c = {"schema": "hepta-colab-private-input-context-v1", "task_id": "task",
             "provider_request_id": "provider", "provision_key": "provision",
             "account_identity_sha256": m.digest(("colab:" + email).encode()),
             "task_intent_sha256": "2" * 64, "manifest_sha256": "3" * 64,
             "job_id": "job", "code_sha256": "4" * 64,
             "payload_sha256": "5" * 64, "profile_hash": p.fingerprint,
             "endpoint": p.endpoint, "kernel_id": p.kernel_id, "session_id": p.session_id,
             "router_account_lock": {"path": str(self.base / "lease"), "device": 1, "inode": 2}}
        job = {k: c[k] for k in ("job_id", "code_sha256", "payload_sha256",
                               "profile_hash", "endpoint", "kernel_id", "session_id")}
        job.update(idempotency_key="provider", state="queued", submit_attempts=0)
        m.check_context(c, job, p, "3" * 64)
        for key, value in (("state", "running"), ("submit_attempts", 1),
                           ("profile_hash", "0" * 64), ("kernel_id", "foreign")):
            bad = dict(job); bad[key] = value
            with self.assertRaises(m.StageError):
                m.check_context(c, bad, p, "3" * 64)
    def test_23_actual_inherited_flock(self):
        path = self.base / "lease"
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(fd, 0o600)
            m.fcntl.flock(fd, m.fcntl.LOCK_EX | m.fcntl.LOCK_NB)
            st = os.fstat(fd)
            c = {"router_account_lock": {"path": str(path), "device": st.st_dev,
                                         "inode": st.st_ino}}
            m.require_router_lease(c, fd)
        finally:
            os.close(fd)
    def test_24_unheld_flock_refused(self):
        path = self.base / "lease"
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(fd, 0o600); st = os.fstat(fd)
            c = {"router_account_lock": {"path": str(path), "device": st.st_dev,
                                         "inode": st.st_ino}}
            with self.assertRaises(m.StageError):
                m.require_router_lease(c, fd)
        finally:
            os.close(fd)

