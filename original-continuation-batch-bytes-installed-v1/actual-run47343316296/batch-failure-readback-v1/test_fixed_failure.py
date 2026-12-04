"""Small data-only checks for the fixed failed-artifact reader."""
from __future__ import annotations
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fixed_failure", HERE / "read_fixed_failure.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
HELPER = Path(os.environ.get("FIXED_TRANSPORT_SOURCE", str(HERE.parent / "transport" / "transport_original_artifact.py")))

class DataReaderControls(unittest.TestCase):
    def test_complete_frozen_helper(self):
        helper, raw = m.load_helper(HELPER)
        self.assertEqual(m.pin(raw), m.HELPER)
        self.assertEqual(helper.LIMIT, 300)
        self.assertEqual(helper.CLEANUP, 3)
        self.assertEqual(helper.MAX_LOGICAL, 16 << 30)

    def test_exact_and_prefixed_nested_names(self):
        for name in ("batch-write-original/wide.stderr", "./batch-write-original/wide.stderr"):
            self.assertTrue(m.selected_tar(name))
            self.assertTrue(m.suffix(name, "batch-write-original/wide.stderr"))
        self.assertFalse(m.suffix("evilbatch-write-original/wide.stderr", "batch-write-original/wide.stderr"))
        self.assertFalse(m.selected_tar("different/wide.stderr"))

    def test_fixed_api_identity_and_each_original_failure_boundary(self):
        run = dict(id=m.RUN, head_sha=m.HEAD, run_attempt=1,
                   repository=dict(full_name="TrillionniumFoundation/hepta-runtime"))
        job = dict(id=m.JOB, run_id=m.RUN, head_sha=m.HEAD,
                   name="Complete original batch group with explicit continuation",
                   status="completed", conclusion="failure",
                   steps=[dict(name="Execute every complete original recipe in this group", conclusion="failure")])
        artifact = dict(id=m.ARTIFACT["id"], name=m.ARTIFACT["name"],
                        size_in_bytes=m.ARTIFACT["bytes"], digest="sha256:" + m.ARTIFACT["sha256"],
                        expired=False, workflow_run=dict(id=m.RUN, head_sha=m.HEAD))
        m.verify_api(run, job, artifact)
        for owner, key, value in ((run,"head_sha","0"*40), (run,"run_attempt",2),
                                  (job,"conclusion","success"), (job,"id",m.JOB+1),
                                  (artifact,"digest","sha256:"+"0"*64), (artifact,"expired",True)):
            with self.subTest(key=key):
                old = owner[key]
                try:
                    owner[key] = value
                    with self.assertRaises(ValueError):
                        m.verify_api(run, job, artifact)
                finally:
                    owner[key] = old

    def test_real_zstd_full_regular_hashes_and_no_link_or_fifo_follow(self):
        helper, _ = m.load_helper(HELPER)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.write_bytes(b"must remain untouched")
            before = m.stamp(outside.stat())
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for name, value in (("./batch-write-original/wide.stderr", b"exact first traceback\n"),
                                    ("./batch-write-original/wide.stdout", b""),
                                    ("./batch-write-original/result.json", b"{\"processes\":[]}\n"),
                                    ("unselected.bin", b"complete unselected payload")):
                    info = tarfile.TarInfo(name); info.size = len(value); info.mode = 0o400
                    archive.addfile(info, io.BytesIO(value))
                for name, kind, target in (("outside-link", tarfile.SYMTYPE, str(outside)),
                                           ("hardlink", tarfile.LNKTYPE, "unselected.bin"),
                                           ("fifo", tarfile.FIFOTYPE, "")):
                    info = tarfile.TarInfo(name); info.type = kind; info.linkname = target
                    archive.addfile(info)
            compressed = subprocess.run(["/usr/bin/zstd","--quiet","--compress","--stdout"],
                input=raw.getvalue(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=3).stdout
            payload = root / "payload.zst"; payload.write_bytes(compressed)
            budget = helper.Budget(seconds=10)
            retained = m.Retained(root / "selected", budget)
            report = {}
            m.scan_tar(helper, payload, m.pin(compressed), root, budget, retained, report)
            rows = [json.loads(line) for line in (root / "tar-inventory.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 7)
            self.assertEqual(report["tar"]["regular_members"], 4)
            self.assertEqual(report["tar"]["member_count"], 7)
            self.assertEqual(report["tar"]["complete_physical_sha256"], hashlib.sha256(raw.getvalue()).hexdigest())
            self.assertEqual(next(x for x in rows if x["name"] == "unselected.bin")["sha256"],
                             hashlib.sha256(b"complete unselected payload").hexdigest())
            self.assertEqual((report["tar"]["symlink_members"], report["tar"]["hardlink_members"], report["tar"]["fifo_members"]), (1,1,1))
            self.assertEqual(len(retained.rows), 3)
            self.assertEqual(m.stamp(outside.stat()), before)
            self.assertEqual(outside.read_bytes(), b"must remain untouched")
            self.assertFalse((root / "outside-link").exists())
            self.assertEqual(report["decoder"]["returncode"], 0)
            self.assertTrue(report["decoder"]["reaped"])

    def test_corrupt_real_decoder_is_failure_and_reaped(self):
        helper, _ = m.load_helper(HELPER)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); payload = root / "invalid.zst"
            payload.write_bytes(b"this is not a zstd frame")
            budget = helper.Budget(seconds=10)
            retained = m.Retained(root / "selected", budget); report = {}
            with self.assertRaises((ValueError, tarfile.ReadError)):
                m.scan_tar(helper, payload, m.pin(payload.read_bytes()), root, budget, retained, report)
            self.assertTrue(report["decoder"]["reaped"])
            self.assertNotEqual(report["decoder"]["returncode"], 0)
            self.assertIsNotNone(report["decoder"]["first_error"])

    def test_first_tar_error_survives_stdout_cleanup_error(self):
        helper, _ = m.load_helper(HELPER)
        class BadClose(io.BytesIO):
            def close(self):
                super().close()
                raise RuntimeError("secondary close failure")
        process = types.SimpleNamespace(pid=os.getpid(), returncode=0, stdout=BadClose(b"invalid tar"),
                                        poll=lambda:0, wait=lambda **kw:0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); payload = root / "payload.zst"; payload.write_bytes(b"fixture")
            budget = helper.Budget(seconds=10); report = {}
            retained = m.Retained(root / "selected", budget)
            with mock.patch.object(m.subprocess, "Popen", return_value=process):
                with self.assertRaises(tarfile.ReadError) as caught:
                    m.scan_tar(helper, payload, m.pin(payload.read_bytes()), root, budget, retained, report)
            self.assertIn("secondary close failure", " ".join(caught.exception.__notes__))
            self.assertEqual(report["decoder"]["first_error"]["type"], "ReadError")

if __name__ == "__main__":
    unittest.main(verbosity=2)
