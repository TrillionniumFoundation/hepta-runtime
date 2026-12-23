#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual local lifecycle/file controls; synthetic reports confer no HIA qualification."""
from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name("hia_ci_evidence.py")
_spec = importlib.util.spec_from_file_location("evidence_ci_under_test", SCRIPT)
ci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci)


class EvidenceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-evidence-control-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root, self.frozen = self.base / "original", self.base / "frozen"
        self.root.mkdir(mode=0o700)
        self.frozen.mkdir(mode=0o700)
        (self.root / "original.raw").write_bytes(b"original\0bytes\n")

    def steps(self):
        return {name: {"outcome": "success", "conclusion": "success"}
                for name in ci.original_pre_mcp_stages()}

    def checkpoint(self):
        return ci.checkpoint(self.root, self.frozen, self.steps())

    def child_program(self, extra="", *, report_changes=None, before=""):
        report = {"schema": "hepta.runtime.current-v9-module-mcp.v1",
            "environment_profile": "github-disposable-ssh-v1", "status": "PASS",
            "cleanup_errors": [], "transport_sessions": [{"returncode": 0}],
            "final_owned_jobs": [{"job_id": "synthetic-source-control", "terminal_publication_confirmed": True}]}
        if report_changes:
            report.update(report_changes)
        return (
            "import json, pathlib, os, subprocess, sys, time\n"
            "root=pathlib.Path(" + repr(str(self.root)) + ")\n"
            "out=root/" + repr(ci.MCP_NAME) + "; out.mkdir()\n"
            "(root/" + repr(ci.MCP_NAME + ".private") + ").mkdir()\n"
            "(out/'raw').write_bytes(b'actual local child bytes')\n"
            + before + "\n"
            "(out/'report.json').write_text(json.dumps(" + repr(report) + "))\n"
            + extra + "\n"
        )

    def start(self, program):
        self.checkpoint()
        command = [sys.executable, "-I", "-B", str(SCRIPT), "run",
            "--root", str(self.root), "--frozen", str(self.frozen), "--",
            sys.executable, "-I", "-B", "-c", program]
        return subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def finish(self, child):
        stdout, stderr = child.communicate(timeout=12)
        receipt = self.frozen / "published/mcp-owner/report.json"
        value = json.loads(receipt.read_bytes()) if receipt.exists() else None
        return child.returncode, value, stdout, stderr

    def test_original_bytes_and_hidden_entries_survive_in_closed_readonly_archive(self):
        (self.root / ".private").mkdir()
        (self.root / ".private" / "audit.json").write_bytes(b'{"terminal":true}\n')
        before = {str(p): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
                  for p in self.root.rglob("*") if p.is_file()}
        result = self.checkpoint()
        directory = self.frozen / "published/before-mcp"
        self.assertFalse(result["native_or_production_authority"])
        self.assertFalse(result["qualification_pass_claimed"])
        self.assertEqual(result["archive"]["sha256"],
                         ci.sha256((directory / result["archive"]["name"]).read_bytes()).hexdigest())
        with tarfile.open(directory / "original-evidence.tar.gz", "r:gz") as archive:
            self.assertEqual(archive.extractfile("raw/original.raw").read(), b"original\0bytes\n")
            self.assertEqual(archive.extractfile("raw/.private/audit.json").read(), b'{"terminal":true}\n')
        self.assertEqual(before, {str(p): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
                                for p in self.root.rglob("*") if p.is_file()})
        self.assertTrue(all(stat.S_IMODE(p.stat().st_mode) == 0o400 for p in directory.iterdir()))

    def test_every_original_pre_mcp_stage_and_both_outcomes_are_required(self):
        good = self.steps()
        for name in good:
            for field in ("outcome", "conclusion"):
                changed = deepcopy(good)
                changed[name][field] = "skipped"
                with self.subTest(stage=name, field=field), self.assertRaises(ci.EvidenceError):
                    ci.checkpoint(self.root, self.frozen, changed)
            changed = deepcopy(good)
            del changed[name]
            with self.subTest(missing=name), self.assertRaises(ci.EvidenceError):
                ci.checkpoint(self.root, self.frozen, changed)
        self.assertFalse((self.frozen / "published/before-mcp").exists())

    def test_changed_member_is_not_published_even_with_identical_replacement_bytes(self):
        path = self.root / "original.raw"
        original = ci.HashingReader.read
        changed = False
        def replace(reader, size=-1):
            nonlocal changed
            raw = original(reader, size)
            if raw and not changed:
                changed = True
                other = self.root / "replacement"
                other.write_bytes(path.read_bytes())
                os.replace(other, path)
            return raw
        with mock.patch.object(ci.HashingReader, "read", replace), self.assertRaisesRegex(
                ci.EvidenceError, "changed during copy"):
            self.checkpoint()
        self.assertTrue(changed)
        self.assertFalse((self.frozen / "published/before-mcp").exists())
        self.assertTrue(any((self.frozen / ".work").iterdir()))

    def test_live_tree_addition_is_refused_instead_of_silently_omitted(self):
        original = tarfile.TarFile.addfile
        changed = False
        def addfile(archive, info, fileobj=None):
            nonlocal changed
            result = original(archive, info, fileobj)
            if info.name == "raw/original.raw" and not changed:
                changed = True
                (self.root / "late.raw").write_bytes(b"not in original inventory")
            return result
        with mock.patch.object(tarfile.TarFile, "addfile", addfile), self.assertRaisesRegex(
                ci.EvidenceError, "tree changed"):
            self.checkpoint()
        self.assertFalse((self.frozen / "published/before-mcp").exists())

    def test_symlinks_hardlinks_and_nested_destination_are_refused(self):
        link = self.root / "link"
        link.symlink_to(self.root / "original.raw")
        with self.assertRaises(ci.EvidenceError):
            self.checkpoint()
        link.unlink()
        os.link(self.root / "original.raw", link)
        with self.assertRaises(ci.EvidenceError):
            self.checkpoint()
        link.unlink()
        nested = self.root / "bad-destination"
        nested.mkdir()
        with self.assertRaisesRegex(ci.EvidenceError, "outside"):
            ci.archive_closed(self.root, nested, "bad", closure={})

    def test_existing_publication_is_not_replaced_or_replayed(self):
        self.checkpoint()
        path = self.frozen / "published/before-mcp/original-evidence.tar.gz"
        before = path.read_bytes()
        with self.assertRaises(ci.EvidenceError):
            self.checkpoint()
        self.assertEqual(path.read_bytes(), before)

    def test_real_child_exits_before_mcp_snapshot_and_readonly_publication(self):
        child = self.start(self.child_program())
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 0, (stdout, stderr))
        self.assertTrue(report["cleanup"]["observed_echild"])
        self.assertTrue(report["cleanup"]["complete"])
        self.assertTrue(report["full_mcp_raw_preserved"])
        self.assertFalse(report["qualification_pass_claimed"])
        manifest = json.loads((self.frozen / "published/mcp/manifest.json").read_bytes())
        self.assertTrue(manifest["closure"]["kernel_echild"])
        self.assertFalse(manifest["native_or_production_authority"])

    def test_detached_writer_is_reaped_and_unrelated_process_is_not_signalled(self):
        foreign = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(30)"])
        try:
            writer = (
                "import pathlib,time,os\n"
                "p=pathlib.Path(" + repr(str(self.root / ci.MCP_NAME / "racing-audit")) + ")\n"
                "while True:\n p.write_bytes(b'live'); p.unlink(missing_ok=True); time.sleep(0.002)\n"
            )
            extra = (
                "p=subprocess.Popen([sys.executable,'-I','-B','-c'," + repr(writer) + "],start_new_session=True)\n"
                "(out/'writer-pid').write_text(str(p.pid))\n"
                "time.sleep(0.1)\n"
            )
            child = self.start(self.child_program(extra))
            code, report, stdout, stderr = self.finish(child)
            self.assertEqual(code, 1, (stdout, stderr))
            self.assertTrue(report["cleanup"]["unexpected_live_descendants"])
            self.assertTrue(report["cleanup"]["observed_echild"])
            self.assertTrue(report["cleanup"]["complete"])
            self.assertTrue(report["full_mcp_raw_preserved"])
            self.assertEqual(report["status"], "HOLD")
            pid = int((self.root / ci.MCP_NAME / "writer-pid").read_text())
            self.assertFalse(Path("/proc/%d" % pid).exists())
            self.assertIsNone(foreign.poll())
        finally:
            if foreign.poll() is None:
                foreign.terminate()
            foreign.wait(timeout=5)

    def test_signal_runs_original_finally_then_retains_hold_without_new_request(self):
        ready = self.base / "ready"
        before = (
            "try:\n"
            " pathlib.Path(" + repr(str(ready)) + ").write_text('ready')\n"
            " while True: time.sleep(0.02)\n"
            "except KeyboardInterrupt:\n"
            " pass\n"
        )
        child = self.start(self.child_program(before=before))
        deadline = time.monotonic() + 5
        while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(ready.exists())
        child.send_signal(signal.SIGINT)
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 1, (stdout, stderr))
        self.assertIn(signal.SIGINT, report["interrupted_signals"])
        self.assertTrue(report["cleanup"]["complete"])
        self.assertTrue(report["full_mcp_raw_preserved"])
        self.assertEqual(report["status"], "HOLD")

    def test_unknown_remote_owner_prevents_full_mcp_raw_publication(self):
        changed = {"final_owned_jobs": [{"job_id": "synthetic-source-control",
                                        "terminal_publication_confirmed": False}]}
        child = self.start(self.child_program(report_changes=changed))
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 1, (stdout, stderr))
        self.assertTrue(report["cleanup"]["complete"])
        self.assertFalse(report["full_mcp_raw_preserved"])
        self.assertFalse((self.frozen / "published/mcp").exists())
        self.assertTrue((self.frozen / "published/before-mcp").exists())

    def test_nonzero_original_command_cannot_be_promoted_by_a_pass_report(self):
        child = self.start(self.child_program("raise SystemExit(7)"))
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 1, (stdout, stderr))
        self.assertEqual(report["returncode"], 7)
        self.assertEqual(report["status"], "HOLD")
        self.assertTrue(report["full_mcp_raw_preserved"])

    def test_finalizer_never_signals_a_serialized_pid_or_reads_live_audit(self):
        self.checkpoint()
        foreign = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(30)"])
        try:
            ci.publish_record(self.frozen, "mcp-owner", {"schema": ci.SCHEMA, "status": "HOLD",
                "leader_pid": foreign.pid, "full_mcp_raw_preserved": False,
                "cleanup": {"complete": False}})
            (self.root / ci.MCP_NAME).mkdir()
            (self.root / ci.MCP_NAME / "still-live").symlink_to("/dev/zero")
            (self.root / "steps.json").write_text(json.dumps({"json_core_mcp": {"outcome": "cancelled"}}))
            self.assertEqual(ci.finalize(self.root, self.frozen), 1)
            self.assertIsNone(foreign.poll())
            result = json.loads((self.frozen / "published/finalization/report.json").read_bytes())
            self.assertEqual(result["signals_sent"], 0)
            self.assertEqual(result["status"], "HOLD")
            self.assertFalse(result["full_mcp_raw_preserved"])
            self.assertIn("before-mcp", result["publications"])
        finally:
            if foreign.poll() is None:
                foreign.terminate()
            foreign.wait(timeout=5)

    def test_cleanup_report_rejects_boolean_returncode_and_missing_terminal_fields(self):
        path = self.root / "report.json"
        value = {"schema": "hepta.runtime.current-v9-module-mcp.v1",
            "environment_profile": "github-disposable-ssh-v1", "cleanup_errors": [],
            "transport_sessions": [{"returncode": 0}], "final_owned_jobs": []}
        for change in ({"transport_sessions": [{"returncode": False}]},
                       {"final_owned_jobs": [{"job_id": "x"}]},
                       {"cleanup_errors": ["termination unconfirmed"]},
                       {"environment_profile": "existing-dev-ssh-v1"}):
            path.write_text(json.dumps({**value, **change}))
            with self.subTest(change=change), self.assertRaises(ci.EvidenceError):
                ci.mcp_cleanup_complete(path)



    def test_original_command_cannot_replace_its_evidence_root_with_self_consistent_bytes(self):
        extra = (
            "old=root.with_name('moved-original')\n"
            "os.rename(root,old)\n"
            "__import__('shutil').copytree(old,root)\n"
        )
        child = self.start(self.child_program(extra))
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 1, (stdout, stderr))
        self.assertTrue(report["cleanup"]["complete"])
        self.assertFalse(report["full_mcp_raw_preserved"])
        self.assertIn("root", report["preservation_error"])
        self.assertFalse((self.frozen / "published/mcp").exists())
        self.assertEqual((self.base / "moved-original/original.raw").read_bytes(),
                         b"original\x00bytes\n")

    def test_finalizer_rejects_archive_bytes_changed_after_publication(self):
        child = self.start(self.child_program())
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 0, (stdout, stderr))
        archive = self.frozen / "published/mcp/original-evidence.tar.gz"
        archive.chmod(0o600)
        with archive.open("ab") as stream:
            stream.write(b"changed after publication")
        archive.chmod(0o400)
        self.assertEqual(ci.finalize(self.root, self.frozen), 1)
        result = json.loads((self.frozen / "published/finalization/report.json").read_bytes())
        self.assertFalse(result["full_mcp_raw_preserved"])
        self.assertIn("archive bytes differ", result["reason"])

    def test_finalizer_rejects_same_path_with_a_new_original_root_inode(self):
        child = self.start(self.child_program())
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 0, (stdout, stderr))
        old = self.base / "old-original"
        os.rename(self.root, old)
        self.root.mkdir(mode=0o700)
        (self.root / "original.raw").write_bytes((old / "original.raw").read_bytes())
        self.assertEqual(ci.finalize(self.root, self.frozen), 1)
        result = json.loads((self.frozen / "published/finalization/report.json").read_bytes())
        self.assertFalse(result["full_mcp_raw_preserved"])
        self.assertIn("different original root", result["reason"])


    def test_completed_adopted_children_are_reaped_before_leader_exits(self):
        self.assertEqual(ci.MAX_CHILDREN, 4096)
        self.assertEqual(ci.CLEANUP_SECONDS, 3)
        orphan = (
            "import json,os,pathlib,sys,time\n"
            "pid=os.fork()\n"
            "if pid:\n"
            " raw=pathlib.Path('/proc/%d/stat'%pid).read_text()\n"
            " start=int(raw[raw.rfind(')')+2:].split()[19])\n"
            " pathlib.Path(sys.argv[1]).write_text(json.dumps({'pid':pid,'start_ticks':start}))\n"
            " os._exit(0)\n"
            "os.setsid()\n"
            "time.sleep(0.03)\n"
            "os._exit(0)\n"
        )
        extra = (
            "observed=[]\n"
            "for number in range(6):\n"
            " record=out/('adopted-%d.json'%number)\n"
            " subprocess.run([sys.executable,'-I','-B','-c'," + repr(orphan)
            + ",str(record)],check=True)\n"
            " expected=json.loads(record.read_text()); observed.append(expected)\n"
            " deadline=time.monotonic()+2\n"
            " while time.monotonic()<deadline:\n"
            "  try: raw=pathlib.Path('/proc/%d/stat'%expected['pid']).read_text()\n"
            "  except FileNotFoundError: break\n"
            "  if int(raw[raw.rfind(')')+2:].split()[19])!=expected['start_ticks']: break\n"
            "  time.sleep(0.01)\n"
            " else:\n"
            "  (out/'unreaped-orphans.json').write_text(json.dumps(observed))\n"
            "  raise SystemExit(29)\n"
            "(out/'adopted-identities.json').write_text(json.dumps(observed))\n"
        )
        child = self.start(self.child_program(extra))
        code, report, stdout, stderr = self.finish(child)
        self.assertEqual(code, 0, (report, stdout, stderr))
        self.assertEqual(report["returncode"], 0)
        self.assertEqual(report["interrupted_signals"], [])
        self.assertEqual(report["cleanup_seconds"], 3)
        self.assertTrue(report["cleanup"]["observed_echild"])
        self.assertTrue(report["cleanup"]["complete"])
        self.assertFalse(report["cleanup"]["unexpected_live_descendants"])
        self.assertFalse(report["qualification_pass_claimed"])
        expected = json.loads((self.root / ci.MCP_NAME / "adopted-identities.json").read_bytes())
        self.assertEqual(len(expected), 6)
        actual = {(row["pid"], row["start_ticks"]): row
                  for row in report["direct_and_adopted_children"]}
        for row in expected:
            self.assertEqual(actual[(row["pid"], row["start_ticks"])]["ppid"],
                             report["supervisor_pid"])


class WorkflowControls(unittest.TestCase):
    def test_seventh_upload_uses_only_closed_atomic_publications_and_original_command(self):
        root = SCRIPT.parent.parent
        workflow = (root / ".github/workflows/hia-current-object-json-core.yml").read_text()
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd", workflow)
        self.assertIn("python -I -B experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py", workflow)
        self.assertIn("hia_ci_evidence.py\" run", workflow)
        self.assertIn("hia_ci_evidence.py checkpoint", workflow)
        self.assertIn("hia_ci_evidence.py finalize", workflow)
        prefix = "$" + "{{ runner.temp }}"
        self.assertIn("path: " + prefix + "/hia-current-object-json-core-frozen/published/", workflow)
        self.assertNotIn("path: " + prefix + "/hia-current-object-json-core/\n", workflow)
        self.assertIn("compression-level: 0", workflow)
        self.assertEqual(workflow.count("test_hia_ci_evidence.py"), 3)
        ci_workflow = (root / ".github/workflows/ci.yml").read_text()
        self.assertEqual(ci_workflow.count("scripts/test_hia_ci_evidence.py -v"), 2)


if __name__ == "__main__":
    unittest.main()
