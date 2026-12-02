"""Recovered transport controls; native seals below are synthetic, never qualification.

The execution adapter/observer/helper are preserved byte-for-byte. This test
source was rebuilt after executor loss and must earn its own recorded pass.
"""
from pathlib import Path
import contextlib
import copy
import gzip
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("native_transport_controls", ROOT / ".github/scripts/hia_native_evidence_transport.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
t = m.t

FIXTURE_PREPARE = r'''
import argparse,hashlib,json,os,signal,stat,subprocess,sys,time
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("action",choices=["prepare"])
for name in ("hepta","output","github-output"):p.add_argument("--"+name,type=Path,required=True)
p.add_argument("--invocation",required=True)
a=p.parse_args()
c=json.loads(Path(__file__).with_name("fixture-control.json").read_text())
root,mode=a.output,c["mode"]
Path(c["marker"]).write_text("synthetic original command started\n")
if mode=="fail-before":raise SystemExit(23)
if mode in ("success-after-bulk","fail-after-bulk"):
    deadline=time.monotonic()+8
    while not (Path(c["carrier"])/"native-bulk.json.gz").exists():
        if time.monotonic()>=deadline:raise SystemExit(90)
        time.sleep(0.01)
    time.sleep(0.05)
    if mode=="fail-after-bulk":raise SystemExit(29)
if mode in ("hold-descendant","escaped-descendant"):
    child=subprocess.Popen([sys.executable,"-I","-B","-c",
        "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)"],start_new_session=True)
    Path(c["descendant"]).write_text(str(child.pid))
    if mode=="hold-descendant":time.sleep(30)
if mode=="mutate-restore":
    path=root/"nested/entry";raw=path.read_bytes()
    path.write_bytes(b"temporary changed evidence");path.write_bytes(raw)

def save_report(path,value):
    temporary=path.with_suffix(".pending.json")
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
    os.replace(temporary,path)

save_report(root/"original-native-report.json",json.loads((root/"result.json").read_text()))
files,dirs={},[]
for base,names,leaves in os.walk(root):
    dirs.extend((Path(base)/name).relative_to(root).as_posix() for name in sorted(names))
    for name in sorted(leaves):
        path=Path(base)/name;relative=path.relative_to(root).as_posix()
        if relative in ("result.json","original-native.json"):continue
        raw=path.read_bytes()
        files[relative]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"mode":stat.S_IMODE(path.stat().st_mode)}
if mode=="incomplete-seal":del files["nested/entry"]
value={"schema":"hepta.runtime.original-native.v1","context":{"output":str(root),"invocation":a.invocation,"fixture_only":True},
       "files":files,"directories":sorted(dirs),"groups":{"fixture":["never-executed"]}}
save_report(root/"original-native.json",value)
digest=hashlib.sha256((root/"original-native.json").read_bytes()).hexdigest()
if mode=="wrong-native-sha":digest="0"*64
a.github_output.write_text("native_sha256="+digest+"\n")
'''

class NativeTransportControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-native-transport-recovered-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "runtime"
        for name in (m.SELF, m.HELPER, m.OWNER, m.WATCH):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            target.chmod(0o644)
        subprocess.run(["git", "init", "-q", str(self.source)], check=True)
        m.git(self.source, "add", ".")
        m.git(self.source, "-c", "user.name=Transport fixture", "-c", "user.email=fixture@example.invalid",
              "commit", "-qm", "Synthetic transport fixture; no native qualification")
        self.head = m.git(self.source, "rev-parse", "HEAD").decode().strip()
        self.native = self.base / "native"
        self.native.mkdir(mode=0o750)
        (self.native / "nested").mkdir(mode=0o751)
        (self.native / "empty").mkdir(mode=0o701)
        for name, mode in (("nested/entry", 0o755), (".same-bytes", 0o640)):
            (self.native / name).write_bytes(b"fixture never executed\x00\xff")
            (self.native / name).chmod(mode)
        (self.native / "empty-file").touch(mode=0o600)
        report = {"fixture_only": True, "native_gate_executed": False}
        for name in (m.NATIVE_REPORT, "result.json"):
            (self.native / name).write_bytes(t.json_bytes(report))
        self.invocation = "synthetic-transport-1"
        self.seal_native()
        self.artifact = self.base / "carrier"
        self.github_output = self.base / "github-output"
        self.args = SimpleNamespace(source=self.source, native=self.native, output=self.artifact,
            runtime_sha=self.head, invocation=self.invocation, native_sha256=self.native_sha,
            github_output=self.github_output)

    def seal_native(self):
        inventory = t.tree_inventory(self.native)
        value = {"schema": "hepta.runtime.original-native.v1",
            "context": {"output": str(self.native), "invocation": self.invocation, "fixture_only": True},
            "groups": {"fixture": ["never-executed"]},
            "files": {name: {key: row[key] for key in ("bytes", "sha256", "mode")}
                      for name, row in inventory["files"].items() if name not in (m.NATIVE_SEAL, "result.json")},
            "directories": sorted(set(inventory["directories"]) - {""})}
        (self.native / m.NATIVE_SEAL).write_bytes(t.json_bytes(value))
        self.native_sha = t.identity(self.native / m.NATIVE_SEAL)["sha256"]

    def pack(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = m.pack(self.args)
        self.digest = result["native_transport_sha256"]
        return result

    def move_native(self):
        self.native.rename(self.base / "original-retained")

    def restore(self, **changes):
        args = dict(source=self.source, output=self.native, artifact=self.artifact, runtime_sha=self.head,
                    invocation=self.invocation, native_sha256=self.native_sha, expected_sha256=self.digest)
        args.update(changes)
        with contextlib.redirect_stdout(io.StringIO()):
            return m.restore(SimpleNamespace(**args))

    def refused_before_restore(self, **changes):
        with self.assertRaises((ValueError, FileNotFoundError, subprocess.CalledProcessError)):
            self.restore(**changes)
        self.assertFalse(self.native.exists())

    def reseal(self, edit_pack=None, edit_seal=None):
        packed = t.read_pack(self.artifact / m.PACK)
        if edit_pack:
            edit_pack(packed)
        (self.artifact / m.PACK).write_bytes(gzip.compress(t.json_bytes(packed), compresslevel=1, mtime=0))
        seal = t.json_read((self.artifact / m.SEAL).read_bytes())
        seal["pack"] = m.content(t.identity(self.artifact / m.PACK))
        if edit_seal:
            edit_seal(seal)
        (self.artifact / m.SEAL).write_bytes(t.json_bytes(seal))
        self.digest = t.identity(self.artifact / m.SEAL)["sha256"]

    def edit_objects(self, transform):
        with zipfile.ZipFile(self.artifact / m.OBJECTS) as z:
            rows = [(entry, z.read(entry.filename)) for entry in z.infolist()]
        target = self.base / "changed-objects.zip"
        with zipfile.ZipFile(target, "w") as z, warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            for info, raw in transform(rows):
                z.writestr(info, raw)
        target.replace(self.artifact / m.OBJECTS)
        self.reseal(lambda packed: packed.update(objects=m.content(t.identity(self.artifact / m.OBJECTS))))

    def carrier_snapshot(self):
        return {name: (self.artifact / name).read_bytes() for name in (m.PACK, m.SEAL, m.OBJECTS)}

    def reset_carrier(self, saved):
        for name, raw in saved.items():
            (self.artifact / name).write_bytes(raw)
        self.digest = t.identity(self.artifact / m.SEAL)["sha256"]

    def test_roundtrip_preserves_hidden_empty_paths_modes_and_independent_files(self):
        expected = t.tree_inventory(self.native)
        result = self.pack()
        self.assertEqual(set(p.name for p in self.artifact.iterdir()), {m.PACK, m.OBJECTS, m.SEAL})
        with zipfile.ZipFile(self.artifact / m.OBJECTS) as z:
            self.assertLess(len(z.infolist()), len(expected["files"]))
        self.assertEqual(self.github_output.read_text(), "native_transport_sha256=" + self.digest + "\n")
        self.assertEqual(result["native_sha256"], self.native_sha)
        for path in self.artifact.iterdir():
            path.chmod(0o644)
        self.move_native()
        result = self.restore()
        self.assertEqual(t.tree_inventory(self.native), expected)
        self.assertNotEqual((self.native / "nested/entry").stat().st_ino, (self.native / ".same-bytes").stat().st_ino)
        for key, value in m.SCOPE.items():
            self.assertEqual(result[key], value)

    def test_actual_cli_pack_and_restore_executes_exact_committed_sources(self):
        command = [os.sys.executable, "-I", "-B", str(self.source / m.SELF)]
        common = ["--source", str(self.source), "--runtime-sha", self.head, "--invocation", self.invocation,
                  "--native-sha256", self.native_sha]
        result = subprocess.run([*command, "pack", *common, "--native", str(self.native),
            "--output", str(self.artifact), "--github-output", str(self.github_output)],
            capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.digest = json.loads(result.stdout)["native_transport_sha256"]
        self.move_native()
        result = subprocess.run([*command, "restore", *common, "--artifact", str(self.artifact),
            "--output", str(self.native), "--expected-sha256", self.digest],
            capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_external_transport_native_runtime_invocation_pins_cannot_self_authorize(self):
        self.pack()
        self.move_native()
        for change in ({"expected_sha256": "0" * 64}, {"native_sha256": "0" * 64},
                       {"runtime_sha": "0" * 40}, {"invocation": "another-run"}, {"invocation": "run\nINJECT=1"}):
            with self.subTest(change=change):
                self.refused_before_restore(**change)

    def test_changed_original_seal_cannot_publish_workflow_output(self):
        (self.native / m.NATIVE_SEAL).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.pack()
        self.assertFalse(self.artifact.exists())
        self.assertFalse(self.github_output.exists())

    def test_original_manifest_requires_complete_file_directory_and_group_domains(self):
        path = self.native / m.NATIVE_SEAL
        raw = path.read_bytes()
        for kind in ("file", "directory", "duplicate", "extra-field", "groups"):
            with self.subTest(kind=kind):
                value = t.json_read(raw)
                if kind == "file":
                    del value["files"]["nested/entry"]
                elif kind == "directory":
                    value["directories"].remove("empty")
                elif kind == "duplicate":
                    value["directories"].append("empty")
                elif kind == "groups":
                    value["groups"] = {}
                else:
                    value["unbound"] = True
                path.write_bytes(t.json_bytes(value))
                self.args.native_sha256 = t.identity(path)["sha256"]
                with self.assertRaises(ValueError):
                    self.pack()
                self.assertFalse(self.github_output.exists())
                if self.artifact.exists():
                    shutil.rmtree(self.artifact)

    def test_native_bytes_modes_extra_paths_and_result_drift_are_refused(self):
        for kind in ("bytes", "mode", "extra", "directory", "result"):
            with self.subTest(kind=kind):
                backup = self.base / "backup"
                shutil.copytree(self.native, backup)
                if kind == "bytes":
                    (self.native / "nested/entry").write_bytes(b"changed")
                elif kind == "mode":
                    (self.native / "nested/entry").chmod(0o600)
                elif kind == "extra":
                    (self.native / "unbound").touch()
                elif kind == "directory":
                    (self.native / "unbound-empty").mkdir()
                else:
                    (self.native / "result.json").write_bytes(b'{"changed":true}\n')
                with self.assertRaises(ValueError):
                    self.pack()
                self.assertFalse(self.github_output.exists())
                shutil.rmtree(self.native)
                backup.rename(self.native)
                if self.artifact.exists():
                    shutil.rmtree(self.artifact)

    def test_each_executing_source_file_is_bound_to_exact_git_bytes_and_modes(self):
        self.pack()
        self.move_native()
        for name in (m.SELF, m.HELPER, m.OWNER, m.WATCH):
            path = self.source / name
            raw = path.read_bytes()
            path.write_bytes(raw + b"\n# drift\n")
            self.refused_before_restore()
            path.write_bytes(raw)
            path.chmod(0o600)
            self.refused_before_restore()
            path.chmod(0o644)

    def test_source_change_during_pack_prevents_output(self):
        original = t.pack_tree
        def changed(root, output):
            value = original(root, output)
            with (self.source / m.HELPER).open("ab") as stream:
                stream.write(b"\n# changed concurrently\n")
            return value
        with patch.object(t, "pack_tree", side_effect=changed):
            with self.assertRaises(ValueError):
                self.pack()
        self.assertFalse(self.github_output.exists())

    def test_real_git_replace_cannot_change_selected_source_identity(self):
        path = self.source / m.HELPER
        path.write_bytes(path.read_bytes() + b"\n# other committed bytes\n")
        m.git(self.source, "add", m.HELPER)
        m.git(self.source, "-c", "user.name=Transport fixture", "-c", "user.email=fixture@example.invalid",
              "commit", "-qm", "Different committed implementation")
        other = m.git(self.source, "rev-parse", "HEAD").decode().strip()
        m.git(self.source, "checkout", "--detach", self.head)
        m.git(self.source, "update-ref", "HEAD", other)
        m.git(self.source, "replace", other, self.head)
        self.args.runtime_sha = other
        with self.assertRaises(ValueError):
            self.pack()
        self.assertFalse(self.artifact.exists())
        self.assertFalse(self.github_output.exists())

    def test_missing_extra_symlink_fifo_carrier_members_are_not_filtered(self):
        self.pack()
        self.move_native()
        path = self.artifact / m.PACK
        raw = path.read_bytes()
        path.unlink()
        self.refused_before_restore()
        path.write_bytes(raw)
        (self.artifact / ".unbound").touch()
        self.refused_before_restore()
        (self.artifact / ".unbound").unlink()
        path.unlink()
        path.symlink_to(self.base / "original-retained" / m.NATIVE_REPORT)
        self.refused_before_restore()
        path.unlink()
        os.mkfifo(path)
        self.refused_before_restore()

    def test_changed_pack_or_object_archive_cannot_match_seal(self):
        self.pack()
        self.move_native()
        for name in (m.PACK, m.OBJECTS):
            path = self.artifact / name
            raw = path.read_bytes()
            path.write_bytes(raw + b"unbound suffix")
            self.refused_before_restore()
            path.write_bytes(raw)

    def test_missing_duplicate_or_extra_zip_objects_fail_before_writes(self):
        self.pack()
        saved = self.carrier_snapshot()
        self.move_native()
        cases = (lambda rows: rows[1:], lambda rows: rows + [rows[0]],
                 lambda rows: rows + [(zipfile.ZipInfo("objects/" + "0" * 64), b"extra")])
        for index, change in enumerate(cases):
            with self.subTest(case=index):
                self.reset_carrier(saved)
                self.edit_objects(change)
                self.refused_before_restore()

    def test_zip_link_metadata_fails_before_writes(self):
        self.pack()
        self.move_native()
        def changed(rows):
            rows[0][0].external_attr = (stat.S_IFLNK | 0o777) << 16
            return rows
        self.edit_objects(changed)
        self.refused_before_restore()

    def test_resealed_changed_object_is_rejected_by_complete_inner_hashes(self):
        self.pack()
        self.move_native()
        def changed(rows):
            for index, (info, raw) in enumerate(rows):
                if raw:
                    rows[index] = (info, bytes([raw[0] ^ 1]) + raw[1:])
                    break
            return rows
        self.edit_objects(changed)
        with self.assertRaisesRegex(ValueError, "source object differs"):
            self.restore()

    def test_inventory_rejects_path_escape_missing_parents_modes_aliases_and_conflicts(self):
        self.pack()
        saved = self.carrier_snapshot()
        self.move_native()
        for kind in ("escape", "parent", "mode", "bool-mode", "file-directory", "conflict"):
            with self.subTest(kind=kind):
                self.reset_carrier(saved)
                def changed(packed):
                    inv = packed["inventory"]
                    if kind == "escape":
                        inv["files"]["../escape"] = next(iter(inv["files"].values()))
                    elif kind == "parent":
                        del inv["directories"]["nested"]
                    elif kind == "mode":
                        inv["files"]["nested/entry"]["mode"] = 0o4755
                    elif kind == "bool-mode":
                        inv["files"]["nested/entry"]["mode"] = True
                    elif kind == "file-directory":
                        inv["directories"]["nested/entry"] = 0o700
                    else:
                        inv["files"][".same-bytes"]["git_blob"] = "0" * 40
                self.reseal(changed)
                self.refused_before_restore()
        self.assertFalse((self.base / "escape").exists())

    def test_json_duplicates_unknown_fields_and_qualification_relabelling_fail(self):
        self.pack()
        saved = self.carrier_snapshot()
        self.move_native()
        (self.artifact / m.SEAL).write_bytes(b'{"scope":1,"scope":2}')
        self.digest = t.identity(self.artifact / m.SEAL)["sha256"]
        self.refused_before_restore()
        for change in (lambda v: v.update(unbound=True), lambda v: v.update(current_product_qualified=True),
                       lambda v: v.update(current_product_qualified=0), lambda v: v.pop("native_or_rust_executed")):
            self.reset_carrier(saved)
            self.reseal(edit_seal=change)
            self.refused_before_restore()
        self.reset_carrier(saved)
        self.reseal(lambda v: v.update(current_workflow_qualified=True))
        self.refused_before_restore()

    def test_restore_refuses_existing_nested_or_relocated_native_roots(self):
        self.pack()
        before = t.tree_inventory(self.native)
        with self.assertRaises(ValueError):
            self.restore()
        self.assertEqual(t.tree_inventory(self.native), before)
        self.move_native()
        for dest in (self.artifact / "nested", self.base / "relocated-native"):
            with self.assertRaises(ValueError):
                self.restore(output=dest)
            self.assertFalse(dest.exists())

    def test_active_symlink_fifo_and_hardlink_inputs_are_refused(self):
        path = self.native / "alias"
        for kind in ("symlink", "fifo", "hardlink"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    path.symlink_to(self.native / "nested/entry")
                elif kind == "fifo":
                    os.mkfifo(path)
                else:
                    os.link(self.native / "nested/entry", path)
                with self.assertRaises(ValueError):
                    self.pack()
                self.assertFalse(self.artifact.exists())
                self.assertFalse(self.github_output.exists())
                path.unlink()

    def overlap_command(self, mode="success-after-bulk"):
        for name in (m.NATIVE_REPORT, m.NATIVE_SEAL):
            (self.native / name).unlink()
        self.evidence = self.base / "owner"
        self.marker = self.base / "original-started"
        self.descendant = self.base / "descendant-pid"
        qualification = self.base / "qualification"
        scripts = qualification / "scripts"
        scripts.mkdir(parents=True)
        (scripts / "hia_native_rust_pipeline.py").write_text(FIXTURE_PREPARE)
        (scripts / "fixture-control.json").write_text(json.dumps({"mode": mode,
            "carrier": str(self.artifact), "marker": str(self.marker), "descendant": str(self.descendant)}))
        hepta = self.base / "synthetic-hepta-never-executed"
        hepta.mkdir()
        return [os.sys.executable, "-I", "-B", str(self.source / m.SELF), "overlap",
            "--source", str(self.source), "--runtime-sha", self.head,
            "--qualification-source", str(qualification), "--hepta", str(hepta),
            "--native", str(self.native), "--output", str(self.artifact), "--invocation", self.invocation,
            "--evidence", str(self.evidence), "--github-output", str(self.github_output)]

    def overlap(self, mode="success-after-bulk"):
        result = subprocess.run(self.overlap_command(mode), capture_output=True, text=True, timeout=12)
        report = t.json_read((self.evidence / "overlap-owner.json").read_bytes())
        return result, report

    def failed_overlap(self, result, report):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertIsNotNone(report["error"])
        self.assertFalse(self.github_output.exists())
        self.assertFalse((self.artifact / m.SEAL).exists())
        if report["cleanup"] is not None:
            self.assertTrue(report["cleanup"]["complete"])
            self.assertTrue(report["cleanup"]["observed_echild"])
            self.assertEqual(report["cleanup"]["remaining_children"], [])
            self.assertEqual(report["cleanup"]["errors"], [])

    def test_owned_overlap_reaps_both_commands_and_preserves_complete_roundtrip(self):
        result, report = self.overlap()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual((report["bulk_returncode"], report["original_returncode"]), (0, 0))
        self.assertTrue(report["quiescent_before_cleanup"])
        self.assertTrue(report["cleanup"]["observed_echild"])
        self.assertEqual(report["cleanup"]["remaining_children"], [])
        self.assertEqual(report["cleanup"]["cleanup_seconds"], 3)
        self.assertEqual(report["job_deadline_seconds"], 900)
        started = {x["name"]: x for x in report["events"] if x["kind"] == "started"}
        reaped = {x["pid"]: x for x in report["events"] if x["kind"] == "reaped"}
        self.assertLess(started["bulk"]["at_ns"], started["original"]["at_ns"])
        self.assertLess(reaped[started["bulk"]["pid"]]["at_ns"], reaped[started["original"]["pid"]]["at_ns"])
        self.assertEqual(set(report["observation"]["states"].values()), {"published"})
        self.assertTrue(report["observation"]["ancestor_identities"])
        self.assertTrue((self.evidence / m.BULK).is_file())
        value = json.loads(result.stdout)
        self.digest, self.native_sha = value["native_transport_sha256"], value["native_sha256"]
        self.assertEqual(self.github_output.read_text(), "native_sha256=" + self.native_sha
                         + "\nnative_transport_sha256=" + self.digest + "\n")
        expected = t.tree_inventory(self.native)
        self.move_native()
        self.restore()
        self.assertEqual(t.tree_inventory(self.native), expected)

    def test_original_failure_after_successful_bulk_cannot_publish(self):
        result, report = self.overlap("fail-after-bulk")
        self.failed_overlap(result, report)
        self.assertEqual((report["bulk_returncode"], report["original_returncode"]), (0, 29))
        self.assertTrue((self.artifact / m.BULK).is_file())

    def test_original_failure_before_publication_cleans_owned_children(self):
        result, report = self.overlap("fail-before")
        self.failed_overlap(result, report)
        self.assertEqual(report["original_returncode"], 23)

    def test_bulk_failure_without_handshake_never_launches_original(self):
        command = self.overlap_command()
        self.artifact.mkdir()
        result = subprocess.run(command, capture_output=True, text=True, timeout=12)
        report = t.json_read((self.evidence / "overlap-owner.json").read_bytes())
        self.failed_overlap(result, report)
        self.assertFalse(report["original_admission_executed"])
        self.assertFalse(self.marker.exists())

    def test_sigterm_cancellation_reaps_a_real_child_in_another_session(self):
        command = self.overlap_command("hold-descendant")
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
            deadline = time.monotonic() + 8
            while not self.descendant.exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            try:
                self.assertTrue(self.descendant.exists())
                descendant = int(self.descendant.read_text())
            finally:
                if child.poll() is None:
                    child.send_signal(signal.SIGTERM)
            stdout, stderr = child.communicate(timeout=6)
            result = subprocess.CompletedProcess(command, child.returncode, stdout, stderr)
        report = t.json_read((self.evidence / "overlap-owner.json").read_bytes())
        self.failed_overlap(result, report)
        self.assertEqual(report["interrupted"], signal.SIGTERM)
        self.assertFalse(Path("/proc", str(descendant)).exists())
        self.assertTrue(any(x["kind"] == "reaped" and x["pid"] == descendant for x in report["events"]))

    def test_evidence_written_then_restored_during_overlap_is_refused(self):
        result, report = self.overlap("mutate-restore")
        self.failed_overlap(result, report)
        self.assertIsNotNone(report["observation"]["error"])

    def test_successful_leaders_with_a_live_descendant_cannot_pass_after_cleanup(self):
        result, report = self.overlap("escaped-descendant")
        self.failed_overlap(result, report)
        self.assertEqual((report["bulk_returncode"], report["original_returncode"]), (0, 0))
        self.assertIn("unreaped descendants", report["error"])
        self.assertFalse(Path("/proc", self.descendant.read_text()).exists())

    def test_wrong_native_sha_after_two_successful_leaders_is_refused(self):
        result, report = self.overlap("wrong-native-sha")
        self.failed_overlap(result, report)
        self.assertEqual((report["bulk_returncode"], report["original_returncode"]), (0, 0))
        self.assertIn("original native admission seal differs", report["error"])

    def test_incomplete_native_inventory_after_two_successful_leaders_is_refused(self):
        result, report = self.overlap("incomplete-seal")
        self.failed_overlap(result, report)
        self.assertEqual((report["bulk_returncode"], report["original_returncode"]), (0, 0))
        self.assertIn("complete native bytes", report["error"])

    def test_metadata_witness_detects_changed_back_bytes_and_restored_mtime(self):
        initial = m.watch_module.metadata_witness(self.native, t)
        path = self.native / "nested/entry"
        raw, info = path.read_bytes(), path.stat()
        path.write_bytes(b"changed")
        path.write_bytes(raw)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(path.stat().st_mode, info.st_mode)
        self.assertNotEqual(m.watch_module.metadata_witness(self.native, t), initial)

    def test_ready_waits_for_real_link_then_unlink_publication_to_complete(self):
        ready, marker, release = (self.base / x for x in ("ready.json", "linked", "release"))
        script = r'''
import importlib.util,sys,time
from pathlib import Path
spec=importlib.util.spec_from_file_location("actual_adapter",sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ready,marker,release=map(Path,sys.argv[2:])
link=m.os.link
def paused(*args,**kwargs):
    link(*args,**kwargs);marker.touch()
    deadline=time.monotonic()+5
    while not release.exists():
        if time.monotonic()>=deadline:raise TimeoutError("real publication control")
        time.sleep(0.01)
m.os.link=paused
m.atomic_ready(ready,{"fixture_only":True,"publication":"actual link/unlink"})
'''
        command = [os.sys.executable, "-I", "-B", "-c", script, str(self.source / m.SELF),
                   str(ready), str(marker), str(release)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
            deadline = time.monotonic() + 5
            while not marker.exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            try:
                self.assertTrue(marker.exists())
                self.assertEqual(ready.stat().st_nlink, 2)
                self.assertIsNone(m.capture_ready(ready))
            finally:
                release.touch()
            _, stderr = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0, stderr)
        value, identity = m.capture_ready(ready)
        self.assertEqual(value, {"fixture_only": True, "publication": "actual link/unlink"})
        self.assertEqual(identity, t.identity(ready))
        self.assertEqual(ready.stat().st_nlink, 1)

    def unpublish(self):
        for name in (m.NATIVE_REPORT, m.NATIVE_SEAL):
            (self.native / name).unlink()

    def test_observer_refuses_all_preexisting_publications_and_hardlinked_inputs(self):
        self.unpublish()
        for name in m.DEFERRED_FILES:
            with self.subTest(name=name):
                path = self.native / name
                path.touch()
                with self.assertRaisesRegex(ValueError, "must start absent"):
                    m.watch_module.NativeSnapshotWatch(self.native, t)
                path.unlink()
        os.link(self.native / "nested/entry", self.base / "outside-hardlink")
        with self.assertRaisesRegex(ValueError, "single-link"):
            m.watch_module.NativeSnapshotWatch(self.native, t)

    def test_observer_refuses_temporary_paths_parent_swaps_links_and_mode_changes(self):
        self.unpublish()
        for kind in ("temporary", "parent", "symlink", "hardlink", "mode"):
            with self.subTest(kind=kind):
                trial = self.base / ("watch-" + kind)
                shutil.copytree(self.native, trial)
                watch = m.watch_module.NativeSnapshotWatch(trial, t)
                try:
                    watch.begin_original()
                    if kind == "temporary":
                        (trial / "extra").touch()
                        (trial / "extra").unlink()
                    elif kind == "parent":
                        (trial / "nested").rename(trial / "moved")
                        (trial / "moved").rename(trial / "nested")
                    elif kind == "symlink":
                        (trial / "extra").symlink_to(trial / "nested/entry")
                        (trial / "extra").unlink()
                    elif kind == "hardlink":
                        os.link(trial / "nested/entry", trial / "extra")
                        (trial / "extra").unlink()
                    else:
                        (trial / "nested/entry").chmod(0o600)
                        (trial / "nested/entry").chmod(0o755)
                    with self.assertRaisesRegex(ValueError, "unexpected native evidence mutation"):
                        watch.tick()
                finally:
                    watch.close()

    def test_observation_queue_loss_and_publication_before_handshake_fail_closed(self):
        self.unpublish()
        watch = m.watch_module.NativeSnapshotWatch(self.native, t)
        try:
            with self.assertRaisesRegex(ValueError, "observation loss"):
                watch.accept(-1, m.watch_module.IN_Q_OVERFLOW, 0, "")
        finally:
            watch.close()
        watch = m.watch_module.NativeSnapshotWatch(self.native, t)
        try:
            (self.native / m.DEFERRED_FILES[-1]).touch()
            with self.assertRaisesRegex(ValueError, "unexpected native evidence mutation"):
                watch.tick()
        finally:
            watch.close()

    def test_observer_binds_root_ancestors_and_ignores_unrelated_sibling_activity(self):
        self.unpublish()
        for kind in ("rename", "mode"):
            with self.subTest(kind=kind):
                outer = self.base / ("ancestor-" + kind)
                parent = outer / "parent"
                parent.mkdir(parents=True)
                trial = parent / "native"
                shutil.copytree(self.native, trial)
                watch = m.watch_module.NativeSnapshotWatch(trial, t)
                try:
                    other = parent / "unrelated-sibling"
                    other.mkdir()
                    (other / "ordinary-file").write_bytes(b"other work")
                    shutil.rmtree(other)
                    watch.tick()
                    self.assertEqual(watch.events, [])
                    self.assertEqual(m.watch_module.ancestor_witness(trial, t), watch.initial_ancestors)
                    if kind == "rename":
                        parent.rename(outer / "moved")
                        (outer / "moved").rename(parent)
                    else:
                        mode = stat.S_IMODE(parent.stat().st_mode)
                        parent.chmod(0o700)
                        parent.chmod(mode)
                    with self.assertRaisesRegex(ValueError, "ancestor identity or path binding changed"):
                        watch.tick()
                finally:
                    watch.close()


class WorkflowControls(unittest.TestCase):
    def setUp(self):
        self.native = (ROOT / ".github/workflows/hia-runtime-native.yml").read_text()
        self.original = (ROOT / ".github/workflows/hia-runtime-original-shard.yml").read_text()

    def job(self, name):
        match = re.search("^  " + name + r":\n(.*?)(?=^  [A-Za-z0-9_]+:\n|\Z)",
                          self.native, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, name)
        return match[1]

    def test_producer_keeps_original_admission_output_dependency_and_every_budget(self):
        producer = self.job("native_collect")
        self.assertIn("timeout-minutes: 15", producer)
        self.assertIn("hia_native_pipeline.py collect", producer)
        self.assertIn("hia_native_evidence_transport.py overlap", producer)
        self.assertIn('--qualification-source "$HIA_QUALIFICATION_SOURCE"', producer)
        self.assertIn('--evidence "$RUNNER_TEMP/hia-native-transport-owner"', producer)
        self.assertNotIn("hia_native_evidence_transport.py pack", producer)
        self.assertIn("steps.original_inputs.outputs.native_sha256", producer)
        self.assertIn("steps.original_inputs.outputs.native_transport_sha256", producer)
        self.assertIn("hia-native-transport-owner/", producer)
        upload = producer.split("      - name: Retain admitted complete native evidence\n")[1].split("      - name:")[0]
        self.assertIn("compression-level: 0", upload)
        self.assertIn("include-hidden-files: true", upload)
        self.assertIn("if-no-files-found: error", upload)
        for name in (m.PACK, m.OBJECTS, m.SEAL):
            self.assertIn("hia-native-complete-transport/" + name, upload)
        self.assertIn("timeout-minutes: 45", self.original)
        self.assertIn("timeout-minutes: 60", self.job("qualify"))
        self.assertIn("timeout-minutes: 5", self.job("archive_controls"))
        for name in ("prepare", "native"):
            self.assertIn("timeout-minutes: 15", self.job(name))
        self.assertNotIn("continue-on-error: true", self.native + self.original)

    def test_all_eight_groups_and_final_join_restore_before_unchanged_original_gates(self):
        for group in ("bytes", "state", "services", "json", "config", "system", "batch", "storage"):
            caller = self.job("original_" + group)
            self.assertIn("uses: ./.github/workflows/hia-runtime-original-shard.yml", caller)
            self.assertIn("native-transport-sha256:", caller)
            self.assertIn("needs.native_collect.outputs.native_transport_sha256", caller)
        self.assertIn("      native-transport-sha256:\n        required: true\n        type: string\n", self.original)
        self.assertLess(self.original.index("hia_native_evidence_transport.py restore"),
                        self.original.index("hia_native_rust_pipeline.py shard"))
        self.assertIn("inputs.native-transport-sha256", self.original)
        final = self.job("qualify")
        self.assertLess(final.index("hia_native_evidence_transport.py restore"),
                        final.index("hia_native_rust_pipeline.py collect"))
        self.assertIn("needs.native_collect.outputs.native_transport_sha256", final)
        self.assertIn("test_hia_native_evidence_transport.py", self.job("archive_controls"))
        self.assertIn("sparse-checkout: |\n            .github\n", self.job("archive_controls"))
        for name in (m.SELF, m.WATCH, ".github/scripts/test_hia_native_evidence_transport.py"):
            self.assertEqual(self.native.count("      - '" + name + "'\n"), 2)


if __name__ == "__main__":
    unittest.main()
