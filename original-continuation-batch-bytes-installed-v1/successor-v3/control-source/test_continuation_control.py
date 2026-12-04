"""Controls for create-only deployment and complete aggregate handoff bytes."""
from __future__ import annotations
import copy
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import continuation_control as target
import continuation_identity as identity
import test_installed_continuation as installed

HEAD = "a" * 40


class DeploymentControls(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="hia-continuation-deployment-")
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name).resolve()
        self.runtime = self.root / "runtime"
        self.observer = self.root / "observer"
        self.reader = self.root / "reader"
        self.transport = self.root / "transport"
        for path in (self.runtime / ".github/scripts", self.observer / "transport", self.reader, self.transport):
            path.mkdir(parents=True)
        proof_names = ("terminal-jobs.json", "reader-owner.json", "seal-phase.json", "transport-phase.json",
                       "final-phase.json", "complete-semantic-values.json.gz", "transport-map.json")
        self.proof_data = {name: ("complete-physical-proof-" + name).encode() for name in proof_names}
        self.authority_raw = identity.encoded({"proof_files": {k: identity.pin(v)
                                                            for k, v in self.proof_data.items()}})
        self.authority_sha = hashlib.sha256(self.authority_raw).hexdigest()
        self.new = {name: ("full-observer-source-" + name).encode() for name in target.IMPLEMENTATIONS}
        self.new["authority.json"] = self.authority_raw
        self.support = {name: ("full-original-support-" + name).encode() for name in target.SUPPORT}
        for name, raw in self.new.items():
            (self.observer / name).write_bytes(raw)
        for name, raw in self.support.items():
            (self.runtime / ".github/scripts" / name).write_bytes(raw)
        for name, raw in self.proof_data.items():
            (self.reader / name).write_bytes(raw)
        artifact_raw = b'{"unit":"fixed complete original artifact manifest"}\n'
        (self.observer / "transport/manifest.json").write_bytes(artifact_raw)
        self.manifest = {
            "schema": target.SCHEMA, "runtime": target.RUNTIME,
            "runtime_tree": "16636b86ff8632d18444d9ff1b61c54b88cd8726",
            "historical_compiler": "d3e2c90173cf733e42b299d0c4274df4b593a12f",
            "native_invocation": "47239181793-1",
            "observer": {k: identity.pin(v) for k, v in self.new.items()},
            "runtime_support": {k: identity.pin(v) for k, v in self.support.items()},
            "proof_members": {k: {"root": "reader", "path": k, "pin": identity.pin(v)}
                              for k, v in self.proof_data.items()},
            "old_artifact_manifest": {"path": "transport/manifest.json", "pin": identity.pin(artifact_raw)},
            "budgets": {"original_group_minutes": 45, "original_recipe_seconds": 180,
                "original_aggregate_minutes": 60, "original_archive_seconds": 120,
                "installed_job_minutes": 360, "installed_owner_minutes": 330,
                "original_collector_rerun": False}}
        self.control = self.root / "private-control"
        self.proof = self.root / "private-proof"

    def run_prepare(self, manifest=None):
        with mock.patch.dict(os.environ, {"GITHUB_SHA": HEAD}), \
             mock.patch.object(identity, "AUTHORITY_SHA256", self.authority_sha), \
             mock.patch.object(identity, "verify_origin", return_value={"unit_scope": "no native evidence executed"}) as verify:
            result = target.prepare(self.manifest if manifest is None else manifest, self.runtime, self.observer,
                self.reader, self.transport, self.control, self.proof, HEAD)
            self.assertEqual(verify.call_args.args[1], self.proof_data)
            return result

    def test_complete_source_and_seven_proofs_are_copied_with_exact_modes(self):
        before = {str(p): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        result = self.run_prepare()
        self.assertFalse(result["new_gate_qualified"])
        self.assertEqual(result["implementation"], {k: identity.pin(v) for k, v in {**self.support, **self.new}.items()})
        for directory, values in ((self.control, {**self.support, **self.new}), (self.proof, self.proof_data)):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(set(p.name for p in directory.iterdir()), set(values))
            for name, raw in values.items():
                self.assertEqual((directory / name).read_bytes(), raw)
                self.assertEqual(stat.S_IMODE((directory / name).stat().st_mode), 0o400)
        self.assertEqual({name: Path(name).read_bytes() for name in before}, before)

    def test_manifest_requires_whole_pin_and_original_budgets(self):
        path = self.root / "manifest.json"
        raw = identity.encoded(self.manifest); path.write_bytes(raw)
        got, pin = target.read_manifest(path, hashlib.sha256(raw).hexdigest())
        self.assertEqual(got, self.manifest);self.assertEqual(pin, identity.pin(raw))
        with self.assertRaises(ValueError):
            target.read_manifest(path, "0" * 64)
        for key, replacement in (("original_recipe_seconds", 181), ("installed_owner_minutes", 331),
                                  ("original_collector_rerun", True)):
            changed=copy.deepcopy(self.manifest);changed["budgets"][key]=replacement
            raw=identity.encoded(changed);path.write_bytes(raw)
            with self.subTest(key=key), self.assertRaises(ValueError):
                target.read_manifest(path, hashlib.sha256(raw).hexdigest())

    def test_incomplete_or_additional_source_closure_refuses(self):
        for field in ("observer", "runtime_support"):
            for addition in (False, True):
                changed=copy.deepcopy(self.manifest)
                if addition: changed[field]["extra.py"]=identity.pin(b"extra")
                else: changed[field].pop(next(iter(changed[field])))
                raw=identity.encoded(changed);path=self.root / "manifest.json";path.write_bytes(raw)
                with self.subTest(field=field, addition=addition), self.assertRaises(ValueError):
                    target.read_manifest(path, hashlib.sha256(raw).hexdigest())

    def test_changed_new_source_original_support_proof_and_artifact_refuse(self):
        paths = (self.observer / "continuation_identity.py",
                 self.runtime / ".github/scripts/hia_native_prepare.py",
                 self.reader / "terminal-jobs.json", self.observer / "transport/manifest.json")
        for path in paths:
            raw=path.read_bytes();path.write_bytes(raw+b" ")
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                self.run_prepare()
            path.write_bytes(raw)
            self.assertFalse(self.control.exists())

    def test_proof_path_traversal_and_unknown_domain_refuse(self):
        for key, value in (("path", "../terminal-jobs.json"), ("path", "/terminal-jobs.json"), ("root", "unknown")):
            changed=copy.deepcopy(self.manifest);changed["proof_members"]["terminal-jobs.json"][key]=value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.run_prepare(changed)
            self.assertFalse(self.control.exists())

    def test_actual_current_head_must_match_without_environment_rewrite(self):
        before=dict(os.environ)
        with mock.patch.dict(os.environ, {"GITHUB_SHA": "b" * 40}), self.assertRaises(ValueError):
            target.prepare(self.manifest,self.runtime,self.observer,self.reader,self.transport,self.control,self.proof,HEAD)
        self.assertEqual(dict(os.environ),before)

    def test_destinations_cannot_modify_source_or_each_other(self):
        for control, proof in ((self.observer/"output", self.proof),(self.control,self.control/"nested"),
                                (self.proof/"nested",self.proof)):
            old=(self.control,self.proof);self.control,self.proof=control,proof
            try:
                with self.assertRaises(ValueError):
                    self.run_prepare()
            finally:
                self.control,self.proof=old

    def test_create_only_refuses_existing_directory(self):
        self.control.mkdir()
        with self.assertRaises(FileExistsError):
            self.run_prepare()
        self.assertEqual(list(self.control.iterdir()),[])

    def test_parent_symlink_cannot_write_outside(self):
        outside=self.root/"outside";outside.mkdir(mode=0o751)
        parent=self.root/"linked";parent.symlink_to(outside,target_is_directory=True)
        self.control=parent/"control"
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.assertEqual(list(outside.iterdir()),[])
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode),0o751)

    def test_create_then_directory_swap_cannot_follow_symlink(self):
        outside=self.root/"outside";outside.mkdir(mode=0o751)
        original=target.create_directory
        def swap(path):
            original(path)
            path.rename(self.root/"original-owned-directory")
            path.symlink_to(outside,target_is_directory=True)
        with mock.patch.object(target,"create_directory",side_effect=swap), self.assertRaises(ValueError):
            self.run_prepare()
        self.assertEqual(list(outside.iterdir()),[])
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode),0o751)

    def test_completed_copy_is_fully_reopened_before_success(self):
        original=target.write_all
        def late(root,values):
            result=original(root,values)
            if root==self.proof:
                path=self.control/"continuation_identity.py"
                path.chmod(0o600);path.write_bytes(b"late mutation");path.chmod(0o400)
            return result
        with mock.patch.object(target,"write_all",side_effect=late),self.assertRaises(ValueError):
            self.run_prepare()

    def test_extra_namespace_and_changed_mode_refuse_complete_readback(self):
        values={"one":b"complete"}
        root=self.root/"written";target.write_all(root,values)
        (root/"extra").write_bytes(b"unexpected")
        with self.assertRaises(ValueError):target.verify_written(root,values)
        (root/"extra").unlink();(root/"one").chmod(0o600)
        with self.assertRaises(ValueError):target.verify_written(root,values)


class AggregateExportControls(unittest.TestCase):
    def setUp(self):
        self.folder=tempfile.TemporaryDirectory(prefix="hia-continuation-aggregate-export-")
        self.addCleanup(self.folder.cleanup);self.root=Path(self.folder.name).resolve()
        self.output=self.root/"actual-output";(self.output/"original-continuation").mkdir(parents=True)
        self.receipt,self.args,self.environment=installed.aggregate_fixture()
        self.report_raw=self.args[0]
        self.raw=identity.encoded(self.receipt)
        (self.output/"result.json").write_bytes(self.report_raw)
        (self.output/"original-continuation/aggregate-reader.json").write_bytes(self.raw)
        job=self.receipt["current_job"]["identity"]
        self.environment.update(GITHUB_RUN_ID=str(job["run"]),GITHUB_RUN_ATTEMPT=str(job["attempt"]),GITHUB_SHA=job["head"])
        self.destination=self.root/"handoff"

    def test_handoff_preserves_complete_values_and_original_files(self):
        with mock.patch.dict(os.environ,self.environment,clear=True):
            result=target.export_aggregate(self.output,self.destination)
        self.assertEqual(result,{"result.json":identity.pin(self.report_raw),"aggregate-reader.json":identity.pin(self.raw)})
        self.assertEqual((self.destination/"result.json").read_bytes(),self.report_raw)
        self.assertEqual((self.destination/"aggregate-reader.json").read_bytes(),self.raw)
        self.assertEqual((self.output/"result.json").read_bytes(),self.report_raw)
        self.assertEqual((self.output/"original-continuation/aggregate-reader.json").read_bytes(),self.raw)

    def test_incomplete_original_result_or_modified_pin_refuses(self):
        for key,value in (("phase","incomplete"),("status","HOLD"),("rust_comparison_status","FAIL")):
            report=identity.unique(self.report_raw);report[key]=value;raw=identity.encoded(report)
            receipt=copy.deepcopy(self.receipt);receipt["original_report"]=identity.pin(raw)
            (self.output/"result.json").write_bytes(raw)
            (self.output/"original-continuation/aggregate-reader.json").write_bytes(identity.encoded(receipt))
            with mock.patch.dict(os.environ,self.environment,clear=True),self.subTest(key=key),self.assertRaises(ValueError):
                target.export_aggregate(self.output,self.destination)
        (self.output/"result.json").write_bytes(self.report_raw+b" ")
        (self.output/"original-continuation/aggregate-reader.json").write_bytes(self.raw)
        with mock.patch.dict(os.environ,self.environment,clear=True),self.assertRaises(ValueError):
            target.export_aggregate(self.output,self.destination)

    def test_different_actual_invocation_cannot_export(self):
        self.environment["GITHUB_RUN_ID"]="999999"
        with mock.patch.dict(os.environ,self.environment,clear=True),self.assertRaises(ValueError):
            target.export_aggregate(self.output,self.destination)

    def test_export_uses_create_only_exact_namespace(self):
        self.destination.mkdir()
        with mock.patch.dict(os.environ,self.environment,clear=True),self.assertRaises(FileExistsError):
            target.export_aggregate(self.output,self.destination)
        self.assertEqual(list(self.destination.iterdir()),[])


if __name__=="__main__":
    unittest.main(verbosity=2)
