#!/usr/bin/env python3
"""Exercise actual complete transport, current source binding, and original seals."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location("transport",HERE/"hia_native_complete_transport.py")
transport=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(transport)

class CompleteNativeTransportControls(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory()
        self.root=Path(self.temporary.name)
        self.repository=self.root/"runtime";self.repository.mkdir()
        scripts=self.repository/".github/scripts";scripts.mkdir(parents=True)
        for name in ("hia_native_complete_transport.py","hia_native_complete_tree.py"):
            shutil.copyfile(HERE/name,scripts/name)
        subprocess.run(["git","init","-q",str(self.repository)],check=True)
        subprocess.run(["git","-C",str(self.repository),"add","."],check=True)
        subprocess.run(["git","-C",str(self.repository),"-c","user.name=Transport control",
                        "-c","user.email=transport-control@example.invalid",
                        "commit","-qm","fixed original helper inputs"],check=True)
        self.source=self.root/"original"/"hia-runtime-native";self.source.mkdir(parents=True,mode=0o700)
        (self.source/"empty").mkdir(mode=0o710)
        (self.source/".hidden").write_bytes(b"\0\xffretained hidden bytes")
        (self.source/"native-image").write_bytes(b"\x7fELF"+os.urandom(8192))
        (self.source/"native-image").chmod(0o500)
        original={"schema":"control.original.native.v1","files":{"native-image":{"bytes":8196}},
                  "original_controls_are_separate":True}
        (self.source/"original-native.json").write_text(json.dumps(original,sort_keys=True)+"\n")
        (self.source/"original-native-report.json").write_bytes(b'{"status":"CONTROL_ONLY"}\n')
        (self.source/"result.json").write_bytes(b'{"status":"CONTROL_ONLY"}\n')
        self.native=hashlib.sha256((self.source/"original-native.json").read_bytes()).hexdigest()
        self.artifact=self.root/"artifact"
        self.args=argparse.Namespace(repository=self.repository,source=self.source,output=None,
                                    artifact=self.artifact,native_sha256=self.native,
                                    invocation="1234-1",expected_sha256=None,
                                    github_output=self.root/"github-output",worker=False)
    def tearDown(self):
        self.temporary.cleanup()
    def packed(self):
        self.assertEqual(transport.pack(self.args),0)
        self.pin=transport.pin(self.artifact/transport.SEAL)["sha256"]
        received=self.root/"received";received.mkdir()
        return argparse.Namespace(repository=self.repository,source=None,
                    output=received/"hia-runtime-native",artifact=self.artifact,
                    native_sha256=self.native,invocation="1234-1",expected_sha256=self.pin,
                    github_output=None,worker=False)
    def assert_tree_equal(self,actual):
        left,_,_,_=transport.tree.inventory(self.source.parent,(self.source.name,),read_bytes=True)
        right,_,_,_=transport.tree.inventory(actual.parent,(actual.name,),read_bytes=True)
        self.assertEqual(left,right)
        self.assertEqual((actual/"original-native.json").read_bytes(),(self.source/"original-native.json").read_bytes())
        self.assertEqual(set(p.name for p in actual.iterdir()),set(p.name for p in self.source.iterdir()))
    def test_complete_current_source_transport_restores_all_original_bytes_and_modes(self):
        args=self.packed()
        self.assertEqual(transport.restore(args),0)
        self.assert_tree_equal(args.output)
        receipt=json.loads((self.artifact/"restore.json").read_bytes())
        self.assertTrue(receipt["original_admission_required"])
        self.assertFalse(receipt["qualification_granted"])
        self.assertIn("native_transport_sha256="+self.pin,(self.root/"github-output").read_text())
        self.assertEqual((args.output/"native-image").stat().st_mode&0o777,0o500)
    def test_foreign_invocation_and_native_seal_cannot_create_destination(self):
        args=self.packed()
        for field,value in (("invocation","1234-2"),("native_sha256","0"*64),("expected_sha256","f"*64)):
            with self.subTest(field=field):
                bad=copy.copy(args);setattr(bad,field,value)
                with self.assertRaises(ValueError):transport.restore_worker(bad)
                self.assertFalse(args.output.exists())
    def test_changed_members_and_archive_are_rejected_before_destination(self):
        args=self.packed()
        manifest=self.artifact/"original-members.json";original=manifest.read_bytes()
        manifest.write_bytes(original+b" ")
        with self.assertRaises(ValueError):transport.restore_worker(args)
        self.assertFalse(args.output.exists());manifest.write_bytes(original)
        archive=self.artifact/"native-complete-evidence.tar.zst"
        raw=archive.read_bytes();archive.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(ValueError):transport.restore_worker(args)
        self.assertFalse(args.output.exists())
    def test_changed_runtime_source_is_rejected_before_destination(self):
        args=self.packed()
        path=self.repository/".github/scripts/hia_native_complete_tree.py"
        path.write_bytes(path.read_bytes()+b"\n")
        with self.assertRaises(ValueError):transport.restore_worker(args)
        self.assertFalse(args.output.exists())
    def test_existing_destination_and_links_are_not_overwritten(self):
        args=self.packed();args.output.mkdir();sentinel=args.output/"user-owned";sentinel.write_bytes(b"keep")
        with self.assertRaises(ValueError):transport.restore_worker(args)
        self.assertEqual(sentinel.read_bytes(),b"keep")
        (self.source/"foreign-link").symlink_to(self.repository)
        with self.assertRaises(ValueError):
            transport.tree.inventory(self.source.parent,(self.source.name,),read_bytes=True)
    def test_member_scope_type_confusion_and_duplicate_json_are_rejected(self):
        root="hia-runtime-native"
        good={root:{"kind":"directory","mode":0o700},
              root+"/file":{"kind":"file","mode":0o600,"bytes":3,"sha256":"a"*64}}
        transport.validate_members(good,root)
        values=[]
        for key,value in (("mode",True),("bytes",True),("sha256","a"*63)):
            bad=copy.deepcopy(good);bad[root+"/file"][key]=value;values.append(bad)
        bad=copy.deepcopy(good);bad[root+"/../escape"]=bad.pop(root+"/file");values.append(bad)
        bad=copy.deepcopy(good);bad[root+"/absent/file"]=bad.pop(root+"/file");values.append(bad)
        for bad in values:
            with self.assertRaises(ValueError):transport.validate_members(bad,root)
        with self.assertRaises(ValueError):transport.unique_json(b'{"head":1,"head":2}')
    def test_real_failed_owner_is_not_a_complete_transport(self):
        output=self.root/"owner";output.mkdir()
        receipt=transport.tree.own([sys.executable,"-c","raise SystemExit(7)"],output)
        self.assertEqual(receipt["child_exit"],7)
        self.assertFalse(receipt["complete"])

if __name__=="__main__":unittest.main(verbosity=2)
