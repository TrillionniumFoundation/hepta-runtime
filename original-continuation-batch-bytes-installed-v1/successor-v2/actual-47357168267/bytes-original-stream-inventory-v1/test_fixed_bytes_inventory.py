#!/usr/bin/env python3
"""Small data-only tests plus one fully streamed >64 MiB original member."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fixed_inventory", HERE / "read_fixed_bytes_inventory.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
helper, _, _ = reader.load_helper(HERE / "transport_original_artifact.py")

def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def small_zip(path, *, extra=None, mode=None, duplicate=False):
    members = {reader.SEAL:b"opaque seal data",reader.RESULT:b"opaque result data",
               "data/sub/complete.bin":bytes(range(256))*11}
    if extra: members.update(extra)
    with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_STORED) as zipped:
        for name,raw in members.items():
            item=zipfile.ZipInfo(name);item.create_system=3
            item.external_attr=((mode if mode and name=="data/sub/complete.bin" else stat.S_IFREG|0o600)<<16)
            zipped.writestr(item,raw)
        if duplicate:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore");zipped.writestr(reader.SEAL,members[reader.SEAL])
    return members

class InventoryControls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="hia-bytes-inventory-control-",dir="/tmp")
        self.root=Path(self.temp.name)
        self.archive=self.root/"original.zip"
    def tearDown(self):
        self.temp.cleanup()
    def scan(self, expected=None):
        raw=self.archive.read_bytes()
        expected=expected or {k:pin(raw)[k] for k in ("bytes","sha256")}
        report={}
        reader.scan_zip(helper,self.archive,expected,self.root/"selected",
                        reader.Budget(reader.time.monotonic_ns()),report)
        return report,helper.strict_json((self.root/"complete-member-inventory.json").read_bytes())
    def test_all_members_raw_crc_sha_git_without_semantic_promotion(self):
        members=small_zip(self.archive)
        report,inventory=self.scan()
        self.assertEqual(len(members),report["member_count"])
        self.assertEqual(sum(map(len,members.values())),report["logical_bytes"])
        self.assertFalse(report["complete_original_semantics_verified"])
        self.assertEqual(report["original_member_bytes_retained"],0)
        self.assertFalse((self.root/"selected").exists())
        for row in inventory["members"]:
            raw=members[row["name"]]
            self.assertEqual({k:row[k] for k in ("bytes","sha256","git_blob")},pin(raw))
            self.assertEqual(row["crc32"],"%08x"%(zlib.crc32(raw)&0xffffffff))
            self.assertFalse(row["raw_bytes_retained"])
    def test_original_member_over_64_mib_is_wholly_streamed_not_exported(self):
        size=(65<<20)+17
        piece=bytes(range(256))*4096
        digest=hashlib.sha256();git=hashlib.sha1(b"blob "+str(size).encode()+b"\0");crc=0
        with zipfile.ZipFile(self.archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=1) as zipped:
            zipped.writestr(reader.SEAL,b"opaque fixture seal")
            with zipped.open(reader.RESULT,"w") as target:
                left=size
                while left:
                    block=piece[:min(left,len(piece))]
                    target.write(block);digest.update(block);git.update(block);crc=zlib.crc32(block,crc)
                    left-=len(block)
        report,inventory=self.scan()
        rows=report["oversized_members"]
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["name"],reader.RESULT)
        self.assertEqual(rows[0]["bytes"],size)
        self.assertEqual(rows[0]["sha256"],digest.hexdigest())
        self.assertEqual(rows[0]["git_blob"],git.hexdigest())
        self.assertEqual(rows[0]["crc32"],"%08x"%(crc&0xffffffff))
        self.assertEqual(reader.MAX_MEMBER,64<<20)
        self.assertFalse(report["complete_original_semantics_verified"])
        self.assertFalse((self.root/"selected").exists())
    def test_corrupted_member_crc_refuses_even_with_new_whole_zip_pin(self):
        members=small_zip(self.archive)
        raw=bytearray(self.archive.read_bytes());at=raw.find(members["data/sub/complete.bin"])
        self.assertGreater(at,0);raw[at+101]^=1;self.archive.write_bytes(raw)
        with self.assertRaises(zipfile.BadZipFile):self.scan()
    def test_traversal_and_duplicate_names_refuse(self):
        for kind in ("traversal","duplicate"):
            with self.subTest(kind=kind):
                small_zip(self.archive,extra={"../outside":b"x"} if kind=="traversal" else None,
                          duplicate=kind=="duplicate")
                with self.assertRaises(ValueError):self.scan()
                self.archive.unlink()
        self.assertFalse((self.root.parent/"outside").exists())
    def test_symlink_and_fifo_are_not_opened_or_followed(self):
        for mode in (stat.S_IFLNK|0o777,stat.S_IFIFO|0o600):
            with self.subTest(mode=mode):
                small_zip(self.archive,mode=mode)
                with self.assertRaisesRegex(ValueError,"special"):self.scan()
                self.archive.unlink()
        self.assertFalse((self.root/"complete-member-inventory.json").exists())
    def test_full_zip_identity_refuses(self):
        small_zip(self.archive)
        with self.assertRaisesRegex(ValueError,"complete original ZIP pin"):
            self.scan({"bytes":self.archive.stat().st_size,"sha256":"0"*64})
    def test_inventory_retained_member_and_total_caps_stay_closed(self):
        small_zip(self.archive)
        with mock.patch.object(reader,"MAX_MEMBER",128):
            with self.assertRaisesRegex(ValueError,"inventory report exceeds original 64 MiB"):self.scan()
        with mock.patch.object(reader,"MAX_RETAINED_ENCODED",128):
            with self.assertRaisesRegex(ValueError,"inventory report exceeds original 128 MiB"):self.scan()
        self.assertFalse((self.root/"complete-member-inventory.json").exists())
    def test_original_absolute_deadline_and_final_flush_stay_closed(self):
        class Late:
            deadline=123;started=0;count=0
            def clock(self):return 1
            def remaining(self):
                self.count+=1
                if self.count==2:raise TimeoutError("late inventory receipt")
                return 1
        report={"status":"COMPLETE_FIXED_BYTES_ZIP_STREAM_INVENTORY","error":None}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(reader.final_receipt(helper,self.root,report,Late()))
        self.assertEqual(helper.strict_json((self.root/"report.json").read_bytes()),report)
        self.assertFalse(helper.strict_json((self.root/"terminal-hold.json").read_bytes())["completed_within_budget"])

if __name__=="__main__":
    unittest.main(verbosity=2)
