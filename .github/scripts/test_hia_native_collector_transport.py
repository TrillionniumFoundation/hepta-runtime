"""Actual filesystem transport controls; no native qualification is fabricated."""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

PATH = Path(__file__).resolve().with_name("hia_native_collector_transport.py")
spec = importlib.util.spec_from_file_location("collector_transport",PATH)
t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)


def identity(path):
    raw = path.read_bytes()
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"mode":stat.S_IMODE(path.stat().st_mode)}


def inventory(root, exclude=()):
    files, directories = {}, []
    for base, dirs, names in os.walk(root):
        directories += [(Path(base)/name).relative_to(root).as_posix() for name in dirs]
        for name in names:
            path = Path(base)/name; relative = path.relative_to(root).as_posix()
            if relative not in exclude:
                files[relative] = identity(path)
    return files, sorted(directories)


def put(root, name, raw, mode=0o644):
    path = root/name; path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(raw); path.chmod(mode); return identity(path)


class Fixture:
    def __init__(self, root):
        self.root = root; self.source = root/"native"; self.source.mkdir(mode=0o750)
        self.backings = root/"backings"; self.backings.mkdir()
        self.build = self.backings/"build"; self.build.mkdir()
        self.shards = self.backings/"shards"; self.shards.mkdir()
        self.runtime = "1"*40; self.invocation = "original-run-1"
        report = t.encoded({"raw":"complete prepared report", "runtime":self.runtime})
        put(self.build,"prepared-report.json",report)
        put(self.build,"result.json",report)
        put(self.build,"build/module.bin",bytes(range(256))*17,0o555)
        (self.build/"empty-native").mkdir(mode=0o500)
        files, dirs = inventory(self.build,{"result.json"})
        seal = {"schema":"hepta.runtime.native-build.v1","context":{"invocation":self.invocation},
                "files":files,"directories":dirs,"partitions":{group:["test_"+group] for group in sorted(t.GROUPS)}}
        put(self.build,t.BUILD,t.encoded(seal)); self.prepared = identity(self.build/t.BUILD)["sha256"]
        shutil.copytree(self.build,self.source,dirs_exist_ok=True)
        for group in sorted(t.GROUPS):
            folder = self.shards/("hia-native-shard-"+self.runtime+"-"+self.invocation+"-"+group)
            folder.mkdir(); data = folder/"data"; data.mkdir()
            put(data,"native/"+group+".stdout",b"all complete original raw bytes:"+group.encode())
            put(data,"shared/stable.bin",b"same admitted bytes across partitions",0o440)
            put(data,"empty/zero-"+group,b"")
            shard_report = t.encoded({"raw":"original shard", "group":group})
            report_pin = put(folder,"shard-report.json",shard_report)
            files,dirs = inventory(data)
            receipt = {"schema":"hepta.runtime.native-shard.v2",
                       "binding":{"group":group,"invocation":self.invocation,"prepared_sha256":self.prepared,"tests":["test_"+group]},
                       "files":files,"directories":dirs,"report_sha256":report_pin["sha256"]}
            put(folder,"shard.json",t.encoded(receipt))
            for name, item in files.items():
                target = self.source/name
                if target.exists():
                    assert identity(target) == item
                else:
                    put(self.source,name,(data/name).read_bytes(),item["mode"])
            for name in ("shard.json","shard-report.json"):
                put(self.source,"qualification-shards/"+group+"/"+name,(folder/name).read_bytes())
        native_report = t.encoded({"raw":"complete collector result", "all_original_readers_still_required":True})
        put(self.source,t.RESULT,native_report)
        put(self.source,"original-native-report.json",native_report)
        put(self.source,"collector/full-generated.json",t.encoded({"unchanged":["all bytes"]*4096}),0o400)
        put(self.source,"ordinary-hardlink-a",b"historical artifact expands both complete names")
        os.link(self.source/"ordinary-hardlink-a",self.source/"ordinary-hardlink-b")
        files,dirs = inventory(self.source,{t.NATIVE,t.RESULT})
        native = {"schema":"hepta.runtime.original-native.v1","context":{"invocation":self.invocation},
                  "files":files,"directories":dirs,"groups":{x:[] for x in ("bytes","state","services","json","config","system","batch","storage")}}
        put(self.source,t.NATIVE,t.encoded(native)); self.native = identity(self.source/t.NATIVE)["sha256"]
        self.binding = t.bind(self.runtime,self.invocation,self.prepared,self.native)
        self.delta = root/"delta"; self.output = root/"restored"

    def pack(self):
        return t.pack(self.source,self.delta,self.binding)

    def manifest(self):
        return t.strict_json((self.delta/t.TRANSPORT).read_bytes())

    def rewrite(self, mutate):
        value = self.manifest(); mutate(value)
        (self.delta/t.TRANSPORT).write_bytes(t.encoded(value))
        return identity(self.delta/t.TRANSPORT)["sha256"]

    def restore(self, expected=None):
        return t.restore(self.delta,self.backings,self.output,self.binding,
                         expected or identity(self.delta/t.TRANSPORT)["sha256"])


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve(); self.fixture = Fixture(self.root)

    def test_every_byte_mode_directory_and_ordinary_hardlink_name_round_trips(self):
        f=self.fixture; before=inventory(f.source); packed=f.pack()
        self.assertGreater(packed["reused_files"],0); self.assertGreater(packed["payload_files"],0)
        self.assertEqual(packed["required_backing_artifacts"],12)
        # Match actual Actions ZIP transport: normal files lose executable bits,
        # and even empty evidence directories may be absent after extraction.
        for root in (f.backings,f.delta):
            for base, dirs, names in os.walk(root):
                for name in names:(Path(base)/name).chmod(0o644)
                for name in dirs:(Path(base)/name).chmod(0o755)
        (f.build/"empty-native").rmdir()
        receipt=f.restore(packed["transport_sha256"])
        self.assertEqual(receipt["status"],"TRANSPORT_RESTORED_COMPLETE")
        self.assertEqual(inventory(f.output),before)
        self.assertEqual(stat.S_IMODE((f.output/"empty-native").stat().st_mode),0o500)
        self.assertEqual(stat.S_IMODE(f.output.stat().st_mode),stat.S_IMODE(f.source.stat().st_mode))
        self.assertEqual((f.output/"ordinary-hardlink-a").stat().st_nlink,1)
        self.assertEqual((f.output/"ordinary-hardlink-b").stat().st_nlink,1)
        self.assertEqual(inventory(f.source),before)
        self.assertFalse(receipt["whole_runtime_qualified"])

    def test_frozen_original_full_inventory_and_byte_mode_reader_accept_reconstructed_tree(self):
        f=self.fixture; f.pack(); f.restore()
        path=PATH.parents[2]/"scripts/hia_native_pipeline.py"; raw=path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"2b1ad75b1c7e3f60d4cca8a0c80e77e2cf3e8e21806800af2e1abbbdb9dc7665")
        names={"digest","read_json","relative_path","owned","file_identity","inventory","verify_files","verify_directories"}
        nodes=[node for node in ast.parse(raw).body if isinstance(node,ast.FunctionDef) and node.name in names
               or isinstance(node,ast.Assign) and any(isinstance(x,ast.Name) and x.id=="SHA256" for x in node.targets)]
        self.assertEqual({node.name for node in nodes if isinstance(node,ast.FunctionDef)},names)
        original={"hashlib":hashlib,"os":os,"Path":Path,"PurePosixPath":PurePosixPath,"stat":stat,"json":json,"re":re}
        exec(compile(ast.Module(body=nodes,type_ignores=[]),str(path),"exec"),original)
        files,dirs=original["inventory"](f.source)
        restored_files,restored_dirs=original["inventory"](f.output)
        self.assertEqual(restored_files,files); self.assertEqual(set(restored_dirs),set(dirs))
        original["verify_files"](f.output,files); original["verify_directories"](f.output,dirs)
        (f.output/"native/text.stdout").write_bytes(b"changed original physical evidence")
        with self.assertRaises(ValueError):original["verify_files"](f.output,files)

    def test_changed_sealed_source_bytes_refuse_pack(self):
        (self.fixture.source/"native/text.stdout").write_bytes(b"changed")
        with self.assertRaises(ValueError):self.fixture.pack()

    def test_missing_source_member_refuses_pack(self):
        (self.fixture.source/"native/text.stdout").unlink()
        with self.assertRaises(ValueError):self.fixture.pack()

    def test_extra_source_file_refuses_pack(self):
        (self.fixture.source/"not-in-seal").write_bytes(b"extra")
        with self.assertRaises(ValueError):self.fixture.pack()

    def test_extra_source_empty_directory_refuses_pack(self):
        (self.fixture.source/"extra-directory").mkdir()
        with self.assertRaises(ValueError):self.fixture.pack()

    def test_source_same_bytes_inode_replacement_during_read_refuses(self):
        f=self.fixture; original=t.Tree.read; swapped=False
        def replace(tree,name,**kwargs):
            nonlocal swapped
            if tree.root==f.source and name=="native/text.stdout" and kwargs.get("captured") and not swapped:
                swapped=True; path=f.source/name; raw=path.read_bytes(); path.unlink(); path.write_bytes(raw)
            return original(tree,name,**kwargs)
        with mock.patch.object(t.Tree,"read",replace),self.assertRaises(ValueError):f.pack()
        self.assertTrue(swapped)

    def test_source_parent_swap_during_read_refuses(self):
        f=self.fixture; original=t.Tree.read; swapped=False
        def replace(tree,name,**kwargs):
            nonlocal swapped
            if tree.root==f.source and kwargs.get("captured") and not swapped:
                swapped=True; f.source.rename(self.root/"moved-native"); shutil.copytree(self.root/"moved-native",f.source)
            return original(tree,name,**kwargs)
        with mock.patch.object(t.Tree,"read",replace),self.assertRaises(ValueError):f.pack()
        self.assertTrue(swapped)

    def test_actual_source_symlink_refuses_before_traversal(self):
        f=self.fixture; path=f.source/"native/text.stdout"; outside=self.root/"outside"; path.rename(outside); path.symlink_to(outside)
        with self.assertRaises((ValueError,OSError)):f.pack()

    def test_actual_scan_to_FIFO_replacement_refuses_without_blocking_open(self):
        f=self.fixture
        with t.Tree(f.source) as tree:
            captured=tree.scan(); path=f.source/"native/text.stdout"
            path.unlink(); os.mkfifo(path,0o600)
            def expired(signum,frame):
                raise AssertionError("FIFO open blocked before regular-file refusal")
            old=signal.signal(signal.SIGALRM,expired); started=time.monotonic()
            signal.setitimer(signal.ITIMER_REAL,0.5)
            try:
                with self.assertRaises(ValueError):tree.read("native/text.stdout",captured=captured["files"]["native/text.stdout"])
                self.assertLess(time.monotonic()-started,0.25)
            finally:
                signal.setitimer(signal.ITIMER_REAL,0); signal.signal(signal.SIGALRM,old)

    def test_delta_cannot_be_created_inside_the_input(self):
        f=self.fixture
        with self.assertRaises(ValueError):t.pack(f.source,f.source/"delta",f.binding)
        self.assertFalse((f.source/"delta").exists())

    def test_output_parent_symlink_refuses_without_writing_outside(self):
        f=self.fixture; outside=self.root/"outside"; outside.mkdir(); alias=self.root/"alias"; alias.symlink_to(outside,target_is_directory=True)
        with self.assertRaises((ValueError,OSError)):t.pack(f.source,alias/"delta",f.binding)
        self.assertFalse((outside/"delta").exists())

    def test_changed_reused_backing_bytes_refuse(self):
        f=self.fixture; f.pack(); (f.build/"build/module.bin").chmod(0o644); (f.build/"build/module.bin").write_bytes(b"changed")
        with self.assertRaises(ValueError):f.restore()

    def test_changed_unreferenced_original_result_still_refuses(self):
        f=self.fixture; f.pack(); (f.build/"result.json").write_bytes(b"changed unused original bytes")
        with self.assertRaises(ValueError):f.restore()

    def test_missing_backing_member_refuses(self):
        f=self.fixture; f.pack(); (f.build/"build/module.bin").unlink()
        with self.assertRaises((ValueError,OSError)):f.restore()

    def test_extra_backing_member_refuses(self):
        f=self.fixture; f.pack(); (f.build/"extra.bin").write_bytes(b"extra")
        with self.assertRaises(ValueError):f.restore()

    def test_extra_backing_artifact_refuses(self):
        f=self.fixture; f.pack(); (f.shards/"unexpected-artifact").mkdir()
        with self.assertRaises(ValueError):f.restore()

    def test_missing_required_backing_artifact_refuses(self):
        f=self.fixture; f.pack(); shutil.rmtree(next(f.shards.iterdir()))
        with self.assertRaises(ValueError):f.restore()

    def test_changed_delta_bytes_refuse(self):
        f=self.fixture; f.pack(); (f.delta/"payload/collector/full-generated.json").write_bytes(b"changed")
        with self.assertRaises(ValueError):f.restore()

    def test_extra_delta_file_refuses(self):
        f=self.fixture; f.pack(); (f.delta/"extra").write_bytes(b"extra")
        with self.assertRaises(ValueError):f.restore()

    def test_expected_transport_SHA_is_required(self):
        f=self.fixture; f.pack()
        with self.assertRaises(ValueError):f.restore("0"*64)

    def test_duplicate_JSON_field_refuses_even_with_new_outer_SHA(self):
        f=self.fixture; f.pack(); path=f.delta/t.TRANSPORT; raw=path.read_bytes(); path.write_bytes(b'{"schema":"wrong",'+raw[1:])
        with self.assertRaises(ValueError):f.restore()

    def test_manifest_omission_cannot_erase_original_native_member(self):
        f=self.fixture; f.pack(); f.rewrite(lambda value:value["references"].pop("native/text.stdout"))
        with self.assertRaises(ValueError):f.restore()

    def test_wrong_original_invocation_refuses(self):
        f=self.fixture; f.pack(); f.rewrite(lambda value:value["binding"].update(invocation="other-run"))
        with self.assertRaises(ValueError):f.restore()

    def test_wrong_backing_reference_refuses(self):
        f=self.fixture; f.pack(); f.rewrite(lambda value:value["references"].update({"native/text.stdout":["build","build/module.bin"]}))
        with self.assertRaises(ValueError):f.restore()

    def test_reference_traversal_refuses(self):
        f=self.fixture; f.pack(); f.rewrite(lambda value:value["references"].update({"native/text.stdout":["text","../outside"]}))
        with self.assertRaises(ValueError):f.restore()

    def test_bool_mode_is_not_an_integer_permission(self):
        f=self.fixture; f.pack(); f.rewrite(lambda value:value.update(root_mode=True))
        with self.assertRaises(ValueError):f.restore()

    def test_reconstruction_is_create_only(self):
        f=self.fixture; f.pack(); f.output.mkdir(); (f.output/"untouched").write_bytes(b"keep")
        with self.assertRaises(FileExistsError):f.restore()
        self.assertEqual((f.output/"untouched").read_bytes(),b"keep")

    def test_github_output_error_cannot_publish_a_successful_status(self):
        f=self.fixture; report=self.root/"cli-report.json"
        args=[str(PATH),"pack","--source",str(f.source),"--output",str(f.delta),"--runtime-source",f.runtime,
              "--invocation",f.invocation,"--prepared-sha256",f.prepared,"--native-sha256",f.native,
              "--github-output",str(self.root),"--report",str(report)]
        with mock.patch.object(sys,"argv",args),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(t.main(),1)
        self.assertEqual(json.loads(report.read_bytes())["status"],"HOLD")


if __name__ == "__main__":
    unittest.main()
