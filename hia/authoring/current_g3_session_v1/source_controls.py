#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Session refusal controls; small physical fixtures grant no native qualification.

The actual CurrentG3 recheck code runs below. The fixture deliberately does not
claim a 160-stage admission; the complete native build remains its integration gate.
"""
from __future__ import annotations
import argparse
import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
parser=argparse.ArgumentParser()
parser.add_argument("--compiler-root",type=Path,required=True)
ARGS=parser.parse_args()
assert sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ARGS.compiler_root.resolve(strict=True)))
from experiments.hia_compiler_modules_v5_workspace import owner_selection as selection
from experiments.hia_compiler_modules_v5_workspace import compile_workspace as observer
from tools import build_hia_json_preflight as cold
def module(name,path):
 value=types.ModuleType(name);value.__file__=str(path);sys.modules[name]=value
 exec(compile(path.read_bytes(),str(path),"exec",dont_inherit=True),value.__dict__)
 return value
DRIVERS=ROOT/"scripts/service_current_g3"
a=module("_hia_current_g3_consumer_admission",DRIVERS/"current_consumer_admission.py")
drivers=[module("_session_control_"+name.removesuffix(".py"),DRIVERS/name)
 for name in ("run_current_consumer.py","run_current_source_slot_bridge.py")]
def stamp(raw):
 return {"bytes":len(raw),"sha256":sha256(raw).hexdigest()}
def function(raw,name):
 node=next(x for x in ast.parse(raw).body if isinstance(x,(ast.FunctionDef,ast.ClassDef)) and x.name==name)
 return ast.get_source_segment(raw.decode(),node)
def source_before_context_read_boundary(raw):
 """Invert only the exact reviewed context scheduling block."""
 if type(raw) is not bytes or stamp(raw)!={'bytes': 75527, 'sha256': 'f0d2c9703400db0c33d7d6734607e4ac79142bbf6a3b6fc5b377f9aecf5eb478'}:
  raise ValueError("complete ordered-context admission source differs")
 before=b"        for capture in self.captures:\n            capture.recheck()\n        require(self.chain.snapshot(self.observer, self.selection)[0] == self.pins,\n                \"admitted compiler inventory changed\")\n        require(driver_snapshot(self.selection, self.observer)[0] == self.driver_pins,\n                \"current consumer driver inventory changed\")\n"
 after=b"        # No successful context leaves this boundary until every original read\n        # and both fresh source snapshots have completed in their original order.\n        with context_read_boundary(self.captures):\n            for capture in self.captures:\n                capture.recheck()\n            require(self.chain.snapshot(self.observer, self.selection)[0] == self.pins,\n                    \"admitted compiler inventory changed\")\n            require(driver_snapshot(self.selection, self.observer)[0] == self.driver_pins,\n                    \"current consumer driver inventory changed\")\n"
 if raw.count(after)!=1:
  raise ValueError("unique ordered-context boundary required")
 restored=raw.replace(after,before,1)
 if stamp(restored)!={'bytes': 75291, 'sha256': '7f1198cdc17854130fd67b0087512a4bf0c9a23d9919328f350e9337a4d39f51'}:
  raise ValueError("complete context scheduling inverse differs")
 return restored

def source_before_digest_witnesses(name, raw):
    """Admit the complete digest successor and restore only its reviewed edits."""
    path = ROOT / 'authoring/current_source_digest_v1/source_inverse.py'
    namespace = {'__file__': str(path)}
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), namespace)
    return namespace['restore'](name, raw)


class ConstructionSessionControls(unittest.TestCase):
 def fixture(self,temporary):
  root=Path(temporary)
  core=root/"compiler";base=root/"baseline";gen=root/"generations";out=root/"construction"
  for p in (core,base/"seed",gen,out):p.mkdir(parents=True,mode=0o700)
  physical=core/"input.hepta";physical.write_bytes(b"complete source\n");physical.chmod(0o600)
  domain={"input.hepta":sha256(physical.read_bytes()).hexdigest()}
  (base/"seed/cold-report.json").write_text(json.dumps({"source_manifest":domain}))
  (gen/"original.bin").write_bytes(b"original mutable bytes")
  # Use the actual recheck with a local fixture, never a synthetic native PASS.
  context=a.CurrentG3.__new__(a.CurrentG3)
  context.root,context.baseline,context.generations=core,base,gen
  context.baseline_sha,context.generations_sha="1"*64,"2"*64
  context.pins=b"fixture-source-map"
  context.driver_pins=a.driver_snapshot(selection,observer)[0]
  context.corpus,context.selected,context.images=b"fixture-corpus",b"fixture-selection",{"test.bin":b"fixture"}
  context.observer,context.selection=observer,selection
  context.transport,context.pipeline,context.behavior=object(),object(),object()
  context.chain=types.SimpleNamespace(snapshot=lambda *_:(context.pins,()))
  context.captures=(selection.capture_file(physical,1024),a.EvidenceTree(base,selection),a.EvidenceTree(gen,selection))
  context._bound_state=(core,base,gen,context.baseline_sha,context.generations_sha,
   context.pins,context.driver_pins,context.corpus,context.selected,tuple(sorted(context.images.items())))
  values=(core,base,context.baseline_sha,gen,context.generations_sha)
  self.enterContext(mock.patch.object(a,"bootstrap",return_value=(core,observer,context.transport,
   selection,context.pipeline,context.chain,context.behavior)))
  self.enterContext(mock.patch.object(cold,"current_sources",side_effect=lambda:dict(domain)))
  return context,a.CurrentG3Session(context,out),values,domain,physical,out
 def admit(self,session,values,output):
  output.mkdir(mode=0o700)
  with session.request():return a.current_context(*values,output,session)
 def test_same_construction_reuses_object_and_rereads_actual_bytes(self):
  with tempfile.TemporaryDirectory() as tmp:
   context,session,values,_,physical,out=self.fixture(tmp)
   with mock.patch.object(selection,"capture_file",wraps=selection.capture_file) as reads:
    for index in range(2):self.assertIs(self.admit(session,values,out/str(index)),context)
    self.assertGreaterEqual(sum(call.args[0]==physical for call in reads.call_args_list),2)
   self.assertFalse(session.active);self.assertFalse(session.failed)
 def test_closed_and_failed_sessions_cannot_start_another_request(self):
  for operation in ("close","fail"):
   with self.subTest(operation=operation),tempfile.TemporaryDirectory() as tmp:
    _,session,_,_,_,_=self.fixture(tmp)
    if operation=="close":session.close()
    else:
     sentinel=ValueError("original driver failure")
     with self.assertRaises(ValueError) as caught:
      with session.request():raise sentinel
     self.assertIs(caught.exception,sentinel)
    with self.assertRaisesRegex(ValueError,"not live"):
     with session.request():self.fail("revoked request reached body")
 def test_each_lineage_field_refuses_before_admission_or_owner_use(self):
  for index in range(5):
   with self.subTest(index=index),tempfile.TemporaryDirectory() as tmp:
    _,session,values,_,_,out=self.fixture(tmp);changed=list(values)
    if index in (0,1,3):
     path=Path(tmp)/"wrong";path.mkdir();changed[index]=path
    else:changed[index]="9"*64
    with self.assertRaisesRegex(ValueError,"lineage differs"):self.admit(session,changed,out/"attempt")
 def test_foreign_output_and_nonactive_request_are_refused(self):
  with tempfile.TemporaryDirectory() as tmp:
   _,session,values,_,_,_=self.fixture(tmp)
   with self.assertRaisesRegex(ValueError,"escaped"):self.admit(session,values,Path(tmp)/"foreign")
  with tempfile.TemporaryDirectory() as tmp:
   _,session,values,_,_,out=self.fixture(tmp);(out/"unused").mkdir()
   with self.assertRaisesRegex(ValueError,"must own"):a.current_context(*values,out/"unused",session)
 def test_nested_and_foreign_thread_requests_are_refused(self):
  with tempfile.TemporaryDirectory() as tmp:
   _,session,_,_,_,_=self.fixture(tmp);failures=[]
   def other():
    try:
     with session.request():failures.append("accepted")
    except ValueError as exc:failures.append(str(exc))
   worker=threading.Thread(target=other);worker.start();worker.join()
   self.assertEqual(len(failures),1);self.assertIn("not live",failures[0])
   with self.assertRaisesRegex(ValueError,"already active"):
    with session.request():
     with session.request():self.fail("nested request reached body")
 def test_session_binding_substitution_is_refused(self):
  for name in ("context","output_root","owner","inputs","modules","cold","cold_sources"):
   with self.subTest(name=name),tempfile.TemporaryDirectory() as tmp:
    _,session,_,_,_,_=self.fixture(tmp);setattr(session,name,object())
    with self.assertRaisesRegex(ValueError,"binding changed"):
     with session.request():self.fail("modified session reached body")
 def test_full_cold_source_contract_is_still_read_for_each_request(self):
  with tempfile.TemporaryDirectory() as tmp:
   _,session,values,domain,_,out=self.fixture(tmp);domain["new-unadmitted.hepta"]="3"*64
   with self.assertRaisesRegex(ValueError,"cold qualification source identity"):
    self.admit(session,values,out/"changed-cold")
 def test_original_bootstrap_refusals_remain_before_parent_driver_work(self):
  with tempfile.TemporaryDirectory() as tmp:
   _,session,values,_,_,out=self.fixture(tmp);sentinel=ValueError("ambient selection refused")
   with mock.patch.object(a,"bootstrap",side_effect=sentinel):
    with self.assertRaises(ValueError) as caught:self.admit(session,values,out/"ambient")
   self.assertIs(caught.exception,sentinel);self.assertTrue(session.failed)
 def test_original_physical_and_complete_inventory_refusals_remain(self):
  for mutation in ("bytes","restored_mtime","inode","mode","extra","missing","hardlink","symlink"):
   with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as tmp:
    context,session,values,_,physical,out=self.fixture(tmp)
    if mutation=="bytes":physical.write_bytes(b"Complete source\n")
    elif mutation=="restored_mtime":
     before=physical.stat();physical.write_bytes(b"Complete source\n")
     os.utime(physical,ns=(before.st_atime_ns,before.st_mtime_ns))
    elif mutation=="inode":
     replacement=physical.parent/"replacement"
     replacement.write_bytes(physical.read_bytes());replacement.chmod(0o600);os.replace(replacement,physical)
    elif mutation=="mode":physical.chmod(0o640)
    elif mutation=="extra":(context.generations/"extra").write_bytes(b"unadmitted")
    elif mutation=="missing":(context.generations/"original.bin").unlink()
    elif mutation=="hardlink":os.link(physical,physical.parent/"hardlink")
    else:
     actual=physical.parent/"actual";os.replace(physical,actual);physical.symlink_to(actual)
    with self.assertRaises((ValueError,OSError)):self.admit(session,values,out/"changed")
    self.assertTrue(session.failed)
 def test_competing_bad_lineage_precedes_new_source_and_output_use(self):
  with tempfile.TemporaryDirectory() as tmp:
   _,session,values,_,physical,out=self.fixture(tmp);physical.write_bytes(b"also changed")
   wrong=list(values);wrong[2]="9"*64
   with self.assertRaisesRegex(ValueError,"lineage differs"):self.admit(session,wrong,out/"bad")
 def test_driver_failure_is_not_retried_or_replaced_by_fresh_admission(self):
  for driver in drivers:
   with self.subTest(driver=driver.__file__),tempfile.TemporaryDirectory() as tmp:
    _,session,_,_,_,_=self.fixture(tmp);failure=ValueError("original request refused")
    with mock.patch.object(driver,"_run",side_effect=failure) as invoke:
     with self.assertRaises(ValueError) as caught:driver.run(*([Path(tmp)]*10),session=session)
     self.assertIs(caught.exception,failure)
     with self.assertRaisesRegex(ValueError,"not live"):driver.run(*([Path(tmp)]*10),session=session)
     self.assertEqual(invoke.call_count,1)
 def test_session_cannot_select_the_native_child_in_the_parent_process(self):
  for driver in drivers:
   with self.subTest(driver=driver.__file__),mock.patch.object(driver,"run") as run:
    with self.assertRaisesRegex(ValueError,"only the parent driver"):
     driver.run_in_session(object(),["--compiler-root",str(ARGS.compiler_root),
      "--child","/unused/request.json","--request-sha256","3"*64])
    run.assert_not_called()
 def test_complete_original_source_inverse_and_native_child_bodies(self):
  proof=json.loads((Path(__file__).parent/"SOURCE_INVERSE.json").read_bytes())
  self.assertFalse(proof["native_qualification_transferred"]);self.assertFalse(proof["complete_default_graph_passed"])
  for row in proof["files"]:
   old=(ROOT/row["original_path"]).read_bytes();new=(ROOT/row["current_path"]).read_bytes()
   self.assertEqual(stamp(old),row["original"]);self.assertEqual(stamp(new),row["current"])
   text=new.decode()
   for before,after in reversed(row["changes"]):
    self.assertEqual(text.count(after),1);text=text.replace(after,before,1)
   self.assertEqual(text.encode(),old)
   if row["current_path"].endswith(("run_current_consumer.py","run_current_source_slot_bridge.py")):
    self.assertEqual(function(old,"child"),function(new,"child"))
    before=function(old,"run");after=function(new,"_run")
    after=after.replace("def _run(","def run(",1).replace(", *, session=None):\n","):\n",1)
    after=after.replace("context = a.current_context(root, baseline, baseline_sha, generations, generations_sha, output, session)",
     "context = a.CurrentG3(root, baseline, baseline_sha, generations, generations_sha, output)",1)
    after=after.replace('            "lineage_admission": ("fresh-complete" if session is None else "same-construction-full-recheck"),\n',"",1)
    self.assertEqual(after,before)
 def test_original_context_evidence_and_product_admission_are_unchanged(self):
  proof=json.loads((Path(__file__).parent/"SOURCE_INVERSE.json").read_bytes())
  row=next(x for x in proof["files"] if x["current_path"].endswith("current_consumer_admission.py"))
  old=(ROOT/row["original_path"]).read_bytes();new=(ROOT/row["current_path"]).read_bytes()
  new=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',new)
  new=source_before_context_read_boundary(new)
  for name in ("EvidenceTree","CurrentG3","bind_owner","admit_consumer","admit_bridge",
   "validate_child","reconcile_compile","reconcile_packer"):
   self.assertEqual(function(old,name),function(new,name),name)
  self.assertEqual(a.BUDGETS,{"wall_seconds":20,"CPU_seconds":10,"cleanup_seconds":3})
if __name__=="__main__":
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ConstructionSessionControls))
 if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
  raise SystemExit("all construction-session controls must actually execute")
 raise SystemExit(0 if result.wasSuccessful() else 1)
