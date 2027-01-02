#!/usr/bin/env python3
"""Physical equivalence controls; fixtures grant no native qualification."""
from pathlib import Path
import ast,json,os,tempfile,types,unittest
from unittest import mock
H=Path(__file__).resolve().parents[2]
legacy=types.ModuleType("_retained_bytes_previous_controls")
legacy.__file__=str(Path(__file__).with_name("source_controls.py"))
exec(compile(Path(legacy.__file__).read_bytes(),legacy.__file__,"exec"),legacy.__dict__)
a,selection=legacy.a,legacy.selection
def result(call):
 try:call()
 except (ValueError,OSError) as error:return type(error).__name__,str(error)
 return "accepted",None
class RetainedEvidenceControls(unittest.TestCase):
 def tree(self,root,large=False):
  root.mkdir();(root/"a.bin").write_bytes(b"first source")
  (root/"z.bin").write_bytes(b"z"*((1<<20)+17) if large else b"last source")
  (root/"empty").write_bytes(b"")
  for path in root.iterdir():path.chmod(0o600)
  original=a.EvidenceTree(root,selection)
  return original,a.RetainedEvidenceBytes(original)
 def context(self,root):
  left,lc=self.tree(root/"baseline");right,rc=self.tree(root/"generations")
  return types.SimpleNamespace(baseline=left.root,generations=right.root,captures=(left,right)),(lc,rc)
 def test_complete_bytes_and_inventory_are_reread(self):
  with tempfile.TemporaryDirectory() as tmp:
   old,new=self.tree(Path(tmp)/"tree",large=True);seen=[];capture=selection.capture_file
   def measured(path,limit):
    item=capture(path,limit);seen.append((Path(path).name,len(item.raw)));return item
   with mock.patch.object(selection,"capture_file",side_effect=measured):
    new.recheck();new.recheck()
   expected=[(name,row[1]) for name,row in sorted(old.files.items())]*2
   self.assertEqual(seen,expected);self.assertGreater(dict(seen)["z.bin"],1<<20)
 def test_original_physical_mutations_keep_identical_refusals(self):
  for change in ("bytes","restored_mtime","inode","mode","extra","missing","hardlink","symlink","fifo","grow","shrink","two_bad"):
   with self.subTest(change=change),tempfile.TemporaryDirectory() as tmp:
    old,new=self.tree(Path(tmp)/"tree");p=old.root/"a.bin"
    if change=="bytes":p.write_bytes(b"First source")
    elif change=="restored_mtime":
     before=p.stat();p.write_bytes(b"First source");os.utime(p,ns=(before.st_atime_ns,before.st_mtime_ns))
    elif change=="inode":
     other=old.root/"replacement";other.write_bytes(p.read_bytes());other.chmod(p.stat().st_mode&0o777);os.replace(other,p)
    elif change=="mode":p.chmod(0o640)
    elif change=="extra":(old.root/"extra").write_bytes(b"extra")
    elif change=="missing":p.unlink()
    elif change=="hardlink":os.link(p,old.root/"link")
    elif change=="symlink":
     other=old.root/"actual";os.replace(p,other);p.symlink_to(other)
    elif change=="fifo":os.mkfifo(old.root/"fifo")
    elif change=="grow":p.write_bytes(p.read_bytes()+b"more")
    elif change=="shrink":p.write_bytes(p.read_bytes()[:-1])
    else:p.write_bytes(b"First source");(old.root/"z.bin").write_bytes(b"Last source")
    expected=result(old.recheck);self.assertNotEqual(expected[0],"accepted")
    self.assertEqual(result(new.recheck),expected)
 def test_changed_tail_with_same_reported_identity_is_rejected(self):
  with tempfile.TemporaryDirectory() as tmp:
   old,new=self.tree(Path(tmp)/"tree",large=True);capture=selection.capture_file
   def corrupted(path,limit):
    item=capture(path,limit)
    if Path(path).name=="z.bin":return types.SimpleNamespace(identity=item.identity,raw=item.raw[:-1]+b"X")
    return item
   with mock.patch.object(selection,"capture_file",side_effect=corrupted):
    expected=result(old.recheck);self.assertNotEqual(expected[0],"accepted")
    self.assertEqual(result(new.recheck),expected)
 def test_retained_binding_substitution_is_refused(self):
  for field in ("original","source","rows"):
   with self.subTest(field=field),tempfile.TemporaryDirectory() as tmp:
    _,new=self.tree(Path(tmp)/"tree");setattr(new,field,object())
    with self.assertRaisesRegex(ValueError,"retained evidence byte binding changed"):new.recheck()
 def test_original_tree_metadata_substitution_is_refused(self):
  for field in ("root","selection","files"):
   with self.subTest(field=field),tempfile.TemporaryDirectory() as tmp:
    old,new=self.tree(Path(tmp)/"tree")
    setattr(old,field,{} if field=="files" else object())
    with self.assertRaisesRegex(ValueError,"original evidence tree binding changed"):new.recheck()
 def test_original_empty_directory_rule_is_preserved(self):
  with tempfile.TemporaryDirectory() as tmp:
   old,new=self.tree(Path(tmp)/"tree");(old.root/"empty-directory").mkdir()
   self.assertEqual(result(old.recheck),("accepted",None));self.assertEqual(result(new.recheck),("accepted",None))
   (old.root/"empty-directory/extra").write_bytes(b"extra")
   self.assertEqual(result(old.recheck),result(new.recheck))
 def test_two_complete_original_roots_are_required(self):
  for kind in ("missing","extra","duplicate","wrong-root"):
   with self.subTest(kind=kind),tempfile.TemporaryDirectory() as tmp:
    context,_=self.context(Path(tmp))
    if kind=="missing":context.captures=context.captures[:1]
    elif kind=="extra":
     other,_=self.tree(Path(tmp)/"other");context.captures=(*context.captures,other)
    elif kind=="duplicate":context.captures=(context.captures[0],context.captures[0])
    else:context.generations=Path(tmp)/"unselected"
    with self.assertRaisesRegex(ValueError,"complete baseline and generation"):a.retain_context_evidence(context)
 def test_retention_ceiling_keeps_full_original_reader(self):
  with tempfile.TemporaryDirectory() as tmp:
   context,_=self.context(Path(tmp));original=context.captures
   with mock.patch.object(a,"MAX_RETAINED_EVIDENCE_BYTES",0):
    captures,policy=a.retain_context_evidence(context)
   self.assertEqual(captures,original);self.assertEqual(policy[0],"complete-original-digest")
   (context.baseline/"a.bin").write_bytes(b"changed")
   with self.assertRaises((ValueError,OSError)):captures[0].recheck()
 def test_failed_retention_is_not_retried(self):
  with tempfile.TemporaryDirectory() as tmp:
   context,_=self.context(Path(tmp));original=context.captures;error=ValueError("original capture refused")
   with mock.patch.object(a,"RetainedEvidenceBytes",side_effect=error) as create:
    with self.assertRaises(ValueError) as caught:a.retain_context_evidence(context)
    self.assertIs(caught.exception,error);self.assertEqual(create.call_count,1)
   self.assertEqual(context.captures,original)
 def test_existing_retained_bytes_still_detect_physical_changes(self):
  with tempfile.TemporaryDirectory() as tmp:
   context,retained=self.context(Path(tmp));context.captures=retained
   captures,policy=a.retain_context_evidence(context)
   self.assertTrue(all(left is not right and left.original is right.original
    for left,right in zip(captures,retained)))
   self.assertEqual(policy[0],"complete-reread-exact-bytes")
   (context.generations/"z.bin").write_bytes(b"Last source")
   with self.assertRaises((ValueError,OSError)):captures[1].recheck()
 def test_session_capture_and_policy_substitution_is_refused(self):
  for field in ("captures","evidence_policy","context.captures"):
   with self.subTest(field=field),tempfile.TemporaryDirectory() as tmp:
    context,session,*_=legacy.ConstructionSessionControls.fixture(self,tmp)
    if field=="context.captures":context.captures=()
    else:setattr(session,field,())
    with self.assertRaisesRegex(ValueError,"session binding changed"):
     with session.request():self.fail("changed capture policy entered request")
 def test_equal_bytearray_rebinding_is_refused_before_read(self):
  with tempfile.TemporaryDirectory() as tmp:
   _,new=self.tree(Path(tmp)/"tree")
   replacement=tuple((name,identity,size,expected,bytearray(raw))
     for name,identity,size,expected,raw in new.rows)
   self.assertEqual(replacement,new.rows);self.assertIsNot(replacement,new.rows)
   new.rows=replacement
   with mock.patch.object(selection,"capture_file",wraps=selection.capture_file) as reads:
    with self.assertRaisesRegex(ValueError,"retained evidence byte binding changed"):new.recheck()
    reads.assert_not_called()
 def test_equal_container_rebinding_is_refused(self):
  for field in ("source","rows"):
   with self.subTest(field=field),tempfile.TemporaryDirectory() as tmp:
    _,new=self.tree(Path(tmp)/"tree");old=getattr(new,field);replacement=tuple(list(old))
    self.assertEqual(replacement,old);self.assertIsNot(replacement,old);setattr(new,field,replacement)
    with self.assertRaisesRegex(ValueError,"retained evidence byte binding changed"):new.recheck()
 def test_original_physical_identity_is_an_immutable_stat_tuple(self):
  with tempfile.TemporaryDirectory() as tmp:
   _,new=self.tree(Path(tmp)/"tree")
   for name,identity,size,expected,raw in new.rows:
    self.assertIs(type(identity),tuple);self.assertEqual(len(identity),9)
    self.assertTrue(all(type(value) is int for value in identity));self.assertIs(type(raw),bytes)
 def test_equal_session_capture_and_policy_rebinding_is_refused(self):
  for field in ("captures","evidence_policy","context.captures"):
   with self.subTest(field=field),tempfile.TemporaryDirectory() as tmp:
    context,session,*_=legacy.ConstructionSessionControls.fixture(self,tmp)
    obj,name=(context,"captures") if field=="context.captures" else (session,field)
    old=getattr(obj,name);replacement=tuple(list(old))
    self.assertEqual(replacement,old);self.assertIsNot(replacement,old);setattr(obj,name,replacement)
    with self.assertRaisesRegex(ValueError,"session binding changed"):
     with session.request():self.fail("equal rebind entered request")
 def test_each_new_session_recaptures_its_own_complete_witness(self):
  with tempfile.TemporaryDirectory() as tmp:
   context,first,*_,out=legacy.ConstructionSessionControls.fixture(self,tmp)
   previous=tuple(item for item in first.captures if type(item) is a.RetainedEvidenceBytes)
   self.assertEqual(len(previous),2);first.close()
   second_root=out.parent/"second-construction";second_root.mkdir()
   with mock.patch.object(selection,"capture_file",wraps=selection.capture_file) as reads:
    second=a.CurrentG3Session(context,second_root)
   current=tuple(item for item in second.captures if type(item) is a.RetainedEvidenceBytes)
   self.assertEqual(len(current),2)
   for old,new in zip(previous,current):
    self.assertIsNot(old,new);self.assertIs(old.original,new.original);self.assertIsNot(old.rows,new.rows)
    for name,identity,size,expected,raw in new.rows:
     self.assertTrue(any(call.args[0]==new.original.root/name for call in reads.call_args_list))
     self.assertIs(type(raw),bytes)
   with self.assertRaisesRegex(ValueError,"binding changed"):
    first.check_scope()
   second.close()
 def test_reference_classes_and_native_children_are_unchanged(self):
  current=(H/"scripts/service_current_g3/current_consumer_admission.py").read_bytes()
  current=legacy.source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',current)
  current=legacy.source_before_context_read_boundary(current)
  original=(H/"authoring/current_registry_source_v2/retained/scripts/service_current_g3/current_consumer_admission.py").read_bytes()
  for name in ("EvidenceTree","CurrentG3","bind_owner","admit_consumer","admit_bridge"):
   self.assertEqual(legacy.function(current,name),legacy.function(original,name),name)
  for name in ("run_current_consumer.py","run_current_source_slot_bridge.py"):
   current=(H/"scripts/service_current_g3"/name).read_bytes()
   original=(H/"authoring/current_registry_source_v2/retained/scripts/service_current_g3"/name).read_bytes()
   self.assertEqual(legacy.function(current,"child"),legacy.function(original,"child"))
 def test_mutable_capture_cannot_seed_retained_bytes(self):
  with tempfile.TemporaryDirectory() as tmp:
   old,_=self.tree(Path(tmp)/"tree");capture=selection.capture_file
   def mutable(path,limit):
    item=capture(path,limit);return types.SimpleNamespace(identity=item.identity,raw=bytearray(item.raw))
   with mock.patch.object(selection,"capture_file",side_effect=mutable):
    with self.assertRaisesRegex(ValueError,"immutable complete evidence bytes"):a.RetainedEvidenceBytes(old)
if __name__=="__main__":
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(RetainedEvidenceControls))
 if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
  raise SystemExit("all complete-byte controls must execute")
 raise SystemExit(0 if result.wasSuccessful() else 1)
