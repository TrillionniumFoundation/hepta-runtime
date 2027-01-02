#!/usr/bin/env python3
"""Absolute-name indexing controls. Complete original reads and failures remain."""
import ast,contextlib,hashlib,json,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest import mock
R=Path(__file__).resolve().parents[3]
D=Path(__file__).parent/'runtime_source_reference/current_consumer_admission_runtime_predecessor.py'
def module(name,path):
 m=types.ModuleType(name);m.__file__=str(path);sys.modules[name]=m
 exec(compile(path.read_bytes(),str(path),'exec'),m.__dict__);return m
legacy=module('_absolute_original_test_support',R/'hia/authoring/current_g3_session_v1/source_controls.py')
a,selection=legacy.a,legacy.selection
old=module('_absolute_old_admission',D)
CAPTURE=selection.capture_file
PARENT=os.getpid();TRACE=None
def traced_capture(path,limit):
 item=CAPTURE(path,limit)
 if TRACE is not None:
  line=(json.dumps({'pid':os.getpid(),'path':str(path),'bytes':len(item.raw)})+'\n').encode()
  fd=os.open(TRACE/(str(os.getpid())+'.jsonl'),os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
  try:assert os.write(fd,line)==len(line)
  finally:os.close(fd)
 return item
def outcome(call):
 try:call()
 except (ValueError,OSError,RuntimeError) as error:return type(error).__name__,str(error)
 return 'accepted',None
class AbsoluteMemberControls(unittest.TestCase):
 @contextlib.contextmanager
 def fixture(self):
  global TRACE
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);TRACE=root/'trace';TRACE.mkdir()
   trees=[]
   for label in ('baseline','generations'):
    folder=root/label;folder.mkdir()
    names=['a-b','a/z','aa/z','b','empty']+['f%03d.bin'%i for i in range(60)]
    for i,name in enumerate(names):
     path=folder/name;path.parent.mkdir(exist_ok=True,parents=True)
     raw=b'' if name=='empty' else b'z'*((1<<20)+19) if i==64 else name.encode()
     path.write_bytes(raw);path.chmod(0o600)
    trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(folder,selection)))
   with mock.patch.object(selection,'capture_file',traced_capture):
    pool=a.CompleteEvidenceReadPool(tuple(trees),4)
    for p in TRACE.iterdir():p.unlink()
    try:yield root,tuple(trees),pool
    finally:
     processes=tuple((pool.executor._processes or {}).values());pool.close()
     self.assertTrue(all(p.exitcode is not None and not p.is_alive() for p in processes))
     self.assertFalse(pool.active)
 def test01_expected_paths_match_complete_original_projection(self):
  with self.fixture() as (_,trees,pool):
   for i,tree in enumerate(trees):
    self.assertIsInstance(tree.paths,tuple);self.assertTrue(all(type(x)is str for x in tree.paths))
    paths=tree.original._paths()
    positions={row[0]:n for n,row in enumerate(tree.rows)}
    old_indices=tuple(positions[p.relative_to(tree.original.root).as_posix()] for p in paths)
    absolute={path:n for n,path in enumerate(tree.paths)}
    self.assertEqual(old_indices,tuple(absolute[str(p)] for p in paths))
    self.assertEqual({p.relative_to(tree.original.root).as_posix() for p in paths},set(tree.original.files))
    self.assertEqual({str(p) for p in paths},set(tree.paths))
    self.assertIs(pool.path_inputs[i],tree.paths);tree.recheck()
 def test02_all_four_original_worker_functions_remain_exact(self):
  before=(D).read_text()
  after=legacy.source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(R/'hia/scripts/service_current_g3/current_consumer_admission.py').read_bytes()).decode()
  for name in ('_initialize_complete_reads','_read_complete_slice','_read_complete_frozen_slice','_read_complete_sources'):
   left=next(x for x in ast.parse(before).body if isinstance(x,ast.FunctionDef) and x.name==name)
   right=next(x for x in ast.parse(after).body if isinstance(x,ast.FunctionDef) and x.name==name)
   self.assertEqual(ast.get_source_segment(before,left),ast.get_source_segment(after,right))
 def test03_path_order_not_string_order_preserves_first_refusal(self):
  with self.fixture() as (_,trees,_pool):
   t=trees[0];reference=old.RetainedEvidenceBytes(old.EvidenceTree(t.original.root,selection))
   for name in ('a-b','a/z'):(t.original.root/name).write_bytes(b'x')
   expected=outcome(reference.recheck);actual=outcome(t.recheck)
   self.assertEqual(actual,expected);self.assertIn(str(t.original.root/'a/z'),actual[1])
 def test04_add_and_remove_keep_original_inventory_rejection(self):
  for mutation in ('add','remove'):
   with self.subTest(mutation=mutation),self.fixture() as (_,trees,_pool):
    t=trees[0];reference=old.RetainedEvidenceBytes(old.EvidenceTree(t.original.root,selection))
    if mutation=='add':(t.original.root/'extra').write_bytes(b'extra')
    else:(t.original.root/'empty').unlink()
    self.assertEqual(outcome(t.recheck),outcome(reference.recheck))
    self.assertEqual(outcome(t.recheck)[1],'admitted generation evidence file inventory changed')
 def test05_empty_directories_still_pass(self):
  with self.fixture() as (_,trees,_pool):
   (trees[0].original.root/'ordinary-empty').mkdir()
   trees[0].recheck()
 def test06_equal_path_tuple_rebinding_is_rejected(self):
  with self.fixture() as (_,trees,_pool):
   t=trees[0];t.paths=tuple(list(t.paths))
   with self.assertRaisesRegex(ValueError,'retained evidence byte binding changed'):t.recheck()
 def test07_pool_path_input_rebinding_is_rejected(self):
  with self.fixture() as (_,trees,pool):
   pool.path_inputs=tuple(list(pool.path_inputs))
   with self.assertRaisesRegex(ValueError,'complete evidence read pool is not live'):trees[0].recheck()
 def test08_cached_names_do_not_hide_original_metadata_edits(self):
  with self.fixture() as (_,trees,_pool):
   t=trees[0];name=next(iter(t.original.files));row=t.original.files[name]
   t.original.files[name]=(row[0],row[1], '0'*64)
   with self.assertRaisesRegex(ValueError,'retained original evidence tree binding changed'):t.recheck()
 def test09_duplicate_inventory_keeps_exact_original_pool_error(self):
  with self.fixture() as (_,trees,_pool):
   t=trees[0];paths=t.original._paths()
   with mock.patch.object(t.original,'_paths',return_value=paths+(paths[-1],)):
    with self.assertRaisesRegex(ValueError,'complete evidence reader inventory differs'):t.recheck()
 def test10_two_boundaries_read_every_byte_and_later_tail_changes_fail(self):
  with self.fixture() as (_,trees,_pool):
   for _ in range(2):
    for t in trees:t.recheck()
   observed=[json.loads(line) for p in TRACE.iterdir() for line in p.read_text().splitlines()]
   actual=sorted((x['path'],x['bytes']) for x in observed if x['pid']!=PARENT)
   expected=sorted([(str(t.original.root/name),size) for t in trees for name,_identity,size,_sha,_raw in t.rows]*2)
   self.assertEqual(actual,expected);self.assertTrue(any(n>1<<20 for _,n in actual));self.assertTrue(any(n==0 for _,n in actual))
   p=trees[1].original.root/'f059.bin'
   with p.open('r+b') as f:f.seek(-1,os.SEEK_END);f.write(b'Q')
   with self.assertRaisesRegex(ValueError,'original generation file bytes or custody changed'):trees[1].recheck()
if __name__=='__main__':
 unittest.main(argv=[sys.argv[0]],verbosity=2)
