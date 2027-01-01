#!/usr/bin/env python3
"""Actual bounded process controls for one ordered context boundary; native zero."""
import ast,contextlib,json,multiprocessing,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest import mock
R=Path(__file__).resolve().parents[3]
D=Path(__file__).parent/'runtime_source_reference/current_consumer_admission_runtime_predecessor.py'
def module(name,path):
 m=types.ModuleType(name);m.__file__=str(path);sys.modules[name]=m
 exec(compile(path.read_bytes(),str(path),'exec'),m.__dict__);return m
original=module('_ordered_queue_original_controls',R/'hia/authoring/current_g3_session_v1/test_parallel_frozen_reads.py')
a,selection=original.a,original.selection
FrozenFile=selection.FrozenFile
PARENT=os.getpid();ENTERED=None;RELEASE=None
def capture(path,limit):
 if os.getpid()!=PARENT and ENTERED is not None and path.name=='a.bin':
  ENTERED.set()
  if not RELEASE.wait(3):raise RuntimeError('bounded controlled read was not released')
 return original.traced_capture(path,limit)
def result(call):
 try:call()
 except BaseException as error:return type(error),str(error)
 return None,None
def source_before_digest_witnesses(name, raw):
    """Admit the complete digest successor and restore only its reviewed edits."""
    path = R / 'hia/authoring/current_source_digest_v1/source_inverse.py'
    namespace = {'__file__': str(path)}
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), namespace)
    return namespace['restore'](name, raw)


class ContextQueueControls(unittest.TestCase):
 @contextlib.contextmanager
 def fixture(self,gate=False):
  global ENTERED,RELEASE
  ENTERED=multiprocessing.get_context('fork').Event() if gate else None
  RELEASE=multiprocessing.get_context('fork').Event() if gate else None
  helper=original.FrozenFileProcessControls()
  with tempfile.TemporaryDirectory() as temporary,mock.patch.object(selection,'capture_file',capture):
   captures,ordered,batches,trees,pool=helper.fixture(temporary,large=True,trace=False)
   try:yield helper,captures,ordered,batches,trees,pool
   finally:
    if RELEASE is not None:RELEASE.set()
    helper.close_and_assert(pool);helper.doCleanups()
    self.assertIsNone(pool._defer);self.assertIsNone(pool._defer_bound)
    ENTERED=RELEASE=None
 def run_boundary(self,captures,tail=lambda:None):
  with a.context_read_boundary(captures):
   for item in captures:item.recheck()
   tail()
 def expected(self,files,trees):
  return sorted([(str(item.path),len(item.raw)) for item in files]+
   [(str(t.original.root/name),size) for t in trees for name,_identity,size,_sha,_raw in t.rows])
 def test01_every_byte_empty_large_duplicate_twice_and_no_pending(self):
  with self.fixture() as(h,files,ordered,_batches,trees,pool):
   for _ in range(2):self.run_boundary((*ordered,*trees))
   rows=h.trace_rows()
   self.assertEqual(sorted((r['path'],r['bytes']) for r in rows),sorted(self.expected(files,trees)*2))
   self.assertTrue(all(r['pid']!=PARENT for r in rows));self.assertIsNone(pool._defer)
   self.assertEqual(len(pool.executor._processes),4)
 def test02_parent_snapshot_overlaps_bounded_original_read_but_returns_after_collection(self):
  with self.fixture(gate=True) as(h,files,ordered,_batches,trees,pool):
   tail=[]
   def snapshot():
    self.assertTrue(ENTERED.wait(2));tail.append('original-parent-snapshot');RELEASE.set()
   self.run_boundary((*ordered,*trees),snapshot)
   self.assertEqual(tail,['original-parent-snapshot'])
   self.assertEqual(sorted((r['path'],r['bytes']) for r in h.trace_rows()),self.expected(files,trees))
   self.assertFalse(pool.active)
 def test03_earlier_frozen_bytes_win_over_later_inventory(self):
  with self.fixture() as(_h,files,ordered,_batches,trees,_pool):
   files[0].path.write_bytes(b'First');(trees[0].original.root/'extra').write_bytes(b'extra')
   expected=result(files[0].recheck)
   self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees))),expected)
 def test04_earlier_frozen_bytes_win_over_later_retained_binding(self):
  with self.fixture() as(_h,files,ordered,_batches,trees,_pool):
   files[0].path.write_bytes(b'First');trees[0].rows=tuple(list(trees[0].rows))
   self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees))),result(files[0].recheck))
 def test05_earlier_tree_bytes_win_over_later_tree_inventory(self):
  with self.fixture() as(_h,_files,ordered,_batches,trees,_pool):
   path=trees[0].original.root/'complete.bin';path.write_bytes(b'changed')
   expected=result(trees[0].original.recheck)
   (trees[1].original.root/'extra').write_bytes(b'extra')
   self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees))),expected)
 def test06_earlier_bytes_win_over_parent_snapshot_and_all_later_submissions_finish(self):
  with self.fixture() as(h,files,ordered,_batches,trees,pool):
   files[0].path.write_bytes(b'First')
   def tail():raise ValueError('original late snapshot refusal')
   self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees),tail)),result(files[0].recheck))
   paths={r['path'] for r in h.trace_rows() if r['pid']!=PARENT}
   self.assertTrue(all(str(t.original.root/'complete.bin') in paths for t in trees))
   self.assertTrue(pool.failed)
 def test07_healthy_reads_preserve_parent_exception_and_stop_parent_order(self):
  with self.fixture() as(h,files,ordered,_batches,trees,pool):
   calls=[]
   def snapshots():
    calls.append('chain');raise ValueError('original first snapshot refusal')
    calls.append('driver')
   self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees),snapshots)),(ValueError,'original first snapshot refusal'))
   self.assertEqual(calls,['chain']);self.assertEqual(sorted((r['path'],r['bytes']) for r in h.trace_rows()),self.expected(files,trees))
   self.assertTrue(pool.failed)
 def test08_deferred_frozen_witness_refusal_stays_before_later_snapshot_error(self):
  with self.fixture() as(_h,_files,ordered,batches,trees,_pool):
   item,path,raw,identity=batches[0].rows[-2]
   object.__setattr__(item,'raw',bytearray(raw))
   def tail():raise ValueError('later snapshot')
   self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees),tail)),(ValueError,'original frozen-file witness binding changed'))
 def test09_prior_read_failure_wins_over_later_submit_failure(self):
  with self.fixture() as(_h,files,ordered,_batches,trees,pool):
   files[0].path.write_bytes(b'First');expected=result(files[0].recheck)
   real=pool.executor.submit;futures=[]
   def submit(function,*args):
    if function is a._read_complete_slice:raise RuntimeError('later submission refused')
    future=real(function,*args);futures.append(future);return future
   with mock.patch.object(pool.executor,'submit',submit):
    self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees))),expected)
   self.assertTrue(futures and all(f.done() for f in futures))
 def test10_submit_failure_collects_original_prefix_and_stops_later_parent_steps(self):
  with self.fixture() as(_h,_files,ordered,_batches,trees,pool):
   real=pool.executor.submit;futures=[];tail=[]
   def submit(function,*args):
    if function is a._read_complete_slice:raise RuntimeError('submission refused')
    f=real(function,*args);futures.append(f);return f
   with mock.patch.object(pool.executor,'submit',submit):
    self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees),lambda:tail.append('bad'))),(RuntimeError,'submission refused'))
   self.assertFalse(tail);self.assertTrue(futures and all(f.done() for f in futures));self.assertTrue(pool.failed)
 def test11_changed_deferral_binding_after_submit_collects_every_submitted_future(self):
  with self.fixture() as(_h,_files,ordered,_batches,trees,pool):
   real=pool.executor.submit;futures=[]
   def submit(function,*args):
    f=real(function,*args);futures.append(f);pool._defer=object();return f
   with mock.patch.object(pool.executor,'submit',submit):
    kind,message=result(lambda:self.run_boundary((*ordered,*trees)))
   self.assertIs(kind,ValueError);self.assertEqual(message,'complete evidence read pool is not live in its original owner')
   self.assertTrue(futures and all(f.done() for f in futures));self.assertTrue(pool.failed)
 def test12_non_frozen_parent_refusal_keeps_original_prefix_failure(self):
  with self.fixture() as(_h,files,ordered,_batches,trees,_pool):
   calls=[];files[0].path.write_bytes(b'First')
   class OriginalCapture:
    def recheck(self):calls.append('intervening');raise ValueError('intervening original refusal')
   self.assertEqual(result(lambda:self.run_boundary((*ordered,OriginalCapture(),*trees))),result(files[0].recheck))
   self.assertEqual(calls,[])
 def test13_nested_boundary_rejected_and_submitted_prefix_collected(self):
  with self.fixture() as(h,files,ordered,_batches,trees,pool):
   def tail():
    with pool.ordered_context_boundary():pass
   kind,message=result(lambda:self.run_boundary((*ordered,*trees),tail))
   self.assertIs(kind,ValueError);self.assertIn('must not overlap',message)
   self.assertEqual(sorted((r['path'],r['bytes']) for r in h.trace_rows()),self.expected(files,trees))
 def test14_baseexception_parent_is_not_swallowed_and_reads_finish(self):
  with self.fixture() as(h,files,ordered,_batches,trees,_pool):
   def tail():raise KeyboardInterrupt('bounded test interruption')
   self.assertEqual(result(lambda:self.run_boundary((*ordered,*trees),tail)),(KeyboardInterrupt,'bounded test interruption'))
   self.assertEqual(sorted((r['path'],r['bytes']) for r in h.trace_rows()),self.expected(files,trees))
 def test15_actual_context_function_keeps_both_fresh_parent_snapshots(self):
  with self.fixture() as(h,files,ordered,_batches,trees,_pool):
   c=object.__new__(a.CurrentG3);c.root=Path('/source');c.baseline=trees[0].original.root;c.generations=trees[1].original.root
   c.baseline_sha='0'*64;c.generations_sha='1'*64;c.pins=b'p';c.driver_pins=b'd';c.corpus=b'c';c.selected=b's';c.images={}
   c._bound_state=(c.root,c.baseline,c.generations,c.baseline_sha,c.generations_sha,c.pins,c.driver_pins,c.corpus,c.selected,())
   c.captures=(*ordered,*trees);calls=[];c.observer=object();c.selection=selection
   c.chain=types.SimpleNamespace(snapshot=lambda observer,sel:(calls.append('chain') or c.pins,()))
   with mock.patch.object(a,'driver_snapshot',side_effect=lambda sel,observer:(calls.append('driver') or c.driver_pins,())):c.recheck()
   self.assertEqual(calls,['chain','driver']);self.assertEqual(sorted((r['path'],r['bytes']) for r in h.trace_rows()),self.expected(files,trees))
 def test16_no_pool_keeps_arbitrary_capture_order_and_iterable(self):
  calls=[]
  class Capture:
   def __init__(self,name):self.name=name
   def recheck(self):calls.append(self.name)
  def items():
   for name in ('first','second'):yield Capture(name)
  self.run_boundary(items(),lambda:calls.append('snapshot'))
  self.assertEqual(calls,['first','second','snapshot'])
 def test17_all_original_worker_functions_byte_exact(self):
  old=(D).read_text()
  new=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(R/'hia/scripts/service_current_g3/current_consumer_admission.py').read_bytes()).decode()
  for name in ('_initialize_complete_reads','_read_complete_slice','_read_complete_frozen_slice','_read_complete_sources'):
   l=next(n for n in ast.parse(old).body if isinstance(n,ast.FunctionDef) and n.name==name)
   r=next(n for n in ast.parse(new).body if isinstance(n,ast.FunctionDef) and n.name==name)
   self.assertEqual(ast.get_source_segment(old,l),ast.get_source_segment(new,r))
 def test18_close_inside_boundary_refused_after_all_submissions_collected(self):
  with self.fixture() as(h,files,ordered,_batches,trees,pool):
   kind,message=result(lambda:self.run_boundary((*ordered,*trees),pool.close))
   self.assertIs(kind,ValueError);self.assertIn('must finish before closing',message)
   self.assertEqual(sorted((r['path'],r['bytes']) for r in h.trace_rows()),self.expected(files,trees))
if __name__=='__main__':unittest.main(argv=[sys.argv[0]],verbosity=2)
