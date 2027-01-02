#!/usr/bin/env python3
"""Actual cross-capture refusal order controls; no native calls."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path
R=Path(__file__).resolve().parents[3]
p=R/'hia/authoring/current_g3_session_v1/test_ordered_context_boundary.py'
q=types.ModuleType('_context_boundary_domain_original_controls');q.__file__=str(p);sys.modules[q.__name__]=q
exec(compile(p.read_bytes(),str(p),'exec'),q.__dict__)
class ContextBoundaryDomainControls(unittest.TestCase):
 def test_unknown_capture_is_not_called_after_an_earlier_original_refusal(self):
  observations=[]
  for queued in (False,True):
   helper=q.ContextQueueControls()
   with helper.fixture() as(_h,files,ordered,_batches,trees,_pool):
    calls=[];files[0].path.write_bytes(b'First')
    class OtherCapture:
     def recheck(self):calls.append('unexpected');raise ValueError('later arbitrary callback')
    captures=(*ordered,OtherCapture(),*trees)
    def call():
     if queued:helper.run_boundary(captures)
     else:
      for item in captures:item.recheck()
    kind,message=q.result(call);self.assertIs(kind,ValueError)
    observations.append(calls)
  self.assertEqual(observations,[[],[]])
 def test_missing_later_parallel_does_not_preempt_earlier_bytes(self):
  helper=q.ContextQueueControls()
  with helper.fixture() as(_h,files,ordered,batches,trees,_pool):
   original_first=ordered[0].parallel;original_first_bound=ordered[0]._parallel_bound
   original_tree=trees[0].parallel
   try:
    ordered[0].parallel=ordered[0]._parallel_bound=None
    files[0].path.write_bytes(b'First')
    del trees[0].parallel
    expected=q.result(files[0].recheck)
    actual=q.result(lambda:helper.run_boundary((ordered[0],trees[0])))
    self.assertEqual(actual,expected)
   finally:
    ordered[0].parallel=original_first;ordered[0]._parallel_bound=original_first_bound
    trees[0].parallel=original_tree
if __name__=='__main__':
 unittest.main(argv=[sys.argv[0]],verbosity=2)
