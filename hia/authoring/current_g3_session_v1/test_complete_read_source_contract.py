#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete source inverses for the ordered full-read successor; native calls zero."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import sys
import types
import unittest
ROOT=Path(__file__).resolve().parents[2]
def module(name,path):
 value=types.ModuleType(name);value.__file__=str(path);sys.modules[name]=value
 exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),value.__dict__)
 return value
registry=module('_complete_read_registry_controls',ROOT/'authoring/current_registry_source_v2/source_controls.py')
fresh=module('_complete_read_profile_controls',ROOT/'authoring/current_g3_fresh_profile_v1/source_controls.py')
def context_inverse(raw):
 source=(ROOT/'authoring/current_g3_session_v1/source_controls.py').read_bytes()
 nodes=[node for node in ast.parse(source).body if isinstance(node,ast.FunctionDef)
        and node.name=='source_before_context_read_boundary']
 if len(nodes)!=1:raise ValueError('unique context inverse helper required')
 env={'stamp':lambda value:{'bytes':len(value),'sha256':hashlib.sha256(value).hexdigest()}}
 exec(compile(ast.Module(body=nodes,type_ignores=[]),'<reviewed-context-inverse>','exec',dont_inherit=True),env)
 return env['source_before_context_read_boundary'](raw)
def runtime_inverse(raw):
 source=(ROOT/'authoring/current_g3_session_v1/test_fork_read_worker_policy.py').read_bytes()
 nodes=[node for node in ast.parse(source).body if isinstance(node,ast.FunctionDef)
        and node.name=='source_before_runtime_read_pool']
 if len(nodes)!=1:raise ValueError('unique Runtime source inverse helper required')
 env={'hashlib':hashlib}
 exec(compile(ast.Module(body=nodes,type_ignores=[]),'<reviewed-runtime-inverse>','exec',dont_inherit=True),env)
 return env['source_before_runtime_read_pool'](raw)
def source_before_digest_witnesses(name, raw):
    """Admit the complete digest successor and restore only its reviewed edits."""
    path = ROOT / 'authoring/current_source_digest_v1/source_inverse.py'
    namespace = {'__file__': str(path)}
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), namespace)
    return namespace['restore'](name, raw)


class CompleteReadSourceContractControls(unittest.TestCase):
 def setUp(self):
  self.author=(ROOT/'authoring/current_registry_source_v2/integrate_source.py').read_text()
  self.inputs=(ROOT/'authoring/current_registry_source_v2/INPUTS.json').read_bytes()
 def inverse(self,source=None,raw=None):
  source,raw=registry.inverse_source_byte_author(
   self.author if source is None else source,self,self.inputs if raw is None else raw)
  return registry.inverse_complete_read_author(source,self,raw)
 def test_complete_author_and_input_inverse_are_exact_106c(self):
  source,raw=self.inverse()
  self.assertEqual(len(source.encode()),52336)
  self.assertEqual(hashlib.sha256(source.encode()).hexdigest(),'0e207cb2f4a249a0882473150601e098e3da8ce6bd6d20b985af8dc609eabedc')
  self.assertEqual(len(raw),144554)
  self.assertEqual(hashlib.sha256(raw).hexdigest(),'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98')
  self.assertNotEqual(source,self.author);self.assertNotEqual(raw,self.inputs)
 def test_all_new_declaration_and_author_mutations_refuse(self):
  for name in ('INPUTS_PIN','CHANGED','EXTRA_RETAINED'):
   for changed in (self.author+'\n'+name+' = ()\n',self.author.replace(name+' = ',name+' = None # ',1)):
    with self.subTest(name=name),self.assertRaises((AssertionError,ValueError,SyntaxError)):
     self.inverse(source=changed)
  for changed in (self.author.replace('def inputs(','def changed_inputs(',1),
                  self.author.replace('capture.recheck()','pass # capture.recheck()',1)):
   with self.subTest(mutation=hashlib.sha256(changed.encode()).hexdigest()),self.assertRaises((AssertionError,ValueError,SyntaxError)):
    self.inverse(source=changed)
 def test_missing_extra_and_unreviewed_input_rows_refuse(self):
  value=json.loads(self.inputs)
  cases=[self.inputs+b'\n',bytearray(self.inputs)]
  for name in ('scripts/public_current_member_compiler.py',
               'authoring/current_g3_session_v1/test_ordered_context_boundary.py'):
   changed=copy.deepcopy(value);del changed['files'][name]
   cases.append((json.dumps(changed,sort_keys=True,indent=2)+'\n').encode())
  changed=copy.deepcopy(value);changed['files']['unreviewed.py']={'bytes':0,'sha256':'0'*64,'git_blob':'0'*40,'mode':420}
  cases.append((json.dumps(changed,sort_keys=True,indent=2)+'\n').encode())
  changed=copy.deepcopy(value);changed['changed_bound_paths'].remove('scripts/public_current_member_compiler.py')
  cases.append((json.dumps(changed,sort_keys=True,indent=2)+'\n').encode())
  for raw in cases:
   with self.subTest(kind=type(raw).__name__,size=len(raw)),self.assertRaises((AssertionError,ValueError,SyntaxError)):
    self.inverse(raw=raw)
 def test_fresh_g3_pin_inverse_restores_complete_106c(self):
  raw=source_before_digest_witnesses('scripts/public_hia_service_g3.py',(ROOT/'scripts/public_hia_service_g3.py').read_bytes())
  prior=fresh.source_before_complete_read_pools(raw)
  self.assertEqual(len(prior),60375)
  self.assertEqual(hashlib.sha256(prior).hexdigest(),'41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411')
  self.assertNotEqual(raw,prior)
  restored=fresh.source_before_frozen_file_reads(prior)
  self.assertEqual(hashlib.sha256(restored).hexdigest(),'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f')
 def test_fresh_pin_inverse_refuses_old_mutable_omitted_or_repeated_fields(self):
  raw=source_before_digest_witnesses('scripts/public_hia_service_g3.py',(ROOT/'scripts/public_hia_service_g3.py').read_bytes())
  line=next(x for x in raw.splitlines(keepends=True) if b"'current_consumer_admission.py': " in x)
  for changed in (bytearray(raw),raw+b'\n',raw.replace(line,b'',1),raw.replace(line,line+line,1),
                  fresh.source_before_complete_read_pools(raw)):
   with self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):
    fresh.source_before_complete_read_pools(changed)
 def test_complete_session_source_inverse_restores_every_original_byte(self):
  relation=json.loads((ROOT/'authoring/current_g3_session_v1/SOURCE_INVERSE.json').read_bytes())
  self.assertEqual(len(relation['files']),5)
  self.assertFalse(relation['native_qualification_transferred'])
  for row in relation['files']:
   current=(ROOT/row['current_path']).read_bytes()
   self.assertEqual({'bytes':len(current),'sha256':hashlib.sha256(current).hexdigest()},row['current'])
   restored=current.decode()
   for before,after in reversed(row['changes']):
    self.assertEqual(restored.count(after),1)
    restored=restored.replace(after,before,1)
   original=(ROOT/row['original_path']).read_bytes()
   self.assertEqual(restored.encode(),original)
 def test_context_inverse_preserves_complete_reviewed_source(self):
  raw=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(ROOT/'scripts/service_current_g3/current_consumer_admission.py').read_bytes())
  restored=context_inverse(raw)
  self.assertEqual({'bytes':len(restored),'sha256':hashlib.sha256(restored).hexdigest()},{'bytes': 75291, 'sha256': '7f1198cdc17854130fd67b0087512a4bf0c9a23d9919328f350e9337a4d39f51'})
  before=b"        for capture in self.captures:\n            capture.recheck()\n        require(self.chain.snapshot(self.observer, self.selection)[0] == self.pins,\n                \"admitted compiler inventory changed\")\n        require(driver_snapshot(self.selection, self.observer)[0] == self.driver_pins,\n                \"current consumer driver inventory changed\")\n"
  after=b"        # No successful context leaves this boundary until every original read\n        # and both fresh source snapshots have completed in their original order.\n        with context_read_boundary(self.captures):\n            for capture in self.captures:\n                capture.recheck()\n            require(self.chain.snapshot(self.observer, self.selection)[0] == self.pins,\n                    \"admitted compiler inventory changed\")\n            require(driver_snapshot(self.selection, self.observer)[0] == self.driver_pins,\n                    \"current consumer driver inventory changed\")\n"
  self.assertEqual(restored.count(before),1)
  self.assertEqual(restored.replace(before,after,1),raw)
  relation=json.loads((ROOT/'authoring/current_g3_session_v1/SOURCE_INVERSE.json').read_bytes())
  row=next(row for row in relation['files'] if row['current_path'].endswith('current_consumer_admission.py'))
  original=(ROOT/row['original_path']).read_bytes()
  def context(text):
   node=next(node for node in ast.parse(text).body if isinstance(node,ast.ClassDef) and node.name=='CurrentG3')
   return ast.get_source_segment(text.decode(),node)
  self.assertEqual(context(restored),context(original))
 def test_context_inverse_refuses_mutable_missing_repeated_and_foreign_bytes(self):
  raw=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(ROOT/'scripts/service_current_g3/current_consumer_admission.py').read_bytes())
  after=b"        # No successful context leaves this boundary until every original read\n        # and both fresh source snapshots have completed in their original order.\n        with context_read_boundary(self.captures):\n            for capture in self.captures:\n                capture.recheck()\n            require(self.chain.snapshot(self.observer, self.selection)[0] == self.pins,\n                    \"admitted compiler inventory changed\")\n            require(driver_snapshot(self.selection, self.observer)[0] == self.driver_pins,\n                    \"current consumer driver inventory changed\")\n"
  for changed in (bytearray(raw),raw+b'\n',raw.replace(after,b'',1),
                  raw.replace(after,after+after,1),context_inverse(raw),
                  raw.replace(b'class CurrentG3:',b'class ForeignG3:',1)):
   with self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):
    context_inverse(changed)
 def test_context_control_inverse_retains_all_original_fourteen_methods(self):
  raw=source_before_digest_witnesses('authoring/current_g3_session_v1/source_controls.py',(ROOT/'authoring/current_g3_session_v1/source_controls.py').read_bytes())
  text=raw.decode()
  nodes=[node for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)
         and node.name=='source_before_context_read_boundary']
  self.assertEqual(len(nodes),1)
  helper=ast.get_source_segment(text,nodes[0])+'\n\n'
  self.assertEqual(text.count(helper),1)
  text=text.replace(helper,'',1)
  call="  new=source_before_context_read_boundary(new)\n"
  self.assertEqual(text.count(call),1)
  text=text.replace(call,'',1)
  self.assertEqual(len(text.encode()),12906)
  self.assertEqual(hashlib.sha256(text.encode()).hexdigest(),'170441be8c5fa8d62b5b1e1afd54ba93ff8f9f61f0a3a298412b461c82c46f83')
  clazz=next(node for node in ast.parse(text).body if isinstance(node,ast.ClassDef) and node.name=='ConstructionSessionControls')
  self.assertEqual(len([node for node in clazz.body if isinstance(node,ast.FunctionDef) and node.name.startswith('test_')]),14)
 def test_retained_control_inverse_retains_all_original_eighteen_methods(self):
  raw=source_before_digest_witnesses('authoring/current_g3_session_v1/test_retained_evidence_bytes.py',(ROOT/'authoring/current_g3_session_v1/test_retained_evidence_bytes.py').read_bytes())
  text=raw.decode()
  call="  current=legacy.source_before_context_read_boundary(current)\n"
  self.assertEqual(text.count(call),1)
  restored=text.replace(call,'',1)
  self.assertEqual(len(restored.encode()),12424)
  self.assertEqual(hashlib.sha256(restored.encode()).hexdigest(),'8297aa5d39e7745fd5d79df6a9d9fd4a2f01a1ee2136bd1e272bc357db5932e8')
  clazz=next(node for node in ast.parse(restored).body if isinstance(node,ast.ClassDef) and node.name=='RetainedEvidenceControls')
  self.assertEqual(len([node for node in clazz.body if isinstance(node,ast.FunctionDef) and node.name.startswith('test_')]),18)
 def test_runtime_source_inverse_restores_entire_frozen_public_compiler(self):
  raw=source_before_digest_witnesses('scripts/public_current_member_compiler.py',(ROOT/'scripts/public_current_member_compiler.py').read_bytes())
  restored=runtime_inverse(raw)
  self.assertEqual(len(restored),36528)
  self.assertEqual(hashlib.sha256(restored).hexdigest(),'17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f')
  self.assertEqual(restored,(ROOT/'authoring/current_g3_session_v1/runtime_source_reference/public_current_member_compiler_106c.py').read_bytes())
  source=(ROOT/'authoring/current_g3_session_v1/test_fork_read_worker_policy.py').read_bytes()
  node=next(node for node in ast.parse(source).body if isinstance(node,ast.FunctionDef) and node.name=='source_before_runtime_read_pool')
  assignments=[item for item in node.body if isinstance(item,ast.Assign) and any(isinstance(target,ast.Name) and target.id=='changes' for target in item.targets)]
  self.assertEqual(len(assignments),1)
  changes=ast.literal_eval(assignments[0].value)
  self.assertEqual(len(changes),5)
  for before,after in changes:
   self.assertEqual(restored.count(before),1)
   restored=restored.replace(before,after,1)
  self.assertEqual(restored,raw)
 def test_runtime_source_inverse_refuses_mutable_old_and_unreviewed_edits(self):
  raw=source_before_digest_witnesses('scripts/public_current_member_compiler.py',(ROOT/'scripts/public_current_member_compiler.py').read_bytes())
  anchor=b'def read_runtime_source_member('
  for changed in (bytearray(raw),raw+b'\n',runtime_inverse(raw),
                  raw.replace(anchor,b'def changed_runtime_source_member(',1),
                  raw.replace(b'class CurrentPublicCompiler:',b'class OtherPublicCompiler:',1)):
   with self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):
    runtime_inverse(changed)
 def test_fork_control_inverse_retains_all_original_eight_methods(self):
  text=source_before_digest_witnesses('authoring/current_g3_session_v1/test_fork_read_worker_policy.py',(ROOT/'authoring/current_g3_session_v1/test_fork_read_worker_policy.py').read_bytes()).decode()
  nodes=[node for node in ast.parse(text).body if isinstance(node,ast.FunctionDef) and node.name=='source_before_runtime_read_pool']
  self.assertEqual(len(nodes),1)
  helper=ast.get_source_segment(text,nodes[0])+'\n\n\n'
  self.assertEqual(text.count(helper),1)
  restored=text.replace(helper,'',1)
  after="            raw = (ROOT / path).read_bytes()\n            if path == 'scripts/public_current_member_compiler.py':\n                raw = source_before_runtime_read_pool(raw)\n            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)\n"
  before="            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), digest)\n"
  self.assertEqual(restored.count(after),1)
  restored=restored.replace(after,before,1)
  self.assertEqual(len(restored.encode()),12156)
  self.assertEqual(hashlib.sha256(restored.encode()).hexdigest(),'757dd4ea7cf252e139c13b09993c8571ba4b945a498e5d52682a06a241e370b1')
  clazz=next(node for node in ast.parse(restored).body if isinstance(node,ast.ClassDef) and node.name=='ForkReadWorkerPolicyControls')
  self.assertEqual(len([node for node in clazz.body if isinstance(node,ast.FunctionDef) and node.name.startswith('test_')]),8)
if __name__=='__main__':
 suite=unittest.defaultTestLoader.loadTestsFromTestCase(CompleteReadSourceContractControls)
 result=unittest.TextTestRunner(verbosity=2).run(suite)
 raise SystemExit(0 if result.testsRun==13 and result.wasSuccessful() and not (
  result.skipped or result.expectedFailures or result.unexpectedSuccesses) else 1)
