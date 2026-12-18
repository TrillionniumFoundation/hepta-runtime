# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original source, complete physical readback and captured execution controls.

Small subprocesses execute synthetic Python controls only, with no native HIA
compiler, target entry or executable mapping.
"""
from __future__ import annotations
import ast
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = ROOT / "authoring/current_authority_g3"
def load(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
driver=load("controller_source_controls",AUTHOR/"run_controller.py")
reader=load("controller_cache_reader_controls",AUTHOR/"cache_readback.py")
packing=load("controller_packing_reader_controls",AUTHOR/"packing_readback.py")
api=load("controller_public_api_controls",ROOT/"scripts/public_current_member_compiler.py")
ORIGINAL=(ROOT/"authoring/current_authority/qualify_controller.py").read_bytes()
pin=driver.pin

class CompleteOriginalControllerControls(unittest.TestCase):
    def test_complete_original_qualifier_inverse(self):
        current,proof=driver.derive(ORIGINAL);text=current.decode()
        for old,new in reversed(proof['edits']):
            self.assertEqual(text.count(new),1);text=text.replace(new,old,1)
        self.assertEqual(text.encode(),ORIGINAL)
        self.assertFalse(proof['native_execution_inferred_from_source'])
    def test_original_sixty_second_executor_and_snapshot_are_exact(self):
        current,proof=driver.derive(ORIGINAL)
        for name in ('execute','snapshot'):
            nodes=[next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==name)
                   for raw in (ORIGINAL,current)]
            self.assertEqual(ast.dump(nodes[0],include_attributes=False),ast.dump(nodes[1],include_attributes=False))
        self.assertTrue(proof['original_sixty_second_owner_ast_exact'])
        self.assertIn(b'process.wait(timeout=60)',current)
        self.assertNotIn(b'compiler.compiler',current)
    def test_original_semantic_corpus_and_eight_test_program_are_unchanged(self):
        current,proof=driver.derive(ORIGINAL)
        expected={'bytes':16804536,'sha256':'0fb2139e283d23c148a257c0967f93bc064a2ed2e3d8130455243ea7adf9886f'}
        self.assertEqual(ast.literal_eval(reader.assignment(current,'CORPUS')),expected)
        raw=(ROOT/packing.RETAINED/driver.TEST).read_bytes()
        profile=json.loads((ROOT/'authoring/current_authority/CONTROLLER_INPUTS.json').read_bytes())
        self.assertEqual(pin(raw),{k:profile['files'][packing.RETAINED+'/'+driver.TEST][k] for k in ('bytes','sha256')})
        tests=[n for n in ast.walk(ast.parse(raw)) if isinstance(n,ast.FunctionDef) and n.name.startswith('test_')]
        self.assertEqual(len(tests),8)
        self.assertTrue(proof['original_122_row_semantic_corpus_unchanged'])
        self.assertIn(b'"separate_nineteen_role_installation_qualified": False',current)
    def test_changed_budget_or_source_is_refused_before_execution(self):
        for raw in (ORIGINAL+b'\n',ORIGINAL.replace(b'timeout=60',b'timeout=61')):
            with self.subTest(pin=pin(raw)),self.assertRaises(ValueError):driver.derive(raw)

class CapturedControllerExecutionControls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
    def rows(self,first=b'VALUE = 41\n',second=b'from hia_native_loader import VALUE\nRESULT = VALUE + 1\n',last=b'from authority_native_harness import RESULT\nprint(RESULT)\n'):
        rows=[]
        for name,raw in zip(('hia_native_loader','authority_native_harness','__main__'),(first,second,last)):
            path=self.root/(name+'.py');path.write_bytes(raw);info=path.lstat()
            identity=tuple(getattr(info,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
            rows.append((name,str(path),raw,identity))
        return tuple(rows)
    def execute(self,rows):
        return subprocess.run(driver.captured_command(rows),capture_output=True,timeout=3,check=False)
    def test_exact_captured_imports_and_main_execute(self):
        r=self.execute(self.rows());self.assertEqual((r.returncode,r.stdout,r.stderr),(0,b'42\n',b''))
    def test_changed_source_refused_before_any_program_executes(self):
        rows=self.rows();Path(rows[1][1]).write_bytes(b'raise RuntimeError("unadmitted replacement ran")\n')
        r=self.execute(rows);self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b'')
        self.assertNotIn(b'unadmitted replacement ran',r.stderr)
    def test_same_bytes_replaced_inode_refused_before_execution(self):
        rows=self.rows();p=Path(rows[0][1]);q=p.with_suffix('.new');q.write_bytes(p.read_bytes());q.replace(p)
        r=self.execute(rows);self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b'')
    def test_mid_program_path_change_never_executes_replacement_source(self):
        target=self.root/'authority_native_harness.py'
        first=('from pathlib import Path\nPath('+repr(str(target))+').write_text(\'raise RuntimeError("replacement executed")\\n\')\nVALUE=41\n').encode()
        r=self.execute(self.rows(first=first));self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b'42\n')
        self.assertNotIn(b'replacement executed',r.stderr)
    def test_omitted_or_reordered_source_closure_is_refused(self):
        rows=self.rows()
        for changed in (rows[:2],tuple(reversed(rows)),list(rows)):
            with self.subTest(shape=type(changed)),self.assertRaises(ValueError):driver.captured_command(changed)

class PhysicalCacheReadbackControls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve();self.evidence=object.__new__(reader.CacheEvidence)
        self.evidence.api=api;self.evidence.files={};self.evidence.stamps={};self.evidence.inventories={}
    def test_same_length_evidence_change_is_refused(self):
        p=self.root/'receipt';p.write_bytes(b'original');self.evidence.read(p);p.write_bytes(b'changed!')
        with self.assertRaisesRegex(ValueError,'physical cache evidence'):self.evidence.read(p)
    def test_same_bytes_inode_replacement_is_refused(self):
        p=self.root/'output';p.write_bytes(b'whole output');self.evidence.read(p)
        q=self.root/'new';q.write_bytes(p.read_bytes());q.replace(p)
        with self.assertRaisesRegex(ValueError,'physical cache evidence'):self.evidence.read(p)
    def test_extra_or_missing_producer_file_is_refused(self):
        p=self.root/'receipt';p.write_bytes(b'original');self.evidence.inventory(self.root,{'receipt'})
        q=self.root/'foreign';q.write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError,'inventory differs'):self.evidence.inventory(self.root,{'receipt'})
        q.unlink();p.unlink()
        with self.assertRaisesRegex(ValueError,'inventory differs'):self.evidence.inventory(self.root,{'receipt'})
    def test_report_boolean_does_not_equal_a_count(self):
        self.assertFalse(reader.same({'count':True},{'count':1}))
    def test_original_assignment_must_be_unambiguous(self):
        with self.assertRaisesRegex(ValueError,'one complete original'):reader.assignment(b'ROW=1\nROW=2\n','ROW')

if __name__=='__main__':
    unittest.main(verbosity=2)
