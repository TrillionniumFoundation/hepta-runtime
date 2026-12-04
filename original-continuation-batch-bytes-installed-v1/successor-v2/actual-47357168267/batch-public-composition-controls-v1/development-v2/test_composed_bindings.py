"""Exercise the two actual bindings together; workload evidence is a small fixture.

The full original shard/public modules, both profile implementations, original
export/admission and selected qualification assertions execute. Native/Rust
producers are replaced only in the test's evidence fixture; no original gate is
claimed. The existing 24, 8, 64 and 33 control sources remain byte-for-byte inputs.
"""
from pathlib import Path
import ast
from contextlib import ExitStack
import copy
import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).absolute().parent
WORK = ROOT.parent
PUBLIC_ROOT = WORK/'runtime-r9-public-pipeline-product-v1'
BATCH_ROOT = WORK/'runtime-batch-fixture-execution-profile-v1'


def load(name, path, expected):
    raw=path.read_bytes()
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==expected
    module=types.ModuleType(name);module.__file__=str(path);sys.modules[name]=module
    exec(compile(raw,str(path),'exec',dont_inherit=True),module.__dict__)
    return module


saved_argv=sys.argv[:]
try:
    sys.argv=[str(PUBLIC_ROOT/'test_public_original_binding.py'),'--implementation',str(PUBLIC_ROOT/'after')]
    original_tests=load('original_public_source_controls',PUBLIC_ROOT/'test_public_original_binding.py',
                        '20a7f65179928aa797f2fc4f3e75e71c7c00800d')
finally:
    sys.argv[:]=saved_argv
batch_tests=load('batch_fixture_source_controls',BATCH_ROOT/'test_batch_fixture_profile.py',
                  '57cf0bdc8c2243b81ba792d6fb6560c618e11a24')
batch=batch_tests.profile
public=original_tests.public
original=original_tests.original
view=original_tests.view
assert batch.view is view

# Reuse only the already retained small qualification fixture builder. Its three
# context-creation statements are replaced by an explicit held Binding parameter;
# the original 33-test source itself is not edited or executed as a test suite.
fixture_raw=(BATCH_ROOT/'test_batch_fixture_profile.py').read_text()
fixture_class=next(n for n in ast.parse(fixture_raw).body if isinstance(n,ast.ClassDef) and n.name=='Fixture')
fixture_function=next(n for n in fixture_class.body if isinstance(n,ast.FunctionDef) and n.name=='qualification_fixture')
assert ast.unparse(fixture_function.body[1])=='binding = self.binding()'
assert ast.unparse(fixture_function.body[2])=='binding.__enter__()'
assert ast.unparse(fixture_function.body[3])=='self.addCleanup(binding.__exit__, None, None, None)'
fixture_function.body=fixture_function.body[:1]+fixture_function.body[4:]
fixture_function.args.args.append(ast.arg(arg='binding'))
ast.fix_missing_locations(fixture_function)
fixture_namespace=dict(batch_tests.__dict__)
exec(compile(ast.Module(body=[fixture_function],type_ignores=[]),str(ROOT/'test_composed_bindings.py'),
             'exec',dont_inherit=True),fixture_namespace)
qualification_fixture=fixture_namespace['qualification_fixture']


class ComposedBindings(original_tests.Fixture):
    def setUp(self):
        self.saved_all_modules=sys.modules.copy();self.saved_all_paths=sys.path[:]
        self.addCleanup(self.restore_all)
        fixture=tempfile.TemporaryDirectory(prefix='batch-public-source-fixture-')
        self.addCleanup(fixture.cleanup)
        fixture_root=Path(fixture.name).resolve()
        old_source=original_tests.SOURCE
        old_files=original_tests.view_controls.fixture_files
        names=set(old_files())
        for name in names|{'scripts/hia_native_pipeline.py'}:
            target=fixture_root/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((old_source/name).read_bytes())
        for name in (*batch.ORIGINAL,*batch.SUPPORT,batch.PIPELINE_SOURCE):
            target=fixture_root/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((BATCH_ROOT/'before'/name).read_bytes())
            names.add(name)
        original_tests.SOURCE=fixture_root
        original_tests.view_controls.fixture_files=lambda: sorted(names)
        try:
            super().setUp()
        finally:
            original_tests.SOURCE=old_source
            original_tests.view_controls.fixture_files=old_files
        self.source_before=view.preparation.snapshot(self.source) if hasattr(view,'preparation') else batch.preparation.snapshot(self.source)
        self.source_stamps=batch.view.filesystem._identities(self.source,self.source_before)
        self.original_namespace=dict(self.pipeline.__dict__)

    def restore_all(self):
        sys.path[:]=self.saved_all_paths
        for name in tuple(sys.modules):
            if name not in self.saved_all_modules:sys.modules.pop(name)
        sys.modules.update(self.saved_all_modules)

    def arguments(self,phase='shard'):
        args=[phase,'--output',str(self.output),'--hepta',str(self.root),
              '--invocation',self.invocation,'--native-sha256',self.native_sha]
        if phase=='shard':args+=['--group','batch','--export',str(self.destination)]
        if phase=='collect':
            for group in sorted(batch.GROUPS):
                sha=self.p.digest(self.destination/self.pipeline.SHARD_SEAL) if group=='batch' else 'c'*64
                args+=['--shard-sha256',group+'='+sha]
        return args

    def enter(self,stack,phase='shard'):
        consumer=stack.enter_context(self.consumer())
        self.invoke()
        first=stack.enter_context(original.Binding(self.pipeline,consumer,self.arguments(phase)))
        second=stack.enter_context(batch.Binding(self.pipeline,self.source,self.output,self.inventory,self.arguments(phase)))
        self.assertIs(self.pipeline.export,first.wrappers['export'])
        self.assertIs(self.pipeline.admit_shard,first.wrappers['admit_shard'])
        first._owner(complete=True);second._verify_owner(complete=True)
        return consumer,first,second

    def unchanged(self):
        self.assertEqual(batch.preparation.snapshot(self.source),self.source_before)
        self.assertEqual(batch.view.filesystem._identities(self.source,self.source_before),self.source_stamps)

    def evidence_only_execute(self,bound,kind):
        # The tested _call/qualification logic is real. Only the expensive
        # native/original evidence producer is replaced by the prior small data
        # fixture, exactly as in the standalone 33 source controls.
        def evidence_fixture(_root,_output):
            function,folder,capture,expected,selection=qualification_fixture(self,kind,bound)
            value=bound._qualify(kind,function,self.source,folder)
            self.assertEqual(value['fixture_execution_profile'],selection.evidence(kind))
            self.assertEqual((value['status'],value['test_groups'],value['refusal_controls'],value['relocations']),
                             ('PASS',2,12,2))
            return value
        return bound._call(kind,'execute_original',evidence_fixture,self.source,self.output)

    def export_both(self):
        with ExitStack() as stack:
            consumer,first,second=self.enter(stack)
            values={kind:self.evidence_only_execute(second,kind) for kind in batch.KINDS}
            part=self.report()
            for kind,value in values.items():
                part['original_rust_comparisons'][kind]={'qualified':value,'source_control_only':True}
            self.q.save_report(self.output/'result.json',part)
            before=view.encoded(part)
            seal=self.pipeline.export(self.output,self.destination,self.native_seal,part)
            first.require_output();second.require_output()
            self.assertEqual(view.encoded(part),before)
            self.assertEqual(set(second.completed),set(batch.KINDS))
            self.assertIn(original.TRANSPORT+'/batch.json',self.p.read_json(self.destination/self.pipeline.SHARD_SEAL)['files'])
        self.assertIs(self.pipeline.export,self.original_export)
        self.assertIs(self.pipeline.admit_shard,self.original_admit)
        self.unchanged()
        return seal,part

    def test_prepare_enters_in_dispatcher_order_and_requires_outputs_without_batch_files(self):
        with ExitStack() as stack:
            _consumer,first,second=self.enter(stack,'prepare')
            first.require_output();second.require_output()
            self.assertFalse(second.selection.private.exists())
        self.assertIs(self.pipeline.export,self.original_export)
        self.assertIs(self.pipeline.admit_shard,self.original_admit)
        self.unchanged()

    def test_selected_qualification_and_whole_original_export_satisfy_both_output_guards(self):
        self.export_both()

    def test_original_admission_and_repeated_batch_receipt_preserve_both_owners(self):
        seal_sha,part=self.export_both()
        with ExitStack() as stack:
            _consumer,first,second=self.enter(stack,'collect')
            seal,actual=self.admit(seal_sha)
            self.assertEqual(actual,part)
            second.admit_receipt(seal,actual,'batch')
            second.admit_receipt(seal,actual,'batch')
            first._owner(complete=True);second._verify_owner(complete=True)
            with self.assertRaisesRegex(ValueError,'collection omitted'):
                first.require_output()
            with self.assertRaisesRegex(ValueError,'collection did not complete'):
                second.require_output()
        self.unchanged()

    def test_first_business_exception_survives_both_foreign_alias_refusals(self):
        class First(RuntimeError):
            def add_note(self,*_args):raise AssertionError('virtual add_note must not run')
        primary=First('first composed business error')
        foreign=lambda *_args,**_kwargs:None
        foreign_module=types.ModuleType('foreign_batch_owner')
        with self.assertRaises(First) as caught:
            with ExitStack() as stack:
                _consumer,first,second=self.enter(stack)
                self.pipeline.export=foreign
                sys.modules['hia_native_batch_diff_pipeline']=foreign_module
                raise primary
        self.assertIs(caught.exception,primary)
        self.assertIs(self.pipeline.export,foreign)
        self.assertIs(sys.modules['hia_native_batch_diff_pipeline'],foreign_module)
        self.assertIs(self.pipeline.admit_shard,self.original_admit)
        self.assertTrue(any('Batch fixture restoration' in x for x in primary.__notes__))
        self.assertTrue(any('Public original restoration' in x for x in primary.__notes__))
        self.unchanged()

    def test_foreign_batch_alias_refuses_without_overwriting_it_or_public_owned_aliases(self):
        foreign=types.ModuleType('foreign_batch_owner')
        with self.assertRaisesRegex(ValueError,'selected batch module ownership'):
            with ExitStack() as stack:
                _consumer,first,second=self.enter(stack)
                sys.modules['hia_native_batch_diff_pipeline']=foreign
        self.assertIs(sys.modules['hia_native_batch_diff_pipeline'],foreign)
        self.assertIs(self.pipeline.export,self.original_export)
        self.assertIs(self.pipeline.admit_shard,self.original_admit)
        self.unchanged()

    def test_foreign_public_alias_refuses_without_overwriting_it_or_batch_owned_aliases(self):
        foreign=lambda *_args,**_kwargs:None
        with self.assertRaisesRegex(ValueError,'original shard namespace ownership'):
            with ExitStack() as stack:
                _consumer,first,second=self.enter(stack)
                originals=dict(second.saved_modules)
                self.pipeline.export=foreign
        self.assertIs(self.pipeline.export,foreign)
        self.assertIs(self.pipeline.admit_shard,self.original_admit)
        self.assertTrue(all(sys.modules[n] is value for n,value in originals.items()))
        self.unchanged()

    def test_selected_qualification_failure_does_not_promote_execution_or_mask_first_error(self):
        primary=OSError('first qualification fixture read failed')
        with ExitStack() as stack:
            _consumer,first,second=self.enter(stack)
            def fail(_source,_output):raise primary
            with self.assertRaises(OSError) as caught:
                second._call('batch_diff','execute_original',fail,self.source,self.output)
            self.assertIs(caught.exception,primary)
            self.assertEqual(second.completed,set())
            first._owner(complete=True);second._verify_owner(complete=True)
            with self.assertRaisesRegex(ValueError,'omitted an actual'):
                second.require_output()
        self.unchanged()


if __name__=='__main__':
    unittest.main(verbosity=2)
