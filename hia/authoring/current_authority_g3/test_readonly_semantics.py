"""Real source-preload lifecycle fixtures; zero business/native qualification."""
from __future__ import annotations
import ast
import concurrent.futures
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
SOURCE=Path(os.environ.get('HIA_READONLY_REFERENCE_SOURCE',str(HERE.parents[1])))

def load(name,path):
    value=types.ModuleType(name);value.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),value.__dict__)
    return value

program=load('_readonly_semantics_source_controls',HERE/'readonly_semantics.py')
capsule=load('_readonly_semantics_capsule_controls',HERE/'readonly_capsule.py')


class SemanticSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name).resolve()
        self.collector=capsule.Collector(self.base/'capture')
        for name in program.HELPERS:
            self.collector.add(HERE/name,'collector-source/'+name)
        prefix=program.REF+'/'+program.CASE+'/'
        names=[prefix+name for name in ('common.py','cases.py','custody.py','reader.py',
                                      'controls.py','verify_readonly.py','qualify.py')]
        names += [program.REF+'/scripts/'+name for name in
                  ('hia_native_owner_export_reference.py','hia_native_authority_layout.py')]
        names += [program.RET+'/scripts/hia_native_entropy_qualification.py']
        for name in names:self.collector.add(SOURCE/name,'runtime-source/'+name)
        self.core_sources={
            '__init__.py':b'"""Explicit synthetic import fixture; no Core qualification."""\n',
            'hia_agent_assembly.py':b'from .dependency import value\ndef _parse_assembly_document(raw): return (value,raw)\ndef render_assembly(raw): return raw\ndef import_opcode_template():\n    from ._module import _member\n    return _member\n',
            'dependency.py':b'value = 713\n'}
        for name,raw in self.core_sources.items():
            path=self.base/('core-source-'+name);path.write_bytes(raw)
            self.collector.add(path,'compiler-source/hepta/'+name)
        self.seal=self.collector.seal({'synthetic_source_preload_only':True})['source']['sha256']
        self.driver=None
        self.addCleanup(self.close)

    def close(self):
        if self.driver is not None and not self.driver.closed:
            try:self.driver.close()
            except ValueError:pass

    def open(self):
        self.driver=program.Driver(self.collector.root,self.seal)
        return self.driver

    def test_complete_actual_original_sources_preload_without_execution_authority(self):
        d=self.open()
        self.assertEqual(len(d.sources),16)
        self.assertEqual(set(d.reference_functions),{'lines','process','attributed','original_evidence'})
        self.assertEqual(set(d.qualification_functions),{'qualification'})
        self.assertEqual(tuple(d.original_reader.LIMITS[name] for name in
            ('native-replay','legacy-replay','kernel-replay','cargo-build','original-replay')),(60,60,60,300,60))
        d.recheck();d.close()
        self.assertNotIn('common',sys.modules);self.assertNotIn('reader',sys.modules)
        self.assertNotIn('hepta',sys.modules)

    def test_captured_core_dependency_executes_only_fixed_full_bytes(self):
        d=self.open()
        self.assertEqual(d.assembly._parse_assembly_document(b'actual-input'),(713,b'actual-input'))
        for name,raw in self.core_sources.items():
            self.assertEqual(d.sources['compiler-source/hepta/'+name],raw)
        self.assertIs(sys.modules['hepta.hia_agent_assembly'],d.assembly)

    def test_unbound_core_body_refused_before_execution_and_names_released(self):
        path=self.collector.root/'compiler-source/hepta/dependency.py'
        path.write_bytes(b'raise RuntimeError("unbound Core body executed")\n')
        with self.assertRaisesRegex(ValueError,'fixed artifact inventory'):self.open()
        for name in ('hepta','hepta.hia_agent_assembly','hepta.dependency','common','reader'):
            self.assertNotIn(name,sys.modules)

    def test_existing_core_namespace_is_not_replaced_or_removed(self):
        previous=types.ModuleType('hepta');sys.modules['hepta']=previous
        try:
            with self.assertRaisesRegex(ValueError,'namespace is already owned'):self.open()
            self.assertIs(sys.modules['hepta'],previous)
        finally:sys.modules.pop('hepta',None)

    def test_native_helper_selection_is_refused_before_core_body(self):
        with mock.patch.dict(os.environ,{'HEPTA_HIA_JSON_PREFLIGHT_MANIFEST':'/not-a-profile'}):
            with self.assertRaisesRegex(ValueError,'cannot select a native helper'):self.open()
        self.assertNotIn('hepta',sys.modules)

    def test_core_module_cache_replacement_refused(self):
        d=self.open();original=sys.modules['hepta.hia_agent_assembly']
        sys.modules['hepta.hia_agent_assembly']=types.ModuleType('hepta.hia_agent_assembly')
        try:
            with self.assertRaisesRegex(ValueError,'reader module was replaced'):d.recheck()
        finally:sys.modules['hepta.hia_agent_assembly']=original

    def test_nonexistent_import_template_cannot_become_a_late_import(self):
        d=self.open();before=set(sys.modules)
        with self.assertRaisesRegex(ValueError,'not captured before the read-only guard'):
            d.assembly.import_opcode_template()
        self.assertEqual(set(sys.modules),before)
        d.recheck()

    def test_unowned_core_module_cache_entry_is_refused(self):
        d=self.open();sys.modules['hepta.unowned']=types.ModuleType('hepta.unowned')
        try:
            with self.assertRaisesRegex(ValueError,'unowned module'):d.recheck()
        finally:sys.modules.pop('hepta.unowned')

    def test_sealed_core_importer_cannot_be_removed_during_admission(self):
        d=self.open();position=sys.meta_path.index(d.core_finder);sys.meta_path.remove(d.core_finder)
        try:
            with self.assertRaisesRegex(ValueError,'importer was removed'):d.recheck()
        finally:sys.meta_path.insert(position,d.core_finder)

    def test_bound_helper_tampering_rejected_before_source_exec(self):
        path=self.collector.root/'collector-source/readonly_capsule.py'
        path.write_bytes(path.read_bytes()+b'\nraise RuntimeError("unbound helper executed")\n')
        with self.assertRaisesRegex(ValueError,'pinned offline helper'):self.open()
        self.assertNotIn('common',sys.modules)

    def test_unbound_original_source_rejected_before_its_body(self):
        path=self.collector.root/'runtime-source'/program.REF/program.CASE/'common.py'
        path.write_bytes(b'raise RuntimeError("unbound original body executed")\n')
        with self.assertRaisesRegex(ValueError,'fixed artifact inventory'):self.open()
        self.assertNotIn('common',sys.modules)

    def test_wrong_fixed_seal_rejected(self):
        with self.assertRaisesRegex(ValueError,'fixed source seal'):
            program.Driver(self.collector.root,'0'*64)

    def test_late_preload_failure_releases_only_owned_module_names(self):
        path=self.collector.root/'runtime-source'/program.REF/program.CASE/'qualify.py'
        path.write_bytes(b'raise RuntimeError("unbound qualification body executed")\n')
        with self.assertRaisesRegex(ValueError,'fixed artifact inventory'):self.open()
        for name in ('common','cases','custody','reader','controls','verify_readonly'):
            self.assertNotIn(name,sys.modules)

    def test_same_source_bytes_inode_replacement_refused_at_close(self):
        d=self.open();name=next(iter(d.sources));path=d.root/name
        replacement=self.base/'replacement';replacement.write_bytes(path.read_bytes())
        replacement.chmod(path.stat().st_mode&0o777);os.replace(replacement,path)
        with self.assertRaisesRegex(ValueError,'physical identity'):d.close()
        self.assertTrue(d.closed);self.assertNotIn('common',sys.modules)

    def test_same_length_executed_source_change_refused(self):
        d=self.open();path=d.root/next(iter(d.sources));raw=path.read_bytes()
        path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaisesRegex(ValueError,'actually executed source'):d.recheck()

    def test_closed_reader_refuses_before_path_access(self):
        d=self.open();d.close()
        class NoPath:
            def __fspath__(self):raise AssertionError('closed reader accessed a path')
        with self.assertRaisesRegex(ValueError,'closed'):
            d.read_capture(NoPath(),NoPath(),self.seal)

    def test_cross_thread_refuses_before_path_access(self):
        d=self.open()
        class NoPath:
            def __fspath__(self):raise AssertionError('cross-thread reader accessed a path')
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(d.read_capture,NoPath(),NoPath(),self.seal)
            with self.assertRaisesRegex(ValueError,'another thread'):future.result(timeout=3)

    def test_other_driver_context_cannot_supply_reads_or_directory(self):
        d=self.open();token=program.ACTIVE.set(types.SimpleNamespace(driver=object()))
        try:
            with self.assertRaisesRegex(ValueError,'another offline driver'):d.dispatch_read('/unused')
            with self.assertRaisesRegex(ValueError,'another offline driver'):d.dispatch_tree('/unused')
        finally:program.ACTIVE.reset(token)

    def test_active_semantic_context_cannot_be_reentered(self):
        d=self.open();token=program.ACTIVE.set(object())
        try:
            with self.assertRaisesRegex(ValueError,'active context'):
                d.read_capture(d.root,d.root/'source',self.seal)
        finally:program.ACTIVE.reset(token)

    def test_fixed_helper_preloader_is_usable_under_original_eleven_probe_guard(self):
        d=self.open();name=next(iter(d.sources))
        result=d.guard.guarded(lambda:program.pin(d.original_read(d.root/name)),
            roots=[d.root],foreign_path=self.base/'outside')
        self.assertEqual(len(result['probes']),11)
        self.assertEqual(result['before'],result['after'])
        self.assertEqual(result['evidence'],program.pin(d.sources[name]))

    def test_whole_original_function_inverse_refuses_unreviewed_body_change(self):
        raw=b'profile = 1\ndef semantic(x):\n    return x + 1\n'
        out,proof=program.derive(raw,[('profile = 1','profile = 2')],('semantic',))
        self.assertTrue(proof['whole_original_byte_inverse_exact'])
        self.assertEqual(out.replace(b'profile = 2',b'profile = 1'),raw)
        with self.assertRaisesRegex(ValueError,'semantic function'):
            program.derive(raw,[('return x + 1','return x + 2')],('semantic',))


if __name__=='__main__':unittest.main()
