# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Version and original-owner controls for the explicit native Read adapters.

The source suite does not execute a native image. The optional native suite
requires an explicitly pinned existing policy and exercises only its journal
and transport. Neither suite constructs a live Worker/cgroup keeper or grants
launch, terminal, release-removal or whole-product qualification.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
CORE=ORIGINAL=OUTPUT=POLICY=None
POLICY_SHA=None
MODULES=('hepta.hia_loaded_source','hepta.hia_native_admission_io','hepta.hia_json_preflight_native',
 'hepta.hia_installed_release_ledger_protocol','hepta.hia_installed_release_ledger_native',
 'hepta.hia_installed_release_journal','hepta.hia_native_read_release_subject',
 'hepta.hia_native_read_release_journal','hepta.hia_native_read_release_helper_ops')
SUBJECT_SHA='6969391955b14d9740406cfac5c5e0cf14c5c50e587d72837d1e82f3207cc15d'
CALLS=[]

def digest(raw):return hashlib.sha256(raw).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode()
def load(source,name,**extra):
    scope={'__name__':name,'__file__':'<adapter-controls:'+name+'>',**extra}
    exec(compile(source,scope['__file__'],'exec',dont_inherit=True,optimize=0),scope)
    return scope
def locator(path):return {'path':str(path),'sha256':digest(path.read_bytes())}
def original(name):return (ORIGINAL/name).read_text()
def source(name):return (HERE/name).read_text()
def private_write(path,raw):
    path.write_bytes(raw);path.chmod(0o600)
def named_nodes(text):
    return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(text).body
            if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
def directory_source():
    # The observer extracts this complete fixed literal from the pinned original
    # jobs.rs; it is not an alternate implementation of directory admission.
    return original('private_directory_code.py')


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp=Path(tempfile.mkdtemp(prefix=self._testMethodName+'-',dir=OUTPUT))
        self.helper=self.tmp/'tools/hia_native_read_release_ledger_helper.py'
        self.helper.parent.mkdir()
        shutil.copyfile(CORE/'tools/hia_native_read_release_ledger_helper.py',self.helper)
        self.modules={}
        for name in MODULES:
            relative=name.replace('.','/')+'.py';target=self.tmp/relative
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(CORE/relative,target);target.chmod(0o600)
            self.modules[name]=locator(target)
        self.subject=self.tmp/'subject.json'
        raw=(CORE/'tests/fixtures/native_read_subject_v2_source_fixture.json').read_bytes()
        self.assertEqual(digest(raw),SUBJECT_SHA);private_write(self.subject,raw)
        self.image=self.tmp/'policy.flat'
        private_write(self.image,POLICY.read_bytes() if POLICY is not None else b'not-an-executable-source-only-image')
        if POLICY is not None:self.assertEqual(digest(self.image.read_bytes()),POLICY_SHA)
        self.policy_source=self.tmp/'installed_release_ledger.hepta'
        shutil.copyfile(CORE/'examples/hia_bootstrap/installed_release_ledger.hepta',self.policy_source)
        self.policy_source.chmod(0o600)
        self.config={'schema':'hepta.hia.installed-release-ledger-helper-config.v2',
            'helper':locator(self.helper),'subject':locator(self.subject),'policy_image':locator(self.image),
            'policy_source':locator(self.policy_source),'authority_sha256':'78'*32,
            'journal_root':str(self.tmp/'journal'),'modules':copy.deepcopy(self.modules)}
        self.config_path=self.tmp/'config.json';self.refresh()
        self.transport=load(source('hia_native_read_release_ledger_transport.py'),'test_native_read_transport')
        self.terminal=load(source('hia_native_read_release_terminal.py'),'test_native_read_terminal',
            CAPTURE_SOURCE=source('hia_native_read_release_ledger_transport.py'),DIRECTORY_SOURCE=directory_source())

    def tearDown(self):
        self.assertFalse(any(n=='hepta' or n.startswith('hepta.') for n in sys.modules))

    def refresh(self):
        self.raw=wire(self.config);private_write(self.config_path,self.raw)
        subject=json.loads(self.subject.read_bytes())
        self.b={'owner_key':'hia-agent-'+'11'*32,'owner_sha256':'22'*32,
            'job_id':'fixture-native-read-owner','job_dir':str(self.tmp/'jobs/fixture-native-read-owner'),
            'unit':'hepta-runtime-job-fixture-native-read-owner','request_digest':'34'*32,
            'subject_sha256':self.config['subject']['sha256'],'collection_sha256':subject['collection']['sha256'],
            'inventory_sha256':subject['installation']['inventory_sha256'],'authority_sha256':'78'*32}
        lease={'schema':'hepta.hia.worker-release-lease.v1','owner_key':self.b['owner_key'],
            'job_id':self.b['job_id'],'subject_sha256':self.b['subject_sha256'],
            'authority_sha256':self.b['authority_sha256']}
        self.b['lease_sha256']=digest(wire(lease)[:-1])
        self.b['job_sha256']=digest(b'hepta.hia.worker-release-job.v1\0'+self.b['job_id'].encode())
        self.query={'schema':'hepta.hia.worker-release-terminal-request.v2','bindings':self.b,
            'config_path':str(self.config_path),'config_sha256':digest(self.raw),'config_json':self.raw.decode(),
            'timeout_seconds':15}

    def request(self,operation='bind_first_owner'):
        return {'schema':'hepta.hia.installed-release-ledger-helper-request.v2','operation':operation,
            'subject_sha256':self.b['subject_sha256'],'lease_sha256':self.b['lease_sha256'],
            'body_sha256':self.b['owner_sha256'],'job_sha256':self.b['job_sha256']}

    def envelope(self,operation='bind_first_owner'):
        return {'operation':{'bind_first_owner':'invoke_bound','observe':'observe_original'}[operation],
            'config_path':str(self.config_path),'config_sha256':digest(self.raw),'config_json':self.raw.decode(),
            'helper_path':str(self.helper),'helper_sha256':self.config['helper']['sha256'],
            'request_json':wire(self.request(operation)).decode(),'timeout_seconds':15}

    def captured(self):
        return self.terminal['captured_sources'](self.query,self.b,time.monotonic()+15)

    def closure(self,manager=False,old_terminal=False):
        custody=original('hia_worker_terminal_custody.py')+'\n'+source('hia_native_read_worker_terminal_custody.py')
        if manager:custody+='\n'+original('hia_worker_system_manager_custody.py')
        values={'protocol':original('protocol.py'),'native':original('hia_worker_terminal_native.py'),
            'capture':source('hia_native_read_release_ledger_transport.py'),
            'terminal':original('hia_release_terminal.py') if old_terminal else source('hia_native_read_release_terminal.py'),
            'directory':directory_source(),'custody':custody}
        if manager:values['manager']=original('hia_worker_system_manager.py')
        scope=load(custody,'test_original_keeper_with_native_read')
        return scope,values

    def snapshot_journal(self):
        root=Path(self.config['journal_root'])
        return {p.name:p.read_bytes() for p in sorted(root.iterdir())} if root.exists() else None

    def initialize(self):
        argv=[sys.executable,'-I','-S','-B',str(self.helper),'--config',str(self.config_path),
            '--config-sha256',digest(self.raw),'--initialize-offline']
        start=time.monotonic()
        run=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        label='initialize-'+str(len(CALLS));private_write(self.tmp/(label+'.stdout'),run.stdout)
        private_write(self.tmp/(label+'.stderr'),run.stderr)
        CALLS.append({'test':self._testMethodName,'argv':argv,'returncode':run.returncode,
            'elapsed_seconds':time.monotonic()-start,'timeout_seconds':20,
            'stdout':{'bytes':len(run.stdout),'sha256':digest(run.stdout)},
            'stderr':{'bytes':len(run.stderr),'sha256':digest(run.stderr)}})
        self.assertEqual(run.returncode,0,run.stderr.decode());self.assertEqual(run.stderr,b'')
        self.assertEqual(json.loads(run.stdout)['status'],'INITIALIZED')

    def invoke(self,operation='bind_first_owner'):
        result=self.transport['run'](self.envelope(operation))
        self.assertTrue(result['child_reaped']);self.assertEqual(result['child_exit_code'],0)
        self.assertEqual(result['deadline_seconds'],15);self.assertFalse(result['worker_process_started'])
        self.assertFalse(result['process_launch_authorized'])
        value=json.loads(result['result_json']);self.assertEqual(wire(value).decode(),result['result_json'])
        self.assertEqual(value['schema'],'hepta.hia.installed-release-ledger-helper-result.v2')
        self.assertEqual(value['subject_sha256'],self.b['subject_sha256'])
        CALLS.append({'test':self._testMethodName,'transport':result})
        private_write(self.tmp/('transport-'+str(len(CALLS))+'.json'),wire(result))
        return value


class SourceAdapterControls(Fixture):
    def test_v2_requests_preserve_original_operations(self):
        for operation in ('bind_first_owner','observe'):
            envelope=self.envelope(operation)
            self.assertEqual(self.transport['_original_request'](envelope),self.request(operation))

    def test_request_cross_version_unknown_and_noncanonical_refuse(self):
        for change in ({'schema':'hepta.hia.installed-release-ledger-helper-request.v1'},
                       {'operation':'release'},{'extra':True}):
            envelope=self.envelope();request={**self.request(),**change}
            envelope['request_json']=wire(request).decode()
            with self.assertRaises(ValueError):self.transport['_original_request'](envelope)
        envelope=self.envelope();envelope['request_json']=envelope['request_json'].rstrip()
        with self.assertRaises(ValueError):self.transport['_original_request'](envelope)
        envelope=self.envelope();envelope['request_json']=envelope['request_json'][:-2]+',"operation":"observe"}\n'
        with self.assertRaises(ValueError):self.transport['_original_request'](envelope)

    def test_v1_config_refuses_before_any_process(self):
        self.config['schema']='hepta.hia.installed-release-ledger-helper-config.v1';self.refresh()
        with mock.patch.object(self.transport['subprocess'],'Popen',side_effect=AssertionError('must not spawn')) as spawn:
            with self.assertRaisesRegex(ValueError,'explicit v2'):self.transport['run'](self.envelope())
            spawn.assert_not_called()

    def test_old_result_version_from_captured_child_refuses(self):
        self.helper.write_text('import sys\nsys.stdin.buffer.read()\nsys.stdout.write(\'{"schema":"hepta.hia.installed-release-ledger-helper-result.v1"}\\n\')\n')
        self.config['helper']=locator(self.helper);self.refresh()
        with self.assertRaisesRegex(ValueError,'different version'):self.transport['run'](self.envelope())

    def test_complete_actual_nine_module_capture_and_cleanup(self):
        with self.captured() as (config,subject,image,modules,guard):
            self.assertEqual(tuple(modules),MODULES);self.assertEqual(subject,self.subject.read_bytes())
            self.assertEqual(image,self.image.read_bytes());self.assertEqual(config,self.config)
            self.assertEqual(modules['hepta.hia_native_read_release_journal'].NativeReadReleaseJournal.__module__,
                'hepta.hia_native_read_release_journal')
            guard()
        self.assertFalse(Path(self.config['journal_root']).exists())

    def test_old_config_version_rejected_by_terminal_capture(self):
        self.config['schema']='hepta.hia.installed-release-ledger-helper-config.v1';self.refresh()
        with self.assertRaisesRegex(ValueError,'closed original helper authority'):
            with self.captured():self.fail('v1 accepted')

    def test_each_new_dependency_is_required(self):
        for missing in MODULES[-3:]:
            saved=self.config['modules'].pop(missing);self.refresh()
            try:
                with self.assertRaises(ValueError):
                    with self.captured():self.fail('incomplete closure accepted')
            finally:self.config['modules'][missing]=saved;self.refresh()

    def test_legacy_helper_closure_rejected(self):
        shutil.copyfile(CORE/'tools/hia_installed_release_ledger_helper.py',self.helper)
        self.config['helper']=locator(self.helper);self.refresh()
        with self.assertRaisesRegex(ValueError,'dependency closure'):
            with self.captured():self.fail('legacy helper accepted')

    def test_rehashed_v1_subject_is_not_reinterpreted(self):
        subject=json.loads(self.subject.read_bytes());subject['schema']='hepta.hia.worker-release-subject.v1'
        private_write(self.subject,wire(subject));self.config['subject']=locator(self.subject);self.refresh()
        with self.assertRaises(ValueError):
            with self.captured():self.fail('v1 subject accepted')

    def test_original_module_bytes_required(self):
        path=Path(self.modules[MODULES[-1]]['path']);path.write_bytes(path.read_bytes()+b'\n# changed\n')
        with self.assertRaises(ValueError):
            with self.captured():self.fail('changed module accepted')

    def test_ambient_package_refused_without_replacement(self):
        foreign=types.ModuleType('hepta');sys.modules['hepta']=foreign
        try:
            with self.assertRaisesRegex(ValueError,'fresh isolated'):
                with self.captured():self.fail('ambient module accepted')
            self.assertIs(sys.modules['hepta'],foreign)
        finally:sys.modules.pop('hepta',None)

    def test_after_capture_guard_rejects_source_mutation(self):
        with self.captured() as (_,__,___,modules,guard):
            path=Path(self.modules[MODULES[-1]]['path']);path.write_bytes(path.read_bytes()+b'\n# changed\n')
            with self.assertRaises(ValueError):guard()

    def test_after_capture_guard_rejects_module_replacement(self):
        name=MODULES[-1];foreign=types.ModuleType(name)
        try:
            with self.captured() as (_,__,___,modules,guard):
                sys.modules[name]=foreign
                with self.assertRaises(ValueError):guard()
            self.assertIs(sys.modules[name],foreign)
        finally:sys.modules.pop(name,None)

    def test_partial_import_failure_closes_captures_and_modules(self):
        path=Path(self.modules[MODULES[-1]]['path']);path.write_bytes(path.read_bytes()+b'\nraise RuntimeError("deliberate source-control failure")\n')
        self.config['modules'][MODULES[-1]]=locator(path);self.refresh()
        before=set(os.listdir('/proc/self/fd'))
        with self.assertRaisesRegex(RuntimeError,'deliberate source-control'):
            with self.captured():self.fail('failed source accepted')
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def test_v2_terminal_query_uses_original_lease_and_job_domains(self):
        self.assertEqual(self.terminal['validate_query'](self.query),self.b)
        changed=copy.deepcopy(self.query);changed['schema']='hepta.hia.worker-release-terminal-request.v1'
        with self.assertRaises(ValueError):self.terminal['validate_query'](changed)
        changed=copy.deepcopy(self.query);changed['bindings']['lease_sha256']='aa'*32
        with self.assertRaises(ValueError):self.terminal['validate_query'](changed)

    def test_custody_setup_selects_v2_without_replacing_old_methods(self):
        scope,values=self.closure();scope['setup'](values)
        old=scope['_NativeReadOriginalKeeper'];new=scope['Keeper']
        self.assertIs(new.__bases__[0],old)
        metadata={'__module__','__doc__','__firstlineno__','__static_attributes__'}
        self.assertEqual(set(new.__dict__)-metadata,{'journal'})
        if '__firstlineno__' in new.__dict__:self.assertIs(type(new.__firstlineno__),int)
        if '__static_attributes__' in new.__dict__:self.assertEqual(new.__static_attributes__,())
        for name,value in old.__dict__.items():
            if name!='journal' and callable(value):self.assertIs(getattr(new,name),value)
        self.assertEqual(scope['core'].REQUEST_SCHEMA,self.terminal['REQUEST_SCHEMA'])
        self.assertEqual(scope['QUERY_SCHEMA'],'hepta.hia.worker-terminal-custody-request.v1')
        self.assertEqual(scope['RESULT_SCHEMA'],'hepta.hia.worker-terminal-custody-result.v1')
        self.assertEqual(scope['PROOF_SCHEMA'],'hepta.hia.worker-terminal-custody-proof.v1')

    def test_old_terminal_closure_is_rejected_by_native_keeper(self):
        scope,values=self.closure(old_terminal=True)
        with self.assertRaises(ValueError):scope['setup'](values)

    def test_original_manager_extension_preserves_native_journal_and_real_globals(self):
        scope,values=self.closure(manager=True);scope['setup'](values)
        self.assertIs(scope['Keeper'].journal,scope['_OriginalKeeper'].journal)
        self.assertEqual(scope['manager'].SOURCE_SHA256,digest(values['manager'].encode()))
        self.assertEqual(scope['manager'].source_identity.__globals__['SOURCE_SHA256'],scope['manager'].SOURCE_SHA256)
        self.assertEqual(scope['core'].JOURNAL_CLASS,'NativeReadReleaseJournal')
        self.assertEqual(tuple(scope['core'].MODULES),MODULES)

    def test_unchanged_original_transport_deadlines_and_retirement_body(self):
        before=named_nodes(original('hia_release_ledger_transport.py'))
        after=named_nodes(source('hia_native_read_release_ledger_transport.py'))
        self.assertEqual({n for n in before if before[n]!=after[n]},{'_original_request','run'})
        self.assertEqual(self.transport['MAX_OUTPUT'],65536)

    def test_unchanged_original_terminal_proof_and_process_controls(self):
        before=named_nodes(original('hia_release_terminal.py'))
        after=named_nodes(source('hia_native_read_release_terminal.py'))
        self.assertEqual({n for n in before if before[n]!=after[n]},{'captured_sources','operate'})
        self.assertEqual(self.terminal['PROOF_SCHEMA'],'hepta.hia.worker-release-terminal-proof.v2')


class NativeAdapterControls(Fixture):
    def test_actual_transport_bind_observe_same_original_owner(self):
        self.initialize();first=self.invoke();state=self.snapshot_journal()
        repeated=self.invoke();observed=self.invoke('observe')
        self.assertEqual(first['status'],'BOUND');self.assertFalse(repeated['changed'])
        self.assertEqual(repeated['retained_lease'],observed['retained_lease'])
        self.assertEqual(self.snapshot_journal(),state)

    def test_actual_keeper_journal_accessor_reopens_and_fences_original_native_lease(self):
        self.initialize();bound=self.invoke()
        scope,values=self.closure();scope['setup'](values);checked=[]
        context=types.SimpleNamespace(old=self.query,b=self.b,
            job=types.SimpleNamespace(deadline=time.monotonic()+15),check=lambda:checked.append(True))
        with scope['Keeper'].journal(context) as (config,journal,p,guard):
            self.assertEqual(type(journal).__name__,'NativeReadReleaseJournal')
            state=p.snapshot(journal.observe()['state'])
            self.assertEqual(state['leases'][0]['job'],bound['retained_lease']['job'])
            journal.apply_observed(p.UNKNOWN,lease=bytes.fromhex(self.b['lease_sha256']),
                body=bytes.fromhex(self.b['owner_sha256']),job=bytes.fromhex(self.b['job_sha256']))
            guard()
        self.assertEqual(checked,[True]);fenced=self.invoke('observe')
        self.assertEqual(fenced['retained_lease']['state'],4)
        retained=self.snapshot_journal()
        with self.assertRaises(RuntimeError):self.invoke()
        self.assertEqual(self.snapshot_journal(),retained)

    def test_actual_rehashed_subject_cannot_reopen_existing_original_journal(self):
        self.initialize();self.invoke();retained=self.snapshot_journal()
        subject=json.loads(self.subject.read_bytes())
        subject['evidence']['ordinary_read']['report']['path']+='-different-retained-subject'
        private_write(self.subject,wire(subject));self.config['subject']=locator(self.subject);self.refresh()
        scope,values=self.closure();scope['setup'](values)
        context=types.SimpleNamespace(old=self.query,b=self.b,
            job=types.SimpleNamespace(deadline=time.monotonic()+15),check=lambda:None)
        with self.assertRaises(RuntimeError) as refused:
            with scope['Keeper'].journal(context):self.fail('changed subject reopened original journal')
        self.assertEqual(type(refused.exception).__name__,'LedgerCustodyError')
        self.assertEqual(type(refused.exception).__module__,'hepta.hia_installed_release_journal')
        self.assertEqual(self.snapshot_journal(),retained)


def main():
    global CORE,ORIGINAL,OUTPUT,POLICY,POLICY_SHA
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-source-root',type=Path,required=True)
    parser.add_argument('--original-runtime-inputs',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--native-policy',type=Path)
    parser.add_argument('--native-policy-sha256')
    args=parser.parse_args();CORE=args.core_source_root;ORIGINAL=args.original_runtime_inputs;OUTPUT=args.output
    if (args.native_policy is None)!=(args.native_policy_sha256 is None):raise ValueError('complete explicit native policy selection required')
    POLICY=args.native_policy;POLICY_SHA=args.native_policy_sha256
    if POLICY is not None and (len(POLICY_SHA)!=64 or digest(POLICY.read_bytes())!=POLICY_SHA):raise ValueError('native policy bytes differ')
    OUTPUT.mkdir(mode=0o700)
    suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(SourceAdapterControls)])
    if POLICY is not None:suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(NativeAdapterControls))
    expected=suite.countTestCases();log=io.StringIO();started=time.monotonic()
    result=unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
    report={'schema':'hepta.hia.native-read-runtime-adapter-controls.v1',
        'passed':result.wasSuccessful() and result.testsRun==expected and expected>0 and not result.skipped
            and not result.expectedFailures and not result.unexpectedSuccesses,
        'tests_expected':expected,'tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),
        'skipped':len(result.skipped),'expected_failures':len(result.expectedFailures),'unexpected_successes':len(result.unexpectedSuccesses),
        'elapsed_seconds':time.monotonic()-started,'source_controls':20,'native_adapter_controls':0 if POLICY is None else 3,
        'native_policy_sha256':POLICY_SHA,'calls':CALLS,'live_worker_keeper_constructed':False,
        'worker_process_launched':False,'cgroup_or_host_policy_changed':False,'terminal_release_authorized':False,
        'subject_issued':False,'runtime_provider_integrated':False,'whole_stack_closure':False}
    private_write(OUTPUT/'tests.log',log.getvalue().encode());private_write(OUTPUT/'RESULT.json',wire(report))
    print(log.getvalue(),end='');print(json.dumps({k:v for k,v in report.items() if k!='calls'},sort_keys=True))
    return 0 if report['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
