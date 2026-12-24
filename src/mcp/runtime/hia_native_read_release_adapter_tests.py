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
import contextlib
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



# Unique R2 synthetic format fixtures; no component or live qualification.
DECLARED_DOMAIN_SHA='09d82c36bd126ae067b3e162dbaf4bc567880ae2c72eb94483b3f93155c5762a'
DECLARED_SUBJECT_SHA='a8304f1e047e9f076cbb70b56db3ef668bbb250f69ac25ed9a83a471c4e07da8'
DECLARED_DOMAIN_RAW=b'{"evidence":{"capsule":{"producer":{"commit":"dddddddddddddddddddddddddddddddddddddddd","tree":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"profile":"declared-native-word-read-capsule-development-v1","schema":"hepta.hia.declared-native-word-read-capsule.v1"},"installation":{"producer":{"commit":"cccccccccccccccccccccccccccccccccccccccc","tree":"9999999999999999999999999999999999999999"},"profile":"declared-native-word-read-set-install-development-v1","schema":"hepta.hia.declared-word-read-set-install-development.v1"},"ordinary_read":{"producer":{"commit":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","tree":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"profile":"declared-native-word-read-worker-development-v1","schema":"hepta.hia.declared-word-read-worker-development.v1"}},"profile":"native-read-word-declared-source-domain-v1","schema":"hepta.hia.native-read-evidence-domain.v1","source":{"catalog":{"bytes":451842,"sha256":"5555555555555555555555555555555555555555555555555555555555555555"},"core":{"commit":"1111111111111111111111111111111111111111","tree":"2222222222222222222222222222222222222222"},"core_snapshot":{"bytes":12345,"sha256":"3333333333333333333333333333333333333333333333333333333333333333"},"retained_b3":{"bytes":628108,"sha256":"4444444444444444444444444444444444444444444444444444444444444444"},"source_profiles":{"artifact":{"commit":"6666666666666666666666666666666666666666","tree":"1111111111111111111111111111111111111111"},"business":{"commit":"7777777777777777777777777777777777777777","tree":"2222222222222222222222222222222222222222"},"carrier":{"commit":"8888888888888888888888888888888888888888","tree":"3333333333333333333333333333333333333333"},"launcher":{"commit":"9999999999999999999999999999999999999999","tree":"4444444444444444444444444444444444444444"},"request":{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tree":"5555555555555555555555555555555555555555"},"store":{"commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","tree":"6666666666666666666666666666666666666666"}}},"source_files":1234,"source_prefix":"experiments/hia_native_worker_read_declared_v1/"}\n'
DECLARED_SUBJECT_RAW=b'{"capsule":{"bytes":468642,"mode":256,"path":"/synthetic/native-read-declared/external/capsule.bin","sha256":"36d01c0e9d9b81f1b363eaf4242c2dfe948d2147a7fcee268cbfe2ecb2a59989"},"capsule_authority":{"bytes":45610,"sha256":"0c4b32a1c89485810c6c76409ae0cf5712212ee1f58f37cb04ef11bf09e314dc"},"collection":{"bytes":13641948,"format":"HIASET01","manifest_bytes":2612,"manifest_sha256":"62ffe702868743cb2b5fbb33cb5eb7c98395942ba7889dc8fbb5d984c122e8fa","members":27,"sha256":"6f2479b8e827dafbbb9c073b39448bab1efba9be34aaa96f79460413d24e66f8","volumes":1},"evidence":{"capsule":{"producer":{"commit":"dddddddddddddddddddddddddddddddddddddddd","tree":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"report":{"bytes":55605,"mode":384,"path":"/synthetic/native-read-declared/external/capsule.BUILD.json","sha256":"a81d3c7322d112117aec603a2a2c89ac8af2070bf36fdfe5fb5547823c07618b"},"schema":"hepta.hia.declared-native-word-read-capsule.v1"},"installation":{"producer":{"commit":"cccccccccccccccccccccccccccccccccccccccc","tree":"9999999999999999999999999999999999999999"},"report":{"bytes":111698,"mode":384,"path":"/synthetic/native-read-declared/external/installation.BUILD.json","sha256":"7bd8d4e71c0ace85a64e9763acbf8331e9e341696c400602093f989870cc8fe1"},"schema":"hepta.hia.declared-word-read-set-install-development.v1"},"ordinary_read":{"producer":{"commit":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","tree":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"report":{"bytes":114040,"mode":384,"path":"/synthetic/native-read-declared/external/ordinary_read.BUILD.json","sha256":"3db741c005d548f0449a6d5904f26a0918e8ec8ae9f38b94cb0615c6f850da9a"},"schema":"hepta.hia.declared-word-read-worker-development.v1"}},"evidence_domain":{"bytes":2118,"declaration":{"evidence":{"capsule":{"producer":{"commit":"dddddddddddddddddddddddddddddddddddddddd","tree":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"profile":"declared-native-word-read-capsule-development-v1","schema":"hepta.hia.declared-native-word-read-capsule.v1"},"installation":{"producer":{"commit":"cccccccccccccccccccccccccccccccccccccccc","tree":"9999999999999999999999999999999999999999"},"profile":"declared-native-word-read-set-install-development-v1","schema":"hepta.hia.declared-word-read-set-install-development.v1"},"ordinary_read":{"producer":{"commit":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","tree":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"profile":"declared-native-word-read-worker-development-v1","schema":"hepta.hia.declared-word-read-worker-development.v1"}},"profile":"native-read-word-declared-source-domain-v1","schema":"hepta.hia.native-read-evidence-domain.v1","source":{"catalog":{"bytes":451842,"sha256":"5555555555555555555555555555555555555555555555555555555555555555"},"core":{"commit":"1111111111111111111111111111111111111111","tree":"2222222222222222222222222222222222222222"},"core_snapshot":{"bytes":12345,"sha256":"3333333333333333333333333333333333333333333333333333333333333333"},"retained_b3":{"bytes":628108,"sha256":"4444444444444444444444444444444444444444444444444444444444444444"},"source_profiles":{"artifact":{"commit":"6666666666666666666666666666666666666666","tree":"1111111111111111111111111111111111111111"},"business":{"commit":"7777777777777777777777777777777777777777","tree":"2222222222222222222222222222222222222222"},"carrier":{"commit":"8888888888888888888888888888888888888888","tree":"3333333333333333333333333333333333333333"},"launcher":{"commit":"9999999999999999999999999999999999999999","tree":"4444444444444444444444444444444444444444"},"request":{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tree":"5555555555555555555555555555555555555555"},"store":{"commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","tree":"6666666666666666666666666666666666666666"}}},"source_files":1234,"source_prefix":"experiments/hia_native_worker_read_declared_v1/"},"sha256":"09d82c36bd126ae067b3e162dbaf4bc567880ae2c72eb94483b3f93155c5762a"},"identity":{"backend_sha256":"9a009809f45bdb01254b8cee7c6a3a7c86ab4779f098e64c7b033336bcca747a","catalog_sha256":"5555555555555555555555555555555555555555555555555555555555555555","native_helpers_sha256":"1efae19e1bfc287246d5b12ac4604cc97d0a6e1627b93a0c825352e2ca87fadd","worker_sha256":"de834de4cd32c21dee201e41d84452b9a2bd0b8367d3df876e5e17fce49ffc70"},"implementation":"native-hia-read","installation":{"inventory":{"directories":[{"mode":320,"path":""}],"files":[{"bytes":659932,"component":"store","kind":"ELF","mode":320,"path":"hia-agent-batch-commit","sha256":"8fe2d7cf27c24d8b304e29ea5a3b761812b895afd0628c9a743eb29fdb5f7985"},{"bytes":701536,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-journal","sha256":"7c23aa5a067ba0c44392bfa0025af8dc18cc74958e323d02cc4b02ea69aa8a6a"},{"bytes":163697,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-journal-cost","sha256":"3a1101eca50c8d2726aac5ec602e99ac1f12a20563c06305c858d6f0d5aa05c7"},{"bytes":163702,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-journal-read-workflow","sha256":"0e07e550db5f40bd64b1d2391bf463f319066de7dc71ab1b71749ae33048970d"},{"bytes":533092,"component":"request","kind":"ELF","mode":320,"path":"hia-agent-mcp-input-schema","sha256":"9c4b5b6030452903ba43850ee267efe8ba7badc5b458935ba7a8fc713d49ce4c"},{"bytes":799332,"component":"request","kind":"ELF","mode":320,"path":"hia-agent-mcp-response-schema","sha256":"d48783de418abe41082ca33d39cd3742446b42c0e6ef1e330e9368fdc8823f1d"},{"bytes":446138,"component":"carrier","kind":"ELF","mode":320,"path":"hia-agent-read-carrier","sha256":"811313911c1edca4f18369d0078a861bb94e1fea6cf48760a066f24023a28115"},{"bytes":319212,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-read-effect","sha256":"924eabcb7b6bb1ba6ec646504f7ad56db569a47f62bb30effcedb3a2be8e7ae9"},{"bytes":51978,"component":"launcher","kind":"ELF","mode":320,"path":"hia-agent-read-launcher","sha256":"d545ec09745d4db0c6928b56a798e62e81a48fb6b00e8f991f7f20a87ea0ed16"},{"bytes":135532,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-read-page","sha256":"dcf47c20cf2e1cf2c97060e9f8dcc6e068e804f948eec045c5f6f3eb55e86a02"},{"bytes":319194,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-read-request","sha256":"08f246ab9c42698eb25b0d6eba74200b5abee4e424a7e2af565080305b3adf7c"},{"bytes":1025895,"component":"store","kind":"ELF","mode":320,"path":"hia-agent-store","sha256":"133d2faea38dca23389eaaa3e1616c8b3231cc93f3269738a9b35bd566e2041e"},{"bytes":147614,"component":"store","kind":"ELF","mode":320,"path":"hia-agent-store-init","sha256":"091475d6bb521c69541a10438f45fe17a28c58a36c6f3046c439516e6d0bd6e2"},{"bytes":431178,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-store-ready","sha256":"bd338d39f4061d31fc57bfd5ae0d8c80d312e96fcf001ba56c7388b35e06368c"},{"bytes":432253,"component":"business","kind":"ELF","mode":320,"path":"hia-agent-store-unique","sha256":"d5ca58079f1aecbcc60562b5d7131e4c89419180ebc1769d8b5e0985b2ef1cf5"},{"bytes":499767,"component":"request","kind":"ELF","mode":320,"path":"hia-agent-worker-arguments","sha256":"af7a9931f2367e221e610108b4eb7d5af111e2984e8288dd3fab7986f09f8a1b"},{"bytes":135310,"component":"artifact","kind":"ELF","mode":320,"path":"hia-artifact","sha256":"9a2b309742fa705a10367a5bfa4529d1238a0f922ccacc6c916405192ad8b613"},{"bytes":49152,"component":"store","kind":"Store-cost-ELF","mode":320,"path":"hia-sqlite-agent-cost-sequence","sha256":"38e25a6d686369a2330914699bd232fa6042712d6257ff956e77ba8126037927"},{"bytes":499825,"component":"request","kind":"ELF","mode":320,"path":"hia-worker-admit","sha256":"d2758f527bf35702039390480769d1217cd8d2853b39861503e72838b9d03eb3"},{"bytes":499745,"component":"request","kind":"ELF","mode":320,"path":"hia-worker-data","sha256":"3ecbc40c6abe849cd861922c14e9b6347f46371c568bc5014dcc7e5a563caebe"},{"bytes":499767,"component":"request","kind":"ELF","mode":320,"path":"hia-worker-journal-call","sha256":"b2116775f31cdfe7e0faf466473e2b2131c65408dc9b399ac311435a4299cd79"},{"bytes":499770,"component":"request","kind":"ELF","mode":320,"path":"hia-worker-response","sha256":"ea5a534f8dc02da9f29748b6b09ff3fcdeea110f553554a1a0f4616a05033f12"},{"bytes":500736,"component":"request","kind":"ELF","mode":320,"path":"hia-worker-terminal","sha256":"cfa9dcdbf303d5861151eb21845caf3e933df86af52e63d7c4767bd7034bf6d5"},{"bytes":1037597,"component":"store","kind":"Store-module","mode":256,"path":"module-0.bin","sha256":"dfc3c6707417f5c2f072b5928f3ad2807e7a9f9b52b46b9c9ba17779abdafd9d"},{"bytes":1019733,"component":"store","kind":"Store-module","mode":256,"path":"module-1.bin","sha256":"1f9e39e9bed039f96aed1dc2aa11888a8a8571dfc3c3532fbb7eeed64071b338"},{"bytes":1038055,"component":"store","kind":"Store-module","mode":256,"path":"module-2.bin","sha256":"42c32ac46151bdc95ccc68b38e19b50cfeaa69416f376eed7935ffaef8781cf6"},{"bytes":1028382,"component":"store","kind":"Store-module","mode":256,"path":"module-3.bin","sha256":"df0d20a814381c3a5a7b733e2c99bb66b6f7ad13c63a73ca6b44213644d18a39"}]},"inventory_sha256":"953fccab394ff7b6f0213b11f9c80f51a15dfdf7404fb0b37c1568bdd82569ff","launcher":{"bytes":51978,"component":"launcher","kind":"ELF","mode":320,"path":"hia-agent-read-launcher","sha256":"d545ec09745d4db0c6928b56a798e62e81a48fb6b00e8f991f7f20a87ea0ed16"},"root":"/synthetic/native-read-declared/installed/6f2479b8e827dafbbb9c073b39448bab1efba9be34aaa96f79460413d24e66f8"},"launcher_platform":{"bytes":6192,"sha256":"3f0463c32d607c007e3367662f0f813df604bf95ae5dd3aadf1dfa90edf3f8b2"},"limits":{"CPU_seconds":10,"address_bytes":2147483648,"cleanup_seconds":3,"core_bytes":0,"file_bytes":67112960,"native_process_seconds":3,"nofile":"inherit-and-check","output_bytes":8388608,"request_bytes":524288,"stack_bytes":8388608,"stderr_bytes":65536,"wall_seconds":20},"native_identity":{"bytes":7767,"mode":256,"path":"/synthetic/native-read-declared/external/native-identity.json","sha256":"70f80886aacf995680af63c15ef242dd033d8245f0042b9c35517c4a52fcfe1f"},"profile":"linux-x86_64-native-read-word-declared-operator-snapshot-v2","roles":[{"bytes":499825,"name":"hia-worker-admit","ordinal":1,"sha256":"d2758f527bf35702039390480769d1217cd8d2853b39861503e72838b9d03eb3"},{"bytes":499767,"name":"hia-worker-journal-call","ordinal":2,"sha256":"b2116775f31cdfe7e0faf466473e2b2131c65408dc9b399ac311435a4299cd79"},{"bytes":499767,"name":"hia-agent-worker-arguments","ordinal":3,"sha256":"af7a9931f2367e221e610108b4eb7d5af111e2984e8288dd3fab7986f09f8a1b"},{"bytes":533092,"name":"hia-agent-mcp-input-schema","ordinal":4,"sha256":"9c4b5b6030452903ba43850ee267efe8ba7badc5b458935ba7a8fc713d49ce4c"},{"bytes":163702,"name":"hia-agent-journal-read-workflow","ordinal":5,"sha256":"0e07e550db5f40bd64b1d2391bf463f319066de7dc71ab1b71749ae33048970d"},{"bytes":701536,"name":"hia-agent-journal","ordinal":6,"sha256":"7c23aa5a067ba0c44392bfa0025af8dc18cc74958e323d02cc4b02ea69aa8a6a"},{"bytes":446138,"name":"hia-agent-read-carrier","ordinal":7,"sha256":"811313911c1edca4f18369d0078a861bb94e1fea6cf48760a066f24023a28115"},{"bytes":1025895,"name":"hia-agent-store","ordinal":8,"sha256":"133d2faea38dca23389eaaa3e1616c8b3231cc93f3269738a9b35bd566e2041e"},{"bytes":431178,"name":"hia-agent-store-ready","ordinal":9,"sha256":"bd338d39f4061d31fc57bfd5ae0d8c80d312e96fcf001ba56c7388b35e06368c"},{"bytes":319212,"name":"hia-agent-read-effect","ordinal":10,"sha256":"924eabcb7b6bb1ba6ec646504f7ad56db569a47f62bb30effcedb3a2be8e7ae9"},{"bytes":319194,"name":"hia-agent-read-request","ordinal":11,"sha256":"08f246ab9c42698eb25b0d6eba74200b5abee4e424a7e2af565080305b3adf7c"},{"bytes":135532,"name":"hia-agent-read-page","ordinal":12,"sha256":"dcf47c20cf2e1cf2c97060e9f8dcc6e068e804f948eec045c5f6f3eb55e86a02"},{"bytes":499745,"name":"hia-worker-data","ordinal":13,"sha256":"3ecbc40c6abe849cd861922c14e9b6347f46371c568bc5014dcc7e5a563caebe"},{"bytes":135310,"name":"hia-artifact","ordinal":14,"sha256":"9a2b309742fa705a10367a5bfa4529d1238a0f922ccacc6c916405192ad8b613"},{"bytes":432253,"name":"hia-agent-store-unique","ordinal":15,"sha256":"d5ca58079f1aecbcc60562b5d7131e4c89419180ebc1769d8b5e0985b2ef1cf5"},{"bytes":499770,"name":"hia-worker-response","ordinal":16,"sha256":"ea5a534f8dc02da9f29748b6b09ff3fcdeea110f553554a1a0f4616a05033f12"},{"bytes":799332,"name":"hia-agent-mcp-response-schema","ordinal":17,"sha256":"d48783de418abe41082ca33d39cd3742446b42c0e6ef1e330e9368fdc8823f1d"},{"bytes":163697,"name":"hia-agent-journal-cost","ordinal":18,"sha256":"3a1101eca50c8d2726aac5ec602e99ac1f12a20563c06305c858d6f0d5aa05c7"},{"bytes":500736,"name":"hia-worker-terminal","ordinal":19,"sha256":"cfa9dcdbf303d5861151eb21845caf3e933df86af52e63d7c4767bd7034bf6d5"}],"schema":"hepta.hia.worker-release-subject.v2","selection_kind":"operator-pinned-native-read-declared-v2","source":{"catalog":{"bytes":451842,"sha256":"5555555555555555555555555555555555555555555555555555555555555555"},"core":{"commit":"1111111111111111111111111111111111111111","tree":"2222222222222222222222222222222222222222"},"core_snapshot":{"bytes":12345,"sha256":"3333333333333333333333333333333333333333333333333333333333333333"},"retained_b3":{"bytes":628108,"sha256":"4444444444444444444444444444444444444444444444444444444444444444"},"source_profiles":{"artifact":{"commit":"6666666666666666666666666666666666666666","tree":"1111111111111111111111111111111111111111"},"business":{"commit":"7777777777777777777777777777777777777777","tree":"2222222222222222222222222222222222222222"},"carrier":{"commit":"8888888888888888888888888888888888888888","tree":"3333333333333333333333333333333333333333"},"launcher":{"commit":"9999999999999999999999999999999999999999","tree":"4444444444444444444444444444444444444444"},"request":{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tree":"5555555555555555555555555555555555555555"},"store":{"commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","tree":"6666666666666666666666666666666666666666"}}},"target":"linux-x86_64-lp64"}\n'

class DeclaredSourceAdapterControls(Fixture):
    """Synthetic-format controls over the real captured nine-module package.

    No test constructs or executes a native policy. The custody constructor
    probe records arguments after actual capture and stops at that boundary.
    """
    def setUp(self):
        super().setUp()
        self.legacy_subject_raw=self.subject.read_bytes()
        self.legacy_config=copy.deepcopy(self.config)
        self.assertEqual(digest(DECLARED_DOMAIN_RAW),DECLARED_DOMAIN_SHA)
        self.assertEqual(digest(DECLARED_SUBJECT_RAW),DECLARED_SUBJECT_SHA)
        self.assertEqual(wire(json.loads(DECLARED_DOMAIN_RAW)),DECLARED_DOMAIN_RAW)
        self.assertEqual(wire(json.loads(DECLARED_SUBJECT_RAW)),DECLARED_SUBJECT_RAW)
        self.domain=self.tmp/'evidence-domain.json'
        private_write(self.domain,DECLARED_DOMAIN_RAW)
        private_write(self.subject,DECLARED_SUBJECT_RAW)
        self.config['schema']='hepta.hia.installed-release-ledger-helper-config.v3'
        self.config['evidence_domain']=locator(self.domain)
        self.config['subject']=locator(self.subject)
        self.refresh()

    def request(self,operation='bind_first_owner'):
        request=Fixture.request(self,operation)
        request['schema']='hepta.hia.installed-release-ledger-helper-request.v3'
        request['evidence_domain_sha256']=self.config['evidence_domain']['sha256']
        return request

    def raw_config(self,raw):
        private_write(self.config_path,raw)
        self.query['config_json']=raw.decode()
        self.query['config_sha256']=digest(raw)

    def test_actual_nine_module_capture_validates_independent_domain_and_closes(self):
        before=set(os.listdir('/proc/self/fd'))
        with self.captured() as (config,subject,image,modules,guard):
            self.assertEqual(tuple(modules),MODULES)
            self.assertEqual(config,self.config)
            self.assertEqual(subject,DECLARED_SUBJECT_RAW)
            self.assertEqual(image,self.image.read_bytes())
            self.assertEqual(sys.modules['hepta'].__path__,[])
            modules['hepta.hia_native_read_release_subject'].validate_subject_in_domain(
                subject,DECLARED_DOMAIN_RAW,config['evidence_domain']['sha256'])
            self.assertEqual(self.terminal['_journal_domain_arguments'](config,subject),
                {'declared_domain_raw':DECLARED_DOMAIN_RAW,'expected_domain_sha256':DECLARED_DOMAIN_SHA})
            guard()
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)
        self.assertFalse(any(name=='hepta' or name.startswith('hepta.') for name in sys.modules))
        self.assertFalse(Path(self.config['journal_root']).exists())

    def test_request_parsers_reject_both_cross_version_directions(self):
        for operation in ('bind_first_owner','observe'):
            with self.subTest(operation=operation):
                envelope=self.envelope(operation)
                self.assertEqual(self.transport['_original_request_in_domain'](envelope),self.request(operation))
                with self.assertRaises(ValueError):self.transport['_original_request'](envelope)
                old=copy.deepcopy(envelope);old['request_json']=wire(Fixture.request(self,operation)).decode()
                self.assertEqual(self.transport['_original_request'](old),Fixture.request(self,operation))
                with self.assertRaises(ValueError):self.transport['_original_request_in_domain'](old)

    def test_declared_request_is_closed_canonical_and_independently_pinned(self):
        for change in ({'schema':'hepta.hia.installed-release-ledger-helper-request.v4'},
                       {'operation':'release'},{'extra':True},{'evidence_domain_sha256':'0'*64},
                       {'evidence_domain_sha256':True},{'evidence_domain_sha256':'AB'*32}):
            with self.subTest(change=change):
                envelope=self.envelope();envelope['request_json']=wire({**self.request(),**change}).decode()
                with self.assertRaises(ValueError):self.transport['_original_request_in_domain'](envelope)
        for raw in (wire(self.request()).rstrip(),
                    wire(self.request())[:-2]+b',"operation":"observe"}\n'):
            envelope=self.envelope();envelope['request_json']=raw.decode()
            with self.assertRaises(ValueError):self.transport['_original_request_in_domain'](envelope)

    def test_config_and_request_versions_refuse_before_process_in_both_directions(self):
        old_request=Fixture.request(self)
        old_envelope=self.envelope();old_envelope['request_json']=wire(old_request).decode()
        with mock.patch.object(self.transport['subprocess'],'Popen',side_effect=AssertionError('must not spawn')) as spawn:
            with self.assertRaises(ValueError):self.transport['run'](old_envelope)
            self.config['schema']='hepta.hia.installed-release-ledger-helper-config.v2'
            del self.config['evidence_domain'];self.refresh()
            declared=copy.deepcopy(old_envelope)
            declared.update(config_json=self.raw.decode(),config_sha256=digest(self.raw))
            declared['request_json']=wire({**old_request,
                'schema':'hepta.hia.installed-release-ledger-helper-request.v3',
                'evidence_domain_sha256':DECLARED_DOMAIN_SHA}).decode()
            with self.assertRaises(ValueError):self.transport['run'](declared)
            spawn.assert_not_called()

    def test_config_and_subject_versions_refuse_in_both_directions(self):
        saved=copy.deepcopy(self.config)
        self.config['schema']='hepta.hia.installed-release-ledger-helper-config.v2'
        del self.config['evidence_domain'];self.refresh()
        with self.assertRaises(ValueError):
            with self.captured():self.fail('declared subject accepted by old config')
        self.config=saved
        private_write(self.subject,self.legacy_subject_raw)
        self.config['subject']=locator(self.subject);self.refresh()
        with self.assertRaises(ValueError):
            with self.captured():self.fail('old subject accepted by declared config')

    def test_declared_config_refuses_extra_missing_and_noncanonical_fields(self):
        baseline=copy.deepcopy(self.config)
        for change in ('missing','extra','old_schema_with_declared_field'):
            with self.subTest(change=change):
                self.config=copy.deepcopy(baseline)
                if change=='missing':del self.config['evidence_domain']
                elif change=='extra':self.config['ambient_domain']=str(self.domain)
                else:self.config['schema']='hepta.hia.installed-release-ledger-helper-config.v2'
                self.refresh()
                with self.assertRaises(ValueError):
                    with self.captured():self.fail('different config shape accepted')
        self.config=baseline;self.refresh()
        for raw in (self.raw.rstrip(),self.raw[:-2]+b',"schema":"hepta.hia.installed-release-ledger-helper-config.v3"}\n'):
            with self.subTest(raw_sha256=digest(raw)):
                self.raw_config(raw)
                with self.assertRaises(ValueError):
                    with self.captured():self.fail('different canonical config accepted')

    def test_noncanonical_or_duplicate_domain_refuses_even_after_locator_rehash(self):
        domain=json.loads(DECLARED_DOMAIN_RAW)
        cases=(DECLARED_DOMAIN_RAW.rstrip(),
               (json.dumps(domain,sort_keys=True,indent=2)+'\n').encode(),
               DECLARED_DOMAIN_RAW[:-2]+b',"source_files":1234}\n')
        for raw in cases:
            with self.subTest(raw_sha256=digest(raw)):
                private_write(self.domain,raw)
                self.config['evidence_domain']=locator(self.domain);self.refresh()
                with self.assertRaises(ValueError):
                    with self.captured():self.fail('unclosed declaration accepted')

    def test_noncanonical_or_duplicate_subject_refuses_after_rehash(self):
        cases=(DECLARED_SUBJECT_RAW.rstrip(),
               DECLARED_SUBJECT_RAW[:-2]+b',"schema":"hepta.hia.worker-release-subject.v2"}\n')
        for raw in cases:
            with self.subTest(raw_sha256=digest(raw)):
                private_write(self.subject,raw)
                self.config['subject']=locator(self.subject);self.refresh()
                with self.assertRaises(ValueError):
                    with self.captured():self.fail('unclosed subject accepted')

    def test_independent_config_pin_cannot_be_replaced_by_embedded_digest(self):
        self.config['evidence_domain']['sha256']='ab'*32;self.refresh()
        before=set(os.listdir('/proc/self/fd'))
        with self.assertRaises(ValueError):
            with self.captured():self.fail('embedded pin replaced independent config')
        with self.assertRaises(ValueError):
            self.terminal['_journal_domain_arguments'](self.config,DECLARED_SUBJECT_RAW)
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def test_rehashed_embedded_declaration_does_not_replace_expected_authority(self):
        subject=json.loads(DECLARED_SUBJECT_RAW)
        declaration=subject['evidence_domain']['declaration']
        declaration['source_files']+=1
        raw=wire(declaration)
        subject['evidence_domain'].update(bytes=len(raw),sha256=digest(raw))
        private_write(self.subject,wire(subject));self.config['subject']=locator(self.subject);self.refresh()
        self.assertNotEqual(subject['evidence_domain']['sha256'],self.config['evidence_domain']['sha256'])
        with self.assertRaises(ValueError):
            with self.captured():self.fail('rehashed embedded declaration selected authority')
        with self.assertRaises(ValueError):
            self.terminal['_journal_domain_arguments'](self.config,self.subject.read_bytes())

    def test_request_and_config_domain_pins_must_match_before_spawn(self):
        envelope=self.envelope();request=self.request();request['evidence_domain_sha256']='ab'*32
        envelope['request_json']=wire(request).decode()
        with mock.patch.object(self.transport['subprocess'],'Popen',side_effect=AssertionError('must not spawn')) as spawn:
            with self.assertRaises(ValueError):self.transport['run'](envelope)
            spawn.assert_not_called()

    def test_held_domain_content_change_refuses_and_closes_descriptors(self):
        before=set(os.listdir('/proc/self/fd'))
        with self.captured() as (_,__,___,modules,guard):
            self.domain.write_bytes(DECLARED_DOMAIN_RAW+b' ')
            with self.assertRaises(ValueError):guard()
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def test_identical_domain_bytes_in_new_inode_refuse_held_custody(self):
        replacement=self.tmp/'domain-replacement.json';private_write(replacement,DECLARED_DOMAIN_RAW)
        original_stat=self.domain.stat();replacement_stat=replacement.stat()
        self.assertNotEqual((original_stat.st_dev,original_stat.st_ino),
            (replacement_stat.st_dev,replacement_stat.st_ino))
        before=set(os.listdir('/proc/self/fd'))
        with self.captured() as (_,__,___,modules,guard):
            os.replace(replacement,self.domain)
            self.assertEqual(self.domain.read_bytes(),DECLARED_DOMAIN_RAW)
            with self.assertRaises(ValueError):guard()
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def test_declared_partial_import_failure_closes_domain_and_closed_package(self):
        path=Path(self.modules[MODULES[-1]]['path'])
        path.write_bytes(path.read_bytes()+b'\nraise RuntimeError("declared package failure")\n')
        self.config['modules'][MODULES[-1]]=locator(path);self.refresh()
        before=set(os.listdir('/proc/self/fd'))
        with self.assertRaisesRegex(RuntimeError,'declared package failure'):
            with self.captured():self.fail('failed package accepted')
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)
        self.assertFalse(any(name=='hepta' or name.startswith('hepta.') for name in sys.modules))

    def test_declared_guard_rejects_package_path_and_module_substitution(self):
        name=MODULES[-1]
        with self.captured() as (_,__,___,modules,guard):
            package=sys.modules['hepta'];package.__path__.append(str(CORE))
            with self.assertRaises(ValueError):guard()
            package.__path__.clear();guard()
            original_module=sys.modules[name];sys.modules[name]=types.ModuleType(name)
            try:
                with self.assertRaises(ValueError):guard()
            finally:sys.modules[name]=original_module
            guard()

    def test_journal_arguments_only_use_original_captured_pair_without_io(self):
        with mock.patch.object(self.terminal['os'],'open',side_effect=AssertionError('must not reopen current profile')):
            self.assertEqual(self.terminal['_journal_domain_arguments'](self.config,DECLARED_SUBJECT_RAW),
                {'declared_domain_raw':DECLARED_DOMAIN_RAW,'expected_domain_sha256':DECLARED_DOMAIN_SHA})
            self.assertEqual(self.terminal['_journal_domain_arguments'](self.legacy_config,self.legacy_subject_raw),{})
        changed=copy.deepcopy(self.config);changed['evidence_domain']['sha256']='ab'*32
        with self.assertRaises(ValueError):self.terminal['_journal_domain_arguments'](changed,DECLARED_SUBJECT_RAW)

    def test_real_custody_capture_forwards_original_journal_constructor_arguments(self):
        scope,values=self.closure();scope['setup'](values)
        core=scope['core'];original_capture=core.captured_sources
        checked=[];observed={};policy=object();journal=object()
        context=types.SimpleNamespace(old=copy.deepcopy(self.query),b=copy.deepcopy(self.b),
            job=types.SimpleNamespace(deadline=time.monotonic()+15),check=lambda:checked.append(True))
        @contextlib.contextmanager
        def capture(*args):
            with original_capture(*args) as captured:
                config,subject,image,modules,guard=captured
                manager=mock.MagicMock();manager.__enter__.return_value=journal
                with mock.patch.object(modules['hepta.hia_installed_release_ledger_native'],
                        'NativeInstalledReleaseLedger',return_value=policy) as policy_constructor:
                    with mock.patch.object(modules['hepta.hia_native_read_release_journal'],
                            'NativeReadReleaseJournal',return_value=manager) as journal_constructor:
                        observed.update(policy=policy_constructor,journal=journal_constructor,manager=manager)
                        yield captured
        with mock.patch.object(core,'captured_sources',capture):
            with scope['Keeper'].journal(context) as (config,value,protocol,guard):
                self.assertIs(value,journal);self.assertEqual(config,self.config);guard()
        observed['policy'].assert_called_once_with(self.image.read_bytes(),
            self.config['policy_image']['sha256'],self.config['policy_source']['sha256'])
        observed['journal'].assert_called_once_with(self.config['journal_root'],DECLARED_SUBJECT_RAW,
            self.config['authority_sha256'],policy,create=False,
            declared_domain_raw=DECLARED_DOMAIN_RAW,expected_domain_sha256=DECLARED_DOMAIN_SHA)
        observed['manager'].__exit__.assert_called_once_with(None,None,None)
        self.assertEqual(checked,[True]);self.assertFalse(Path(self.config['journal_root']).exists())

    def test_current_selection_cannot_replace_retained_query_domain(self):
        retained_query=copy.deepcopy(self.query);retained_binding=copy.deepcopy(self.b)
        retained_config=copy.deepcopy(self.config);retained_raw=self.raw
        declaration=json.loads(DECLARED_DOMAIN_RAW);declaration['source_files']+=1
        current_domain=self.tmp/'current-domain.json';private_write(current_domain,wire(declaration))
        current_subject=json.loads(DECLARED_SUBJECT_RAW)
        current_subject['evidence_domain']={'bytes':len(wire(declaration)),
            'sha256':digest(wire(declaration)),'declaration':declaration}
        current_subject_path=self.tmp/'current-subject.json';private_write(current_subject_path,wire(current_subject))
        self.config=copy.deepcopy(retained_config)
        self.config.update(subject=locator(current_subject_path),evidence_domain=locator(current_domain),
            journal_root=str(self.tmp/'current-journal'))
        self.config_path=self.tmp/'current-config.json';self.refresh()
        with self.captured() as (config,subject,_,modules,guard):
            self.assertEqual(config['evidence_domain'],locator(current_domain));guard()
        with self.terminal['captured_sources'](retained_query,retained_binding,time.monotonic()+15) as captured:
            config,subject,_,modules,guard=captured
            self.assertEqual(config,retained_config);self.assertEqual(subject,DECLARED_SUBJECT_RAW)
            self.assertEqual(self.terminal['_journal_domain_arguments'](config,subject)['expected_domain_sha256'],
                DECLARED_DOMAIN_SHA);guard()
        self.assertEqual(Path(retained_query['config_path']).read_bytes(),retained_raw)
        mixed=copy.deepcopy(retained_query);mixed['config_json']=self.raw.decode()
        with self.assertRaises(ValueError):self.terminal['validate_query'](mixed)
        with self.assertRaises(ValueError):
            self.terminal['_journal_domain_arguments'](self.config,DECLARED_SUBJECT_RAW)

    def test_declared_path_keeps_terminal_wire_and_original_deadline(self):
        self.assertEqual(self.terminal['validate_query'](self.query),self.b)
        for name,expected in (('REQUEST_SCHEMA','hepta.hia.worker-release-terminal-request.v2'),
                              ('RESULT_SCHEMA','hepta.hia.worker-release-terminal-result.v2'),
                              ('PROOF_SCHEMA','hepta.hia.worker-release-terminal-proof.v2')):
            self.assertEqual(self.terminal[name],expected)
        changed=copy.deepcopy(self.query);changed['schema']='hepta.hia.worker-release-terminal-request.v3'
        with self.assertRaises(ValueError):self.terminal['validate_query'](changed)
        changed=copy.deepcopy(self.query);changed['timeout_seconds']=16
        with self.assertRaises(ValueError):self.terminal['validate_query'](changed)
        with mock.patch.object(self.transport['subprocess'],'Popen',side_effect=AssertionError('must not spawn')) as spawn:
            with self.assertRaises(TimeoutError):
                self.transport['run_in_domain'](self.envelope(),_started=time.monotonic()-15)
            spawn.assert_not_called()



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
    source_suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(SourceAdapterControls),
        unittest.defaultTestLoader.loadTestsFromTestCase(DeclaredSourceAdapterControls)])
    source_count=source_suite.countTestCases()
    declared_count=unittest.defaultTestLoader.loadTestsFromTestCase(DeclaredSourceAdapterControls).countTestCases()
    if source_count!=20+declared_count or declared_count!=19:raise ValueError("complete fixed source suites required")
    suite=unittest.TestSuite([source_suite])
    if POLICY is not None:suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(NativeAdapterControls))
    expected=suite.countTestCases();log=io.StringIO();started=time.monotonic()
    result=unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
    report={'schema':'hepta.hia.native-read-runtime-adapter-controls.v1',
        'passed':result.wasSuccessful() and result.testsRun==expected and expected>0 and not result.skipped
            and not result.expectedFailures and not result.unexpectedSuccesses,
        'tests_expected':expected,'tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),
        'skipped':len(result.skipped),'expected_failures':len(result.expectedFailures),'unexpected_successes':len(result.unexpectedSuccesses),
        'elapsed_seconds':time.monotonic()-started,'source_controls':source_count,
        'legacy_source_controls':20,'declared_source_controls':declared_count,
        'native_adapter_controls':0 if POLICY is None else 3,
        'native_policy_sha256':POLICY_SHA,'calls':CALLS,'live_worker_keeper_constructed':False,
        'worker_process_launched':False,'cgroup_or_host_policy_changed':False,'terminal_release_authorized':False,
        'subject_issued':False,'runtime_provider_integrated':False,'whole_stack_closure':False}
    private_write(OUTPUT/'tests.log',log.getvalue().encode());private_write(OUTPUT/'RESULT.json',wire(report))
    print(log.getvalue(),end='');print(json.dumps({k:v for k,v in report.items() if k!='calls'},sort_keys=True))
    return 0 if report['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
