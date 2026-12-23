# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-only success-domain controls; no policy image or manager is invoked."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parent))
import author_success as author
import prepare_success_sources as sources
from success_policy_cases import fixture
import author as package
import start_source

RETAINED=None
START=None
CORE=None
START_SHA="befcd7774b5a8d8fcb6e930f950a617451cf88c6bf8d60507a4426b533ac78e8"
TEST_SOURCE_SHA="11"*32
TEST_IMAGE_SHA="22"*32


def module(raw,name):
    result=types.ModuleType(name);result.__file__="<explicit-source-fixture:"+name+">"
    exec(compile(raw,result.__file__,"exec",dont_inherit=True,optimize=0),result.__dict__)
    return result


class SuccessSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original=sources.read_originals(RETAINED)
        cls.derived=sources.prepare(RETAINED,source_sha256=TEST_SOURCE_SHA,
            image_sha256=TEST_IMAGE_SHA,start_sha256=START_SHA)
        cls.protocol=module(cls.derived["hia_native_read_success_protocol.py"],"success_protocol")
        cls.native=module(cls.derived["hia_native_read_success_policy.py"],"success_native")

    def setup_fixture(self):
        # Only the untouched IO class is stubbed. There are no filesystem, kernel
        # observations or manager operations in this source-control fixture.
        terminal='''REQUEST_SCHEMA="hepta.hia.worker-release-terminal-request.v2"
RESULT_SCHEMA="hepta.hia.worker-release-terminal-result.v2"
PROOF_SCHEMA="hepta.hia.worker-release-terminal-proof.v2"
HELPER_CONFIG_SCHEMA="hepta.hia.installed-release-ledger-helper-config.v2"
JOURNAL_MODULE="hepta.hia_native_read_release_journal"
JOURNAL_CLASS="NativeReadReleaseJournal"
MODULES=('hepta.hia_loaded_source','hepta.hia_native_admission_io','hepta.hia_json_preflight_native','hepta.hia_installed_release_ledger_protocol','hepta.hia_installed_release_ledger_native','hepta.hia_installed_release_journal','hepta.hia_native_read_release_subject','hepta.hia_native_read_release_journal','hepta.hia_native_read_release_helper_ops')
class OriginalJob:
    def __init__(self,*args):pass
def validate_query(q):return q["bindings"]
'''
        bundle={"protocol":self.derived["hia_native_read_success_protocol.py"].decode(),
            "native":self.derived["hia_native_read_success_policy.py"].decode(),
            "manager":self.derived["hia_native_read_success_manager.py"].decode(),
            "custody":self.derived["hia_native_read_success_custody.py"].decode(),
            "capture":"# explicit no-IO source test fixture\n","directory":"# no-IO fixture\n",
            "terminal":terminal}
        custody=module(self.derived["hia_native_read_success_custody.py"],"success_custody")
        custody.setup(bundle)
        return custody,bundle

    def query(self,custody,profile=author.PROFILE):
        return {"schema":custody.QUERY_SCHEMA,"bindings":{"fixture":"only"},"ledger":{},
            "terminal":{"selection":{"profile":profile}},"timeout_seconds":15,"custody_seconds":80}

    def test_original_source_and_fifteen_other_policy_functions_are_retained(self):
        old=author.fixed_source(RETAINED/package.AUTHOR_PATH,author.AUTHOR_BYTES,author.AUTHOR_SHA)
        program=author.source_program(old)
        self.assertEqual(len(ast.parse(program).body),16)
        self.assertIn(str(int.from_bytes(b"HHTSRQ01","little")),program)
        self.assertIn(str(int.from_bytes(b"HHTSRS01","little")),program)
        with self.assertRaises(ValueError):author.source_program(old+b"\n")

    def test_success_outcome_is_exact_rc0_without_timeout_or_cancel(self):
        namespace={"readbuf":bytes,"u64":int,"word":lambda raw,at:struct.unpack_from("<Q",raw,at)[0]}
        exec(compile(author.SUCCESS_OUTCOME,"<success-outcome-source-fixture>","exec"),namespace)
        run=namespace["domain_outcome"]
        raw=bytearray(3008);self.assertEqual(run(raw),4)
        for offset in (96,104,112,120):
            for value in (1,2,124,255,256,(1<<64)-15,(1<<64)-1):
                changed=raw.copy();struct.pack_into("<Q",changed,offset,value)
                self.assertEqual(run(changed),0)

    def test_fixed_reader_refuses_fifo_hardlink_and_changed_bytes(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);regular=root/"regular";regular.write_bytes(b"x");regular.chmod(0o600)
            digest=hashlib.sha256(b"x").hexdigest()
            self.assertEqual(author.fixed_source(regular,1,digest),b"x")
            with self.assertRaises(ValueError):author.fixed_source(regular,1,"0"*64)
            os.link(regular,root/"alias")
            with self.assertRaises(ValueError):author.fixed_source(regular,1,digest)
            os.mkfifo(root/"fifo",0o600)
            with self.assertRaises(ValueError):author.fixed_source(root/"fifo",1,digest)

    def test_same_namespace_manager_source_identity_after_actual_setup(self):
        custody,bundle=self.setup_fixture()
        value=custody.manager.source_identity({"hia_worker_terminal_sources":bundle})
        self.assertEqual(value["manager_source_sha256"],hashlib.sha256(bundle["manager"].encode()).hexdigest())
        self.assertEqual(custody.manager.source_identity.__globals__["SOURCE_SHA256"],
                         custody.manager.SOURCE_SHA256)
        for key in ("capture","custody","protocol"):
            changed=dict(bundle);changed[key]+="\n"
            self.assertNotEqual(custody.manager.source_identity({"hia_worker_terminal_sources":changed})
                ["source_closure_sha256"],value["source_closure_sha256"])

    def test_success_query_cannot_switch_profile_or_schema(self):
        custody,_=self.setup_fixture();request=self.query(custody)
        self.assertEqual(custody.query(request)[0],request["bindings"])
        for profile in ("same-boot-system-manager-owned-parent-sudo-n-development-v1",
                        "same-boot-native-terminal-development-v2"):
            changed=copy.deepcopy(request);changed["terminal"]["selection"]["profile"]=profile
            with self.assertRaises(ValueError):custody.query(changed)
        changed=copy.deepcopy(request);changed["schema"]="hepta.hia.worker-terminal-custody-request.v1"
        with self.assertRaises(ValueError):custody.query(changed)
        self.assertEqual(custody.native.PROFILE,author.PROFILE)
        self.assertEqual(custody.query(request)[0],request["bindings"])

    def test_closed_schema_incarnation_files_and_ack(self):
        custody,_=self.setup_fixture()
        self.assertEqual(custody.QUERY_SCHEMA,"hepta.hia.worker-terminal-success-custody-request.v1")
        self.assertEqual(custody.PROOF_SCHEMA,"hepta.hia.worker-terminal-success-custody-proof.v1")
        self.assertEqual(custody.RESULT_SCHEMA,"hepta.hia.worker-terminal-success-custody-result.v1")
        self.assertEqual(custody.CUSTODY_FILE,"worker-terminal-success-custody.json")
        self.assertEqual(custody.RETAIN_FILE,"worker-terminal-success-retain.bin")
        self.assertIn(b'os.write(ready_fd,b"S")',self.derived["hia_native_read_success_custody.py"])
        self.assertIn(b'os.read(read_fd,2)==b"S"',self.derived["hia_native_read_success_custody.py"])
        self.assertEqual(custody.manager.PROFILE_SCOPES,{author.PROFILE:author.MANAGER_SCOPE})
        for name in ("setup","contact","before_exec","retain_supervisor","retention_decision","start_keeper"):
            self.assertTrue(callable(getattr(custody,name)))

    def test_supervisor_refuses_wrong_outcome_before_observation(self):
        custody,_=self.setup_fixture()
        terminal={"exit_code":0,"timed_out":False,"cancelled":False}
        for field,value in (("exit_code",1),("exit_code",True),("timed_out",True),("cancelled",True)):
            changed=dict(terminal);changed[field]=value
            with mock.patch.object(custody,"query",side_effect=AssertionError("must not observe")):
                with self.assertRaises(ValueError):
                    custody.retain_supervisor({},changed,types.SimpleNamespace(returncode=0),1)
        with mock.patch.object(custody,"query",side_effect=AssertionError("must not observe")):
            with self.assertRaises(ValueError):
                custody.retain_supervisor({},terminal,types.SimpleNamespace(returncode=-15),1)

    def test_result_domains_and_native_outcomes_do_not_interchange(self):
        custody,_=self.setup_fixture();raw=fixture(TEST_SOURCE_SHA)
        receipt=bytearray(256);struct.pack_into("<8Q",receipt,0,
            int.from_bytes(b"HHTSRS01","little"),1,0,1,4,1,0,0)
        for source,target in ((256,64),(1664,96),(1856,128),(1888,160),(320,192),(384,224)):
            receipt[target:target+32]=raw[source:source+32]
        self.assertEqual(custody.decision(bytes(receipt),raw,1)["outcome"],4)
        old=module(self.original["protocol_failure_v1.py"],"old_result_domain")
        with self.assertRaises(ValueError):old.result(bytes(receipt))
        for at,value in ((32,1),(32,2),(32,3),(8,2),(24,2),(40,2),(48,1)):
            changed=receipt.copy();struct.pack_into("<Q",changed,at,value)
            with self.assertRaises(ValueError):custody.decision(bytes(changed),raw,1)
        receipt[:8]=b"HHTFRS01"
        with self.assertRaises(ValueError):custody.decision(bytes(receipt),raw,1)

    def test_old_policy_profile_refused_before_input_capture(self):
        with mock.patch.object(self.native.Inputs,"read",side_effect=AssertionError("must not read")):
            with self.assertRaises(ValueError):
                self.native.Native({"selection":{"profile":"same-boot-native-terminal-development-v2",
                    "manifest":"/fixture","manifest_sha256":"0"*64},"manifest_json":"{}"},1)

    def test_fixed_start_transformation_and_wrong_source_rejection(self):
        raw=START
        manager=module(self.derived["hia_native_read_success_manager.py"],"success_manager")
        expanded=manager.launch_source(raw.decode())
        self.assertIn("result = _hia_system_manager.launch(req, runner_argument, binding, sys.executable)",expanded)
        self.assertIn("_hia_system_manager.freeze_request(req,",expanded)
        for changed in (raw+b"\n",raw.replace(b"native",b"Native",1)):
            with self.assertRaises(ValueError):manager.launch_source(changed.decode())

    def test_original_keeper_cleanup_and_release_methods_ast_are_retained(self):
        original=ast.parse(self.original["manager_custody_failure_v1.py"])
        derived=ast.parse(self.derived["hia_native_read_success_custody.py"])
        old=next(node for node in original.body if isinstance(node,ast.ClassDef) and node.name=="Keeper")
        new=[node for node in derived.body if isinstance(node,ast.ClassDef) and node.name=="Keeper"][-1]
        self.assertEqual(ast.dump(old,include_attributes=False),ast.dump(new,include_attributes=False))


class RepositoryPackageControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generated,cls.relation=package.generate(RETAINED,CORE)
        cls.inputs,cls.start=package.inputs(RETAINED)

    def test_all_seven_actual_outputs_reproduce_without_native(self):
        package.check_outputs(RETAINED,self.generated)
        self.assertEqual(len(self.generated),7)
        self.assertEqual(self.generated[package.SOURCE_PATH],
            author.fixed_source(RETAINED/package.SOURCE_PATH,45983,package.SOURCE_SHA))
        self.assertEqual(len(self.start),25224)
        self.assertEqual(hashlib.sha256(self.start).hexdigest(),START_SHA)
        self.assertGreater(len(self.relation['core_author_inputs']),0)

    def test_original_failure_author_hia_and_transports_are_unmodified(self):
        after,start=package.inputs(RETAINED)
        self.assertEqual((after,start),(self.inputs,self.start))
        self.assertNotIn(package.FAILURE_PATH,package.OUTPUT_PINS)
        self.assertEqual(set(sources.REPOSITORY_INPUTS),set(sources.PINS))
        self.assertEqual(len(sources.REPOSITORY_INPUTS),6)

    def test_missing_extra_and_changed_generated_outputs_are_rejected(self):
        for name in self.generated:
            changed=dict(self.generated);del changed[name]
            with self.assertRaises(ValueError):package.validate_outputs(changed)
            changed=dict(self.generated);changed[name]+=b'\n'
            with self.assertRaises(ValueError):package.validate_outputs(changed)
        changed=dict(self.generated);changed[package.FAILURE_PATH]=self.inputs[package.FAILURE_PATH]
        with self.assertRaises(ValueError):package.validate_outputs(changed)

    def test_source_and_image_pin_files_are_exact_without_line_feed(self):
        for suffix,expected in [('source',package.SOURCE_SHA),('image',package.IMAGE_SHA)]:
            raw=self.generated[package.RUNTIME+'hia_native_read_success_policy.'+suffix+'.sha256']
            self.assertEqual(raw,expected.encode());self.assertEqual(len(raw),64)
            self.assertNotIn(b'\n',raw)

    def test_fixed_start_literal_and_rust_function_changes_are_rejected(self):
        jobs=self.inputs['src/mcp/runtime/jobs.rs']
        rust=self.inputs['src/mcp/runtime/hia_native_read_sources.rs']
        self.assertEqual(start_source.derive(jobs,rust),self.start)
        with self.assertRaises(ValueError):
            start_source.derive(jobs.replace(b'const START_CODE:',b'const CHANGED_START_CODE:',1),rust)
        with self.assertRaises(ValueError):
            start_source.derive(jobs,rust.replace(b'run_hia_native_read_job()',b'changed_native_read_job()',1))
        manager=module(sources.prepare(RETAINED,source_sha256=package.SOURCE_SHA,
            image_sha256=package.IMAGE_SHA,start_sha256=START_SHA)['hia_native_read_success_manager.py'],
            'repo_success_manager')
        old=dict(__import__('re').findall(r'const (\w+): &str = r#"(.*?)"#;',jobs.decode(),__import__('re').S))['START_CODE']
        with self.assertRaises(ValueError):manager.launch_source(old)

    def test_repository_input_mutation_is_rejected_before_derivation(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            for alias,rel in sources.REPOSITORY_INPUTS.items():
                path=root/rel;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(self.inputs[rel]);path.chmod(0o600)
            self.assertEqual(sources.read_originals(root),sources.read_originals(RETAINED))
            path=root/sources.REPOSITORY_INPUTS['protocol_failure_v1.py']
            path.write_bytes(path.read_bytes()+b'\n')
            with self.assertRaises(ValueError):sources.read_originals(root)

    def test_foreign_public_module_origin_is_rejected(self):
        namespace=types.ModuleType('tools')
        namespace.__path__=[str(CORE/'tools'),str(CORE/'tools')]
        with mock.patch.dict(sys.modules,{'tools':namespace}):
            package.captured_core_imports(CORE)
            namespace.__path__.append('/outside/explicit/tools')
            with self.assertRaises(ValueError):package.captured_core_imports(CORE)
        foreign=types.ModuleType('hepta.package_origin_control')
        foreign.__file__='/outside/explicit/core.py'
        with mock.patch.dict(sys.modules,{'hepta.package_origin_control':foreign}):
            with self.assertRaises(ValueError):package.captured_core_imports(CORE)


class DeclaredJournalSourceControls(unittest.TestCase):
    """Generated success custody's captured-source boundary; no native calls."""
    @classmethod
    def setUpClass(cls):
        SuccessSourceControls.setUpClass.__func__(cls)
        raw=author.fixed_source(RETAINED/'src/mcp/runtime/hia_native_read_release_terminal.py',
            27937,'f6ff040f314278bcd81d7162538c5dd7d0dc57dd7d8a695d512882da5ed0cf4a')
        cls.terminal=module(raw,'actual_success_terminal_source_control')

    setup_fixture=SuccessSourceControls.setup_fixture

    def journal_fixture(self,declared=True):
        import contextlib
        custody,_=self.setup_fixture()
        terminal=self.terminal
        # This minimal declaration is a journal argument-boundary fixture,
        # not a complete Core subject or a native-qualified source domain.
        declaration={'schema':'hepta.source-test.journal-forwarding.v1',
                     'purpose':'captured-source-boundary-only'}
        domain_raw=terminal.wire(declaration);digest=terminal.sha(domain_raw)
        config={'schema':terminal.HELPER_CONFIG_SCHEMA,
            'journal_root':'/unused-source-fixture/journal','authority_sha256':'33'*32,
            'policy_image':{'sha256':TEST_IMAGE_SHA},'policy_source':{'sha256':TEST_SOURCE_SHA}}
        subject=terminal.wire({'source_fixture':True})
        if declared:
            config.update(schema='hepta.hia.installed-release-ledger-helper-config.v3',
                evidence_domain={'path':'/unused-source-fixture/DOMAIN.json','sha256':digest})
            subject=terminal.wire({'evidence_domain':{'bytes':len(domain_raw),
                'sha256':digest,'declaration':declaration}})
        state={'config':config,'subject':subject,'domain_raw':domain_raw,'digest':digest,
            'image':b'explicit-no-native-image-fixture','policy_calls':[],
            'journal_calls':[],'journal_entered':0,'journal_closed':0,
            'capture_entered':0,'capture_closed':0,'guards':0,'checks':0,
            'post_guard_error':None}
        protocol=object()
        def policy(*args):
            state['policy_calls'].append(args)
            return ('explicit-source-policy-fixture',args)
        class Journal:
            def __init__(self,*args,**kwargs):
                state['journal_calls'].append((args,kwargs))
            def __enter__(self):
                state['journal_entered']+=1
                return self
            def __exit__(self,kind,value,traceback):
                state['journal_closed']+=1
                state['journal_exit_error']=value
        def guard():
            state['guards']+=1
            if state['guards']==2 and state['post_guard_error'] is not None:
                raise state['post_guard_error']
        @contextlib.contextmanager
        def captured(old,bindings,deadline):
            self.assertIs(old,keeper.old);self.assertIs(bindings,keeper.b)
            self.assertEqual(deadline,keeper.job.deadline)
            state['capture_entered']+=1
            try:
                yield state['config'],state['subject'],state['image'],{
                    'hepta.hia_installed_release_ledger_protocol':protocol,
                    'hepta.hia_installed_release_ledger_native':types.SimpleNamespace(
                        NativeInstalledReleaseLedger=policy),
                    'hepta.hia_native_read_release_journal':types.SimpleNamespace(
                        NativeReadReleaseJournal=Journal)},guard
            finally:state['capture_closed']+=1
        def check():state['checks']+=1
        custody.core._journal_domain_arguments=terminal._journal_domain_arguments
        custody.core.captured_sources=captured
        keeper=custody.Keeper.__new__(custody.Keeper)
        keeper.old=object();keeper.b=object();keeper.job=types.SimpleNamespace(deadline=123.0)
        keeper.check=check
        return custody,keeper,state,protocol,guard

    def test_generated_keeper_journal_retains_actual_captured_extension_ast(self):
        def journals(raw):
            return [ast.dump(method,include_attributes=False)
                for cls in ast.parse(raw).body if isinstance(cls,ast.ClassDef)
                for method in cls.body if isinstance(method,ast.FunctionDef) and method.name=='journal']
        original=journals(self.original['native_read_journal_extension_v2.py'])
        self.assertEqual(len(original),1)
        self.assertEqual(journals(self.derived['hia_native_read_success_custody.py'])[-1],original[0])

    def test_legacy_and_declared_frozen_arguments_reach_generated_success_journal(self):
        for declared in (False,True):
            with self.subTest(declared=declared):
                _,keeper,state,protocol,guard=self.journal_fixture(declared)
                with keeper.journal() as (config,journal,actual_protocol,actual_guard):
                    self.assertIs(config,state['config']);self.assertIs(actual_protocol,protocol)
                    self.assertIs(actual_guard,guard);self.assertEqual(state['guards'],1)
                    self.assertEqual(state['checks'],0)
                self.assertEqual(state['policy_calls'],[(state['image'],TEST_IMAGE_SHA,TEST_SOURCE_SHA)])
                self.assertEqual(len(state['journal_calls']),1)
                args,kwargs=state['journal_calls'][0]
                self.assertEqual(args[:3],(state['config']['journal_root'],state['subject'],'33'*32))
                expected={'create':False}
                if declared:expected.update(declared_domain_raw=state['domain_raw'],
                    expected_domain_sha256=state['digest'])
                self.assertEqual(kwargs,expected)
                self.assertEqual((state['guards'],state['checks'],state['capture_closed'],
                    state['journal_entered'],state['journal_closed']),(2,1,1,1,1))

    def test_rebound_subject_or_changed_operator_pin_refused_before_journal(self):
        for change in ('operator_pin','embedded_domain','missing_locator','legacy_declared_field'):
            with self.subTest(change=change):
                _,keeper,state,_,_=self.journal_fixture()
                config=state['config']
                if change=='operator_pin':config['evidence_domain']['sha256']='44'*32
                elif change=='embedded_domain':
                    subject=self.terminal.decode(state['subject'])
                    domain=subject['evidence_domain']['declaration'];domain['purpose']='rebound'
                    raw=self.terminal.wire(domain)
                    subject['evidence_domain'].update(bytes=len(raw),sha256=self.terminal.sha(raw))
                    state['subject']=self.terminal.wire(subject)
                elif change=='missing_locator':config['evidence_domain']={}
                else:config['schema']=self.terminal.HELPER_CONFIG_SCHEMA
                with self.assertRaises(ValueError):
                    with keeper.journal():self.fail('changed declaration reached journal')
                self.assertEqual(state['journal_calls'],[])
                self.assertEqual((state['capture_closed'],state['guards'],state['checks']),(1,0,0))

    def test_missing_captured_forwarder_has_no_legacy_fallback(self):
        custody,keeper,state,_,_=self.journal_fixture()
        del custody.core._journal_domain_arguments
        with self.assertRaises(AttributeError):
            with keeper.journal():self.fail('missing forwarder reached journal')
        self.assertEqual(state['journal_calls'],[])
        self.assertEqual((state['capture_closed'],state['guards'],state['checks']),(1,0,0))

    def test_post_yield_source_failure_preserves_primary_and_closes_contexts(self):
        _,keeper,state,_,_=self.journal_fixture()
        primary=ValueError('original post-yield source guard failure')
        state['post_guard_error']=primary
        with self.assertRaises(ValueError) as caught:
            with keeper.journal():pass
        self.assertIs(caught.exception,primary)
        self.assertIs(state['journal_exit_error'],primary)
        self.assertEqual((state['guards'],state['checks'],state['capture_closed'],
            state['journal_closed']),(2,0,1,1))


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--hepta',type=Path,required=True)
    args=parser.parse_args();RETAINED=args.runtime.resolve(strict=True);CORE=args.hepta.resolve(strict=True)
    START,_=start_source.capture(RETAINED)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    import json
    print(json.dumps({'tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),
        'skips':len(result.skipped),'native_target_entries':0,'manager_invoked':False,'live_qualified':False},sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
