"""Synthetic controller fault tests only; no HIA or model execution."""
import copy
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from weight_runtime.artifacts import PathPolicy
from weight_runtime.errors import WeightError, canonical, digest
from weight_runtime.native_factory import NativeTransportSession
from weight_runtime.native_lifecycle import NativeOwnedSession, TRANSACTION_SCHEMA
from weight_runtime.native_quality import FUNCTION, LOGIT_INPUT, PROFILES, pin
from weight_runtime.native_transaction import ANALYSIS_KIND, CONTRACT_SCHEMA, PATCH_FUNCTION, REQUIRED_CALLS, NativeEditTransaction
from test_native_quality import MemoryStore, synthetic_rows


def f32(value):
    return struct.unpack('<f', struct.pack('<f', value))[0]


class Owner:
    def __init__(self, service):
        self.service, self.calls, self.leases = service, [], {}
        self.fail_at = self.bad_output_at = self.crash_at = self.hook = None

    def acquire(self, key, slot, *, expected_generation, expected_artifact):
        lease = {'id': 'lease-'+slot, 'slot': slot, 'generation': expected_generation, 'artifact': expected_artifact}
        self.leases[key] = lease
        return lease

    def invoke(self, acquisition, request, function, arguments):
        self.calls.append((acquisition, request, function, copy.deepcopy(arguments)))
        count = len(self.calls)
        if self.hook is not None:
            self.hook(count)
        if self.crash_at == count:
            raise KeyboardInterrupt('synthetic crash after dispatch')
        if self.fail_at == count:
            raise RuntimeError('synthetic missing terminal')
        first, second = [bytes.fromhex(item['bytes_hex']) for item in arguments]
        if function == PATCH_FUNCTION:
            assert first[:4] == b'P321'
            n, words = struct.unpack_from('<II', first, 4)
            assert len(first) == 12+12*n and len(second) == 4*words
            edits = [struct.unpack_from('<III', first, 12+12*i) for i in range(n)]
            assert all(struct.unpack_from('<I', second, 4*i)[0] == old for i, old, _ in edits)
            output = bytearray(second)
            for i, _, new in edits:
                struct.pack_into('<I', output, 4*i, new)
            output = bytes(output)
        else:
            assert function == FUNCTION
            a, b, t, x, y = struct.unpack('<5f', first)
            output = struct.pack('<ff', f32(a+f32(t*x)), f32(b+f32(t*y)))
        if self.bad_output_at == count:
            output = bytes([output[0] ^ 1]) + output[1:]
        lease, buffers = self.leases[acquisition], []
        for argument, data in ((0, first), (1, output)):
            metadata = {'lease': lease['id'], 'generation': lease['generation'], 'artifact': lease['artifact'],
                        'function': function, 'argument': argument, 'termination_confirmed': True}
            ref = self.service.store.put(data, 'invocation-buffer', metadata)
            buffers.append({'argument': argument, 'kind': 'readbuf' if argument == 0 else 'mutbuf',
                            'byte_length': len(data), 'sha256': pin(data)['sha256'], 'artifact': ref})
        return {'status': 'returned', 'values': [0], 'termination_confirmed': True,
                'generation': lease['generation'], 'artifact': lease['artifact'], 'buffers': buffers}


class Service:
    def __init__(self, root):
        self.store, self.identities = MemoryStore(root), {'fixture': 'no-native'}
        self.owner, self.constructors = Owner(self), 0

    def owned_slot_leases(self, owner, binding):
        self.constructors += 1
        return self.owner


def adapters():
    shapes = {'model.act_head.2.A': (1,64), 'model.act_head.2.B': (2,1),
              'model.scorer.1.A': (2,768), 'model.scorer.1.B': (4,2),
              'model.scorer.3.A': (1,768), 'model.scorer.3.B': (1,1)}
    header, offset = {}, 0
    for name, shape in shapes.items():
        end = offset + 4*shape[0]*shape[1]
        header[name] = {'dtype':'F32', 'shape':list(shape), 'data_offsets':[offset,end]}
        offset = end
    body = canonical(header)
    assert len(body) <= 464
    head = struct.pack('<Q',464)+body+b' '*(464-len(body))
    before = bytearray(9516)
    struct.pack_into('<ff',before,256,1.0,-1.0)
    return head+before, head+bytes(9516)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='native-transaction-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs = self.root/'inputs'
        self.inputs.mkdir(mode=0o700)
        self.policy = PathPolicy([str(self.inputs)],str(self.root/'output'))

    def make(self, *, budget=REQUIRED_CALLS, accept=False):
        root = self.root/('fixture-'+str(len(list(self.root.glob('fixture-*')))))
        root.mkdir(mode=0o700)
        service = Service(root/'service')
        image = b'synthetic-P321-image'
        metadata = {'output_kind':'shared','signatures':{PATCH_FUNCTION:['readbuf','mutbuf','u32']}}
        patch_ref = service.store.put(image,'native',metadata)
        quality_ref = {'id':'a-quality','sha256':'1'*64,'uri':'hia://artifacts/quality'}
        role = lambda name,image,function: {'service':'s','target_slot':name,'expected_generation':'1',
                                          'expected_artifact':image,'functions':[function]}
        parent, stage = adapters()
        source = b'synthetic qualified P321 source'
        source_path = self.inputs/(root.name+'-kernel.hia')
        source_path.write_bytes(source)
        source_path.chmod(0o600)
        keys = dict(zip(PROFILES,('7'*64,'8'*64,'9'*64)))
        contract = {'schema':CONTRACT_SCHEMA,'quality_contract_sha256':'c'*64,'candidates':keys,'allowed_words':[64,65],
                    'kernel_source':{'path':str(source_path),**pin(source)},
                    'patch_kernel':{'function':PATCH_FUNCTION,'source_sha256':pin(source)['sha256'],
                        'native_image':pin(image),'signature':metadata['signatures'][PATCH_FUNCTION],
                        'abi_sha256':digest(metadata['signatures']),'metadata_sha256':digest(metadata)}}
        path = self.inputs/(root.name+'-transaction.json')
        path.write_bytes(canonical(contract))
        path.chmod(0o600)
        descriptor = {'path':str(path),**pin(path.read_bytes())}
        profile = {'schema':TRANSACTION_SCHEMA,'worker_package_sha256':'a'*64,'program_manifest_sha256':'b'*64,
                   'control_profile_sha256':'d'*64,'evidence_sha256':'e'*64,'parameter_sha256':pin(parent)['sha256'],
                   'quality_contract_sha256':'c'*64,'transaction_contract_sha256':descriptor['sha256'],
                   'services':{'s':{'state_root':str(service.store.root),'implementation':service.identities}},
                   'roles':{'patch':role('patch',patch_ref,PATCH_FUNCTION),'quality':role('quality',quality_ref,FUNCTION)},
                   'max_native_invocations':budget,'max_cleanup_attempts':3}
        native = NativeOwnedSession('synthetic',root/'session',profile=profile,services={'s':service},create=True)
        self.addCleanup(native.detach)
        native.open({'expected_profile_sha256':digest(profile)})
        tx = NativeEditTransaction(native,self.policy,descriptor,
            {'path':str(self.inputs/'quality.json'),'bytes':1,'sha256':'c'*64})
        labels, records = synthetic_rows()
        base = struct.pack('<ff',1,0)*72
        ts = [0.0 if accept and i<32 else 1.0 for i in range(72)]
        baseline = b''.join(struct.pack('<ff',f32(1+f32(t*1.0)),f32(0.0+f32(t*-1.0))) for t in ts)
        vectors = dict(zip(PROFILES,(baseline,base,baseline)))
        raw = {'BASE':base,'T':struct.pack('<72f',*ts),'baseline_logits':baseline,
               **{LOGIT_INPUT[name]:vector for name,vector in vectors.items()}}
        snapshots = {}
        for name,actual in zip(PROFILES,(parent,stage,parent)):
            item = {'key':keys[name],'artifact':service.store.put(actual,'fixture-candidate',{}),'metadata':{}}
            snapshots[keys[name]] = {'name':name,'candidate_bytes':actual,'candidate':item,
                'contract_raw':b'same fixture contract','raw':raw,'bound':{'pins':{}},
                'labels':labels,'records':records,'service':service,'image':pin(b'fixture-quality'),
                'contract':{'function_cache_key_sha256':'8'*64,'decision_evidence_key_sha256':'9'*64,'input_files':{}}}
        tx.quality._snapshot = Mock(side_effect=lambda key:dict(snapshots[key]))
        tx.quality._after = Mock()
        params = {'analysis_kind':ANALYSIS_KIND,'expected_contract_sha256':descriptor['sha256'],
                  'candidate_ref':{'key':keys['stage_actual']}}
        return native,service,tx,params,snapshots,parent,stage

    def test_complete_reject_inverse_and_revalidation_consume_actual_bytes(self):
        native,service,tx,params,_,parent,stage = self.make()
        result = tx.analyze(params,request_id='once')
        self.assertEqual((result['status'],result['decision']),('ROLLED_BACK','REJECT'))
        self.assertTrue(result['rollback_bytes_verified'] and result['rollback_quality_verified'])
        self.assertEqual([result[n]['decision'] for n in ('baseline_quality','stage_quality','inverse_quality')],
                         ['ACCEPT','REJECT','ACCEPT'])
        calls = service.owner.calls
        self.assertEqual(len(calls),218)
        self.assertEqual([calls[i][2] for i in (71,72,73,144,145,146,217)],
                         [FUNCTION,PATCH_FUNCTION,FUNCTION,FUNCTION,PATCH_FUNCTION,FUNCTION,FUNCTION])
        self.assertEqual(bytes.fromhex(calls[145][3][1]['bytes_hex']),stage[472:])
        self.assertEqual(service.store.get(result['inverse_transform']['artifact'])[0],parent)
        self.assertEqual(service.constructors,1)
        self.assertFalse(result['source_checkpoint_written'] or result['model_publication'])
        self.assertEqual(tx.observe()['transactions'][0]['status'],'ROLLED_BACK')
        self.assertEqual(len(list(native.root.glob('call-*.done.json'))),218)

    def test_completed_replay_and_changed_request_dispatch_zero_calls(self):
        _,service,tx,params,*_ = self.make()
        result = tx.analyze(params,request_id='same')
        self.assertEqual(tx.analyze(params,request_id='same'),result)
        with self.assertRaises(WeightError) as raised:
            tx.analyze({**params,'candidate_ref':{'key':'0'*64}},request_id='same')
        self.assertEqual(raised.exception.code,'IDEMPOTENCY_CONFLICT')
        self.assertEqual(len(service.owner.calls),218)

    def test_accepted_stage_is_isolated_without_inverse_or_publication(self):
        _,service,tx,params,*_ = self.make(accept=True)
        result = tx.analyze(params,request_id='accepted')
        self.assertEqual((result['status'],result['decision']),('STAGED_ACCEPTED','ACCEPT'))
        self.assertEqual(len(service.owner.calls),145)
        self.assertNotIn('inverse_transform',result)
        self.assertFalse(result['model_publication'] or result['production_eligible'])

    def test_reserve_all_218_calls_before_any_input_or_effect(self):
        native,service,tx,params,*_ = self.make(budget=217)
        result = tx.analyze(params,request_id='budget')
        self.assertEqual((result['status'],result['reason']),('NOT_EVALUATED','NATIVE_BUDGET'))
        self.assertEqual(service.owner.calls,[])
        tx.quality._snapshot.assert_not_called()
        self.assertEqual(list(native.root.glob('transaction-*.intent.json')),[])

    def test_unknown_at_all_effect_boundaries_is_never_retried(self):
        for index in (1,72,73,74,145,146,147,218):
            with self.subTest(native_call=index):
                native,service,tx,params,*_ = self.make()
                service.owner.fail_at = index
                result = tx.analyze(params,request_id='fault')
                self.assertEqual(result['status'],'UNKNOWN')
                self.assertEqual(tx.analyze(params,request_id='fault'),result)
                self.assertEqual(tx.analyze(params,request_id='new')['status'],'UNKNOWN')
                self.assertEqual(len(service.owner.calls),index)
                self.assertFalse(tx.observe()['transactions'][0]['completed'])
                self.assertEqual(list(native.root.glob('transaction-*.done.json')),[])

    def test_crash_without_unknown_receipt_is_fenced_by_original_intent(self):
        native,service,tx,params,*_ = self.make()
        service.owner.crash_at = 73
        with self.assertRaises(KeyboardInterrupt):
            tx.analyze(params,request_id='crash')
        self.assertEqual(tx.analyze(params,request_id='crash')['status'],'UNKNOWN')
        self.assertEqual(tx.analyze(params,request_id='replacement')['status'],'UNKNOWN')
        self.assertEqual(len(service.owner.calls),73)
        self.assertEqual(list(native.root.glob('transaction-*.unknown.json')),[])

    def test_native_return_before_lifecycle_commit_failure_is_unknown(self):
        for boundary in (73,146):
            with self.subTest(boundary=boundary):
                native,service,tx,params,*_ = self.make()
                original = native._write
                def fail(name,value):
                    if name.startswith('call-') and name.endswith('.done.json') and len(service.owner.calls)==boundary:
                        raise OSError('injected native completion commit failure')
                    return original(name,value)
                native._write = fail
                result = tx.analyze(params,request_id='persistence')
                self.assertEqual(result['status'],'UNKNOWN')
                self.assertEqual(tx.analyze(params,request_id='persistence'),result)
                self.assertEqual(len(service.owner.calls),boundary)

    def test_final_transaction_commit_failure_does_not_claim_completion(self):
        native,service,tx,params,*_ = self.make()
        original = native._write
        def fail(name,value):
            if name.startswith('transaction-') and name.endswith('.done.json'):
                raise OSError('injected outer commit failure')
            return original(name,value)
        native._write = fail
        result = tx.analyze(params,request_id='final-persistence')
        self.assertEqual(result['status'],'UNKNOWN')
        self.assertTrue(result['rollback_bytes_verified'] and result['rollback_quality_verified'])
        self.assertEqual(tx.analyze(params,request_id='final-persistence'),result)
        self.assertEqual(len(service.owner.calls),218)

    def test_corrupt_actual_stage_or_inverse_stops_before_next_effect(self):
        for index in (73,146):
            with self.subTest(native_call=index):
                _,service,tx,params,*_ = self.make()
                service.owner.bad_output_at = index
                result = tx.analyze(params,request_id='bad-output')
                self.assertEqual((result['status'],result['reason']),('UNKNOWN','NATIVE_TRANSACTION_OUTPUT'))
                self.assertEqual(len(service.owner.calls),index)
                self.assertFalse(result['rollback_quality_verified'])

    def test_quality_reject_before_inverse_crash_preserves_original_intent(self):
        native,service,tx,params,*_=self.make()
        original=tx._quality
        def crash(snapshot,request,phase,actual,source):
            result=original(snapshot,request,phase,actual,source)
            if phase=='stage':
                self.assertEqual(result['decision'],'REJECT')
                raise KeyboardInterrupt('synthetic crash after quality reject')
            return result
        tx._quality=crash
        with self.assertRaises(KeyboardInterrupt):
            tx.analyze(params,request_id='reject-crash')
        self.assertEqual(len(service.owner.calls),145)
        self.assertEqual(tx.analyze(params,request_id='reject-crash')['status'],'UNKNOWN')
        self.assertEqual(tx.analyze(params,request_id='replacement')['status'],'UNKNOWN')
        self.assertEqual(len(service.owner.calls),145)
        self.assertEqual(list(native.root.glob('transaction-*.done.json')),[])

    def test_revalidation_wrong_actual_logits_never_completes_rollback(self):
        native,service,tx,params,*_=self.make()
        service.owner.bad_output_at=147
        result=tx.analyze(params,request_id='recheck-failed')
        self.assertEqual(result['status'],'UNKNOWN')
        self.assertTrue(result['rollback_bytes_verified'])
        self.assertFalse(result['rollback_quality_verified'])
        self.assertEqual(result['inverse_quality']['status'],'UNKNOWN')
        self.assertEqual(len(service.owner.calls),218)
        self.assertEqual(list(native.root.glob('transaction-*.done.json')),[])
        self.assertEqual(tx.analyze(params,request_id='recheck-failed'),result)
        self.assertEqual(len(service.owner.calls),218)

    def test_changed_patch_metadata_after_stage_prevents_inverse(self):
        native,service,tx,params,*_=self.make()
        reference=native.profile['roles']['patch']['expected_artifact']
        def hook(count):
            if count==73:
                service.store.items[reference['id']][2]['new_unpinned_field']=True
        service.owner.hook=hook
        result=tx.analyze(params,request_id='metadata-changed')
        self.assertEqual((result['status'],result['reason']),('UNKNOWN','NATIVE_TRANSACTION_KERNEL'))
        self.assertEqual(len(service.owner.calls),145)
        self.assertEqual(list(native.root.glob('transaction-*.done.json')),[])
        self.assertEqual(tx.analyze(params,request_id='metadata-changed'),result)
        self.assertEqual(len(service.owner.calls),145)

    def test_changed_source_contract_before_execution_has_zero_calls(self):
        native,service,tx,params,*_=self.make()
        Path(tx.descriptor['path']).write_bytes(b'changed pinned transaction')
        result=tx.analyze(params,request_id='source-changed')
        self.assertEqual(result['status'],'NOT_EVALUATED')
        self.assertEqual(service.owner.calls,[])
        self.assertEqual(list(native.root.glob('transaction-*.intent.json')),[])

    def test_prior_completion_new_key_refusal_is_not_original_uncertainty(self):
        _,service,tx,params,*_=self.make(accept=True)
        completed=tx.analyze(params,request_id='first')
        refusal=tx.analyze(params,request_id='second')
        self.assertEqual((refusal['status'],refusal['reason']),('NOT_EVALUATED','TRANSACTION_SESSION_USED'))
        self.assertEqual(tx.analyze(params,request_id='first'),completed)
        self.assertEqual(len(service.owner.calls),145)

    def test_old_boot_cannot_reacquire_or_execute(self):
        native,service,tx,params,*_ = self.make()
        native.boot_id = '0'*32
        with self.assertRaises(WeightError) as raised:
            tx.analyze(params,request_id='old')
        self.assertEqual(raised.exception.code,'NATIVE_OLD_BOOT')
        self.assertEqual((service.constructors,len(service.owner.calls)),(1,0))

    def test_cold_recovery_observes_unknown_without_reacquisition(self):
        native,service,tx,params,*_ = self.make()
        service.owner.fail_at = 73
        tx.analyze(params,request_id='original')
        recovered = NativeOwnedSession(native.session_id,native.root,profile=native.profile,services={'s':service})
        self.addCleanup(recovered.detach)
        self.assertTrue(recovered.open({'expected_profile_sha256':native.profile_sha256})['recovery_only'])
        observer = NativeEditTransaction(recovered,self.policy,tx.descriptor,tx.quality.descriptor)
        self.assertEqual(observer.observe()['transactions'][0]['status'],'UNKNOWN')
        with self.assertRaises(WeightError):
            observer.analyze(params,request_id='original')
        self.assertEqual((service.constructors,len(service.owner.calls)),(1,73))

    def test_lifecycle_lock_excludes_interleaving_operation(self):
        _,service,tx,params,*_ = self.make()
        def hook(count):
            if count==73:
                with self.assertRaises(WeightError) as raised:
                    tx.analyze(params,request_id='interleave')
                self.assertEqual(raised.exception.code,'NATIVE_SESSION_BUSY')
        service.owner.hook=hook
        self.assertEqual(tx.analyze(params,request_id='serialized')['status'],'ROLLED_BACK')
        self.assertEqual(len(service.owner.calls),218)

    def test_raw_probe_and_standalone_quality_cannot_bypass_transaction(self):
        native,service,tx,params,*_=self.make()
        with self.assertRaises(WeightError):
            native.probe({'role':'patch','function':PATCH_FUNCTION,'arguments':[]},request_id='raw')
        with self.assertRaises(WeightError):
            tx.quality.analyze({},request_id='quality-bypass')
        self.assertEqual(service.owner.calls,[])

    def test_caller_paths_bytes_and_quality_flags_grant_no_authority(self):
        _,service,tx,params,*_=self.make()
        for field,value in (('quality',True),('payload','00'),('source','/caller/path')):
            with self.assertRaises(WeightError):
                tx.analyze({**params,field:value},request_id='bad-field')
        self.assertEqual(service.owner.calls,[])

    def test_factory_dispatches_only_to_bound_transaction(self):
        session=NativeTransportSession('fixture',{})
        session.native=Mock()
        session.transaction=Mock()
        session.transaction.analyze.return_value={'status':'UNKNOWN'}
        result=session.dispatch('analyze',{'analysis_kind':ANALYSIS_KIND,'timeout_ms':1000},request_id='bound')
        self.assertEqual(result,{'status':'UNKNOWN'})
        session.transaction.analyze.assert_called_once_with({'analysis_kind':ANALYSIS_KIND},request_id='bound')
        session.native.dispatch.assert_not_called()


if __name__=='__main__':
    unittest.main()
