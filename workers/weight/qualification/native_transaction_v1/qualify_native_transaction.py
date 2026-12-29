"""Real official P321/RN kernels, synthetic six-factor/cache transaction fixture.

Scientific cache admission is explicitly replaced by a frozen synthetic fixture;
production lifecycle, exact buffers, quality decisions and controller are real.
This is not an actual model/checkpoint or an installed Rust MCP qualification.
"""
import argparse, hashlib, json, os, resource, signal, struct, sys, time, traceback
from pathlib import Path


def save(path,value):
    raw=value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    with path.open('xb') as f: f.write(raw);f.flush();os.fsync(f.fileno())
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('hepta-source','worker-source','patch-source','quality-source','output'):ap.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args();os.umask(0o077);a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    wall,cpu=time.monotonic(),time.process_time();sys.dont_write_bytecode=True
    for k in list(os.environ):
        if k.startswith('HEPTA_'):del os.environ[k]
    sys.path[:0]=[str(a.hepta_source),str(a.worker_source),str(a.worker_source/'tests')]
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session,ToolClient
    from weight_runtime.errors import canonical,digest,loads,WeightError
    from weight_runtime.native_lifecycle import NativeOwnedSession
    from weight_runtime.native_quality import FUNCTION,PROFILES,pin
    from weight_runtime.native_transaction import NativeEditTransaction,PATCH_FUNCTION,_patch
    from test_native_transaction import TransactionTests
    fixture=TransactionTests();fixture.setUp()
    fake,_,old,params,snapshots,parent,stage=fixture.make()
    scope={'hepta_commit':'efc25976cddc127aca6ec763aea404a723adc7e1','official_patch':pin(a.patch_source.read_bytes()),
        'official_RN_kernel':pin(a.quality_source.read_bytes()),'runner':pin(Path(__file__).read_bytes()),
        'worker_files':{p.name:pin(p.read_bytes()) for p in sorted((a.worker_source/'weight_runtime').glob('*.py'))},
        'synthetic_adapter':pin(parent),'synthetic_rows':72,'repeated_numeric_template':True,
        'scientific_cache_admission_fixture':True,'full_scientific_cache_admission_qualified':False,
        'actual_model_checkpoint':False,'live_model_write':False,'production_adopt':False,
        'Rust_MCP_route_qualified':False,'expected_owned_calls':218,'expected_admission_native_calls':4,
        'expected_admission_Core_calls':4,'whole_model_forwards':0,'backward_steps':0}
    protocol=save(a.output/'PROTOCOL.json',scope)
    result={'passed':False,'protocol':protocol,'phase':'admission','scope':scope}
    service=native=None
    journal=(a.output/'tool_calls.jsonl').open('xb')
    def record(v):journal.write(canonical(v)+b'\n');journal.flush();os.fsync(journal.fileno())
    def timeout(*_):raise TimeoutError('native transaction qualification 240s deadline')
    signal.signal(signal.SIGALRM,timeout);signal.alarm(240)
    try:
        service=HIAAgentService(a.output/'service',artifact_roots=(str(a.output),))
        client=ToolClient(service.call,validate=True,journal=record);builds={}
        for name,source,function,args in (
            ('patch',a.patch_source,PATCH_FUNCTION,[{'bytes_hex':_patch(parent[472:],stage[472:]).hex()},{'bytes_hex':parent[472:].hex()}]),
            ('quality',a.quality_source,FUNCTION,[{'bytes_hex':struct.pack('<5f',1,0,1,1,-1).hex()},{'bytes_hex':bytes(8).hex()}])):
            sess=Session(client,prefix='transaction-fixture/'+name)
            workload={'schema':'hepta.hia.agent.workload.v2','foreign_buffer_exports':[{'function':function,'max_buffer_bytes':131072}],
                'cases':[{'function':function,'arguments':args,'expected':{'status':'returned','values':[0]}}],
                'warmup_iterations':0,'repetitions':1}
            sess.freeze(workload,budget={'max_candidates':2,'max_total_wall_ms':90000,'max_native_wall_ms':10000})
            candidate=sess.import_program(source.read_text(),format='hia-asm.v1');core=sess.verify(candidate)
            build=sess.emit(candidate,receipts=[core['verification_receipt']]);encoding=sess.encoding(candidate,build)
            assert all(x['status']=='proved' for x in encoding['checks'])
            receipts=[core['verification_receipt'],encoding['verification_receipt']]
            evaluation=sess.evaluate(build,build,receipts=receipts)
            assert evaluation['outcome']=='unchanged' and evaluation['termination_confirmed'] and evaluation['planned_workload_complete']
            slot='transaction-fixture/'+name
            adoption=client.result('hia_adopt',sess.arguments(target_slot=slot,expected_current={'generation':'0','epoch':'0'},
                candidate_artifact=build['native_artifact'],evaluation_receipt=evaluation['evaluation_receipt'],verification_receipts=receipts))
            image,metadata=service.store.get(build['native_artifact'],kind='native')
            builds[name]={'source':pin(source.read_bytes()),'slot':slot,'artifact':build['native_artifact'],
                'generation':adoption['current']['generation'],'image':pin(image),'metadata':metadata,
                'evaluation':evaluation,'candidate':candidate,'build':build,'core':core,'encoding':encoding,'adoption':adoption}
            save(a.output/(name+'_admission.json'),builds[name])
        result['phase']='bind_synthetic_domain'
        contract=loads(Path(old.descriptor['path']).read_bytes());p=builds['patch'];m=p['metadata']
        src=Path(contract['kernel_source']['path']);src.write_bytes(a.patch_source.read_bytes())
        contract['kernel_source']={'path':str(src),**pin(src.read_bytes())}
        contract['patch_kernel']={'function':PATCH_FUNCTION,'source_sha256':p['source']['sha256'],'native_image':p['image'],
            'signature':m['signatures'][PATCH_FUNCTION],'abi_sha256':digest(m['signatures']),'metadata_sha256':digest(m)}
        cp=Path(old.descriptor['path']);cp.write_bytes(canonical(contract));descriptor={'path':str(cp),**pin(cp.read_bytes())}
        profile=loads(canonical(fake.profile));profile['transaction_contract_sha256']=descriptor['sha256']
        profile['services']={'s':{'state_root':str(service.store.root),'implementation':service.identities}}
        profile['roles']={name:{'service':'s','target_slot':v['slot'],'expected_generation':v['generation'],
            'expected_artifact':v['artifact'],'functions':[PATCH_FUNCTION if name=='patch' else FUNCTION]} for name,v in builds.items()}
        native=NativeOwnedSession('native-transaction-fixture',a.output/'native',profile=profile,services={'s':service},create=True)
        save(a.output/'OPEN.json',native.open({'expected_profile_sha256':digest(profile)}))
        tx=NativeEditTransaction(native,fixture.policy,descriptor,old.quality.descriptor)
        for s in snapshots.values():
            s['candidate']['artifact']=service.store.put(s['candidate_bytes'],'synthetic-candidate',s['candidate']['metadata'])
            s['service']=service;s['image']=builds['quality']['image'];s['image_metadata']=builds['quality']['metadata']
        def fsnapshot(key):
            s=dict(snapshots[key]);actual,meta=service.store.get(s['candidate']['artifact'],kind='synthetic-candidate')
            assert actual==s['candidate_bytes'] and meta==s['candidate']['metadata']
            return s
        def fafter(s):
            actual,meta=service.store.get(s['candidate']['artifact'],kind='synthetic-candidate')
            assert actual==s['candidate_bytes'] and meta==s['candidate']['metadata']
            image,meta=service.store.get(builds['quality']['artifact'],kind='native')
            assert pin(image)==builds['quality']['image'] and canonical(meta)==canonical(builds['quality']['metadata'])
        tx.quality._snapshot=fsnapshot;tx.quality._after=fafter
        params['expected_contract_sha256']=descriptor['sha256']
        save(a.output/'SYNTHETIC_PARENT.safetensors',parent);save(a.output/'SYNTHETIC_STAGE.safetensors',stage)
        save(a.output/'DISPATCH_INTENT.json',{'params':params,'profile':profile,'contract':contract})
        result['phase']='transaction'
        answer=tx.analyze(params,request_id='original');save(a.output/'TRANSACTION.json',answer)
        assert answer['status']=='ROLLED_BACK' and answer['decision']=='REJECT',answer
        assert answer['rollback_bytes_verified'] and answer['rollback_quality_verified']
        assert tx.analyze(params,request_id='original')==answer
        changed=False
        try:tx.analyze({**params,'candidate_ref':{'key':'0'*64}},request_id='original')
        except WeightError as e:changed=e.code=='IDEMPOTENCY_CONFLICT'
        assert changed
        assert tx.analyze(params,request_id='new')['status']=='NOT_EVALUATED'
        restored,_=service.store.get(answer['inverse_transform']['artifact']);assert restored==parent
        calls=service.store.db.execute('SELECT state FROM hia_owned_lease_calls_v1').fetchall()
        assert len(calls)==218 and all(x['state']=='complete' for x in calls)
        result.update(transaction_status=answer['status'],baseline_decision=answer['baseline_quality']['decision'],
            stage_decision=answer['stage_quality']['decision'],inverse_decision=answer['inverse_quality']['decision'],
            native_owned_calls=218,replay_additional_calls=0,changed_content_rejected=changed,
            restored_adapter_bytes=len(restored),full_adapter_restored=True)
        result['phase']='cleanup';closed=native.close({});save(a.output/'CLOSE.json',closed)
        assert closed['closed'] is True
        leases=service.store.db.execute('SELECT state FROM hia_owned_leases_v1').fetchall()
        assert len(leases)==2 and all(x['state']=='released' for x in leases)
        result.update(passed=True,phase='complete',leases_released=2,active_leases=0,pending_calls=0)
        assert 'torch' not in sys.modules
    except BaseException as e:
        result.update(passed=False,error_type=type(e).__name__,error_message=str(e)[:2048]);save(a.output/'FAILURE.txt',traceback.format_exc().encode())
    finally:
        signal.alarm(0)
        if native is not None:native.detach()
        if service is not None:service.close()
        journal.close();fixture.doCleanups()
        result.update(wall_seconds=time.monotonic()-wall,coordinator_cpu_seconds=time.process_time()-cpu,
            children_user_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
            children_system_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime)
        save(a.output/'RESULT.json',result)
        print(json.dumps({k:result.get(k) for k in ('passed','phase','error_type','error_message','native_owned_calls','wall_seconds')}),flush=True)
    return 0 if result['passed'] else 1


if __name__=='__main__':raise SystemExit(main())
