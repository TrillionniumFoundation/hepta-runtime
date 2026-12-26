"""Fresh admission and a native bridge to the already negative v3 arm."""
import argparse
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
F64 = HERE.parent / 'f64_patch_v1'
sys.path.insert(0, str(F64))
sys.dont_write_bytecode = True
import p641
import science_binding


def save(path, value):
    data = value if type(value) is bytes else p641.canonical(value)
    with path.open('xb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    return {'path':str(path),**p641.pin(data)}


def fixed(desc):
    path=Path(desc['path'])
    assert path.is_absolute() and path.resolve(strict=True)==path
    raw=path.read_bytes()
    assert p641.pin(raw)=={k:desc[k] for k in ('bytes','sha256')}
    return raw


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',type=Path,required=True);parser.add_argument('--protocol-sha256',required=True)
    args=parser.parse_args();os.umask(0o077)
    raw=args.protocol.read_bytes();assert p641.pin(raw)['sha256']==args.protocol_sha256;p=json.loads(raw)
    assert p['schema']=='hepta.p641-predeclared-v3-candidate-bridge.v1'
    assert (p['max_Core_calls'],p['max_admission_native_calls'],p['max_owned_native_calls'],p['wall_seconds'])==(2,2,2,120)
    for d in list(p['sources'].values())+list(p['worker_files'].values()):fixed(d)
    identity=json.loads(fixed(p['hepta_identity']));source=Path(p['hepta_source'])
    for name,desc in identity['files'].items():assert p641.pin((source/name).read_bytes())==desc
    assert identity['commit']=='efc25976cddc127aca6ec763aea404a723adc7e1'
    before,old,stage=[fixed(p[k]) for k in ('before','before_network','stage_network')]
    assert p641.network_bytes(p641.decode(before))==old and len(p641.records(old,stage))==147
    workload_raw=fixed(p['workload']);workload=json.loads(workload_raw);assert len(workload['cases'])==1
    output=Path(p['output']);output.mkdir(mode=0o700,exist_ok=False)
    save(output/'PROTOCOL.json',raw);save(output/'WORKLOAD.json',workload_raw)
    sys.path[:0]=[str(source),p['worker_source']]
    for name in list(os.environ):
        if name.startswith('HEPTA_'):del os.environ[name]
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session,ToolClient
    from weight_runtime.artifacts import PathPolicy
    from weight_runtime.errors import canonical,digest
    from typed_session import P641Transaction,PROFILE
    def check_science():
        for d in p['science_originals'].values():fixed(d)
        binding=science_binding.check({k:fixed(v) for k,v in p['science_files'].items()})
        assert binding==p['science_binding']
        return binding
    check_science()
    assert json.loads(fixed(p['qualified_functional_result']))['passed'] is True
    class RejectedScienceBridge(P641Transaction):
        def _call(self,label,patch,payload,lease):
            if label=='inverse':
                # The unchanged parent's flow passes the actual returned forward buffer.
                assert payload==stage
                candidate,receipt=p641.materialize(before,payload,p['radius'])
                assert candidate==fixed(p['science_files']['candidate'])
                assert (self.directory/'ACTUAL_STAGE.private.json.gz').read_bytes()==candidate
                binding=check_science();assert binding['decision']=='REJECT'
                assert receipt['actual_norm_squared']==binding['actual_norm_squared']
                self._write('PRIOR_QUALITY_REJECTION.json',{
                    'actual_native_network':p641.pin(payload),'actual_materialized_checkpoint':p641.pin(candidate),
                    'bound_prior_quality':binding,'new_quality_evaluations':0,'new_Actor_calls':0,
                    'next_action':'inverse actual stage and restore original whole gzip'})
            return super()._call(label,patch,payload,lease)
    wall,cpu=time.monotonic(),time.process_time();service=tx=None
    result={'schema':'hepta.p641-predeclared-v3-bridge-result.v1','passed':False,'phase':'admission',
            'protocol':p641.pin(raw),'original_Actor_calls':0,'quality_evaluated':False,'candidate_fit':False,
            'production_adopt':False,'actual_original_parameter_words':True,'existing_quality_result_reused':True,'new_quality_evaluations':0}
    journal=(output/'TOOL_CALLS.jsonl').open('xb')
    def record(value):journal.write(canonical(value)+b'\n');journal.flush();os.fsync(journal.fileno())
    def expired(*_):raise TimeoutError('P641 fixed120s v3 bridge deadline')
    signal.signal(signal.SIGALRM,expired);signal.alarm(p['wall_seconds'])
    try:
        service=HIAAgentService(output/'service',artifact_roots=(str(output),))
        client=ToolClient(service.call,validate=True,journal=record)
        class WorkloadSession(Session):
            used=False
            def artifact(self,content):
                if content is not workload:return super().artifact(content)
                assert not self.used;self.used=True
                return self.client.result('hia_artifact',self.arguments(context=False,artifact_profile=self.profiles['artifact'],
                    source={'kind':'path','path':str(output/'WORKLOAD.json'),'expected_sha256':p641.pin(workload_raw)['sha256'],
                            'max_bytes':len(workload_raw)}))['artifact']
        sess=WorkloadSession(client,prefix='p641/v3-selected-direct-v1')
        sess.freeze(workload,budget={'max_candidates':1,'max_total_wall_ms':100000,'max_native_wall_ms':10000,'max_memory_bytes':'1073741824'})
        candidate=sess.import_program(fixed(p['kernel_source']).decode(),format='hia-asm.v1')
        core=sess.verify(candidate);build=sess.emit(candidate,receipts=[core['verification_receipt']]);encoding=sess.encoding(candidate,build)
        assert all(x['status']=='proved' for x in encoding['checks'])
        receipts=[core['verification_receipt'],encoding['verification_receipt']]
        image,_=service.store.get(build['native_artifact'],kind='native')
        assert p641.pin(image)==p['qualified_native_image']
        evaluation=sess.evaluate(build,build,receipts=receipts)
        save(output/'ADMISSION.json',{'core':core,'build':build,'encoding':encoding,'evaluation':evaluation})
        assert evaluation['outcome']=='unchanged' and evaluation['termination_confirmed'] is True and evaluation['planned_workload_complete'] is True
        measurement=json.loads(service.store.get(evaluation['measurements'],kind='measurements')[0]);calls={'Core':0,'native':0}
        for side in ('baseline','candidate'):
            for kind,entry in [('Core',measurement['reference_runs'][side]),('native',measurement['native_runs'][side]['normal'])]:
                assert entry['termination_confirmed'] is True and entry['report']['complete'] is True
                assert entry['report']['completed_cases']==1 and entry['report']['warmup']==0
                calls[kind]+=entry['report']['completed_cases']
        assert calls=={'Core':2,'native':2}
        save(output/'ADMISSION_COUNTS.json',calls)
        slot='p641/v3-selected-direct-v1'
        adoption=client.result('hia_adopt',sess.arguments(target_slot=slot,expected_current={'generation':'0','epoch':'0'},
            candidate_artifact=build['native_artifact'],evaluation_receipt=evaluation['evaluation_receipt'],verification_receipts=receipts))
        save(output/'ADOPTION.json',adoption)
        image,metadata=service.store.get(build['native_artifact'],kind='native')
        profile={'schema':PROFILE,'owner':'p641/v3-selected-direct-v1','source_files':p['sources'],'before_checkpoint':p['before'],
                 'before_network':p['before_network'],'stage_network':p['stage_network'],'radius':p['radius'],'kernel_source':p['kernel_source'],
                 'native_artifact':build['native_artifact'],'native_image':p641.pin(image),'native_metadata_sha256':digest(metadata),
                 'target_slot':slot,'generation':adoption['current']['generation'],'service_identity':service.identities,'max_native_calls':2}
        save(output/'TYPED_PROFILE.json',profile)
        policy=PathPolicy([str(HERE),str(F64)],str(output));tx=RejectedScienceBridge(service,policy,output/'native',profile,create=True)
        result['phase']='actual_native_negative_candidate_bridge'
        answer=tx.execute('original',expected_profile_sha256=digest(profile));save(output/'TRANSACTION.json',answer)
        assert answer['status']=='FUNCTIONALLY_RESTORED' and answer['native_calls']==2
        native=service.store.db.execute('SELECT * FROM hia_owned_lease_calls_v1 ORDER BY CAST(started_ns AS INTEGER)').fetchall()
        assert len(native)==2 and all(x['state']=='complete' for x in native)
        inverse_request=json.loads(native[1]['request']);forward_result=json.loads(native[0]['result'])
        actual=service.store.get(forward_result['buffers'][1]['artifact'],kind='invocation-buffer')[0]
        assert bytes.fromhex(inverse_request['arguments'][1]['bytes_hex'])==actual==stage
        assert (output/'native/ACTUAL_STAGE.private.json.gz').read_bytes()==fixed(p['science_files']['candidate'])
        assert (output/'native/RESTORED.private.json.gz').read_bytes()==before
        assert (output/'native/ACTUAL_INVERSE.f64le').read_bytes()==old
        assert tx.execute('original',expected_profile_sha256=digest(profile))['status']=='HISTORICAL_RECEIPT'
        assert tx.execute('different',expected_profile_sha256=digest(profile))['status']=='NOT_EVALUATED'
        cold=RejectedScienceBridge(service,policy,output/'native',profile,create=False)
        try:assert cold.execute('original',expected_profile_sha256=digest(profile))['status']=='HISTORICAL_RECEIPT'
        finally:cold.detach()
        assert len(service.store.db.execute('SELECT * FROM hia_owned_lease_calls_v1').fetchall())==2
        leases=service.store.db.execute('SELECT * FROM hia_owned_leases_v1').fetchall();owners=service.store.db.execute('SELECT * FROM hia_owned_lease_owners_v1').fetchall()
        assert len(leases)==1 and leases[0]['state']=='released' and len(owners)==1 and owners[0]['state']=='closed'
        for d in list(p['sources'].values())+list(p['worker_files'].values()):fixed(d)
        for name,desc in identity['files'].items():assert p641.pin((source/name).read_bytes())==desc
        assert fixed(p['before'])==before and fixed(p['before_network'])==old and fixed(p['stage_network'])==stage
        result.update(passed=True,phase='complete',admission_calls=calls,owned_calls=2,total_native_calls=4,
                      full_gzip_restored=p641.pin(before),full_network_restored=p641.pin(old),changed_real_words=147,
                      protected_network_words=4177,non_network_fields_preserved=True,source_before_after_equal=True,
                      actual_stage_consumed_by_inverse=True,lease_generation='1',released_leases=1,active_leases=0,pending_calls=0,
                      historical_replay_and_cold_read_new_calls=0,bridge=answer['bridge'],
                      actual_candidate_complete_gzip=science_binding.CANDIDATE,prior_quality_binding=check_science(),
                      qualified_kernel_image=p641.pin(image))
    except BaseException as error:
        result.update(error_type=type(error).__name__,error=str(error));save(output/'FAILURE.txt',traceback.format_exc().encode())
    finally:
        signal.alarm(0)
        if tx is not None:tx.detach()
        if service is not None:
            try:result['observed_owned_states']={r['state']:r['n'] for r in service.store.db.execute('SELECT state,count(*) n FROM hia_owned_lease_calls_v1 GROUP BY state')}
            except Exception:result['observed_owned_states']=None
            service.close()
        journal.close()
        result.update(wall_seconds=time.monotonic()-wall,coordinator_CPU_seconds=time.process_time()-cpu,
                      child_user_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
                      child_system_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime)
        save(output/'RESULT.json',result);print(json.dumps(result,sort_keys=True))
    return 0 if result['passed'] else 1


if __name__=='__main__':raise SystemExit(main())
