# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Official isolated worker admission and two future-lease qualification calls."""
import argparse
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback
BASE=Path(__file__).resolve().parent.parent/'factored_batch_v2'
sys.path.insert(0,str(BASE))
from contract import *
from durable import DurableWriter
from synthetic import fixture

def save(path,value):
    raw=value if type(value) is bytes else (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return pin(raw)

def arguments(p,chunks,s):
    return [{'bytes_hex':x.hex()} for x in (p,*chunks,s)]+[{'byte_length':STATE_BYTES,'fill_byte':165},{'byte_length':TRACE_BYTES,'fill_byte':165}]

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',required=True);a=ap.parse_args();here=BASE;recovery=Path(__file__).resolve().parent
    frozen=json.loads((recovery/'ADMISSION_FREEZE.json').read_bytes());out=Path(a.out).resolve();assert out==Path(frozen['run_root']);out.mkdir(parents=True,exist_ok=False)
    for n,p in frozen['recovery_sources'].items():assert pin((recovery/n).read_bytes())==p
    scratch=Path(frozen['scratch_root']);scratch.mkdir(mode=0o700,parents=True,exist_ok=True);os.environ['TMPDIR']=str(scratch)
    global save
    durable=DurableWriter(out);save=durable.save
    for n,expected in frozen['files'].items():assert pin((here/n).read_bytes())==expected,n
    for n,expected in frozen['reused_files'].items():assert pin((here.parent/n).read_bytes())==expected,n
    save(out/'START.json',{'freeze':pin((recovery/'ADMISSION_FREEZE.json').read_bytes()),'planned_native_calls':6,'original_model_or_DP_calls':0,'historical_v1_status':'UNKNOWN_NO_REPLAY'})
    result={'completed':False,'phase':'setup','original_model_or_DP_calls':0,'new_worlds':0,'native_calls_range':[0,0],'pure_native_cpu_ns':None,'native_cpu_scope':'official invoke API omits pure kernel CPU; child CPU is full lifecycle'}
    start,wall=time.process_time_ns(),time.monotonic_ns();before=resource.getrusage(resource.RUSAGE_CHILDREN);service=None;lease=None
    try:
        compiler=here.parent/'compiler_62649';identity=json.loads((here.parent/'COMPILER_62649_OWNER_IDENTITY.json').read_bytes())
        for n,expected in identity['files'].items():assert pin((compiler/n).read_bytes())=={k:expected[k] for k in ('bytes','sha256')},n
        sys.path.insert(0,str(compiler));sys.path.insert(0,str(here.parent/'owner'))
        from hepta.hia_agent_contract import installation_manifest
        from hepta.hia_agent_service import HIAAgentService
        from tools.hia_agent_native_qualification import Session,ToolClient
        from service_worker import Worker
        installation=installation_manifest();assert installation==frozen['installation']
        inputs=out/'inputs';inputs.mkdir();p,chunks=fixture('identity');params=validate_bank(p,chunks)
        state=initial(p,0,0,[(Q,Q)]+[(0,0)]*32)
        while u(state,40)<7:state=step(p,params,state)
        expected,trace_states=batch_reference(p,chunks,state);assert len(trace_states)==7 and u(expected,24)==2
        late=bytearray(state);put(late,48,8189);late=bytes(late)
        save(inputs/'PLAN.bin',p)
        for j,chunk in enumerate(chunks):save(inputs/('PARAM%d.bin'%j),chunk)
        save(inputs/'STATE.bin',state);save(inputs/'LATE.bin',late)
        calls=[(state,7<<16),(late,(2<<16)|52)]
        workload={'schema':'hepta.hia.agent.workload.v2','foreign_buffer_exports':[{'function':TARGET,'max_buffer_bytes':65536}],
            'cases':[{'function':TARGET,'arguments':arguments(p,chunks,s),'expected':{'status':'returned','values':[rc]}} for s,rc in calls],
            'warmup_iterations':0,'repetitions':1}
        save(out/'WORKLOAD.json',workload)
        worker=Worker(compiler,out,inputs,installation);journal_index=0
        def journal(event):
            nonlocal journal_index
            save(out/('TOOL_%04d_%s.json'%(journal_index,event['phase'])),event);journal_index+=1
        class FileSession(Session):
            def artifact(self,content):
                raw=content.encode() if isinstance(content,str) else json.dumps(content,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
                if not 0<len(raw)<=8388608:raise ValueError('official path-artifact limit')
                name='artifact-source-'+str(self.sequence)+'.bin';path=inputs/name;save(path,raw)
                return self.client.result('hia_artifact',self.arguments(context=False,artifact_profile=self.profiles['artifact'],source={'kind':'path','path':str(path),'expected_sha256':pin(raw)['sha256'],'max_bytes':len(raw)}))['artifact']
        client=ToolClient(worker.call,journal=journal);session=FileSession(client,prefix=frozen['request_prefix'])
        result['phase']='context';session.freeze(workload)
        source=(here/'GENERATED.hia').read_text();baseline=session.import_program(source,format='hia-asm.v1');candidate=session.import_program(source,format='hia-asm.v1')
        core=session.verify(candidate);assert all(c['status']=='proved' for c in core['checks'])
        basebuild=session.emit(baseline);build=session.emit(candidate,receipts=[core['verification_receipt']]);encoding=session.encoding(candidate,build)
        assert all(c['status']=='proved' for c in encoding['checks'])
        assert build['native_artifact']['sha256']==frozen['elf']['sha256'],'official image differs from qualified immutable ELF'
        receipts=[core['verification_receipt'],encoding['verification_receipt']]
        result['phase']='evaluate';result['native_calls_range']=[0,4];save(out/'EVALUATION_INTENT.json',dict(result))
        evaluation=session.evaluate(basebuild,build,receipts=receipts)
        assert evaluation['outcome']=='unchanged' and evaluation['planned_workload_complete']
        result['native_calls_range']=[4,4]
        save(out/'MEASUREMENTS.json',session.read_json(evaluation['measurements']));save(out/'COST_LEDGER.json',session.read_json(evaluation['full_cost_ledger']))
        adopted=client.result('hia_adopt',session.arguments(target_slot=frozen['target_slot'],expected_current={'generation':'0','epoch':'0'},candidate_artifact=build['native_artifact'],evaluation_receipt=evaluation['evaluation_receipt'],verification_receipts=receipts))
        result['phase']='lease_qualification';service=HIAAgentService(str(worker.state),artifact_roots=(str(inputs),));lease=service.acquire_slot(frozen['target_slot']);save(out/'LEASE.json',lease)
        observed=[]
        for j,(s,rc) in enumerate(calls):
            result['native_calls_range']=[4+j,5+j];save(out/('LEASE_CALL_%d_INTENT.json'%j),{'lease':lease,'expected_return':rc,'state':pin(s),'native_calls_range':result['native_calls_range']})
            invocation=service.invoke_lease(lease,TARGET,arguments(p,chunks,s))
            assert invocation['status']=='returned' and invocation['termination_confirmed'] and invocation['values']==[rc]
            assert invocation['generation']==lease['generation'] and invocation['artifact']==lease['artifact']
            result['native_calls_range']=[5+j,5+j]
            buffers={r['argument']:service.store.get(r['artifact'])[0] for r in invocation['buffers']}
            if j==0:
                assert buffers[6]==expected
                for k,e in enumerate(trace_states):assert buffers[7][TRACE_HEADER+k*STATE_BYTES:TRACE_HEADER+(k+1)*STATE_BYTES]==e
            else:assert buffers[6]==b'\xa5'*STATE_BYTES and buffers[7]==b'\xa5'*TRACE_BYTES
            observed.append({'return':rc,'output':pin(buffers[6]),'trace':pin(buffers[7])});save(out/('LEASE_CALL_%d_RESULT.json'%j),invocation)
        release=service.release_slot(lease);assert release['released'];save(out/'RELEASE.json',release);lease=None
        result.update(completed=True,phase='qualified',installation=installation,worker_calls=worker.sequence,state_root=str(worker.state),artifact_root=str(inputs),target_slot=frozen['target_slot'],context=session.context,adoption=adopted,native_artifact=build['native_artifact'],observed=observed,lease_released=True)
    except Exception as e:
        result['error']={'type':type(e).__name__,'code':getattr(e,'code',None),'detail':'See retained private traceback; input bodies are not printed.'};(out/'TRACEBACK.txt').write_text(traceback.format_exc())
    finally:
        if lease is not None and service is not None:
            try:
                release=service.release_slot(lease);save(out/'FAILURE_RELEASE.json',release);result['lease_released']=release['released']
            except Exception as e:result['lease_release_unknown']={'type':type(e).__name__,'message':str(e)}
        if service is not None:service.close()
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(self_cpu_ns=time.process_time_ns()-start,wall_ns=time.monotonic_ns()-wall,children_cpu_seconds=(after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime))
        durable.release_reserve();save(out/'RESULT.json',result);print(json.dumps(result,sort_keys=True))
    if not result['completed']:raise SystemExit(1)

if __name__=='__main__':main()
