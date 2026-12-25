# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only complete-chain audit; does not rerun native, Actor or DP."""
import json
from pathlib import Path
from contract import *

def main():
    here=Path(__file__).resolve().parent;freeze_raw=(here/'ACTUAL_FREEZE.json').read_bytes();frozen=json.loads(freeze_raw);run=Path(frozen['run_root'])
    admission=json.loads(Path(frozen['admission_result_path']).read_bytes());cases=[];all_calls=all_steps=all_actions=all_leaves=0
    self_cpu=child_cpu=wall_sum=0;max_width=0;proofs=[]
    for index,plan in enumerate(frozen['cases']):
        folder=run/('case%02d'%index);result=json.loads((folder/'RESULT.json').read_bytes());start=json.loads((folder/'START.json').read_bytes());lease=json.loads((folder/'LEASE.json').read_bytes());release=json.loads((folder/'RELEASE.json').read_bytes())
        assert result['completed'] and result['lease_released'] and release['released']
        assert start['freeze']==pin(freeze_raw) and result['native_calls_range']==[plan['native_batches']]*2
        assert lease['artifact']==admission['native_artifact']
        p=(folder/'PLAN.private.bin').read_bytes();initial_state=(folder/'INITIAL.private.bin').read_bytes();stream=(folder/'TRACE.private.bin').read_bytes()
        assert pin(p)==frozen['packed_plan'] and pin(initial_state)==plan['initial_state']
        assert len(stream)==plan['logical_steps']*STATE_BYTES and pin(stream)==result['trace']
        assert len(list(folder.glob('BATCH_*_RESULT.json')))==plan['native_batches']
        previous=initial_state;position=0
        for n in range(plan['native_batches']):
            intent=json.loads((folder/('BATCH_%04d_INTENT.json'%n)).read_bytes());row=json.loads((folder/('BATCH_%04d_RESULT.json'%n)).read_bytes())
            assert intent['lease']==lease and intent['input_state']==pin(previous) and intent['plan']==pin(p)
            assert intent['physical_parameters']==frozen['physical_parameters'] and intent['native_calls']==[n,n+1]
            count=min(BATCH,plan['logical_steps']-position);body=stream[position*STATE_BYTES:(position+count)*STATE_BYTES];final=body[-STATE_BYTES:]
            assert row['native_calls']==n+1 and row['logical_steps']==position+count and row['output']==pin(final)
            trace=bytearray(TRACE_BYTES)
            head=[MAGIC_TRACE,2,count,BATCH,index,u(previous,48),u(final,48),int(u(final,24)==2),u(previous,16),STATE_BYTES,TRACE_HEADER,0]
            for j,v in enumerate(head):put(trace,8*j,v)
            trace[96:128]=bytes.fromhex(PROFILE_SHA);trace[128:256]=final[128:256];trace[256:256+len(body)]=body
            assert row['trace']==pin(bytes(trace))
            inv=row['invocation'];assert inv['status']=='returned' and inv['termination_confirmed'] and inv['values']==[count<<16]
            assert inv['artifact']==lease['artifact'] and inv['generation']==lease['generation']
            captured={r['argument']:r['artifact'] for r in inv['buffers']}
            assert captured[6]['sha256']==pin(final)['sha256'] and captured[7]['sha256']==pin(bytes(trace))['sha256']
            previous=final;position+=count
        assert previous==(folder/'FINAL.private.bin').read_bytes() and pin(previous)==result['final_state'] and u(previous,24)==2
        scores={int(a):tuple(v['native_Q48']) for a,v in result['values'].items()}
        for a,values in scores.items():assert values==pair(previous,frame_at(0)+1120+16*a)
        winner=max(scores,key=lambda a:(scores[a][0],-a));cert=all(scores[winner][0]>v[1] if a<winner else scores[winner][0]>=v[1] for a,v in scores.items() if a!=winner)
        assert cert==result['certified'] and u(previous,80)==(winner if cert else 255)
        for value in result['values'].values():
            lo,hi=value['native_Q48'];reflo,refhi=value['reference_Q48'];assert lo<=reflo<=refhi<=hi and value['enclosed'];max_width=max(max_width,hi-lo)
        assert result['full_state_equalities']==plan['logical_steps'] and result['enter_nodes']==plan['enter_nodes'] and result['terminal_nodes']==plan['terminal_nodes']
        all_calls+=plan['native_batches'];all_steps+=plan['logical_steps'];all_actions+=len(scores);all_leaves+=plan['terminal_nodes']
        self_cpu+=result['self_cpu_ns'];child_cpu+=result['children_cpu_seconds'];wall_sum+=result['wall_ns']
        cases.append({'case':index,'root':plan['root'],'belief':plan['belief'],'native_batches':plan['native_batches'],'full_state_equalities':plan['logical_steps'],'root_action_enclosures':len(scores),'terminal_input_constraints':plan['terminal_nodes'],'certified':cert,'abstained':not cert,'lease_released':True,'wall_ns':result['wall_ns'],'self_cpu_ns':result['self_cpu_ns'],'children_cpu_seconds':result['children_cpu_seconds'],'private_result':pin((folder/'RESULT.json').read_bytes()),'private_trace':pin(stream)})
    assert (all_calls,all_steps,all_actions,all_leaves)==(860,5960,56,1956)
    report={'schema':'hepta.factored33.batch-v2.actual-aggregate.v1','completed':True,'source_freeze':pin(freeze_raw),'code_artifact':admission['native_artifact'],'profile_sha256':PROFILE_SHA,'physical_parameters':frozen['physical_parameters'],'cases':cases,'native_batches':all_calls,'full_state_equalities':all_steps,'reference_root_action_enclosures':all_actions,'terminal_input_constraints':all_leaves,'certified_root_decisions':sum(x['certified'] for x in cases),'abstained_root_decisions':sum(x['abstained'] for x in cases),'maximum_action_interval_width_Q48_units':max_width,'leases_released':12,'sum_case_self_cpu_ns':self_cpu,'sum_case_children_cpu_seconds':child_cpu,'sum_case_wall_ns':wall_sum,'wall_sum_is_not_parallel_makespan':True,'pure_actual_native_kernel_cpu_ns':None,'actual_CPU_scope':'parent self includes interval reference, input/hash, owner and IO; children includes full native child lifecycle','original_E6_Actor_calls':0,'original_Bayes_DP_calls':0,'new_worlds':0,'new_gradients':0,'original_E6_parameter_updates':0,'new_factored_native_queries':12,'new_interval_reference_queries':12,'production_applied':False,'full_WSP_control_native':False,'control_scope':'HIA selects and executes all numeric/control transitions within each seven-step batch; host handles persistence, outer batches, complete identity and verification','scope':frozen['scope'],'historical_v1_5960_status':'UNKNOWN_NO_REPLAY','formal_live_MCP_upgrade_claim':False,'new_native_calls_in_this_aggregate':0}
    raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();target=here/'AGGREGATE_PUBLIC.json'
    with target.open('xb') as f:f.write(raw)
    print(json.dumps({k:report[k] for k in ['completed','native_batches','full_state_equalities','reference_root_action_enclosures','certified_root_decisions','abstained_root_decisions','maximum_action_interval_width_Q48_units','sum_case_self_cpu_ns','sum_case_children_cpu_seconds']},sort_keys=True))

if __name__=='__main__':main()
