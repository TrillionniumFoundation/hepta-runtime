"""One bounded qualification of the frozen HIA integer numeric path kernel."""
import argparse, ctypes, hashlib, json, resource, struct, time, traceback
from pathlib import Path
from layout import *
from reference_q32 import reference, signed
from synthetic_cases import cases
from generate_q32 import source_text
from native_harness import configure_sources, build, execute, need, sha, save


def main(output):
    output=Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    root=Path(__file__).resolve().parent
    wall,cpu=time.perf_counter_ns(),time.process_time_ns();child=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'passed':False,'native_call_attempts':0,'native_calls_verified':0,'cases':[],
            'model_calls':0,'fit_calls':0,'Hepta_Neuron_value_DP_calls':0,'synthetic_numeric_qualification_only':True,
            'compiler_modified':False,'production_profile_modified':False,
            'owner_provenance_authentication_implemented':False,'native_digest_implemented':False}
    try:
        protocol=json.loads((root/'PROTOCOL_FROZEN.json').read_bytes())
        for name,pin in protocol['source_files'].items():
            raw=(root/name).read_bytes();need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'Frozen source '+name)
        pinned=configure_sources();save(output/'COMPILER_INPUTS.json',pinned)
        fixtures,pairs=cases();need(len(fixtures)==protocol['case_count'],'Frozen case count')
        frozen=[{'name':x['name'],'wire_sha256':sha(x['wire']),'wire_bytes':len(x['wire']),
                 'out_bytes':x['out_bytes'],'status':x['status'],'events':x['events']} for x in fixtures]
        need(sha(json.dumps(frozen,sort_keys=True,separators=(',',':')).encode())==protocol['cases_sha256'],'Frozen cases')
        save(output/'FROZEN_CASES.json',frozen)
        source=source_text().encode();need(sha(source)==protocol['hia_source_sha256'],'Frozen HIA source')
        handle,identity=build(source,TARGET,16384,output,pinned);result.update(identity)
        fn=getattr(handle,TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;fn.restype=ctypes.c_uint64
        values={};total_events=0
        for ordinal,f in enumerate(fixtures):
            initial=b'\xa5'*f['out_bytes'];start=time.process_time_ns()
            status,expected=reference(f['wire'],initial);ref_cpu=time.process_time_ns()-start
            need(status==f['status'],'Frozen return code '+f['name'])
            result['native_call_attempts']+=1
            record,payloads=execute(fn,[f['wire'],initial],[True,False],status,[f['wire'],expected],output,ordinal,f['name'])
            result['native_calls_verified']+=1;record['reference_cpu_ns']=ref_cpu
            if status==0:
                n,count=struct.unpack_from('<2Q',payloads[1],16)
                values[ordinal]=[signed(x) for x in struct.unpack_from('<'+'Q'*(n+1),payloads[1],OUT_HEADER)]
                need(n==f['events'],'Output horizon');total_events+=n
                record.update(events=n,projection_count=count,root_raw_q32=values[ordinal][0])
                if f['name']=='NDU_GV_001':need(values[ordinal]==[5755256177,4509715661,4294967296],'Original named Q32 golden')
            result['cases'].append(record)
        result['monotonicity_pairs']=[]
        for pair in pairs:
            low,high=values[pair['low']],values[pair['high']]
            need(len(low)==len(high) and all(a<=b for a,b in zip(low,high)),'Fixed-event monotonicity')
            if pair['kind']=='noncontracting_quantization':need(high[0]-low[0]==1,'Quantization can retain one raw-unit difference')
            result['monotonicity_pairs'].append(dict(pair,all_values_ordered=True))
        result.update(passed=True,successful_paths=sum(x['status']==0 for x in fixtures),
                      rejected_paths=sum(x['status']!=0 for x in fixtures),native_numeric_events=total_events,
                      all_success_values_and_projection_counts_exact=True)
    except BaseException as e:
        result['error']={'type':type(e).__name__,'message':str(e),'traceback':traceback.format_exc()};raise
    finally:
        now=resource.getrusage(resource.RUSAGE_CHILDREN)
        result['total_CPU_seconds']=(time.process_time_ns()-cpu)/1e9
        result['child_CPU_seconds']=now.ru_utime+now.ru_stime-child.ru_utime-child.ru_stime
        result['total_wall_seconds']=(time.perf_counter_ns()-wall)/1e9
        save(output/'RESULT.json',result)
        print(json.dumps({k:v for k,v in result.items() if k not in ['cases','monotonicity_pairs']}),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',required=True);main(p.parse_args().output)
