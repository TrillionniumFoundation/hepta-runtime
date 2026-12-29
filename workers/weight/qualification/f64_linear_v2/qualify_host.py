"""One fixed95-case exact-rational/integer-model check; zero HIA calls."""
import argparse,hashlib,importlib.util,json,os,resource,signal,sys,time,traceback
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def canonical(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def pin(x):return {'bytes':len(x),'sha256':hashlib.sha256(x).hexdigest()}
def save(path,value):
    raw=value if type(value) is bytes else canonical(value)
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return pin(raw)
def module(name):
    spec=importlib.util.spec_from_file_location('f64_linear_'+name,HERE/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def bounded(*_):raise TimeoutError('fixed20s host-only qualification deadline')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',type=Path,required=True);parser.add_argument('--protocol-sha256',required=True)
    args=parser.parse_args();os.umask(0o077);assert sys.flags.isolated and sys.flags.no_site
    raw=args.protocol.read_bytes();assert pin(raw)['sha256']==args.protocol_sha256
    p=json.loads(raw);assert p['schema']=='hepta.binary64-linear-host-qualification.v1'
    assert args.protocol.resolve()==HERE/'HOST_PROTOCOL.json'
    assert p['counts']=={'normal_cases':89,'extent_cases':6,'total_cases':95,'Core':0,'native':0,'Actor':0,'fit':0}
    assert p['resources']=={'wall_seconds':20,'cpu_seconds':10,'address_space_bytes':268435456,'nice':19}
    assert sys.version==p['interpreter']['version'] and sys.executable==p['interpreter']['executable']
    assert pin(Path(sys.executable).resolve().read_bytes())==p['interpreter']['binary']
    for name,identity in p['sources'].items():assert Path(name).name==name and pin((HERE/name).read_bytes())==identity
    output=Path(p['output']);assert output==HERE/'host_q1';output.mkdir(mode=0o700,exist_ok=False)
    save(output/'HOST_PROTOCOL.json',raw)
    signal.signal(signal.SIGALRM,bounded);signal.alarm(20)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.setpriority(os.PRIO_PROCESS,0,19);wall,cpu=time.monotonic(),time.process_time()
    result={'schema':'hepta.binary64-linear-host-result.v1','passed':False,'Core_calls':0,'native_calls':0,'Actor_calls':0,'fit_calls':0,
            'arithmetic_backend':'Python integer model against independent fractions.Fraction oracle','native_or_Core_qualification':False,
            'sources':p['sources'],'protocol':pin(raw),'counts_observed':{'integer_model':0,'Fraction_oracle':0,'extent_specs':0}}
    try:
        integer,oracle=module('integer_model'),module('rational_oracle')
        manual=json.loads((HERE/'MANUAL_CASES.json').read_bytes());assert len(manual['normal_cases'])==89 and len(manual['extent_cases'])==6
        source=(HERE/'F64_LINEAR_PROGRAM.hia').read_text()
        assert source.startswith('hia-asm.v1 hepta.hia.program.v8 finite_rne_binary64_linear_v1\n')
        assert all('fn f64_'+k+'_rne(' in source for k in ('add','mul','compare'))
        anchors={('add','zero_minus_minus'):(0,0x8000000000000000),('add','exact_cancel_one'):(0,0),
                 ('add','tie_even_down'):(0,0x3ff0000000000000),('add','tie_odd_up'):(0,0x3ff0000000000002),
                 ('add','normal_boundary'):(0,0x0010000000000000),('add','min_normal_minus_max_sub'):(0,1),
                 ('add','overflow_halfway'):(2,None),('mul','negative_sub_tie_zero'):(0,0x8000000000000000),
                 ('mul','sub_tie_odd_up'):(0,2),('mul','sub_tie_even_down'):(0,2),('mul','subnormal_rounds_normal'):(0,0x0010000000000000),
                 ('mul','normal_product_tie_odd'):(0,0x3ff8000000000002),('mul','normal_product_tie_even'):(0,0x3ff4000000000002),
                 ('compare','zero_plus_minus'):(0,1),('compare','negative_sub_vs_zero'):(0,0)}
        rows,cases=[],[];seen=set();anchor_count=0
        def put(row,input_bytes,output_before,status,output_after):
            key=(row['operation'],row['name']);assert key not in seen;seen.add(key)
            expected={'status':'returned','values':[status],'buffers':[
                {'argument':0,'kind':'readbuf','byte_length':len(input_bytes),'sha256':pin(input_bytes)['sha256']},
                {'argument':1,'kind':'mutbuf','byte_length':len(output_after),'sha256':pin(output_after)['sha256']}]}
            cases.append({'function':'f64_'+row['operation']+'_rne','arguments':[{'bytes_hex':input_bytes.hex()},{'bytes_hex':output_before.hex()}],'expected':expected})
            rows.append({'name':row['name'],'operation':row['operation'],'status':status,'input_hex':input_bytes.hex(),
                         'output_before_hex':output_before.hex(),'expected_output_hex':output_after.hex()})
        for row in manual['normal_cases']:
            a,b=int(row['a_hex'],16),int(row['b_hex'],16)
            exact=oracle.result(row['operation'],a,b);result['counts_observed']['Fraction_oracle']+=1
            observed=integer.result(row['operation'],a,b);result['counts_observed']['integer_model']+=1
            assert observed==exact,(row,observed,exact)
            assert observed['status'] in (0,1,2)
            key=(row['operation'],row['name'])
            if key in anchors:
                assert (exact['status'],exact['word'])==anchors[key],(key,exact,anchors[key]);anchor_count+=1
            before=bytes.fromhex(manual['output_initializer_hex']);assert before==b'\xa5'*8
            after=exact['word'].to_bytes(8,'little') if exact['status']==0 else before
            put(row,a.to_bytes(8,'little')+b.to_bytes(8,'little'),before,exact['status'],after)
        assert anchor_count==len(anchors)==15
        for row in manual['extent_cases']:
            assert row['input_bytes']!=16 or row['output_bytes']!=8
            before=b'\xa5'*row['output_bytes'];put(row,bytes(row['input_bytes']),before,3,before)
            result['counts_observed']['extent_specs']+=1
        assert len(cases)==95
        workload={'schema':'hepta.hia.agent.workload.v2','foreign_buffer_exports':[
            {'function':'f64_'+k+'_rne','max_buffer_bytes':32} for k in ('add','mul','compare')],
            'cases':cases,'warmup_iterations':0,'repetitions':1}
        outputs={'oracle_cases':save(output/'ORACLE_CASES.json',rows),'workload':save(output/'WORKLOAD.json',workload)}
        for name,identity in p['sources'].items():assert pin((HERE/name).read_bytes())==identity
        assert not any(name=='hepta' or name.startswith('hepta.') or name in ('numpy','torch') for name in sys.modules)
        result.update(passed=True,outputs=outputs,manual_anchors_passed=anchor_count,source_bytes_unchanged=True,
                      no_HIA_or_framework_import=True,output_spec_for_errors='entire A5 preimage unchanged',actual_error_output_not_yet_qualified=True)
    except BaseException as e:
        result.update(error_type=type(e).__name__,error=str(e));save(output/'FAILURE.txt',traceback.format_exc().encode())
    finally:
        result.update(wall_seconds=time.monotonic()-wall,CPU_seconds=time.process_time()-cpu,
                      maximum_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      resource_readback={'cpu_seconds':list(resource.getrlimit(resource.RLIMIT_CPU)),
                                        'address_space_bytes':list(resource.getrlimit(resource.RLIMIT_AS)),
                                        'nice':os.getpriority(os.PRIO_PROCESS,0)})
        save(output/'RESULT.json',result);print(json.dumps(result,sort_keys=True));sys.stdout.flush();signal.alarm(0)
    return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
