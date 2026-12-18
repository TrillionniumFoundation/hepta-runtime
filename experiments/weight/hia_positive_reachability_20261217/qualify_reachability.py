"""One frozen native HIA qualification; no Actor/planner/value imports."""
from pathlib import Path
import ctypes,datetime,hashlib,json,os,platform,resource,sys,time,traceback
ROOT=Path(__file__).resolve().parent
OUT=ROOT/'qualification-v1'
PREFIX=bytes([0xD3])*32
SUFFIX=bytes([0x7B])*32
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def save(name,value):
    with (OUT/name).open('w') as f:
        json.dump(value,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
def log(event):
    with (OUT/'ATTEMPTS.jsonl').open('a') as f:
        f.write(json.dumps(event,sort_keys=True)+'\n');f.flush();os.fsync(f.fileno())
def pinned(root,row):
    b=(root/row['path']).read_bytes()
    need(len(b)==row['bytes'] and sha(b)==row['sha256'],'frozen '+row['path'])
    return b

class Guarded:
    def __init__(self,payload):
        self.length=len(payload);self.before=PREFIX+payload+SUFFIX
        self.array=(ctypes.c_ubyte*len(self.before)).from_buffer_copy(self.before)
        self.pointer=ctypes.addressof(self.array)+len(PREFIX)
    def complete(self):return bytes(self.array)
    def data(self):return self.complete()[len(PREFIX):len(PREFIX)+self.length]
    def canaries(self):
        b=self.complete();return b[:len(PREFIX)]==PREFIX and b[-len(SUFFIX):]==SUFFIX

def call_case(function,case,ordinal,counter):
    raw=pinned(ROOT,case);size=case['output_bytes'];override=case.get('abi_override')
    allocation=raw if override!='extent_limit' else raw+bytes((1<<20)+1-len(raw))
    graph=Guarded(allocation);output=Guarded(bytes([0xA5])*size)
    gp,gn,op,on=graph.pointer,len(raw),output.pointer,size
    if override=='alias':op=graph.pointer+8
    elif override=='null_input':gp=0
    elif override=='null_output':op=0
    elif override=='address_overflow':gp=(1<<64)-16;gn=32
    elif override=='extent_limit':gn=(1<<20)+1
    elif override is not None:raise ValueError('unknown frozen ABI override')
    log({'ordinal':ordinal,'name':case['name'],'input_sha256':sha(raw),
         'declared_input_bytes':gn,'declared_output_bytes':on,'abi_override':override,
         'expected_status':case['expected_status'],'input_allocation_sha256':sha(graph.before),
         'output_allocation_sha256':sha(output.before),'phase':'before_native_call'})
    start=time.monotonic();counter['native_calls']+=1
    status=int(function(gp,gn,op,on));counter['native_calls_returned']+=1
    unchanged=graph.complete()==graph.before;canaries=graph.canaries() and output.canaries()
    result={'ordinal':ordinal,'name':case['name'],'status':status,'expected_status':case['expected_status'],
            'input_unchanged':unchanged,'canaries_unchanged':canaries,'output_sha256':sha(output.data()),
            'wall_seconds':time.monotonic()-start,'abi_override':override}
    if case['expected_status']==0:
        if 'expected_path' in case:
            expected=(ROOT/case['expected_path']).read_bytes()
            need(len(expected)==size and sha(expected)==case['expected_sha256'],'frozen oracle')
        else:expected=bytes.fromhex(case['expected_output_hex'])
        result['expected_bitmap_equal']=output.data()==expected
        # Exact bitmap equality also checks synthetic tail padding.
        valid=result['expected_bitmap_equal']
    else:
        result['complete_output_unchanged']=output.complete()==output.before
        # Alias actual output is within graph, whose entire snapshot is checked.
        valid=result['complete_output_unchanged'] and unchanged
    result['passed']=status==case['expected_status'] and unchanged and canaries and valid
    log(dict(result,phase='after_native_call'))
    return result

def main():
    OUT.mkdir(exist_ok=False);start=time.monotonic()
    result={'schema':'hepta.weight.hia-positive-reachability-qualification.v1',
        'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'passed':False,'native_calls':0,'native_calls_returned':0,'new_actor_calls':0,'new_worlds':0,
        'new_quality_episodes':0,'new_value_dp_calls':0,'new_planner_calls':0,
        'new_statistical_slots':0,'model_admission':False,'whole_hia_qp':False}
    calls=[];command_log=[]
    try:
        raw=(ROOT/'PROTOCOL_FROZEN.json').read_bytes();protocol=json.loads(raw)
        result['protocol_sha256']=sha(raw)
        save('START.json',dict(result,resource_limits=protocol['resources']))
        need(platform.system()=='Linux' and platform.machine()=='x86_64','Linux x86_64 host')
        need(sha(Path(sys.executable).read_bytes())==protocol['python_sha256'],'frozen Python')
        need(sha(Path(protocol['linker_path']).read_bytes())==protocol['linker_sha256'],'frozen linker')
        need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'unselected original compiler owners')
        need(len(os.sched_getaffinity(0))==1,'one CPU affinity')
        need(resource.getrlimit(resource.RLIMIT_CPU)==(60,60),'CPU limit')
        need(resource.getrlimit(resource.RLIMIT_AS)==(512<<20,512<<20),'address-space limit')
        for row in protocol['source_files']:pinned(ROOT,row)
        compiler=ROOT/'compiler_snapshot'
        for row in protocol['compiler_files']:pinned(compiler,row)
        fixtures=json.loads((ROOT/'FIXTURES_FROZEN.json').read_bytes())
        real=json.loads((ROOT/'REAL_INPUTS_FROZEN.json').read_bytes())
        cases=fixtures['cases']+real['cases']
        need(len(cases)==388 and len({c['name'] for c in cases})==388,'exact one-pass inventory')
        for case in cases:
            pinned(ROOT,case)
            if 'expected_path' in case:
                b=(ROOT/case['expected_path']).read_bytes()
                need(len(b)==case['output_bytes'] and sha(b)==case['expected_sha256'],'frozen expected bitset')
        pinned(ROOT,real['support_binding'])
        sys.dont_write_bytecode=True;sys.path.insert(0,str(compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        source=(ROOT/'positive_reachability.hepta').read_bytes()
        log({'phase':'before_compile','source_sha256':sha(source),'native_calls':0})
        program=assemble_program(source)
        machine=emit_program_machine(program,foreign_buffer_exports=(('hia_positive_reachability_v1',1<<20),))
        need(machine.exports==('hia_positive_reachability_v1',),'only declared borrowed export')
        library=OUT/'positive_reachability.so'
        receipt=compile_program_machine(machine,program=program,output=library,
            linker=protocol['linker_path'],timeout_seconds=30,command_log=command_log,
            parent_death_guard=True)
        save('BUILD_RECEIPT.json',receipt)
        need(receipt['implementation_sha256']==protocol['compiler_implementation_sha256'],'fixed compiler implementation')
        result['kernel_sha256']=sha(library.read_bytes())
        result['compiler_implementation_sha256']=receipt['implementation_sha256']
        result['compile_seconds']=time.monotonic()-start
        log({'phase':'compiled_native_not_yet_executed','kernel_sha256':result['kernel_sha256']})
        handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        function=handle.hia_positive_reachability_v1
        function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
        function.restype=ctypes.c_uint64
        for ordinal,case in enumerate(cases,1):
            answer=call_case(function,case,ordinal,result);calls.append(answer)
            need(answer['passed'],'native mismatch: '+case['name'])
        result.update({'passed':True,'actual_graph_calls':len(real['cases']),
            'positive_fixture_calls':fixtures['expected_positive_fixtures'],
            'refusal_fixture_calls':fixtures['expected_refusal_fixtures'],
            'original_graph_census':real['census'],'candidate_sha256':real['candidate_sha256'],
            'output_bitsets_equal_saved_and_independent_boolean':True})
    except BaseException as error:
        result['exception']=repr(error);result['traceback']=traceback.format_exc()
    finally:
        result['wall_seconds']=time.monotonic()-start
        result['completed_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
        save('COMMAND_LOG.json',command_log);save('CALL_RESULTS.json',calls);save('RESULT.json',result)
        print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
