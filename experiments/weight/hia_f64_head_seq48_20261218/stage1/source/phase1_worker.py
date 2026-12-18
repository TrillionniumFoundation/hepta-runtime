"""One fixed native FP qualification; no model/Actor/optimizer/value DP."""
from pathlib import Path
import ctypes,datetime,hashlib,json,os,platform,resource,sys,time,traceback
START=time.monotonic()
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read,Guarded
COUNTERS={'assembly_calls':0,'expected_schema_refusals':0,'emission_calls':0,'compile_wrapper_calls':0,
          'native_calls':0,'native_calls_returned':0,'Actor_calls':0,'optimizer_calls':0,'value_DP_passes':0,
          'model_weight_writes':0,'actual_saved_states_evaluated':0}
EXPORTS=('hia_fp_word_batch_v1','hia_saved_head_seq48_v1')
BOUND=1<<20

def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}
def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as f:
        f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())

# The pinned glibc x86-64 fenv.h has a 28-byte x87 environment plus uint32 MXCSR.
# The x87 bytes are copied opaquely, never modified.
FEnv=ctypes.c_uint32*8
class FloatingEnvironment:
    def __init__(self,path):
        self.library=ctypes.CDLL(path,mode=os.RTLD_NOW|os.RTLD_LOCAL)
        self.get=self.library.fegetenv;self.set=self.library.fesetenv
        self.get.argtypes=[ctypes.POINTER(FEnv)];self.get.restype=ctypes.c_int
        self.set.argtypes=[ctypes.POINTER(FEnv)];self.set.restype=ctypes.c_int
        need(ctypes.sizeof(FEnv)==32,'pinned glibc x86-64 fenv_t extent')
    def capture(self):
        value=FEnv();need(self.get(ctypes.byref(value))==0,'fegetenv');return value
    def install(self,value):
        need(self.set(ctypes.byref(value))==0,'fesetenv')

def prepare(p,protocol_raw):
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','x86-64 Linux')
    need(sys.flags.isolated==sys.flags.no_site==1 and os.sched_getaffinity(0)=={p['cpu']},'isolated pinned single CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(60,60),'CPU hard60')
    need(resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'AS512MiB')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(16777216,16777216),'FSIZE16MiB')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'reference compiler owners explicitly unselected')
    for key,pin in p['host_files'].items():
        raw=stable_read(pin['path'],64<<20)
        need((len(raw),sha(raw))==(pin['bytes'],pin['sha256']),'host identity '+key)
    need(str(Path(sys.executable).resolve())==p['host_files']['python']['path'],'actual Python')
    for pin in p['source_files']:pin_read(ROOT,pin)
    compiler=ROOT.parent/'compiler'
    need(len(p['compiler_files'])==52,'complete isolated compiler closure')
    for pin in p['compiler_files']:pin_read(compiler,pin)
    from fp_head_cases import fixtures,manifest
    cases=fixtures();declared=parse(stable_read(ROOT/'CONTROL_CASES_FOR_REVIEW.json',131072))
    need(manifest(cases)==declared['cases'],'unchanged fixed controls and expected words')
    need(len(cases)==141 and sum(c['expected_status']==0 for c in cases)==85,'141 controls /85 positive')
    private=OUT/'inputs';private.mkdir(mode=0o700)
    records=[]
    for i,c in enumerate(cases):
        pin={'path':str(i)+'.input.bin','bytes':len(c['raw']),'sha256':sha(c['raw'])}
        write_new(private/pin['path'],c['raw'])
        row={**{k:v for k,v in c.items() if k not in ('raw','expected')},**pin}
        if 'expected' in c:
            row['expected_path']=str(i)+'.expected.bin'
            row['expected_sha256']=sha(c['expected'])
            write_new(private/row['expected_path'],c['expected'])
        records.append(row)
    freeze=save('INPUTS_FROZEN.json',{'schema':'hepta.FP64_head_stage1_inputs.v1',
        'status':'ALL_BYTES_FROZEN_BEFORE_FIRST_ASSEMBLY_OR_NATIVE_CALL','protocol_sha256':sha(protocol_raw),
        'cases':records,'synthetic_only':True,**COUNTERS})
    return compiler,private,records,freeze

def run_case(function,environment,private,c,ordinal):
    raw=pin_read(private,c,BOUND);size=c['output_bytes'];expected=None
    if c['expected_status']==0:
        expected=stable_read(private/c['expected_path'],BOUND)
        need(len(expected)==size and sha(expected)==c['expected_sha256'],'frozen expected bytes')
    allocation=raw if c['abi_override']!='extent_limit' else raw+bytes(BOUND+1-len(raw))
    source=Guarded(allocation);output=Guarded(b'\xa5'*size)
    gp,gn,op,on=source.pointer,len(raw),output.pointer,size
    override=c['abi_override']
    if override=='extent_limit':gn=BOUND+1
    elif override=='input_null':gp=0
    elif override=='output_null':op=0
    elif override=='address_wrap':gp=(1<<64)-16;gn=32
    elif override=='alias':op=source.pointer+8
    elif override is not None:raise ValueError('unknown frozen ABI override')
    need(COUNTERS['native_calls']<141,'one fixed pass')
    log({'phase':'before_native','ordinal':ordinal,'name':c['name'],'mxcsr':c['mxcsr'],**COUNTERS})
    started=time.monotonic()
    saved=environment.capture()
    selected=FEnv.from_buffer_copy(saved)
    if c['mxcsr'] is not None:selected[7]=c['mxcsr']
    # No timing, formatting, floating oracle or Python FP arithmetic between
    # install and capture. Native FP instructions mask all exceptions internally.
    # Python exceptions use finally. Fatal native signals fail the child; the
    # supervisor never turns absent restoration/partial output into a pass.
    try:
        environment.install(selected)
        before=environment.capture()
        COUNTERS['native_calls']+=1
        status=int(function(gp,gn,op,on))
        COUNTERS['native_calls_returned']+=1
        after=environment.capture()
    finally:
        environment.install(saved)
    restored=environment.capture()
    environment_ok=before[7]==selected[7] and after[7]==selected[7] and restored[7]==saved[7]
    record={'ordinal':ordinal,'name':c['name'],'export':c['export'],'status':status,'expected_status':c['expected_status'],
        'mxcsr_requested':c['mxcsr'],'mxcsr_before':before[7],'mxcsr_after':after[7],'mxcsr_host_restored':restored[7],
        'mxcsr_restoration_passed':environment_ok,'input_unchanged':source.all()==source.before,
        'canaries_unchanged':source.canaries() and output.canaries(),'output_sha256':sha(output.data()),
        'wall_seconds':time.monotonic()-started}
    if status==0 and expected is not None:
        record['exact_expected_words_equal']=output.data()==expected;ok=record['exact_expected_words_equal']
    else:
        record['complete_output_unchanged']=output.all()==output.before;ok=record['complete_output_unchanged']
    record['passed']=status==c['expected_status'] and ok and environment_ok and record['input_unchanged'] and record['canaries_unchanged']
    log(dict(record,phase='after_native'));return record

def main(protocol_raw):
    p=parse(protocol_raw);compiler,private,cases,freeze=prepare(p,protocol_raw)
    sys.path.insert(0,str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    source=stable_read(ROOT/'saved_head_seq48.hepta',65536)
    legacy=source.replace(b'hepta.hia.program.fp64_words_research.v1',b'hepta.hia.program.v9',1)
    log({'phase':'before_expected_old_schema_refusal',**COUNTERS})
    COUNTERS['assembly_calls']+=1
    try:assemble_program(legacy)
    except Exception as error:
        need('requires HIA program v10' in str(error),'old schema specifically refuses new FP opcode')
        COUNTERS['expected_schema_refusals']+=1
        save('LEGACY_SCHEMA_REFUSAL.json',{'passed':True,'error':repr(error),'legacy_source_sha256':sha(legacy),**COUNTERS})
    else:raise ValueError('legacy v9 silently admitted research FP opcodes')
    COUNTERS['assembly_calls']+=1;program=assemble_program(source)
    COUNTERS['emission_calls']+=1
    machine=emit_program_machine(program,foreign_buffer_exports=tuple((name,BOUND) for name in EXPORTS))
    save('EMISSION_RECEIPT.json',{'exports':list(machine.exports),'source_sha256':sha(source),
        'implementation_sha256':machine.implementation_sha256,**COUNTERS})
    need(machine.exports==EXPORTS,'only two explicit borrowed exports')
    library=OUT/'saved_head_seq48.so';commands=[]
    try:
        COUNTERS['compile_wrapper_calls']+=1
        build=compile_program_machine(machine,program=program,output=library,
            linker=p['host_files']['linker']['path'],timeout_seconds=30,command_log=commands,parent_death_guard=True)
        build_pin=save('BUILD_RECEIPT.json',build)
    finally:save('COMMAND_LOG.json',commands)
    need(build['implementation_sha256']==machine.implementation_sha256,'unchanged isolated compiler implementation')
    need(len(commands)==2 and commands[0]['argv'][-1]=='--version' and '-shared' in commands[1]['argv'],'one ld identity query plus one link')
    need(all(c['returncode']==0 and c['status']=='completed' for c in commands),'link commands completed')
    kernel=stable_read(library,1<<20);kernel_sha=sha(kernel)
    handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    functions={}
    for name in EXPORTS:
        f=getattr(handle,name);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;functions[name]=f
    environment=FloatingEnvironment(p['host_files']['libm']['path'])
    reports=[]
    try:
        for i,c in enumerate(cases):
            result=run_case(functions[c['export']],environment,private,c,i);reports.append(result)
            need(result['passed'],'fixed qualification mismatch; preserve without retry: '+c['name'])
    finally:calls=save('CALL_RESULTS.json',reports)
    need(COUNTERS['native_calls']==COUNTERS['native_calls_returned']==141,'all141 fixed controls returned')
    need(sha(stable_read(library,1<<20))==kernel_sha,'unchanged ELF')
    return {'schema':'hepta.FP64_head_stage1_result.v1','passed':True,'input_freeze':freeze,'build':build_pin,'calls':calls,
        'kernel_sha256':kernel_sha,'kernel_bytes':len(kernel),'source_sha256':sha(source),
        'compiler_implementation_sha256':build['implementation_sha256'],'positive_calls':85,'refusal_calls':56,'mxcsr_settings':39,
        'linker_build_processes':1,'linker_identity_processes':1,'model_quality_admission':False,
        'full71433_saved_state_qualification':'PENDING','old_Blas_bit_equivalence':False,
        'scope':'True SSE2 word arithmetic and sequential48+bias synthetic head controls only.',**COUNTERS}

if __name__=='__main__':
    need(len(sys.argv)==4,'protocol path, SHA, output directory')
    protocol_path,protocol_sha,output=sys.argv[1:];OUT=Path(output);OUT.mkdir(mode=0o700,exist_ok=False)
    try:
        raw=stable_read(protocol_path,65536);need(sha(raw)==protocol_sha,'exact reviewed protocol')
        result=main(raw);code=0
    except BaseException as error:
        result={'schema':'hepta.FP64_head_stage1_result.v1','passed':False,'error':repr(error),'traceback':traceback.format_exc(),**COUNTERS};code=1
    result.update(wall_seconds=time.monotonic()-START,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,cpu_affinity=sorted(os.sched_getaffinity(0)),
        rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),rlimit_as=resource.getrlimit(resource.RLIMIT_AS),
        rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE),isolated=sys.flags.isolated,no_site=sys.flags.no_site)
    prior_raw=stable_read(ROOT/'PRIOR_PHASE1_RESULT.json',65536)
    need(sha(prior_raw)=='49f7d2fa1f8cd9ae461592bd8937057e1c67c9840a1568077862ad53076e24da','unchanged failed attempt')
    prior=parse(prior_raw)
    result['prior_result_sha256']=sha(prior_raw)
    result['cumulative_counts_including_ABI_refusal']={k:prior[k]+COUNTERS[k] for k in COUNTERS}
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);raise SystemExit(code)
