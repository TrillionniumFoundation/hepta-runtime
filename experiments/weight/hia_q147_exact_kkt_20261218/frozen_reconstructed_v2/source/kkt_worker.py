"""One compile and one frozen KKT verification pass; never solve or run a model."""
from pathlib import Path
import ctypes,datetime,json,os,platform,resource,struct,sys,time,traceback
START=time.monotonic()
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read,Guarded
from kkt_layout import *
COUNTERS={'fixture_constructor_calls':0,'synthetic_oracle_calls':0,'actual_host_KKT_checks':0,
          'assembly_calls':0,'emission_calls':0,'compile_wrapper_calls':0,
          'native_calls':0,'native_calls_returned':0,'native_control_calls':0,'native_evidence_calls':0,
          'new_exact_solves':0,'new_optimizer':0,'new_Actor':0,'new_DP':0,'new_weight_edits':0}

def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}

def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as f:f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())

def source_check(p,compiler):
    for pin in p['source_files']:pin_read(ROOT,pin)
    for pin in p['compiler_files']:pin_read(compiler,pin)
    allowed={str((compiler/x['path']).resolve()) for x in p['compiler_files']}
    actual=[]
    for name,module in sorted(sys.modules.items()):
        if name=='hepta' or name.startswith('hepta.'):
            path=Path(module.__file__).resolve();need(str(path) in allowed,'closed compiler import '+name)
            actual.append({'module':name,'path':str(path),'sha256':sha(stable_read(path,1<<20))})
    return actual

def expected_success(data):
    _,_,mode,n,_,start,*_=struct.unpack_from('<16Q',data)
    counts=[SUCCESS_MAGIC,mode,n,start,DIM if mode==1 else 0,2*DIM if mode==1 else 0,
            DIM if mode==1 else 0,TOTAL_FIXED if mode==1 else 0]
    return struct.pack('<8Q',*counts)+bytes(WORKSPACE_BYTES)

def prepare(p,protocol_raw):
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','x86-64 Linux')
    need(sys.flags.isolated==sys.flags.no_site==1 and os.sched_getaffinity(0)=={p['cpu']},'isolated one CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(120,120),'child hard CPU120')
    need(resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'AS512MiB')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(33554432,33554432),'FSIZE32MiB')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no compiler owner override')
    for name,pin in p['host_files'].items():
        value=stable_read(pin['path'],64<<20)
        need((len(value),sha(value))==(pin['bytes'],pin['sha256']),'host '+name)
    need(str(Path(sys.executable).resolve())==p['host_files']['python']['path'],'actual Python')
    compiler=ROOT.parent/'compiler';need(len(p['compiler_files'])==52,'same compiler closure')
    source_check(p,compiler)
    from kkt_cases import controls,CONTROL_CALLS
    from kkt_reference import decision
    from kkt_wire import encode_archived
    COUNTERS['fixture_constructor_calls']+=1
    cases=controls();need(len(cases)==CONTROL_CALLS==54,'fixed54 controls')
    private=OUT/'private_inputs';private.mkdir(mode=0o700)
    records=[]
    for i,case in enumerate(cases):
        COUNTERS['synthetic_oracle_calls']+=1
        answer=decision(case['input'],case['output_bytes'])
        need(answer['pass']==case['pass'] and answer['structural_refusal']==case['structural_refusal'],'frozen control construction '+case['name'])
        raw=case['input'];name='control_'+str(i)+'.bin'
        write_new(private/name,raw)
        records.append({**{k:v for k,v in case.items() if k!='input'},'kind':'control','path':name,
                        'bytes':len(raw),'sha256':sha(raw),'reference':answer})
    blobs={}
    for pin in p['evidence_files']:
        blobs[pin['name']]=pin_read(ROOT.parent/'inputs',{'path':pin['name'],'bytes':pin['bytes'],'sha256':pin['sha256']},1<<20)
    need(sha(blobs['CANDIDATE_FROZEN.safetensors'])==p['expected_candidate_sha256'],'complete original D checkpoint binding')
    wires,binding=encode_archived(blobs)
    need(len(wires)==5,'one core plus four batches')
    need(binding['common_denominator_bits']==p['expected_common_denominator_bits'] and
         binding['common_denominator_decimal_ascii_sha256']==p['expected_common_denominator_decimal_ascii_sha256'],
         'original exact common denominator identity')
    binding_pin=save('NORMALIZATION_BINDING.json',{'protocol_sha256':sha(protocol_raw),'evidence_files':p['evidence_files'],**binding})
    prefix=None
    for i,(name,raw) in enumerate(wires):
        current=raw[HEADER_BYTES:COMMON_BYTES]
        if prefix is None:prefix=current
        need(current==prefix,'all five wires same exact witness prefix')
        path='evidence_'+name+'.bin';write_new(private/path,raw)
        mode,n,start=struct.unpack_from('<QQ',raw,16)[0],struct.unpack_from('<Q',raw,24)[0],struct.unpack_from('<Q',raw,40)[0]
        records.append({'name':name,'kind':'evidence','path':path,'bytes':len(raw),'sha256':sha(raw),
                        'output_bytes':OUTPUT_BYTES,'pass':True,'structural_refusal':False,
                        'mode':mode,'n':n,'start':start})
    need([(r['n'],r['start']) for r in records if r['kind']=='evidence' and r['mode']==2]==[(1024,0),(1024,1024),(1024,2048),(351,3072)],'complete disjoint original row coverage')
    freeze=save('INPUTS_FROZEN.json',{'status':'ALL_CONTROL_EXPECTATIONS_AND_REAL_WIRES_FROZEN_BEFORE_ASSEMBLY_NATIVE',
        'protocol_sha256':sha(protocol_raw),'normalization':binding_pin,'cases':records,
        'actual_python_certificate_verifier_invocations':0,'actual_host_KKT_checks':0,**COUNTERS})
    return compiler,private,records,freeze

def run_case(function,private,case,ordinal):
    raw=pin_read(private,case,EXPORT_BOUND)
    source=Guarded(raw);output=Guarded(b'\xa5'*case['output_bytes'])
    need(COUNTERS['native_calls']<59,'frozen59 total cap')
    log({'phase':'before_native','ordinal':ordinal,'name':case['name'],'kind':case['kind'],**COUNTERS})
    began=time.monotonic();COUNTERS['native_calls']+=1
    COUNTERS['native_'+case['kind']+'_calls']+=1
    status=int(function(source.pointer,len(raw),output.pointer,case['output_bytes']))
    COUNTERS['native_calls_returned']+=1
    actual=output.data();write_new(OUT/'native_outputs'/str(ordinal),actual)
    record={'ordinal':ordinal,'name':case['name'],'kind':case['kind'],'status':status,
        'expected_pass':case['pass'],'input_unchanged':source.all()==source.before,
        'canaries_unchanged':source.canaries() and output.canaries(),'output_sha256':sha(actual),
        'wall_seconds':time.monotonic()-began}
    if case['pass']:
        record['complete_expected_bytes_equal']=actual==expected_success(raw)
        record['passed']=status==0 and record['complete_expected_bytes_equal']
    else:
        record['success_marker_absent']=len(actual)<8 or struct.unpack_from('<Q',actual)[0]!=SUCCESS_MAGIC
        record['complete_output_unchanged']=output.all()==output.before
        record['passed']=status!=0 and record['success_marker_absent'] and (not case['structural_refusal'] or record['complete_output_unchanged'])
    record['passed'] &= record['input_unchanged'] and record['canaries_unchanged']
    log({'phase':'after_native',**record});return record

def main(protocol_raw):
    p=parse(protocol_raw);compiler,private,cases,freeze=prepare(p,protocol_raw)
    sys.path.insert(0,str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    imports_before=source_check(p,compiler)
    source=stable_read(ROOT/'q147_exact_kkt.hepta',262144)
    need(source.startswith(b'hia-asm.v1 hepta.hia.program.v9 '),'original integer v9')
    log({'phase':'before_assembly',**COUNTERS})
    COUNTERS['assembly_calls']+=1;program=assemble_program(source)
    COUNTERS['emission_calls']+=1
    machine=emit_program_machine(program,foreign_buffer_exports=((EXPORT,EXPORT_BOUND),))
    save('EMISSION_RECEIPT.json',{'exports':list(machine.exports),'implementation_sha256':machine.implementation_sha256,'source_sha256':sha(source),**COUNTERS})
    need(machine.exports==(EXPORT,),'one borrowed proof export')
    library=OUT/'q147_exact_kkt.so';commands=[]
    try:
        COUNTERS['compile_wrapper_calls']+=1
        build=compile_program_machine(machine,program=program,output=library,linker=p['host_files']['linker']['path'],
            timeout_seconds=20,command_log=commands,parent_death_guard=True)
        build_pin=save('BUILD_RECEIPT.json',build)
    finally:save('COMMAND_LOG.json',commands)
    need(build['implementation_sha256']==machine.implementation_sha256,'compiler implementation unchanged')
    need(len(commands)==2 and commands[0]['argv'][-1]=='--version' and '-shared' in commands[1]['argv'],'one version plus one actual link')
    need(all(x['returncode']==0 and x['status']=='completed' for x in commands),'complete linker terminal')
    kernel=stable_read(library,2<<20);kernel_sha=sha(kernel)
    handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL);function=getattr(handle,EXPORT)
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];function.restype=ctypes.c_uint64
    (OUT/'native_outputs').mkdir(mode=0o700);reports=[]
    try:
        for ordinal,case in enumerate(cases):
            report=run_case(function,private,case,ordinal);reports.append(report)
            need(report['passed'],'frozen mismatch, no retry: '+case['name'])
    finally:calls=save('CALL_RESULTS.json',reports)
    need(COUNTERS['native_calls']==COUNTERS['native_calls_returned']==59 and COUNTERS['native_control_calls']==54 and COUNTERS['native_evidence_calls']==5,'all fixed calls')
    need(sha(stable_read(library,2<<20))==kernel_sha,'unchanged executed ELF')
    imports_after=source_check(p,compiler)
    imports=save('COMPILER_IMPORTS.json',{'before':imports_before,'after':imports_after})
    return {'schema':'hepta.hia-exact-kkt.qualification-result.v1','passed':True,
        'input_freeze':freeze,'build':build_pin,'calls':calls,'compiler_imports':imports,
        'kernel_sha256':kernel_sha,'kernel_bytes':len(kernel),'source_sha256':sha(source),
        'native_certificate_checks':{'stationarity':147,'nonnegative_multipliers':4,'active_tight_core':4,
            'inequalities_in_disjoint_batches':3423,'active_tight_repeated_in_batches':4,
            'box_bounds':294,'RN32_words':147,'fixed_terminal_comparisons':1138},
        'checks_count_basis':'actual completed core/batch ABI receipts and source-defined dimensions; not instruction-level tracing',
        'Gram_or_objective_recomputed_natively':False,'historical_D_planning_gate_changed':False,
        'original_D_model_sha256':p['expected_candidate_sha256'],'quality_admission':False,'production_admission':False,
        'scope':'unique continuous frozen-inner optimum and rounding witness only; no F32-grid or NDU global optimality',**COUNTERS}

if __name__=='__main__':
    need(len(sys.argv)==4,'protocol path SHA output')
    path,digest,output=sys.argv[1:];OUT=Path(output);OUT.mkdir(mode=0o700,exist_ok=False)
    try:
        raw=stable_read(path,131072);need(sha(raw)==digest,'frozen protocol identity')
        result=main(raw);code=0
    except BaseException as error:
        result={'schema':'hepta.hia-exact-kkt.qualification-result.v1','passed':False,
                'error':repr(error),'traceback':traceback.format_exc(),**COUNTERS};code=1
    own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
    result.update(wall_seconds=time.monotonic()-START,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        own_CPU_seconds=own.ru_utime+own.ru_stime,completed_child_CPU_seconds=children.ru_utime+children.ru_stime,
        own_maxrss_KiB=own.ru_maxrss,completed_child_maxrss_KiB=children.ru_maxrss,
        affinity=sorted(os.sched_getaffinity(0)),rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),
        rlimit_as=resource.getrlimit(resource.RLIMIT_AS),rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE),
        isolated=sys.flags.isolated,no_site=sys.flags.no_site)
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    raise SystemExit(code)
