"""One frozen integer HIA qualification. No model, dot oracle, DP or retry."""
from pathlib import Path
import ctypes,datetime,json,os,platform,resource,sys,time,traceback
START = time.monotonic()
ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read,Guarded
EXPORT = 'hia_f32_f64_stability_screen_v1'
BOUND = 262144
COUNTERS = {'assembly_calls':0,'emission_calls':0,'compile_wrapper_calls':0,
            'native_calls':0,'native_calls_returned':0,'fixture_constructor_calls':0,
            'synthetic_integer_oracle_calls':0,'synthetic_integer_oracle_rows':0,
            'actual_saved_rows_evaluated':0,'Actor_calls':0,'optimizer_calls':0,
            'value_DP_passes':0,'dot_oracle_calls':0,'model_weight_writes':0}


def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}


def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as stream:
        stream.write(canonical(value)+b'\n');stream.flush();os.fsync(stream.fileno())


def source_check(p,compiler):
    for pin in p['source_files']:pin_read(ROOT,pin)
    for pin in p['compiler_files']:pin_read(compiler,pin)
    allowed={str((compiler/pin['path']).resolve()) for pin in p['compiler_files']}
    actual=[]
    for name,module in sorted(sys.modules.items()):
        if name=='hepta' or name.startswith('hepta.'):
            path=Path(module.__file__).resolve()
            need(str(path) in allowed,'closed compiler import '+name)
            actual.append({'module':name,'path':str(path),'sha256':sha(stable_read(path,1<<20))})
    return actual


def prepare(p,protocol_raw):
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','x86-64 Linux')
    need(sys.flags.isolated==sys.flags.no_site==1 and os.sched_getaffinity(0)=={p['cpu']},'isolated single CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(60,60),'child hard CPU60')
    need(resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'child AS512MiB')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(16777216,16777216),'FSIZE16MiB')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'compiler selected owners absent')
    for name,pin in p['host_files'].items():
        raw=stable_read(pin['path'],64<<20)
        need((len(raw),sha(raw))==(pin['bytes'],pin['sha256']),'host pin '+name)
    need(str(Path(sys.executable).resolve())==p['host_files']['python']['path'],'actual Python identity')
    compiler=ROOT.parent/'compiler'
    need(len(p['compiler_files'])==52,'unchanged complete compiler closure')
    source_check(p,compiler)
    import screen_cases
    need(screen_cases.ORACLE_CALLS==screen_cases.ORACLE_ROWS==0,'new process no prior oracle')
    COUNTERS['fixture_constructor_calls']+=1
    cases=screen_cases.fixtures()
    COUNTERS['synthetic_integer_oracle_calls']=screen_cases.ORACLE_CALLS
    COUNTERS['synthetic_integer_oracle_rows']=screen_cases.ORACLE_ROWS
    need(len(cases)==82 and screen_cases.ORACLE_CALLS==14 and screen_cases.ORACLE_ROWS==9234,'fixed synthetic inventory')
    private=OUT/'inputs';private.mkdir(mode=0o700)
    records=[]
    for ordinal,case in enumerate(cases):
        pin={'path':str(ordinal)+'.input.bin','bytes':len(case['raw']),'sha256':sha(case['raw'])}
        write_new(private/pin['path'],case['raw'])
        row={**{k:v for k,v in case.items() if k not in ('raw','expected')},**pin}
        if 'expected' in case:
            row['expected_path']=str(ordinal)+'.expected.bin'
            row['expected_sha256']=sha(case['expected'])
            write_new(private/row['expected_path'],case['expected'])
        records.append(row)
    freeze=save('INPUTS_FROZEN.json',{'schema':'hepta.gamma34.synthetic_inputs.v1',
        'status':'ALL_INPUT_EXPECTED_BYTES_FROZEN_BEFORE_ASSEMBLY_NATIVE','protocol_sha256':sha(protocol_raw),
        'cases':records,'synthetic_only':True,'saved_dot_qualification_claimed':False,**COUNTERS})
    return compiler,private,records,freeze


def run_case(function,private,case,ordinal):
    raw=pin_read(private,case,BOUND);size=case['output_bytes'];expected=None
    if case['expected_status']==0:
        expected=stable_read(private/case['expected_path'],BOUND)
        need(len(expected)==size and sha(expected)==case['expected_sha256'],'frozen oracle bytes')
    override=case['abi_override']
    allocation=raw if override!='extent_limit' else raw+bytes(BOUND+1-len(raw))
    source=Guarded(allocation);output=Guarded(b'\xa5'*size)
    gp,gn,op,on=source.pointer,len(raw),output.pointer,size
    if override=='extent_limit':gn=BOUND+1
    elif override=='null_input':gp=0
    elif override=='null_output':op=0
    elif override=='address_overflow':gp=(1<<64)-16;gn=32
    elif override=='alias':op=source.pointer+8
    elif override is not None:raise ValueError('unknown frozen ABI override')
    need(COUNTERS['native_calls']<82,'one frozen native pass')
    log({'phase':'before_native','ordinal':ordinal,'name':case['name'],**COUNTERS})
    began=time.monotonic();COUNTERS['native_calls']+=1
    status=int(function(gp,gn,op,on));COUNTERS['native_calls_returned']+=1
    output_raw=output.data()
    record={'ordinal':ordinal,'name':case['name'],'rows':case['rows'],
        'status':status,'expected_status':case['expected_status'],
        'input_unchanged':source.all()==source.before,'canaries_unchanged':source.canaries() and output.canaries(),
        'output_sha256':sha(output_raw),'wall_seconds':time.monotonic()-began}
    write_new(OUT/'outputs'/str(ordinal),output_raw)
    if status==0 and expected is not None:
        record['exact_oracle_bytes_equal']=output_raw==expected
        record['scratch_zero']=output_raw[-4080:]==bytes(4080)
        record['passed']=record['exact_oracle_bytes_equal'] and record['scratch_zero']
    else:
        record['complete_output_unchanged']=output.all()==output.before
        record['passed']=record['complete_output_unchanged']
    record['passed'] &= status==case['expected_status'] and record['input_unchanged'] and record['canaries_unchanged']
    log({'phase':'after_native',**record});return record


def main(protocol_raw):
    p=parse(protocol_raw);compiler,private,cases,freeze=prepare(p,protocol_raw)
    sys.path.insert(0,str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    imports_before=source_check(p,compiler)
    source=stable_read(ROOT/'f32_f64_stability_screen.hepta',131072)
    need(source.startswith(b'hia-asm.v1 hepta.hia.program.v9 '),'unchanged integer v9 contract')
    log({'phase':'before_assembly',**COUNTERS})
    COUNTERS['assembly_calls']+=1;program=assemble_program(source)
    COUNTERS['emission_calls']+=1
    machine=emit_program_machine(program,foreign_buffer_exports=((EXPORT,BOUND),))
    save('EMISSION_RECEIPT.json',{'exports':list(machine.exports),'source_sha256':sha(source),
        'implementation_sha256':machine.implementation_sha256,**COUNTERS})
    need(machine.exports==(EXPORT,),'one explicit borrowed export')
    library=OUT/'gamma34_screen.so';commands=[]
    try:
        COUNTERS['compile_wrapper_calls']+=1
        build=compile_program_machine(machine,program=program,output=library,
            linker=p['host_files']['linker']['path'],timeout_seconds=20,command_log=commands,parent_death_guard=True)
        build_pin=save('BUILD_RECEIPT.json',build)
    finally:save('COMMAND_LOG.json',commands)
    need(build['implementation_sha256']==machine.implementation_sha256,'compiler implementation stable')
    need(len(commands)==2 and commands[0]['argv'][-1]=='--version' and '-shared' in commands[1]['argv'],'ld identity query1 and link1')
    need(all(c['returncode']==0 and c['status']=='completed' for c in commands),'both link commands complete')
    kernel=stable_read(library,1<<20);kernel_sha=sha(kernel)
    handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    function=getattr(handle,EXPORT)
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
    function.restype=ctypes.c_uint64
    (OUT/'outputs').mkdir(mode=0o700)
    reports=[]
    try:
        for ordinal,case in enumerate(cases):
            report=run_case(function,private,case,ordinal);reports.append(report)
            need(report['passed'],'fixed fixture mismatch, no retry: '+case['name'])
    finally:calls=save('CALL_RESULTS.json',reports)
    need(COUNTERS['native_calls']==COUNTERS['native_calls_returned']==82,'all82 returned')
    need(sha(stable_read(library,1<<20))==kernel_sha,'unchanged executed ELF')
    imports_after=source_check(p,compiler)
    imports=save('COMPILER_IMPORTS.json',{'before':imports_before,'after':imports_after})
    return {'schema':'hepta.gamma34.stage1_result.v1','passed':True,'input_freeze':freeze,
        'build':build_pin,'calls':calls,'compiler_imports':imports,'kernel_sha256':kernel_sha,'kernel_bytes':len(kernel),
        'source_sha256':sha(source),'compiler_implementation_sha256':build['implementation_sha256'],
        'positive_calls':14,'refusal_calls':68,'synthetic_rows':9234,'limbs':34,'capacity_bits':2176,
        'native_max_buffer_bytes':BOUND,'linker_build_processes':1,'linker_identity_processes':1,
        'quality_admission':False,'production_integration':False,'saved_D_T_mask_qualification':'PENDING',
        'scope':'integer predicate synthetic controls; external old-dot and source provenance not verified here',**COUNTERS}


if __name__=='__main__':
    need(len(sys.argv)==4,'protocol path, SHA, new output directory')
    protocol_path,protocol_sha,output=sys.argv[1:]
    OUT=Path(output);OUT.mkdir(mode=0o700,exist_ok=False)
    try:
        raw=stable_read(protocol_path,65536);need(sha(raw)==protocol_sha,'exact protocol SHA')
        result=main(raw);code=0
    except BaseException as error:
        case_module=sys.modules.get('screen_cases')
        if case_module is not None:
            COUNTERS['synthetic_integer_oracle_calls']=case_module.ORACLE_CALLS
            COUNTERS['synthetic_integer_oracle_rows']=case_module.ORACLE_ROWS
        result={'schema':'hepta.gamma34.stage1_result.v1','passed':False,'error':repr(error),
                'traceback':traceback.format_exc(),**COUNTERS};code=1
    own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
    result.update(wall_seconds=time.monotonic()-START,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        own_CPU_seconds=own.ru_utime+own.ru_stime,completed_child_CPU_seconds=children.ru_utime+children.ru_stime,
        own_maxrss_kib=own.ru_maxrss,completed_child_maxrss_kib=children.ru_maxrss,
        cpu_affinity=sorted(os.sched_getaffinity(0)),rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),
        rlimit_as=resource.getrlimit(resource.RLIMIT_AS),rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE),
        isolated=sys.flags.isolated,no_site=sys.flags.no_site)
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    raise SystemExit(code)
