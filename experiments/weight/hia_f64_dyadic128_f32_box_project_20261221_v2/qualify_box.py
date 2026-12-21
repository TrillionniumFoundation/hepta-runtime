"""One frozen native functional qualification, with no mathematical fallback."""
from pathlib import Path
import ctypes
import datetime
import json
import os
import platform
import resource
import struct
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parent
START=time.monotonic()
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from io_support import Guarded,canonical,need,parse,pin_read,sha,stable_read,write_new

COUNTERS={k:0 for k in ['assembly_calls','emission_calls','compile_wrapper_calls',
    'target_ELF_load_intents','target_ELF_loads_returned','target_call_intents','target_calls_returned',
    'valid_target_calls','invalid_target_calls','empty_target_calls','fegetenv_call_intents','fegetenv_calls_returned',
    'fesetenv_call_intents','fesetenv_calls_returned','process_global_handle_acquisitions',
    'reference_projection_evaluations','fixture_constructor_calls','model_calls','training_steps',
    'Actor_calls','DP_calls','NDU_calls','checkpoint_candidates','weight_edits','candidate_search_calls']}
OUT=None


def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}


def save_bytes(name,raw):
    write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}


def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as f:
        f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())


def check_closure(p):
    for key,base in [('driver_files',ROOT),('source_files',ROOT/'source'),
                     ('compiler_files',Path(p['compiler_root'])),('input_files',Path(p['input_root']))]:
        for item in p[key]:pin_read(base,item)
    for name,item in p['host_files'].items():
        raw=stable_read(item['path'],32<<20)
        need((len(raw),sha(raw))==(item['bytes'],item['sha256']),'host '+name)
    imported=[]
    pins={str(Path(p['compiler_root'])/item['path']):item for item in p['compiler_files']}
    for name,module in sorted(sys.modules.items()):
        if name=='hepta' or name.startswith('hepta.'):
            path=str(Path(module.__file__).resolve());need(path in pins,'closed compiler import '+name)
            raw=stable_read(path,1<<20);need(sha(raw)==pins[path]['sha256'],'loaded compiler '+name)
            imported.append({'name':name,'sha256':sha(raw)})
    return imported


class FloatEnvironment:
    def __init__(self,cap):
        self.cap=cap;COUNTERS['process_global_handle_acquisitions']+=1
        self.handle=ctypes.CDLL(None)
        self.get_function=self.handle.fegetenv;self.set_function=self.handle.fesetenv
        self.get_function.argtypes=self.set_function.argtypes=[ctypes.c_void_p]
        self.get_function.restype=self.set_function.restype=ctypes.c_int
    def get(self):
        need(COUNTERS['fegetenv_call_intents']<3*self.cap,'bounded fenv reads')
        value=(ctypes.c_ubyte*32)();COUNTERS['fegetenv_call_intents']+=1
        status=self.get_function(ctypes.addressof(value));COUNTERS['fegetenv_calls_returned']+=1
        need(status==0,'fegetenv success');return bytes(value)
    def restore(self,raw):
        need(len(raw)==32 and COUNTERS['fesetenv_call_intents']<self.cap,'bounded restore')
        value=(ctypes.c_ubyte*32).from_buffer_copy(raw);COUNTERS['fesetenv_call_intents']+=1
        status=self.set_function(ctypes.addressof(value));COUNTERS['fesetenv_calls_returned']+=1
        need(status==0,'fesetenv success')


def run_case(function,env,case,p):
    inputs=Path(p['input_root'])
    wire=pin_read(inputs,case['wire']);binding_raw=pin_read(inputs,case['binding'])
    frozen=pin_read(inputs,case['output'])
    if case['expected_return'] in (0,8):
        need(len(wire)>=256 and wire[224:256]==bytes.fromhex(sha(wire[256:])),
             'complete frozen positive-body digest')
    g,binding,out=Guarded(wire),Guarded(binding_raw),Guarded(b'\xa5'*case['output_bytes'])
    need(COUNTERS['target_call_intents']<p['target_call_cap'],'one frozen call per case')
    log({'phase':'before_target_call','case':case['ordinal'],'name':case['name'],
         'next_intent':COUNTERS['target_call_intents']+1,'wire_sha256':sha(wire),**COUNTERS})
    began=time.monotonic();before=env.get()
    COUNTERS['target_call_intents']+=1
    COUNTERS['valid_target_calls' if case['expected_return']==0 else 'invalid_target_calls']+=1
    if case['expected_return']==8: COUNTERS['empty_target_calls']+=1
    status=int(function(g.pointer,len(wire),binding.pointer,len(binding_raw),out.pointer,case['output_bytes']))
    COUNTERS['target_calls_returned']+=1
    after=env.get();env.restore(before);restored=env.get()
    elapsed=time.monotonic()-began
    raw=out.data();normalized=bytearray(raw)
    steps=None;bounded=True;stored_sha=None
    if case['expected_return']==0 and status==0:
        steps=struct.unpack_from('<Q',raw,29*8)[0]
        bounded=0<steps<=96*case['physical_rows']
        struct.pack_into('<Q',normalized,29*8,0)
        if case['name'].startswith('original147-'):
            words=[struct.unpack_from('<Q',raw,3008+i*96+5*8)[0] for i in range(147)]
            need(all(w<=0xffffffff for w in words),'actual original147 outputs are F32 words')
            stored_sha=sha(struct.pack('<147I',*words))
    mode=case['output_mode']
    if mode=='full_normalized':
        output_qualified=bytes(normalized)==frozen
    elif mode=='sentinel_unchanged':
        output_qualified=raw==frozen and out.all()==out.before
    elif mode=='incomplete_zero_magic':
        steps=struct.unpack_from('<Q',raw,29*8)[0]
        bounded=0<steps<=96*case['physical_rows']
        output_qualified=(frozen==b'\0'*8 and raw[:8]==frozen
            and struct.unpack_from('<Q',raw,8)[0]==2 and raw[512:768]==binding_raw)
    else:
        raise ValueError('unknown precommitted output acceptance mode')
    controls=[{'mxcsr':struct.unpack_from('<I',v,28)[0],
               'x87_control_word':struct.unpack_from('<H',v,0)[0]} for v in (before,after,restored)]
    report={'ordinal':case['ordinal'],'name':case['name'],'return_word':status,
        'expected_return':case['expected_return'],'output_mode':mode,'output_contract_pass':output_qualified,
        'complete_expected_output_equal':bytes(normalized)==frozen if mode=='full_normalized' else None,
        'input_and_binding_unchanged':g.all()==g.before and binding.all()==binding.before,
        'all_canaries_unchanged':g.canaries() and binding.canaries() and out.canaries(),
        'fenv_before_hex':before.hex(),'fenv_after_hex':after.hex(),'fenv_restored_hex':restored.hex(),
        'control_states':controls,'controls_unchanged':controls[0]==controls[1]==controls[2],
        'search_steps':steps,'search_steps_bounded':bounded,'wall_seconds':elapsed,
        'original147_stored_words_sha256':stored_sha,
        'output':save_bytes(f'native_outputs/case{case["ordinal"]:03d}.bin',raw)}
    if mode=='sentinel_unchanged':report['complete_output_unchanged']=out.all()==out.before
    if mode=='incomplete_zero_magic':report['completion_magic_remains_zero']=raw[:8]==b'\0'*8
    report['passed']=bool(status==case['expected_return'] and report['output_contract_pass']
        and report['input_and_binding_unchanged'] and report['all_canaries_unchanged']
        and report['controls_unchanged'] and bounded)
    save(f'case{case["ordinal"]:03d}.json',report)
    log({'phase':'target_return','case':case['ordinal'],'return_word':status,
         'passed':report['passed'],**COUNTERS})
    return report


def main(p):
    need(sys.flags.isolated==sys.flags.no_site==1,'isolated no-site interpreter')
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','native target')
    need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_long)==8,'LP64')
    need(os.sched_getaffinity(0)=={p['cpu']},'one pinned CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(30,30),'CPU30 per process')
    need(resource.getrlimit(resource.RLIMIT_AS)==(1<<30,1<<30),'AS1GiB per process')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(8<<20,8<<20),'FSIZE8MiB')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no compiler override')
    need(str(ROOT)==p['preparation_root'] and str(OUT)==p['execution_root']+'/worker','frozen roots')
    save('IMPORTS_BEFORE.json',check_closure(p))
    inputs=Path(p['input_root']);manifest=parse(pin_read(inputs,p['input_manifest']))
    need(len(manifest['cases'])==p['target_call_cap']==44,'fixed44 cases')
    need(manifest['valid_cases']==4 and manifest['empty_cases']==7
        and manifest['structural_rejection_cases']==33
        and manifest['reference_coordinate_evaluations']==1360,'fixed functional scope')
    source=pin_read(ROOT/'source',p['generated_source'])
    need(source.startswith(b'hia-asm.v1 hepta.hia.program.v9 '),'real HIA v9 source')
    need(not any(op in source for op in [b'f64.bits.add.rne',b'f64.bits.mul.rne',b'f32.bits.widen.rne']),
         'integer-only source arithmetic')
    sys.path.insert(0,p['compiler_root'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    save('IMPORTS_PRE_ASSEMBLY.json',check_closure(p))
    log({'phase':'before_assembly',**COUNTERS});COUNTERS['assembly_calls']+=1
    program=assemble_program(source)
    COUNTERS['emission_calls']+=1
    image=emit_program_machine(program,foreign_buffer_exports=((p['native_export'],1048576),))
    save('EMISSION_RECEIPT.json',{'exports':list(image.exports),'implementation_sha256':image.implementation_sha256,
        'source_sha256':sha(source),'object_bytes':len(image.object_bytes),'object_sha256':sha(image.object_bytes)})
    need(image.exports==(p['native_export'],) and image.implementation_sha256==p['compiler_implementation_sha256'],
        'existing qualified compiler identity and single new export')
    library=OUT/'f64_dyadic128_f32_box_project.so';commands=[]
    try:
        COUNTERS['compile_wrapper_calls']+=1
        build=compile_program_machine(image,program=program,output=library,
            linker=p['host_files']['linker']['path'],timeout_seconds=20,command_log=commands,parent_death_guard=True)
        save('BUILD_RECEIPT.json',build)
    finally:save('COMMAND_LOG.json',commands)
    need(build['implementation_sha256']==p['compiler_implementation_sha256'],'build identity')
    need(len(commands)==2 and commands[0]['argv'][-1]=='--version' and '-shared' in commands[1]['argv'],
        'one linker identity query and one shared link')
    need(all(c['returncode']==0 and c['status']=='completed' for c in commands),'link completed')
    need(set(build['binary_inventory']['unresolved_imports'])<={'abort','memset'},'integer kernel imports')
    check_closure(p);kernel=stable_read(library,2<<20)
    log({'phase':'before_ELF_load','sha256':sha(kernel),**COUNTERS})
    COUNTERS['target_ELF_load_intents']+=1
    handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    COUNTERS['target_ELF_loads_returned']+=1
    function=getattr(handle,p['native_export']);function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
    function.restype=ctypes.c_uint64
    env=FloatEnvironment(44);(OUT/'native_outputs').mkdir(mode=0o700)
    reports=[]
    try:
        for case in manifest['cases']:
            report=run_case(function,env,case,p);reports.append(report)
            need(report['passed'],'stop on first native mismatch: '+case['name'])
    finally:save('CALL_RESULTS.json',reports)
    need(COUNTERS['target_call_intents']==COUNTERS['target_calls_returned']==44,'44 intent/return pairs')
    need(COUNTERS['valid_target_calls']==4 and COUNTERS['invalid_target_calls']==40
        and COUNTERS['empty_target_calls']==7,'four valid33 structural7 empty calls')
    need(COUNTERS['fegetenv_calls_returned']==132 and COUNTERS['fesetenv_calls_returned']==44,'diagnostic budget')
    save('IMPORTS_AFTER.json',check_closure(p))
    return {'kernel_sha256':sha(kernel),'kernel_bytes':len(kernel),'native_cases_passed':len(reports),
        'native_coordinate_outputs':1360,'native_search_steps':sum(x['search_steps'] or 0 for x in reports),
        'original147_parameter_outputs':[{'name':r['name'],'stored_words_sha256':r['original147_stored_words_sha256']} for r in reports if r['original147_stored_words_sha256'] is not None],
        'original_exact_center_and_radius_used':True,'checkpoint_or_quality_qualification':False,
        'fenv_scope':'observed MXCSR and x87 control word equality only; full snapshots retained',
        'source_defined_machine_emissions':2,'shared_links':1,'linker_identity_queries':1}


if __name__=='__main__':
    need(len(sys.argv)==4,'protocol SHA and unique worker output')
    protocol_path,expected_sha,output=sys.argv[1:]
    OUT=Path(output);OUT.mkdir(mode=0o700)
    report={};failure=None;passed=False
    try:
        raw=stable_read(protocol_path,131072);need(sha(raw)==expected_sha,'frozen protocol')
        p=parse(raw);need(p['execution_key']=='wsp-f64-dyadic128-f32box-native-functional-20261221-4f65-v1','one new key')
        report=main(p);passed=True
    except BaseException as exc:
        failure={'error':repr(exc),'traceback':traceback.format_exc()}
    own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':'hepta.f64-dyadic128-f32box.native-qualification.v2','passed':passed,'failure':failure,**report,**COUNTERS,
        'own_CPU_seconds':own.ru_utime+own.ru_stime,'completed_child_CPU_seconds':children.ru_utime+children.ru_stime,
        'own_maxrss_KiB':own.ru_maxrss,'child_maxrss_KiB':children.ru_maxrss,'wall_seconds':time.monotonic()-START,
        'NDU_quality_admission':False,'production_admission':False,'automatic_retry':False,
        'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    raise SystemExit(0 if passed else 1)
