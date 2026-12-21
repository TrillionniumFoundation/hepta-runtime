"""Two original artifact heads through the existing qualified ELF, with no fallback."""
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
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'source'))
from io_support import Guarded,canonical,need,parse,pin_read,sha,stable_read,write_new
from actual_wire import admit_bound_wire,sentinel
from terminal_validation import COUNTER_LIMITS,SCHEMA,FENV_SCOPE,SOURCE_COUNTS

COUNTERS={key:0 for key in COUNTER_LIMITS}
OUT=None


def save_bytes(name,raw):
    write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}


def save(name,value):
    return save_bytes(name,canonical(value)+b'\n')


def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as stream:
        stream.write(canonical(value)+b'\n');stream.flush();os.fsync(stream.fileno())


def external(item):
    raw=stable_read(item['path'],min(item['bytes'],32<<20))
    need((len(raw),sha(raw))==(item['bytes'],item['sha256']),'bound existing external input')
    return raw


def check_closure(p):
    checked=0
    for field,base in [('driver_files',ROOT),('source_files',ROOT/'source'),('input_files',Path(p['input_root']))]:
        for item in p[field]:pin_read(base,item);checked+=1
    for item in p['external_files']+list(p['host_files'].values()):external(item);checked+=1
    need(not any(name=='hepta' or name.startswith('hepta.') for name in sys.modules),'no compiler imported')
    return {'checked_pins':checked,'compiler_imports':0,'actual_model_JSON_parses':0}


class FloatEnvironment:
    def __init__(self, cap):
        self.cap = cap; COUNTERS['process_global_handle_acquisitions'] += 1
        self.handle = ctypes.CDLL(None)
        self.get_function = self.handle.fegetenv
        self.set_function = self.handle.fesetenv
        self.get_function.argtypes = self.set_function.argtypes = [ctypes.c_void_p]
        self.get_function.restype = self.set_function.restype = ctypes.c_int

    def get(self):
        need(COUNTERS['fegetenv_call_intents'] < 3 * self.cap, 'bounded fenv reads')
        raw = (ctypes.c_ubyte * 32)(); COUNTERS['fegetenv_call_intents'] += 1
        status = self.get_function(ctypes.addressof(raw)); COUNTERS['fegetenv_calls_returned'] += 1
        need(status == 0, 'fegetenv success')
        return bytes(raw)

    def restore(self, raw):
        need(len(raw) == 32 and COUNTERS['fesetenv_call_intents'] < self.cap, 'bounded restore')
        value = (ctypes.c_ubyte * 32).from_buffer_copy(raw); COUNTERS['fesetenv_call_intents'] += 1
        status = self.set_function(ctypes.addressof(value)); COUNTERS['fesetenv_calls_returned'] += 1
        need(status == 0, 'fesetenv success')


def run_case(function,env,case,p):
    inputs=Path(p['input_root'])
    wire=pin_read(inputs,case['wire']);header=pin_read(inputs,case['expected_header'])
    expected=pin_read(inputs,case['expected_output'])
    reference=pin_read(inputs,case['reference_head']);candidate=pin_read(inputs,case['candidate_head'])
    COUNTERS['host_binding_intents']+=1
    original=external(p['external_inputs']['shared_parameters'])
    artifact=external(p['external_inputs'][case['candidate_artifact_key']])
    fixed_b=original[441*8:490*8]
    saved_q=original[:147*8] if case['index']==0 else external(p['external_inputs']['e6_lift'])
    need(candidate==saved_q+fixed_b,'candidate head still original q0 or saved e6 lift plus original B49')
    admit_bound_wire(wire,header,case['wire']['sha256'],p['functional_specification_sha256'],
                     original,artifact,reference,candidate)
    COUNTERS['host_binding_returns']+=1
    g,binding,out=Guarded(wire),Guarded(header),Guarded(sentinel(2048))
    ranges=sorted((value.pointer,value.pointer+value.size) for value in (g,binding,out))
    need(all(ranges[i][1]<=ranges[i+1][0] for i in range(2)),'three nonaliasing native buffers')
    prefix='case%03d'%case['index']
    buffer_pins={}
    for name,value in [('input',g),('binding',binding),('output',out)]:
        buffer_pins[name+'_before']=save_bytes('buffers/'+prefix+'.'+name+'.before.bin',value.before)
    need(COUNTERS['target_call_intents']<p['target_call_cap']==2,'fixed two-call budget')
    log({'phase':'before_target_call','case':case['index'],'name':case['name'],
         'next_intent':COUNTERS['target_call_intents']+1,'wire_sha256':sha(wire),**COUNTERS})
    began=time.monotonic();before=env.get()
    COUNTERS['target_call_intents']+=1;COUNTERS['valid_target_calls']+=1
    status=int(function(g.pointer,len(wire),binding.pointer,len(header),out.pointer,2048))
    COUNTERS['target_calls_returned']+=1
    after=env.get();env.restore(before);restored=env.get()
    for name,value in [('input',g),('binding',binding),('output',out)]:
        buffer_pins[name+'_after']=save_bytes('buffers/'+prefix+'.'+name+'.after.bin',value.all())
    raw=out.data();fields=struct.unpack_from('<10Q',raw)
    complete=bool(fields[0]==int.from_bytes(b'R4F_DONE','little') and fields[1:5]==(1,196,16,2148)
                  and fields[5] in (0,1) and fields[6:8]==(66,196) and fields[8] in (0,1,2)
                  and fields[9]==4206 and fields[5]==int(fields[8]!=2) and raw[512:768]==header)
    controls=[{'mxcsr':struct.unpack_from('<I',value,28)[0],
               'x87_control_word':struct.unpack_from('<H',value,0)[0]} for value in (before,after,restored)]
    report={'index':case['index'],'name':case['name'],'kind':case['kind'],'return_word':status,
            'expected_return':0,'complete_expected_output_equal':raw==expected,
            'input_and_binding_unchanged':g.all()==g.before and binding.all()==binding.before,
            'all_canaries_unchanged':g.canaries() and binding.canaries() and out.canaries(),
            'complete_buffer_evidence':buffer_pins,'complete_math_output':complete,
            'within_radius4':fields[5] if complete else None,'completed_coordinates':fields[7] if complete else 0,
            'radius_gate_admitted':bool(status==0 and complete and fields[5]==1),
            'owner_or_model_quality_admitted':False,'fenv_before_hex':before.hex(),
            'fenv_after_hex':after.hex(),'fenv_restored_hex':restored.hex(),'control_states':controls,
            'controls_unchanged':controls[0]==controls[1]==controls[2],
            'saved_full196_norm_squared_exact':case['saved_full196_norm_squared_exact'],
            'wall_seconds':time.monotonic()-began,
            'output':save_bytes('native_outputs/'+prefix+'.bin',raw)}
    report['passed']=bool(status==0 and raw==expected and complete and fields[5]==1
                           and report['input_and_binding_unchanged'] and report['all_canaries_unchanged']
                           and report['controls_unchanged'])
    save(prefix+'.json',report)
    log({'phase':'target_return','case':case['index'],'return_word':status,'passed':report['passed'],**COUNTERS})
    return report


def main(p):
    need(sys.flags.isolated==sys.flags.no_site==1,'isolated no-site interpreter')
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','native target')
    need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_long)==8,'LP64')
    need(os.sched_getaffinity(0)=={p['cpu']},'one pinned CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(30,30),'CPU30 per process')
    need(resource.getrlimit(resource.RLIMIT_AS)==(1<<30,1<<30),'AS1GiB')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(8<<20,8<<20),'FSIZE8MiB')
    need(not any(key.startswith('HEPTA_HIA_') for key in os.environ),'no compiler override')
    need(str(ROOT)==p['preparation_root'] and str(OUT)==p['execution_root']+'/worker','frozen roots')
    save('INPUTS_BEFORE.json',check_closure(p))
    qualification=p['qualified_native_evidence']
    review=parse(external(qualification['postexecution_review']))
    parent=parse(external(qualification['parent']));prior=parse(external(qualification['worker']))
    need(review['review_status']=='PASS_SAVED_EXECUTION_WITH_STATED_OBSERVATION_SCOPE'
         and review['protocol_sha256']==qualification['protocol']['sha256']
         and review['launch_result_sha256']==qualification['parent']['sha256']
         and review['worker_result_sha256']==qualification['worker']['sha256'],
         'qualified saved native run independently reviewed')
    need(parent['passed'] is True and prior['passed'] is True and prior['target_calls_returned']==76
         and prior['kernel_sha256']==p['qualified_kernel']['sha256'] and prior['kernel_bytes']==50936,
         'same retained ELF from actual successful native qualification')
    prep=parse(pin_read(ROOT,p['host_preparation_result']))
    claim=parse(pin_read(ROOT,p['host_preparation_claim']))
    need(prep['passed'] is True and prep['failure'] is None and prep['counts']==p['host_preparation_counts']
         and prep['protocol_sha256']==p['host_preparation_protocol']['sha256']
         and prep['input_manifest']==p['input_manifest']
         and claim['protocol_sha256']==p['host_preparation_protocol']['sha256']
         and claim['execution_key']=='wsp-full196-r4-actual-artifact-preparation-20261221-4f65-v1',
         'unique completed artifact extraction bound to this input set')
    inputs=Path(p['input_root']);manifest=parse(pin_read(inputs,p['input_manifest']))
    need(manifest['case_count']==len(manifest['cases'])==p['target_call_cap']==2,'fixed two existing points')
    need(manifest['new_candidates']==manifest['new_host_norm_evaluations']==manifest['new_F32_quantizations']==0,
         'unchanged existing artifacts and cached reference only')
    need([case['index'] for case in manifest['cases']]==[0,1]
         and [case['name'] for case in manifest['cases']]==p['point_names']
         and [case['candidate_artifact_key'] for case in manifest['cases']]==['r3_model','e6_model'],
         'fixed original R3 then original saved e6')
    need(all(case['reference_artifact_key']=='shared_parameters' and case['kind']=='existing_actual_artifact'
             and case['expected_native_status']==0 and case['expected_within_radius4'] is True
             for case in manifest['cases']),'both full196 original reference calls')
    kernel=external(p['qualified_kernel'])
    log({'phase':'before_ELF_load','sha256':sha(kernel),**COUNTERS})
    COUNTERS['target_ELF_load_intents']+=1
    handle=ctypes.CDLL(p['qualified_kernel']['path'],mode=os.RTLD_NOW|os.RTLD_LOCAL)
    COUNTERS['target_ELF_loads_returned']+=1
    function=getattr(handle,p['native_export']);function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
    function.restype=ctypes.c_uint64
    external(p['qualified_kernel'])
    env=FloatEnvironment(2)
    (OUT/'native_outputs').mkdir(mode=0o700);(OUT/'buffers').mkdir(mode=0o700)
    reports=[]
    try:
        for case in manifest['cases']:
            report=run_case(function,env,case,p);reports.append(report)
            need(report['passed'],'stop on first mismatch: '+case['name'])
    finally:
        save('CALL_RESULTS.json',reports)
    need(all(COUNTERS[key]==cap for key,cap in COUNTER_LIMITS.items()),'complete two-call counters and zero forbidden work')
    save('INPUTS_AFTER.json',check_closure(p))
    return {'kernel_sha256':sha(kernel),'kernel_bytes':len(kernel),'native_cases_passed':len(reports),
            'native_coordinate_outputs':sum(report['completed_coordinates'] for report in reports),
            'complete_norm_outputs':sum(report['complete_math_output'] for report in reports),
            'within_radius4_outputs':sum(report['within_radius4']==1 for report in reports),
            'outside_radius4_outputs':sum(report['within_radius4']==0 for report in reports),
            'existing_actual_artifacts_only':True,'checkpoint_or_quality_qualification':False,
            'fenv_scope':FENV_SCOPE,'source_defined_machine_emissions':0,'shared_links':0,
            'linker_identity_queries':0,'source_defined_full196_arithmetic_counts':SOURCE_COUNTS}


if __name__=='__main__':
    need(len(sys.argv)==4,'protocol SHA and unique worker output')
    protocol_path,expected_sha,output=sys.argv[1:]
    OUT=Path(output);OUT.mkdir(mode=0o700)
    report={};failure=None;passed=False
    try:
        raw=stable_read(protocol_path,131072);need(sha(raw)==expected_sha,'frozen protocol')
        p=parse(raw)
        need(p['execution_key']=='wsp-full196-r4-original-artifact-interop-20261221-4f65-v1','one new interoperability key')
        report=main(p);passed=True
    except BaseException as error:
        failure={'error':repr(error),'traceback':traceback.format_exc()}
    own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':SCHEMA,'passed':passed,'failure':failure,**report,**COUNTERS,
            'own_CPU_seconds':own.ru_utime+own.ru_stime,'completed_child_CPU_seconds':children.ru_utime+children.ru_stime,
            'own_maxrss_KiB':own.ru_maxrss,'child_maxrss_KiB':children.ru_maxrss,'wall_seconds':time.monotonic()-START,
            'NDU_quality_admission':False,'production_admission':False,'automatic_retry':False,
            'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    raise SystemExit(0 if passed else 1)
