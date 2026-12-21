"""Unique actual saved-N2 native interoperability. No reference scoring or build."""
from pathlib import Path
import ctypes,datetime,json,os,platform,resource,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parent;START=time.monotonic()
sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'source'))
from io_support import Guarded,canonical,need,parse,pin_read,sha,stable_read,write_new
from head_layout import *
from actual_wire import admit_actual_batch
from upstream_binding import load_originals,read_absolute
from binding_check import immutable_check
from terminal_validation import COUNTER_LIMITS,SCHEMA,FENV_SCOPE,SOURCE_COUNTS,ARITHMETIC_SCOPE,EXECUTION_KEY
import native_call_helpers as H
COUNTERS={k:0 for k in COUNTER_LIMITS};H.COUNTERS=COUNTERS
OUT=None;WRITE_INTENT_BYTES=0
def save_bytes(name,raw):
 global WRITE_INTENT_BYTES
 need(len(raw)<=1<<20 and WRITE_INTENT_BYTES+len(raw)<=160<<20,'fixed output byte caps')
 WRITE_INTENT_BYTES+=len(raw);write_new(OUT/name,raw)
 fd=os.open((OUT/name).parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
 return dict(path=name,bytes=len(raw),sha256=sha(raw))
def save(name,value):return save_bytes(name,canonical(value)+b'\n')
def log(value):
 with (OUT/'ATTEMPTS.jsonl').open('ab') as f:f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())
def run_case(function,env,case,p,original):
 inputs=Path(p['input_root']);n=case['rows'];index=case['index']
 wire=pin_read(inputs,case['wire']);binding_raw=pin_read(inputs,case['expected_header'])
 frozen=pin_read(inputs,case['expected_output']);initial=bytes([165])*case['output_bytes']
 COUNTERS['host_binding_intents']+=1
 rebuilt=admit_actual_batch(wire,binding_raw,original,case,p['preparation_evidence']['protocol']['sha256'])
 need(frozen==rebuilt['expected_output'],'expected bytes copied from same saved N2 originals')
 COUNTERS['host_binding_returns']+=1
 g,binding,out=Guarded(wire),Guarded(binding_raw),Guarded(initial)
 ranges=sorted((x.pointer,x.pointer+x.size) for x in (g,binding,out))
 need(all(ranges[i][1]<=ranges[i+1][0] for i in range(2)),'three nonaliasing buffers')
 images={}
 for name,buf in [('input',g),('binding',binding),('output',out)]:
  images[name+'_before']=save_bytes('guarded/batch%03d.%s.before.bin'%(index,name),buf.all())
 need(COUNTERS['target_call_intents']<189,'unique one call per original group partition')
 log(dict(phase='before_target_call',batch=index,group_start=case['group_start'],rows=n,
  next_intent=COUNTERS['target_call_intents']+1,wire_sha256=sha(wire),**COUNTERS))
 began=time.monotonic();before=env.get()
 COUNTERS['target_call_intents']+=1;COUNTERS['valid_target_calls']+=1
 status=int(function(g.pointer,len(wire),binding.pointer,len(binding_raw),out.pointer,len(initial)))
 COUNTERS['target_calls_returned']+=1
 after=env.get();env.restore(before);restored=env.get();raw=out.data()
 for name,buf in [('input',g),('binding',binding),('output',out)]:
  images[name+'_after']=save_bytes('guarded/batch%03d.%s.after.bin'%(index,name),buf.all())
 complete,summary=H.complete_output(raw,wire,binding_raw,n)
 controls=[dict(mxcsr=struct.unpack_from('<I',x,28)[0],x87_control_word=struct.unpack_from('<H',x,0)[0]) for x in (before,after,restored)]
 report=dict(index=index,group_start=case['group_start'],rows=n,return_word=status,expected_return=0,
  complete_expected_output_equal=raw==frozen,input_and_binding_unchanged=g.all()==g.before and binding.all()==binding.before,
  all_canaries_unchanged=g.canaries() and binding.canaries() and out.canaries(),guarded_buffers=images,
  fenv_before_hex=before.hex(),fenv_after_hex=after.hex(),fenv_restored_hex=restored.hex(),
  control_states=controls,controls_unchanged=controls[0]==controls[1]==controls[2],
  complete_head_output=complete,head_summary=summary,owner_or_NDU_quality_admitted=False,
  safe_mask_gate_admitted=bool(status==0 and complete and summary['all_safe']==1),
  wall_seconds=time.monotonic()-began,output=save_bytes('native_outputs/batch%03d.bin'%index,raw))
 report['passed']=bool(status==0 and complete and raw==frozen and report['input_and_binding_unchanged']
  and report['all_canaries_unchanged'] and report['controls_unchanged'])
 save('batch%03d.json'%index,report);log(dict(phase='target_return',batch=index,passed=report['passed'],return_word=status,**COUNTERS))
 actions=bytes(struct.unpack_from('<Q',raw,512+j*592+32)[0] for j in range(n)) if report['passed'] else b''
 return report,actions
def main(p):
 need(sys.flags.isolated==sys.flags.no_site==1 and sys.flags.optimize==0,'isolated no-site unoptimized worker')
 need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','qualified native target')
 need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_long)==8,'LP64')
 need(os.sched_getaffinity(0)=={p['cpu']} and os.getpriority(os.PRIO_PROCESS,0)==15,'fixed CPU/nice')
 need(resource.getrlimit(resource.RLIMIT_CPU)==(30,30) and resource.getrlimit(resource.RLIMIT_AS)==(1<<30,1<<30),'CPU/AS limits')
 need(resource.getrlimit(resource.RLIMIT_FSIZE)==(1<<20,1<<20),'fixed file cap')
 need(str(ROOT)==p['preparation_root'] and str(OUT)==p['execution_root']+'/worker','frozen roots')
 immutable_check(p)
 manifest=parse(read_absolute(p['preparation_evidence']['manifest']))
 prep_result=parse(read_absolute(p['preparation_evidence']['result']))
 prep_claim=parse(read_absolute(p['preparation_evidence']['claim']))
 prep_sha=p['preparation_evidence']['protocol']['sha256']
 need(prep_result['passed'] is True and prep_result['failure'] is None
  and prep_result['protocol_sha256']==prep_claim['protocol_sha256']==manifest['preparation_protocol_sha256']==prep_sha,
  'unique complete raw preparation')
 need(prep_claim['key']==prep_result['preparation_key']==manifest['preparation_key']==p['preparation_key'],'one input preparation key')
 need(manifest['groups']==48139 and manifest['states']==76984 and manifest['batches']==189
  and len(manifest['cases'])==189 and manifest['initial_output_fill_byte']==165,'full fixed actual support')
 need(all(c['index']==i and c['group_start']==i*256 and c['rows']==min(256,48139-i*256)
  and c['kind']=='valid' and c['expected_native_status']==0 for i,c in enumerate(manifest['cases'])), 'one complete partition')
 COUNTERS['original_binding_intents']+=1
 original=load_originals(parse(read_absolute(p['upstream_inventory'])))
 need(original['provenance']==manifest['original_provenance']
  and original['semantic_sha256']==manifest['semantic_sha256'],'prepared actual provenance')
 COUNTERS['original_binding_returns']+=1
 kernel=read_absolute(p['kernel'])
 log(dict(phase='before_ELF_load',sha256=sha(kernel),**COUNTERS));COUNTERS['target_ELF_load_intents']+=1
 handle=ctypes.CDLL(p['kernel']['path'],mode=os.RTLD_NOW|os.RTLD_LOCAL)
 COUNTERS['target_ELF_loads_returned']+=1
 function=getattr(handle,EXPORT);function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;function.restype=ctypes.c_uint64
 env=H.FloatEnvironment(189)
 (OUT/'native_outputs').mkdir(mode=0o700);(OUT/'guarded').mkdir(mode=0o700)
 reports=[];actions=bytearray()
 try:
  for case in manifest['cases']:
   report,new_actions=run_case(function,env,case,p,original);reports.append(report)
   need(report['passed'],'first native mismatch stops the remaining fixed batches')
   actions.extend(new_actions)
 finally:save('CALL_RESULTS.json',reports)
 need(bytes(actions)==original['SAVED_ACTIONS'] and len(actions)==48139,'whole native action vector equals saved N2')
 group_pin=save_bytes('NATIVE_GROUP_ACTIONS.u8',bytes(actions))
 row_actions=bytearray();unsafe_rows=0
 for row,(group,) in enumerate(struct.iter_unpack('<I',original['ROW_MAP'])):
  need(group<48139,'original row/group range');action=actions[group]
  need(action==original['SAVED_STATE_ACTIONS'][row],'native action equals original state action')
  row_actions.append(action);unsafe_rows+=int(not bool(original['ROW_ALLOWED'][row]&(1<<action)))
  COUNTERS['state_mapping_checks']+=1;COUNTERS['state_membership_checks']+=1
 row_pin=save_bytes('NATIVE_STATE_ACTIONS.u8',bytes(row_actions))
 unsafe_groups=sum(r['head_summary']['unsafe_rows'] for r in reports)
 comparisons=sum(r['head_summary']['legal_comparisons'] for r in reports)
 need(unsafe_groups==223 and unsafe_rows==289 and comparisons==136489,'existing negative safety result retained')
 need(all(COUNTERS[k]==v for k,v in COUNTER_LIMITS.items()),'complete counters and zero extra work')
 immutable_check(p)
 return dict(kernel_sha256=sha(kernel),kernel_bytes=len(kernel),native_cases_passed=189,
  complete_head_batches=189,native_Q49_scores=144417,argmax_outputs=48139,safe_membership_outputs=48139,
  stored_actual_inputs_only=True,new_checkpoint_created=False,fenv_scope=FENV_SCOPE,
  source_defined_machine_emissions=0,shared_links=0,linker_identity_queries=0,
  source_defined_valid_arithmetic_counts=SOURCE_COUNTS,arithmetic_count_scope=ARITHMETIC_SCOPE,
  exact_real_not_floating_Actor_equivalence=True,unsafe_groups=unsafe_groups,unsafe_states=unsafe_rows,
  all_groups_safe=False,all_states_safe=False,original_negative_result_retained=True,
  group_action_output=group_pin,state_action_output=row_pin)
if __name__=='__main__':
 need(len(sys.argv)==4,'protocol SHA and unique worker output')
 protocol_path,expected_sha,output=sys.argv[1:];OUT=Path(output);OUT.mkdir(mode=0o700)
 report={};failure=None;passed=False
 try:
  raw=stable_read(protocol_path,1<<20);need(sha(raw)==expected_sha,'frozen native protocol')
  p=parse(raw);need(p['execution_key']==EXECUTION_KEY,'one new native key');report=main(p);passed=True
 except BaseException as e:failure=dict(error=repr(e),traceback=traceback.format_exc())
 own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
 result=dict(schema=SCHEMA,execution_key=EXECUTION_KEY,protocol_sha256=expected_sha,passed=passed,failure=failure,
  **report,**COUNTERS,own_CPU_seconds=own.ru_utime+own.ru_stime,completed_child_CPU_seconds=children.ru_utime+children.ru_stime,
  own_maxrss_KiB=own.ru_maxrss,child_maxrss_KiB=children.ru_maxrss,wall_seconds=time.monotonic()-START,
  NDU_quality_admission=False,production_admission=False,automatic_retry=False,
  completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
 save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
 raise SystemExit(0 if passed else 1)
