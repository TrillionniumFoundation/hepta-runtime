"""Unique saved-byte serialization; no score, argmax or model reevaluation."""
from pathlib import Path
import datetime,os,resource,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,sha,stable_read,write_new
from upstream_binding import load_originals,read_absolute
from actual_wire import make_actual_batch
KEY='wsp4f65-n2-saved-head-wire-preparation-20261221-v1'
C=dict(original_load_intents=0,original_load_returns=0,batches_started=0,batches_completed=0,
 groups_serialized=0,output_files=0,serialized_output_bytes=0,expected_score_bytes_copied=0,
 state_mapping_checks=0,state_membership_checks=0,Python_dot_products=0,Python_argmax_calls=0,
 numeric_F32_F64_decodes=0,native_calls=0,Actor_calls=0,DP_calls=0,model_JSON_parses=0,candidate_generation=0)
def sync_dir(path):
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def json_new(path,value):
 raw=canonical(value)+b'\n';write_new(path,raw);sync_dir(path.parent)
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def event(root,value):
 with (root/'EVENTS.jsonl').open('ab') as f:f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())
 sync_dir(root)
def source_check(p):
 for pin in p['source_pins'].values():read_absolute(pin)
 read_absolute(p['method'])
 qp=parse(read_absolute(p['wire_qualification_protocol']));qr=parse(read_absolute(p['wire_qualification_result']))
 need(qr['status']=='PASS_SYNTHETIC_BYTE_BINDING' and qr['protocol_sha256']==p['wire_qualification_protocol']['sha256'],'saved wire qualification')
 for n in ('source/actual_wire.py','source/head_layout.py','io_support.py'):
  need(qp['source_pins'][n]==p['source_pins'][n],'same qualified framing source')
def save_output(root,name,raw):
 need(len(raw)<=1<<20 and C['serialized_output_bytes']+len(raw)<=64<<20,'fixed output caps')
 write_new(root/name,raw);sync_dir(root)
 C['output_files']+=1;C['serialized_output_bytes']+=len(raw)
 return dict(path=name,bytes=len(raw),sha256=sha(raw))
def prepare(p,expected_sha,run,cpu,wall):
 need(p['preparation_key']==KEY and p['batch_cap']==256 and p['groups']==48139
  and p['states']==76984 and p['batches']==189,'fixed full N2 scope')
 need(str(ROOT)==p['preparation_root'] and p['automatic_retry'] is False,'frozen roots/key')
 source_check(p)
 resource.setrlimit(resource.RLIMIT_CPU,(20,20));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
 resource.setrlimit(resource.RLIMIT_FSIZE,(1<<20,1<<20));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 os.sched_setaffinity(0,{p['cpu']});os.nice(15)
 out=Path(p['input_root'])
 need(out.is_absolute() and out.parent==Path('/tmp/hepta4f65_n2_exact_head_interop_v1')
  and out.name=='prepared_inputs','fixed independent tmp output')
 v=os.statvfs('/tmp');need(v.f_bavail*v.f_frsize>=512<<20,'512MiB tmp floor')
 out.parent.mkdir(mode=0o700,exist_ok=True);out.mkdir(mode=0o700,exist_ok=False)
 sync_dir(out.parent);sync_dir(out.parent.parent)
 inventory=parse(read_absolute(p['upstream_inventory']))
 event(run,dict(phase='before_original_load',**C));C['original_load_intents']+=1
 original=load_originals(inventory);C['original_load_returns']+=1
 cases=[];unsafe_groups=comparisons=0
 for index,start in enumerate(range(0,48139,256)):
  n=min(256,48139-start)
  need(time.process_time()-cpu<18 and time.monotonic()-wall<120,'byte preparation budget')
  event(run,dict(phase='before_batch',index=index,start=start,rows=n,**C));C['batches_started']+=1
  frame=make_actual_batch(original['Q147'],original['GROUP_KEYS'],original['GROUP_ALLOWED'],
   original['SAVED_SCORES'],original['SAVED_ACTIONS'],start,n,original['provenance'],original['semantic_sha256'],expected_sha)
  prefix='batch%03d'%index
  wire=save_output(out,prefix+'.wire.bin',frame['wire'])
  binding=save_output(out,prefix+'.binding.bin',frame['expected_header'])
  expected=save_output(out,prefix+'.expected.bin',frame['expected_output'])
  cases.append(dict(index=index,group_start=start,rows=n,kind='valid',expected_native_status=0,
   wire=wire,expected_header=binding,expected_output=expected,output_bytes=len(frame['expected_output']),
   unsafe_groups=frame['unsafe_groups'],comparisons=frame['comparisons']))
  unsafe_groups+=frame['unsafe_groups'];comparisons+=frame['comparisons']
  C['groups_serialized']+=n;C['expected_score_bytes_copied']+=n*528;C['batches_completed']+=1
  event(run,dict(phase='batch_completed',index=index,**C))
 unsafe_states=0
 for row,(group,) in enumerate(struct.iter_unpack('<I',original['ROW_MAP'])):
  need(group<48139,'original state maps to present group')
  action=original['SAVED_ACTIONS'][group]
  need(original['SAVED_STATE_ACTIONS'][row]==action,'saved state/group actions agree')
  allowed=original['ROW_ALLOWED'][row]
  need(allowed<=63 and original['GROUP_ALLOWED'][group]&~allowed==0,'group mask subset of every row')
  C['state_mapping_checks']+=1;unsafe_states+=int(not bool(allowed&(1<<action)))
  C['state_membership_checks']+=1
 need(unsafe_groups==223 and unsafe_states==289 and comparisons==136489,'original negative result unchanged')
 need(C['batches_started']==C['batches_completed']==189 and C['groups_serialized']==48139
  and C['state_mapping_checks']==C['state_membership_checks']==76984 and C['output_files']==567
  and C['expected_score_bytes_copied']==25417392 and C['serialized_output_bytes']==50649704,'complete fixed coverage')
 manifest=dict(schema='wsp.n2-saved-exact-head.prepared-inputs.v1',preparation_key=KEY,
  preparation_protocol_sha256=expected_sha,input_root=str(out),groups=48139,states=76984,batches=189,
  batch_cap=256,initial_output_fill_byte=165,cases=cases,unsafe_groups=unsafe_groups,
  unsafe_states=unsafe_states,legal_comparisons=comparisons,
  expected_scores_origin='copied saved N2 i1408 bytes; zero new score/argmax computation',
  original_provenance=original['provenance'],semantic_sha256=original['semantic_sha256'])
 manifest_pin=json_new(run/'INPUT_MANIFEST.json',manifest);source_check(p)
 for pin in inventory['input_roles'].values():read_absolute(pin)
 return dict(input_manifest=manifest_pin,metadata_JSON_parses=original['metadata_JSON_parses']+6,
  original_files_verified=original['original_files_verified'],qualified_host_files_verified=original['qualified_host_files_verified'],
  unsafe_groups=unsafe_groups,unsafe_states=unsafe_states,legal_comparisons=comparisons,
  original_input_pins_postverified=True,original_scores_recomputed=False,actual_parameter_candidates_generated=0)
def main(protocol_path,expected_sha):
 cpu,wall=time.process_time(),time.monotonic();run=ROOT/'host_preparation_v1'
 run.mkdir(mode=0o700,exist_ok=False);sync_dir(ROOT)
 json_new(run/'CLAIM.json',dict(key=KEY,protocol_sha256=expected_sha,automatic_retry=False,native_call_cap=0))
 failure=None;passed=False;report={}
 try:
  need(sys.flags.isolated==sys.flags.no_site==1 and sys.flags.optimize==0,'isolated unoptimized no-site')
  raw=stable_read(protocol_path,1<<20);need(sha(raw)==expected_sha,'frozen preparation protocol')
  report=prepare(parse(raw),expected_sha,run,cpu,wall);passed=True
 except BaseException as e:failure=dict(error=repr(e),traceback=traceback.format_exc())
 result=dict(schema='wsp.n2-saved-exact-head.preparation-result.v1',preparation_key=KEY,
  protocol_sha256=expected_sha,passed=passed,failure=failure,counts=C,**report,
  process_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall,
  automatic_retry=False,quality_admission=False,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
 json_new(run/'RESULT.json',result);print(canonical(result).decode(),flush=True)
 return 0 if passed else 1
if __name__=='__main__':
 need(len(sys.argv)==3,'preparation protocol path and SHA')
 raise SystemExit(main(*sys.argv[1:]))
