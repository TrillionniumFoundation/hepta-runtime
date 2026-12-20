from pathlib import Path
import hashlib,json,os,resource,signal,stat,sys,time
start=time.monotonic();signal.alarm(45)
resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(128<<20,128<<20))
root=Path('/home/qian-qi/.local/state/hepta-research/wsp601614-q147-kkt-consumer-20261218-v2/stdio-v1/output')
expected=json.loads(sys.argv[1])
def read(p,cap):
 assert p.is_absolute() and p.resolve()==p
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap
  parts=[];n=0
  while True:
   b=os.read(fd,65536)
   if not b:break
   n+=len(b);assert n<=cap;parts.append(b)
  z=os.fstat(fd);fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')
  assert tuple(getattr(a,k) for k in fields)==tuple(getattr(z,k) for k in fields)
  return b''.join(parts)
 finally:os.close(fd)
calls=[]
for i,pin in enumerate(expected['calls'],1):
 raw=read(root/('CALL_%02d.private.json'%i),65536)
 assert len(raw)==pin['bytes'] and hashlib.sha256(raw).hexdigest()==pin['sha256']
 calls.append(json.loads(raw))
assert calls[2]['response']=={'jsonrpc':'2.0','id':5,'error':{'code':-32603,'message':'request audit unavailable; dispatch refused'}}
models=[]
for i,original in [(0,root/'input/BP4.safetensors'),(1,root.parent.parent/'qualified-inputs/inputs/CANDIDATE_FROZEN.safetensors')]:
 c=calls[i];r=c['parsed'];assert r==json.loads(c['response']['content'][0]['text'])
 b=read(Path(r['artifact_path']),32768);before=read(original,32768)
 assert len(b)==17592 and b==before and hashlib.sha256(b).hexdigest()==r['sha256']
 models.append({'artifact_id':r['artifact_id'],'request_id':c['arguments']['request_id'],'path':r['artifact_path'],'bytes':len(b),'sha256':r['sha256'],'full_bytes_equal_original':True})
state=root/'state';journal=state/'weight-cohort-journal-v1'
actual=sorted(p.name for p in journal.iterdir())
wanted=sorted(c['arguments']['request_id'] for c in calls[:2]);assert actual==wanted
wrong=hashlib.sha256(('hepta.q147-kkt.journal.v1:'+calls[2]['arguments']['request_id']).encode()).hexdigest()
assert not (journal/wrong).exists()
inventory=[];proof_files=[]
for parent,dirs,files in os.walk(state,followlinks=False):
 for name in dirs:assert not (Path(parent)/name).is_symlink()
 for name in sorted(files):
  p=Path(parent)/name;raw=read(p,64<<20)
  inventory.append({'path':str(p.relative_to(state)),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
  assert len(inventory)<=128
  if name.startswith('call-') or name=='certificate.json':proof_files.append(str(p.relative_to(state)))
assert not proof_files
audit=[]
for p in sorted((state/'request-audit').glob('*.json')):
 row=json.loads(read(p,16384));assert row['tool_name']=='weight_cohort_patch'
 audit.append({'request_id':row['request_id'],'tool_name':row['tool_name'],'state':row['state']})
assert len(audit)==2
source_pins=[]
build=root.parent.parent/'runtime-build-v1'
for pin in expected['audit_sources']:
 p=build/pin['path'];raw=read(p,131072)
 assert len(raw)==pin['bytes'] and hashlib.sha256(raw).hexdigest()==pin['sha256']
 source_pins.append(pin)
 if pin['path'].endswith('request_audit.rs'):
  text=raw.decode();a=text.index('fn valid_tool(');b=text.index('\nfn new_id',a)
  block=text[a:b];assert 'byte.is_ascii_lowercase() || byte == b\'_\'' in block and 'is_ascii_digit' not in block
print(json.dumps({'schema':'hepta.q147-kkt-consumer.failed-session-readonly-reconciliation.v1','passed':True,'original_mcp_key':'wsp601614-kkt-consumer-stdio-20261218-v2','failed_session_tool_calls':3,'completed_patch_receipts':2,'KKT_dispatched':False,'KKT_native_calls':0,'proof_journal_entries':0,'proof_files':proof_files,'wrong_problem_journal_absent':True,'models':models,'journal_directories':actual,'audit_records':audit,'source_pins':source_pins,'valid_tool_source':block,'state_inventory':sorted(inventory,key=lambda x:x['path']),'readonly_writes_new_MCP_native_oracle_model':0,'wall_seconds':time.monotonic()-start,'parent_CPU_seconds':time.process_time()},sort_keys=True),flush=True)
