"""Saved byte/AST comparison only; no target imports, SDK or numeric execution."""
import ast,hashlib,json,os,pathlib,time,zipfile
start=time.monotonic()
R=pathlib.Path('/dev/shm/bd719729_wsp/native_norm90/package_r4')
O=pathlib.Path('/dev/shm/bd719729_wsp/native_norm90/package_r3')
OUT=pathlib.Path(__file__).parent
A=pathlib.Path('/dev/shm/bd719729_wsp/norm90_r3_custody/NORM90_R3_METADATA_AND_PARTIAL_REJECTED_QUALIFICATION_20261231_bd7197.private.zip')
FS='e257e416c455da60f43fce9bd83ddd8862c766e53a6ad81df0ab9fbab916b82e'
AH='ea4340c221d8c476f38bb3031c62f6229e5501e7ed4618185bcd8cc6229f3277'
JH='bee54f36d62e83ca03b6e0e8660680241c4ea350e3b49c82a8dd2f8907ce281f'
def sha(b):return hashlib.sha256(b).hexdigest()
def desc(p):
 b=p.read_bytes();return dict(path=p.relative_to(R).as_posix(),bytes=len(b),sha256=sha(b))
fraw=(R/'SOURCE_FREEZE.json').read_bytes();f=json.loads(fraw)
assert len(fraw)==16174 and sha(fraw)==FS and f['revision']==4
assert f['file_count']==len(f['files'])==88
assert len({d['path'] for d in f['files']})==88
for d in f['files']:
 p=R/d['path'];r=pathlib.PurePosixPath(d['path'])
 assert not r.is_absolute() and '..' not in r.parts and str(r)==d['path'] and not p.is_symlink()
 assert desc(p)==d
m=json.loads((R/'DELIVERY_MANIFEST.json').read_bytes())
assert m['file_count_excluding_this_manifest']==len(m['files'])==89
assert sum(d['bytes'] for d in m['files'])==m['total_bytes_excluding_this_manifest']
for d in m['files']:assert desc(R/d['path'])==d
assert {p.relative_to(R).as_posix() for p in R.rglob('*') if p.is_file()}=={d['path'] for d in m['files']}|{'DELIVERY_MANIFEST.json'}
names=['bound_open_guard.py','norm90_common.py','norm90_phase.py','norm90_worker.py','norm90_supervisor.py']
trees={k:{n:ast.parse((r/'source'/n).read_bytes(),filename=n) for n in names} for k,r in [('new',R),('old',O)]}
def funcs(t):return {n.name:ast.dump(n,include_attributes=False) for n in t.body if isinstance(n,ast.FunctionDef)}
same=['decode_hex','fixtures','workload','check_value','check_measurements']
for n in same:assert funcs(trees['new']['norm90_phase.py'])[n]==funcs(trees['old']['norm90_phase.py'])[n]
gc={k:funcs(next(n for n in trees[k]['bound_open_guard.py'].body if isinstance(n,ast.ClassDef) and n.name=='BoundOpenGuard')) for k in trees}
guard_same=[n for n in gc['old'] if n not in ('__init__','audit')]
for n in guard_same:assert gc['new'][n]==gc['old'][n]
for n in funcs(trees['old']['bound_open_guard.py']):assert funcs(trees['new']['bound_open_guard.py'])[n]==funcs(trees['old']['bound_open_guard.py'])[n]
for n in ['norm90_worker.py','norm90_supervisor.py']:assert (R/'source'/n).read_bytes()==(O/'source'/n).read_bytes()
unchanged=[]
for prefix in ['upstream_exact_norm','declaration_r3']:
 for p in sorted((O/prefix).rglob('*')):
  if p.is_file():
   q=p.relative_to(O);assert p.read_bytes()==(R/q).read_bytes();unchanged.append(str(q))
assert len(unchanged)==25
known=[('official_329f_hia_agent_store.py',21825,'d51503beefbf043075deb7e626f1810b42d8842a51da21f4f71abddf1a3f0f9e'),('official_329f_qualification_session.py',23367,'8662766865f7efbd97801bdf7037c3c253d7db4d0c80e640322737822bd159ce'),('official_329f_tool_catalog.json',451075,'28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f')]
for n,size,h in known:
 b=(R/'review_sources'/n).read_bytes();assert len(b)==size and sha(b)==h
c=json.loads((R/'review_sources/official_329f_tool_catalog.json').read_bytes())
t=next(t for t in c['tools'] if t['name']=='hia_artifact')
opts=t['inputSchema']['properties']['source']['oneOf']
assert next(x for x in opts if x['properties']['kind']['const']=='utf8')['properties']['text']['maxLength']==65536
assert next(x for x in opts if x['properties']['kind']['const']=='path')['properties']['max_bytes']=={'type':'integer','minimum':1,'maximum':8388608}
b=A.read_bytes();assert len(b)==1038852 and sha(b)==AH
canonical=[]
with zipfile.ZipFile(A) as z:
 b=z.read('qualification/phase/SDK_CALLS.private.jsonl');assert len(b)==473699 and sha(b)==JH
 saved={}
 for e in map(json.loads,b.splitlines()):
  if e.get('event')!='TOOL_INTENT' or e.get('tool')!='hia_artifact':continue
  s=e['arguments']['source']
  if s.get('kind')!='utf8':continue
  try:v=json.loads(s['text'])
  except (ValueError,TypeError):continue
  if isinstance(v,dict) and v.get('schema')=='hepta.hia.agent.workload.v2':
   name={33:'page',57:'merge'}[len(v['cases'])];assert name not in saved;saved[name]=(s['text'].encode(),v)
 assert set(saved)=={'page','merge'}
 for name,(b,v) in sorted(saved.items()):
  p=R/(name+'.WORKLOAD.canonical.json');assert p.read_bytes()==b
  assert json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()==b
  assert json.loads(z.read('qualification/phase/'+name+'.WORKLOAD.json'))==v
  assert v['warmup_iterations']==0 and v['repetitions']==1
  canonical.append(dict(label=name,file=desc(p),cases=len(v['cases']),exact_original_r3_request_payload=True))
report=dict(schema='hepta.norm90.r4-static-closure-independent-check.v1',status='PASS',source_freeze_sha256=FS,freeze_files=88,delivery_files=90,source_AST_parses=10,adapter_sources=[desc(R/'source'/n) for n in names],unchanged_phase_function_AST=same,unchanged_guard_method_AST=guard_same,unchanged_scientific_files=unchanged,unchanged_owner_worker=True,canonical_original_request_bindings=canonical,private_original_archive_sha256=AH,original_journal_sha256=JH,reviewer_work=dict(local_saved_bytes_AST_only=True,H_calls=0,SDK_imports=0,SDK_API_calls=0,target_function_execution=0,Core_parse_verify=0,VM=0,native=0,compiler_calls=0,norm_recomputation=0,fixture_hex_decodes=0,model_arrays=0),scientific_execution_admitted=False,elapsed_seconds_before_report_fsync=time.monotonic()-start)
raw=(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
out=OUT/'STATIC_CLOSURE_RESULT.json';fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
fd=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
print(json.dumps(dict(status='PASS',bytes=len(raw),sha256=sha(raw),path=str(out),source_freeze_sha256=FS,target_executions=0)))
