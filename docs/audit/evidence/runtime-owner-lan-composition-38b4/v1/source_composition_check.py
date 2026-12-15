import ast, difflib, hashlib, json, pathlib, re
root=pathlib.Path('/tmp/runtime-owner-lan-composition-38b4-v1')
inputs=json.loads((root/'INPUTS.json').read_bytes())
def pin(b):
 return {'bytes':len(b),'git':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),'sha256':hashlib.sha256(b).hexdigest()}
def apply(old,delta,reverse=False):
 lines=delta.splitlines(keepends=True); src=old.splitlines(keepends=True); out=[];at=0;i=2
 while i<len(lines):
  m=re.fullmatch(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@\n',lines[i]);assert m,lines[i]
  a,ac,b,bc=int(m[1]),int(m[2] or 1),int(m[3]),int(m[4] or 1)
  start,count=(b,bc) if reverse else (a,ac)
  start=start if count==0 else start-1
  assert start>=at
  out.extend(src[at:start]);at=start;i+=1
  before=[];after=[]
  while i<len(lines) and not lines[i].startswith('@@ '):
   line=lines[i];tag=line[0];content=line[1:];assert tag in ' +-'
   if tag in ' -':before.append(content)
   if tag in ' +':after.append(content)
   i+=1
  assert len(before)==ac and len(after)==bc
  take,give=(after,before) if reverse else (before,after)
  assert src[at:at+len(take)]==take
  out.extend(give);at+=len(take)
 out.extend(src[at:]);return ''.join(out)
patches=[];records=[]
for row in inputs['delta']:
 vals={}
 for side in ('before','after'):
  expected=row[side]
  raw=(root/side/row['path']).read_bytes() if expected else b''
  actual=pin(raw)
  if expected:assert actual['bytes']==expected['bytes'] and actual['git']==expected['git']
  vals[side]=raw
  if row['path'].endswith('.py') and expected:ast.parse(raw,filename=row['path'])
 old,new=(vals[k].decode('utf-8') for k in ('before','after'))
 delta=''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/'+row['path'] if row['before'] else '/dev/null',tofile='b/'+row['path']))
 assert apply(old,delta)==new and apply(new,delta,True)==old
 patches.append(delta)
 records.append({'path':row['path'],'mode':'100644','before':pin(vals['before']) if row['before'] else None,'after':pin(vals['after']),'diff':pin(delta.encode()),'forward_inverse_full_bytes':True})
patch=''.join(patches).encode()
report={'schema':'runtime.original-owner-and-lan-source-composition.v1','status':'PURE_SOURCE_COMPOSITION_VERIFIED','base_commit':inputs['base_commit'],'tested_source_commit':inputs['tested_source_commit'],'source_evidence_commit':'d0703d07177aa996d1234abf109ecb09a5b8cba2','lan_document_commit':inputs['lan_commit'],'expected':inputs['expected'],'source_paths':10,'new_paths':1,'deleted_product_paths':0,'files':records,'full_diff':pin(patch),'all_forward_inverse_full_bytes':True,'all_selected_python_ast_parsed':True,'product_imports':0,'tests_executed':0,'native_calls':0,'workflow_dispatches':0,'pull_requests_created':0,'qualification':{'new_combined_source_executed':False,'prior_selected_rust_controls_source':inputs['tested_source_commit'],'prior_selected_rust_controls_executions':640,'whole_worker':False,'rea_reference_reverified':False},'audit_source_files_not_carried_into_normal_candidate':inputs['evidence_excluded'],'audit_omissions_are_preserved_in_original_evidence_branch':True}
def write(name,raw):
 p=root/name
 if p.exists():assert p.read_bytes()==raw
 else:
  with p.open('xb') as f:f.write(raw)
write('SOURCE.diff',patch)
write('SOURCE-PINS.json',(json.dumps(records,indent=2,sort_keys=True)+'\n').encode())
write('REVIEW.json',(json.dumps(report,indent=2,sort_keys=True)+'\n').encode())
print(json.dumps({'source_paths':len(records),'new_paths':sum(x['before'] is None for x in records),'full_diff':pin(patch),'review':pin((root/'REVIEW.json').read_bytes()),'pins':pin((root/'SOURCE-PINS.json').read_bytes()),'whole_forward_inverse':True,'native_calls':0,'tests_executed':0}))
