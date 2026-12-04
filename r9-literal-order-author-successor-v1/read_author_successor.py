"""Pure data successor review; no author main, project, or tests executed."""
from pathlib import Path
import ast,hashlib,json,tarfile,time
R=Path('/tmp/runtime-r9-final-current-195-v1/bundle')
N=Path('/tmp/runtime-r9-final-current-195-v2')
O=Path('/tmp/runtime-r9-current-input-independent-v1')
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def definitions(text):return {n.name:ast.get_source_segment(text,n) for n in ast.parse(text).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
def assignment(text,name):return next(n for n in ast.parse(text).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets))
def replace_assignment(text,name,value):
 n=assignment(text,name);lines=text.splitlines(keepends=True);lines[n.lineno-1:n.end_lineno]=[name+' = '+repr(value)+'\n'];return ''.join(lines)
def main():
 start=time.monotonic_ns();r=json.loads((N/'source-repair-report.json').read_bytes())
 b=(R/'generate_r9_final_source_relation.py').read_bytes();a=(N/'bundle/generate_r9_final_source_relation.py').read_bytes()
 assert pin(b)==r['before_author'] and pin(a)==r['after_author']
 old,new=r['exact_before'].encode(),r['exact_after'].encode()
 assert b.count(old)==a.count(new)==1 and b.replace(old,new)==a and a.replace(new,old)==b
 bd,ad=definitions(b.decode()),definitions(a.decode());names=[n for n in bd if n!='main']
 assert names==r['unchanged_top_level_helpers'] and len(names)==14 and all(bd[n]==ad[n] for n in names)
 def nested(text):
  m=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name=='main')
  return {n.name:ast.get_source_segment(text,n) for n in m.body if isinstance(n,ast.FunctionDef)}
 assert nested(b.decode())==nested(a.decode()) and len(nested(a.decode()))==3
 inp=ast.literal_eval(assignment(b.decode(),'INPUT').value)
 assert inp==ast.literal_eval(assignment(a.decode(),'INPUT').value)
 before_manifest=json.loads((R/'bundle-manifest.json').read_bytes());after_manifest=json.loads((N/'bundle/bundle-manifest.json').read_bytes())
 assert set(before_manifest)==set(after_manifest)
 changed=[]
 for name,p in after_manifest.items():
  raw=(N/'bundle'/name).read_bytes();assert pin(raw)=={k:p[k] for k in ('bytes','sha256','git_blob')}
  if raw!=(R/name).read_bytes():changed.append(name)
 assert changed==['generate_r9_final_source_relation.py']
 assert {k:v for k,v in before_manifest.items() if k not in changed}=={k:v for k,v in after_manifest.items() if k not in changed}
 assert pin((N/'source-successor-delta.tar.gz').read_bytes())==r['delta']
 with tarfile.open(N/'source-successor-delta.tar.gz','r:gz') as tf:
  members=tf.getmembers();assert len(members)==2 and {m.name for m in members}==set(r['changes'])
  for m in members:assert m.isfile() and m.mode==0o644 and tf.extractfile(m).read()==(N/'bundle'/m.name).read_bytes()
 text=(O/'base-prepare.py.txt').read_text()
 for old,new in inp['functional_consumer_successor']['exact_edits']:
  assert text.count(old)==1;text=text.replace(old,new)
 assert pin(text.encode())==inp['functional_consumer_successor']['after']
 for name,value in inp['previous_r8_final_consumer']['assignments'].items():
  if name=='FUSION_RELATION_PAGE_PATHS':value=tuple(value)
  elif isinstance(value,dict):
   prior=ast.literal_eval(assignment(text,name).value);assert isinstance(prior,dict) and set(prior)==set(value)
   value={key:value[key] for key in prior}
  text=replace_assignment(text,name,value)
 for old,new in inp['previous_r8_final_consumer']['reader_changes']:
  assert text.count(old)==1;text=text.replace(old,new)
 target=(O/'product-prepare.py.txt').read_bytes()
 assert text.encode()==target and pin(target)==inp['previous_r8_final_consumer']['reader_pin']
 result={'schema':'hepta.runtime.r9.literal-order-author-successor-independent.v1','status':'SOURCE_SUCCESSOR_GO_ORIGINAL_195_PENDING','before_author':pin(b),'after_author':pin(a),'whole_forward_inverse_equal':True,'exact_before':r['exact_before'],'exact_after':r['exact_after'],'fourteen_helpers_and_three_nested_helpers_whole_bytes_unchanged':True,'all_INPUT_and_expected_pins_unchanged':True,'reconstructed_original_R8_whole_pin':pin(target),'whole_reconstruction_equals_actual_product_R8_reader':True,'new_bundle_changes':['bundle-manifest.json']+changed,'delta_all_two_members_bound':True,'original_author_or_controls_or_native_executed':False,'original_budgets':{'author':300,'module':60,'module_cleanup':3,'terminal_observation':303},'original_failed_packet_preserved':r['original_failed_packet'],'elapsed_ns':str(time.monotonic_ns()-start)}
 raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode();(O/'successor-source-review.json').write_bytes(raw)
 print(json.dumps({'status':result['status'],'report':pin(raw),'elapsed_ns':result['elapsed_ns']}),flush=True)
if __name__=='__main__':main()
