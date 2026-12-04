"""Reproduce only the source serialization boundary; execute no project or tests."""
from pathlib import Path
import ast,difflib,hashlib,json
R=Path('/tmp/runtime-r9-current-input-independent-v1')
B=Path('/tmp/runtime-r9-final-current-195-v1/bundle')
def pin(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def replace_assignment(text,name,value):
 matches=[n for n in ast.parse(text).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
 assert len(matches)==1
 n=matches[0];lines=text.splitlines(keepends=True)
 lines[n.lineno-1:n.end_lineno]=[name+' = '+repr(value)+'\n']
 return ''.join(lines)
def assignment_value(text,name):
 return next(ast.literal_eval(n.value) for n in ast.parse(text).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets))
def main():
 inp=json.loads((B/'complete-author-input.json').read_bytes())
 old=(R/'base-prepare.py.txt').read_text();target=(R/'product-prepare.py.txt').read_text()
 assert pin(old.encode())==inp['functional_consumer_successor']['before']
 assert pin(target.encode())==inp['previous_r8_final_consumer']['reader_pin']
 functional=old
 for before,after in inp['functional_consumer_successor']['exact_edits']:
  assert functional.count(before)==1
  functional=functional.replace(before,after)
 assert pin(functional.encode())==inp['functional_consumer_successor']['after']
 def reconstruct(preserve_original_order):
  text=functional;orders={}
  for name,value in inp['previous_r8_final_consumer']['assignments'].items():
   if name=='FUSION_RELATION_PAGE_PATHS':value=tuple(value)
   if isinstance(value,dict):
    prior=assignment_value(text,name);assert type(prior) is dict and set(prior)==set(value)
    orders[name]={'original_literal_keys':list(prior),'serialized_INPUT_keys':list(value)}
    if preserve_original_order:value={key:value[key] for key in prior}
   text=replace_assignment(text,name,value)
  for before,after in inp['previous_r8_final_consumer']['reader_changes']:
   assert text.count(before)==1
   text=text.replace(before,after)
  return text,orders
 broken,orders=reconstruct(False);fixed,_=reconstruct(True)
 assert pin(broken.encode())!=inp['previous_r8_final_consumer']['reader_pin']
 assert fixed==target and pin(fixed.encode())==inp['previous_r8_final_consumer']['reader_pin']
 def definitions(text):
  return {n.name:ast.get_source_segment(text,n) for n in ast.parse(text).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
 assert definitions(broken)==definitions(fixed)==definitions(target)
 tt=ast.parse(target);owner=next(n for n in tt.body if isinstance(n,ast.ClassDef) and n.name=='Owner')
 owner_methods=[n.name for n in owner.body if isinstance(n,ast.FunctionDef)]
 assert len(owner_methods)==8
 changed=[]
 for left,right in zip(target.splitlines(),broken.splitlines()):
  if left!=right:changed.append({'original':left,'reconstructed':right})
 assert len(changed)==2 and len(target.splitlines())==len(broken.splitlines())
 report={'schema':'hepta.runtime.r9.literal-order-reconstruction-data-review.v1','status':'EXACT_TWO_ASSIGNMENT_ORDER_ROOT_CAUSE',
  'input':pin((B/'complete-author-input.json').read_bytes()),'base':pin(old.encode()),'functional':pin(functional.encode()),
  'expected_original_R8':inp['previous_r8_final_consumer']['reader_pin'],'actual_reconstruction_from_sorted_INPUT':pin(broken.encode()),
  'fixed_with_original_literal_key_order':pin(fixed.encode()),'same_values_and_key_sets':True,'orders':orders,'exact_changed_lines':changed,
  'original_expected_sha_unchanged':True,'whole_73634_bytes_restored':True,'all_25_top_definitions_whole_text_unchanged':len(definitions(target))==25,
  'owner_eight_methods':owner_methods,'all_owner_class_and_proc_table_whole_text_unchanged':True,
  'project_or_native_executed':False,'original_195_executed':False,'source_inputs_modified':False,
  'fix_scope':'Only reconstruct dictionaries in the previous_R8 assignment loop using original literal key order; generic assignment writer, all original test bodies and budgets unchanged.'}
 raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
 (R/'literal-order-review.json').write_bytes(raw)
 print(json.dumps({'status':report['status'],'report':pin(raw),'owner_methods':owner_methods}),flush=True)
if __name__=='__main__':main()

