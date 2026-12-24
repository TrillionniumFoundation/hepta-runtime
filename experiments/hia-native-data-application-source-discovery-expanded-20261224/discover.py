"""Explicit offline application source discovery. No native execution or admission authority."""
from pathlib import Path
import hashlib,json,subprocess,sys
ROOT_COMMIT='4b506b3cf7bd66550e028f57fead334fda0a12ec'
ROOT_TREE='6936ad7ff08b3d28df7aee80d33a468a355cae53'
X64='x86_64-unknown-linux-gnu';A64='aarch64-unknown-linux-gnu'
PREFIX='experiments/'
def sha(b):return hashlib.sha256(b).hexdigest()
def exact(root,path):
 path=PREFIX+path
 raw=subprocess.check_output(['git','-C',str(root),'show',ROOT_COMMIT+':'+path]);assert (root/path).read_bytes()==raw,path
 return {'path':path,'sha256':sha(raw),'bytes':len(raw)},raw
def make(root):
 root=Path(root)
 assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).decode().strip()==ROOT_COMMIT
 assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD^{tree}']).decode().strip()==ROOT_TREE
 entries=[]
 defs=[
 ('raw_size','size','hia-json-single-native-raw-size-20261224','json_raw_full_size_application.hepta','SINGLE_ACTUAL.json','hia-json-single-native-raw-size-aarch64-actual-20261224/ACTUAL.json',False,'json_raw_full_size',None),
 ('size_stream','size','hia-json-native-stream-size-context-20261224','json_raw_stream_size_application.hepta','actual.json',None,False,'json_raw_stream_size','BENCHMARK.json'),
 ('size_quarter','size','hia-json-native-quarter-context-20261224','json_raw_stream_quarter_application.hepta','stream-actual.json',None,False,'json_raw_stream_size','BENCHMARK.json'),
 ('size_ascii','size','hia-json-native-stream-ascii-context-20261224','json_raw_stream_ascii_context.hepta','actual.json','hia-json-native-stream-ascii-aarch64-actual-20261224/ACTUAL.json',False,'json_raw_stream_size','BENCHMARK.json'),
 ('size_integer','size','hia-json-native-integer-length-context-20261224','json_raw_stream_integer_length_context.hepta','actual.json',None,False,'json_raw_stream_size','BENCHMARK.json'),
 ('full_writer','canonical_bytes','hia-json-native-canonical-full-writer-20261224','json_canonical_full_value_application.hepta','actual.json','hia-json-native-canonical-full-writer-20261224/aarch64/ACTUAL.json',False,'canon_f0',None),
 ('staged','canonical_bytes','hia-json-native-canonical-staged-context-20261224','json_canonical_staged_application.hepta','actual.json',None,True,'json_canonical_staged','BENCHMARK.json'),
 ('quarter','canonical_bytes','hia-json-native-canonical-staged-quarter-context-20261224','json_canonical_staged_quarter_application.hepta','actual.json','hia-json-native-canonical-staged-quarter-aarch64-20261224/actual.json',True,'json_canonical_staged','BENCHMARK.json'),
 ('ascii','canonical_bytes','hia-json-native-canonical-staged-ascii-context-20261224','json_canonical_staged_ascii_application.hepta','actual.json',None,True,'json_canonical_staged','BENCHMARK.json'),
 ('word','canonical_bytes','hia-json-native-canonical-staged-word-context-20261224','json_canonical_staged_word_application.hepta','actual.json','hia-json-native-canonical-staged-word-aarch64-20261224/actual.json',True,'json_canonical_staged','BENCHMARK.json'),
 ('sort','canonical_bytes','hia-json-native-canonical-staged-sort-context-20261224','json_canonical_staged_sort_application.hepta','actual.json','hia-json-native-canonical-staged-sort-aarch64-20261224/actual.json',True,'json_canonical_staged','BENCHMARK.json')]
 for name,operation,folder,src,actual,a64,stage,entry,bench in defs:
  source,source_raw=exact(root,folder+'/'+src);evidence,raw=exact(root,folder+'/'+actual);r=json.loads(raw)
  assert source['sha256']==r['source_sha256'],name
  # Return the exact export signature in the published HIA source.
  signature=next(line for line in source_raw.decode().splitlines() if line.startswith('fn '+entry+'('))
  m={'profile':name,'operation':operation,'source':source,'source_core_sha256':r['core_sha256'],'entry_signature':signature,'scope':'explicit_source_profile_only','max_each_foreign_buffer_bytes':1<<20,'raw_limit':43689 if stage else 1<<20,'extra_stage_formula':'24*raw+24' if stage else None,'x64_actual_evidence':evidence,'x64_observation':r.get('counts',r),'a64_actual_evidence':None,'a64_observation':None,'benchmark':None,'production':False}
  if a64:
   a,araw=exact(root,a64);v=json.loads(araw)
   if name in ('raw_size','full_writer','size_ascii'):
    assert v['core_sha256']==r['core_sha256'];v=v['actual']
   m['a64_actual_evidence']=a;m['a64_observation']={'actual_native_calls':v['actual_native_calls'],'actual_refusals':v['actual_refusals'],'actual_emulated_execution':v['actual_emulated_execution'],'physical_execution':v['physical_execution']};assert m['a64_observation']['actual_emulated_execution'] and not m['a64_observation']['physical_execution']
  if bench:
   b,braw=exact(root,folder+'/'+bench);bv=json.loads(braw);m['benchmark']={'pin':b,'actual_timed_calls':bv['actual_timed_native_and_rust_calls' if operation=='size' else 'actual_timed_calls'],'contexts':bv['summary'],'scope':'local finite x64 measured comparisons; not target or universal ranking'}
  entries.append(m)
 holdout,hraw=exact(root,'hia-json-native-canonical-context-selection-holdout-20261224/HOLDOUT.json');h=json.loads(hraw)
 return {'schema':'hepta.runtime.audit.native-data-application-source-discovery.v2','runtime_commit':ROOT_COMMIT,'runtime_tree':ROOT_TREE,'profiles':entries,'heldout_context_policy':{'pin':holdout,'selected_vs_all_staged':h['selected_vs_all_staged'],'selected_vs_all_quarter':h['selected_vs_all_quarter'],'selected_vs_all_ascii':h['selected_vs_all_ascii'],'selected_over_rust':h['selected_over_rust'],'no_default_selection':True},'installed_mcp_qualified':False,'production_activated':False}
def query(m,operation,target,scope,wire_bytes,stage_bytes=None):
 if operation not in ('size','canonical_bytes') or target not in (X64,A64) or scope not in ('source_local_observed','source_emulated_observed'):return None
 if (target==X64)!=(scope=='source_local_observed'):return None
 if type(wire_bytes) is not int or not 0<=wire_bytes<=1<<20:return None
 if stage_bytes is not None and (type(stage_bytes) is not int or not 0<=stage_bytes<=1<<20):return None
 choices=[]
 for p in m['profiles']:
  if p['operation']!=operation or wire_bytes>p['raw_limit']:continue
  if target==A64 and p['a64_actual_evidence'] is None:continue
  if p['extra_stage_formula'] and (stage_bytes is None or stage_bytes<24*wire_bytes+24):continue
  choices.append({'profile':p['profile'],'source':p['source'],'entry_signature':p['entry_signature'],'actual_evidence':p['x64_actual_evidence'] if target==X64 else p['a64_actual_evidence']})
 return {'choices':choices,'measurement_scope':scope,'no_execution_or_admission_authority':True,'default_selection':None,'whole_language_qualified':False}
if __name__=='__main__':
 m=make(Path(sys.argv[1]));Path(sys.argv[2]).write_text(json.dumps(m,sort_keys=True,indent=2)+'\n')
