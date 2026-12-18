from pathlib import Path
from fractions import Fraction as F
import hashlib,json,struct,shutil

SRC=Path('/tmp/hepta-reachable-root-repair-2a7-v1')
OUT=Path('/tmp/wsp2a7-mcp-fit53-latest-transport-v1')
REMOTE='/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-fit53-latest-transport-20261217-v1'
sha=lambda b:hashlib.sha256(b).hexdigest()
canon=lambda v:(json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def put(name,data):
 p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data if isinstance(data,bytes) else canon(data));return sha(p.read_bytes())
def pinned(path,digest):
 b=path.read_bytes();assert sha(b)==digest;return b
OUT.mkdir(mode=0o700)
protocol=pinned(SRC/'PROTOCOL_FROZEN.json','202bec78bee62913d845d619fb31fd7c11870f3749053a422d84037f0ea34e91')
science=json.loads(protocol)
originals={
 'PROTOCOL_FROZEN.json':protocol,
 'INPUT_MANIFEST.json':pinned(SRC/'INPUT_MANIFEST.json',science['input_manifest_sha256']),
 'WORLD_SCOPE.json':pinned(SRC/'WORLD_SCOPE.json',science['world_scope_sha256']),
 'SCIENTIFIC_OUTPUT_MANIFEST.json':pinned(SRC/'SCIENTIFIC_OUTPUT_MANIFEST.json','83e7f21bf9c537045e6bba9e9c3fe65b25ed3bd9bb2ea049dfaaebe19712690b'),
 'CANDIDATE_FREEZE.json':pinned(SRC/'output/root_selected/candidate_03/CANDIDATE_FREEZE.json','947bab48aba3097122732cdb3b18fc0bc1c45da31f51d86dfac6976766237cfb')}
for n,b in originals.items():put('inputs/science/'+n,b)
for name,digest in science['source_pins'].items():put('inputs/science/'+name,pinned(SRC/name,digest))
parent=pinned(SRC/'inputs/models/robust_f32.safetensors','4fb6dc02dfd1ed5f6c7622efbe61d0d7650dd195fa3d0a356a12c482eb14e429')
child=pinned(SRC/'output/root_selected/candidate_03/CANDIDATE_FROZEN.safetensors','932b1783c795956621097a09a788be905522062d5b2371586381810e034eeac2')
assert len(parent)==len(child)==17592
put('inputs/robust_f32.safetensors',parent);put('inputs/candidate_f32.safetensors',child)
n=int.from_bytes(parent[:8],'little');assert parent[:8+n]==child[:8+n]
header=json.loads(parent[8:8+n]);mapping=json.loads(originals['CANDIDATE_FREEZE.json'])['mapping']
assert len(mapping)==4 and sum(row['words'] for row in mapping)==4324
members=[];norm=F(0);head_counts={0:0,1:0,2:0,3:0}
for name,meta in sorted(header.items()):
 if name=='__metadata__':continue
 assert meta['dtype']=='F32';lo,hi=meta['data_offsets'];assert (hi-lo)%4==0
 edits=[]
 for i in range((hi-lo)//4):
  offset=8+n+lo+4*i;a=parent[offset:offset+4];b=child[offset:offset+4]
  if a==b:continue
  assert name in ('network.w2','network.b2')
  row=i//48 if name=='network.w2' else i;assert row in (0,1,3);head_counts[row]+=1
  diff=F(struct.unpack('<f',b)[0])-F(struct.unpack('<f',a)[0]);norm+=diff*diff
  edits.append({'index':i,'expected_hex':a.hex(),'replacement_hex':b.hex()})
 if edits:members.append({'tensor_name':name,'maximum_update_l2_norm':0.02,'edits':edits})
assert head_counts=={0:49,1:49,2:0,3:49}
assert norm==F(56967470463514501,147573952589676412928) and norm<=F(1,2500)
code=put('SCIENTIFIC_CODE_PINS.json',science['source_pins'])
data=put('DATA_BINDING.json',{'world_scope_sha256':sha(originals['WORLD_SCOPE.json']),'scientific_input_manifest_sha256':sha(originals['INPUT_MANIFEST.json']),'scientific_output_manifest_sha256':sha(originals['SCIENTIFIC_OUTPUT_MANIFEST.json']),'candidate_freeze_sha256':sha(originals['CANDIDATE_FREEZE.json']),'R_sha256':sha(parent),'candidate_sha256':sha(child),'worlds':161,'laws':322,'new_quality_samples':0})
tensor=put('TENSOR_MAP.json',mapping)
deps=put('DEPENDENCY_BINDING.json',{'runtime_source_manifest_sha256':'acbbb2068dc792140671f9e4f38ee49bf00fb4664250051b18099221495421ca','mcp_binary_sha256':'8d5c471ab81d0336337e0ade23628a1b90f4dc5721a6b3d45210ba27ce149ae2','hia_profile_sha256':'c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56','hia_kernel_sha256':'3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b','scientific_numeric_profile_sha256':science['numeric_profile_sha256'],'numeric_profile_not_executed_in_transport':True})
identity={'code_sha256':code,'data_manifest_sha256':data,'dependency_manifest_sha256':deps,'objective_sha256':sha(protocol),'tensor_map_sha256':tensor}
request={'request_id':sha(canon({'operation':'latest-fit53-transport-v1','identity':identity})),'path':REMOTE+'/inputs/robust_f32.safetensors','expected_sha256':sha(parent),'identity':identity,'training':{'policy':'inference_only'},'maximum_update_l2_norm':0.02,'members':members}
put('PATCH_REQUEST.private.json',request)
put('PATCH_BOUNDS.json',{'edited_words':147,'head_words':head_counts,'exact_squared_norm':str(norm),'mathematical_radius':'1/50','native_radius_f64_hex':float(.02).hex(),'strictly_inside_mathematical_radius':norm<F(1,2500),'source_model_unchanged':True,'old_ridge_response_reused':False})
client=Path('/tmp/wsp2a7-native-mcp-hia-route/mcp_fixture_client.py').read_bytes();assert sha(client)=='c5df7c6d9c6291eb1e9f30cd346919db356bd5cdcfea34823aebc2e469a94650';put('mcp_fixture_client.py',client)
print(json.dumps({'root':str(OUT),'members':len(members),'edited_words':147,'norm_squared':str(norm),'input_files':len(list((OUT/'inputs').rglob('*'))),'new_actor_calls':0}))
