"""Exact saved H49 membership; metadata profile comparison, no model calls."""
from pathlib import Path
import hashlib,json,struct,time,traceback,os
ROOT=Path('/workspace/scratch/4f65de059a71');B=ROOT/'pocket4_audit/b49_four_case_review';M=ROOT/'b49_matched_execution_preparation';A=ROOT/'owner_inputs/b49_fixed177_value_preparation'
OUT=B/'h_coverage_v1';KEY='wsp4f65-independent-four-H49-membership-20261221-v1'
start=time.monotonic();cpu=time.process_time();pins={}
def sh(x):return hashlib.sha256(x).hexdigest()
def read(p,expected=None):
 b=p.read_bytes();d={'bytes':len(b),'sha256':sh(b)}
 if expected:assert d['sha256']==expected
 pins[str(p)]=d;return b
def obj(p,expected=None):return json.loads(read(p,expected))
def save(n,v):
 with (OUT/n).open('xb') as f:f.write((json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode());f.flush();os.fsync(f.fileno())
def main():
 old=obj(ROOT/'b49_training/private_preparation/source_reference/PREVIOUS_LOCAL_PROFILE.json','aa8ccce358b92d99a721a8ba2626ca82a3ba35c234696864c929df3ed68fe96a')
 p=obj(A/'PROTOCOL_FROZEN.json','ad5b47d354bf8e892bd54298403e48a0c8efd40e065c02b5c753b6b11a1cf633')
 before=read(A/'execution_v1/worker/NUMERIC_PROFILE_BEFORE.json');after=read(A/'execution_v1/worker/NUMERIC_PROFILE_AFTER.json');assert before==after
 new=json.loads(before);assert new==p['numeric_profile']
 pairs={'Python':(old['python'],new['Python']),'NumPy':(old['numpy'],new['NumPy']),'byteorder':(old['byteorder'],new['byteorder']),'machine':(old['machine'],new['machine']),'rounding':(old['active_fegetround'],new['rounding_mode']),'thread_environment':(old['thread_env'],new['thread_environment'])}
 assert all(a==b for a,b in pairs.values()) and old['active_rounding_verified'] is True and new['actual_threads']==1
 assert old['python_executable']==p['Python_binary']
 pools=[{k:v for k,v in pool.items() if k!='image'} for pool in old['threadpool_images']];assert pools==new['native_pools']
 dependencies={x['path']:x for x in p['numeric_dependency_pins']}
 images=[old['numpy_core'],*old['c_runtime_images'],*[x['image'] for x in old['threadpool_images']]]
 for image in images:
  current=dependencies[image['path']];assert all(current[k]==image[k] for k in ['path','bytes','sha256'])
 paired=obj(M/'inputs/PAIRED2288_RESULT.json','e8f808cfe34af37bc36e46e8b8d866babca27aa0cb25f80efbcdeaab7396b062')
 assert paired['old_H_different_words']==0 and paired['old_H_different_rows']==[] and paired['raw_world_represent_rerun'] is False and paired['old_H_or_LP_replaced'] is False
 selected=read(B/'execution_v2/SELECTED_H49_WORDS.private.bin','3ed3cded4f41c567899512438ae5c7582680bceec86813b390afa9b563baf576');ids=obj(B/'execution_v2/SELECTED_SOURCE_ROWS.private.json');assert len(selected)==1568 and len(ids)==4
 oldh=read(M/'inputs/CURRENT_H48.f64le','09503668f821fa85c051c132f5f508fdaf5c999c57f40fedc3c0e1d39f634c0f');assert len(oldh)==2288*384
 rowids=obj(M/'inputs/ROW_IDENTITIES.json','532c35ffc953b190090b15266cda62008c927a29b4ce04ea2cfd5e6e21c7e5f6')['rows'];assert len(rowids)==2288
 common=obj(M/'common_inputs_v2/COMMON_INPUTS.json','779f343b6961d034e6c718a564e93bfa288998017119090b75b695adc5a2664d');hp=common['arrays']['H.f64le'];training=read(Path(hp['path']),hp['sha256']);assert len(training)==hp['bytes']==2271*392
 positions=common['training_support_positions'];assert len(positions)==len(set(positions))==2271 and all(type(v) is int and 0<=v<2288 for v in positions)
 lookup={v:i for i,v in enumerate(positions)};bias=struct.pack('<d',1.0);results=[]
 for k,source in enumerate(ids):
  row=selected[k*392:(k+1)*392];assert sh(row)==source['H49_sha256'] and row[-8:]==bias
  matches=[i for i in range(2288) if oldh[i*384:(i+1)*384]+bias==row]
  hits=[]
  for i in matches:
   at=lookup.get(i)
   if at is not None:assert training[at*392:(at+1)*392]==row
   hits.append({'old_2288_position':i,'old_row_identity':rowids[i],'matched_2271_training_position':at})
  results.append({'case_id':source['case_id'],'state_index':source['state_index'],'H49_sha256':source['H49_sha256'],'exact_old_2288_matches':hits,'in_old_2288':bool(matches),'in_matched_2271':any(x['matched_2271_training_position'] is not None for x in hits)})
 save('INPUT_PINS.json',pins)
 return {'review_status':'PASS_EXACT_MEMBERSHIP_CHECK','rows':results,'metadata_profile_matches':list(pairs),'same_image_pins':['Python',*[x['path'] for x in images]],'profile_scope':'Common observed metadata and image pins match; schemas differ, not claiming complete OS/affinity/numeric environment equivalence.','current_before_after_profile_identical':True,'byte_comparisons':4*2288,'no_tolerance_or_approximate_match':True,'zero_calls':{'forward':0,'head':0,'Actor':0,'DP':0,'solver':0,'training':0,'native':0,'new_candidate':0},'limits':['H49-only equality is not complete raw-state/legal/terminal/label identity.','The 2271 indices are the matched objective support subset of the saved2288; no new labels/objective evaluations.','No live dependency files were rehashed; frozen image pin metadata and saved execution profiles were compared.']}

if __name__=='__main__':
 OUT.mkdir(exist_ok=False);save('CLAIM.json',{'key':KEY,'source_sha256':sh(Path(__file__).read_bytes()),'time_ns':time.time_ns()});failed=None
 try:r=main()
 except BaseException as exc:failed=exc;r={'review_status':'FAIL','error':repr(exc),'traceback':traceback.format_exc(),'zero_model_calls':True}
 r.update(key=KEY,CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-start);save('RESULT.json',r);print(json.dumps(r,sort_keys=True))
 if failed:raise SystemExit(1)
