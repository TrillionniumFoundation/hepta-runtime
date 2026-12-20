"""Read saved outputs only; no Actor, RNG or DP."""
from pathlib import Path
from fractions import Fraction as F
import gzip,hashlib,json,time,os
import numpy as np
R=Path(__file__).resolve().parents[1]
A=Path('/home/agent/joint196_fresh16_final_20261220_r4')
B=Path('/home/agent/joint196_fresh16_convex_law_posthoc_20261220_r2')
pins=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def read(p):
 b=p.read_bytes();pins.append({'path':str(p),'bytes':len(b),'sha256':sha(b)});return b
def known(root,name,manifest):
 b=read(root/'run'/name);assert manifest['files'][name]=={'bytes':len(b),'sha256':sha(b)};return b
def subtract(a,b):
 x=[F(int(n,16),int(d,16)) for n,d in a];y=[F(int(n,16),int(d,16)) for n,d in b]
 z=[(x[i] if i<len(x) else F(0))-(y[i] if i<len(y) else F(0)) for i in range(max(len(x),len(y)))]
 while len(z)>1 and z[-1]==0:z.pop()
 return z
def save(name,x):
 with (R/name).open('x') as f:json.dump(x,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
def main():
 wall=time.monotonic();cpu=time.process_time()
 ma=json.loads(read(A/'run/MANIFEST.json'));mbraw=read(B/'run/MANIFEST.json')
 assert sha(mbraw)=='f0deecbc0e8ac402f3aeb2943cc871d0eff144fdad90e1c7dba8a263d7881894'
 mb=json.loads(mbraw)
 for root in [A,B]:assert json.loads(read(root/'SUPERVISOR_RESULT.json'))['status']=='COMPLETE'
 changes=[];worlds=[];total=edges=0
 for wi in range(16):
  pre=f'private/world_{wi:02d}/'
  inp=json.loads(gzip.decompress(known(A,pre+'INPUTS.json.gz',ma)))
  pol=json.loads(gzip.decompress(known(B,pre+'POLYNOMIAL_VALUES.private.json.gz',mb)))
  acts={}
  for arm in ['r3','accepted_lp']:
   name=pre+arm+'_ORIGINAL_FORWARD.npz';known(A,name,ma)
   with np.load(A/'run'/name,allow_pickle=False) as z:
    acts[arm]=z['actions'].tolist();assert z['legal_masks'].tolist()==inp['masks']
   assert acts[arm]==pol['fixed_actions'][arm]
  n=len(inp['states']);total+=n
  assert pol['world']==wi and pol['root']==inp['root']
  assert pol['original_inputs_sha256']==ma['files'][pre+'INPUTS.json.gz']['sha256']
  assert pol['state_order_sha256']==sha(canon([canon(s).decode() for s in inp['states']]))
  assert len(acts['r3'])==len(acts['accepted_lp'])==n
  ds=[subtract(x,y) for x,y in zip(pol['values']['accepted_lp'],pol['values']['r3'])]
  assert len(ds)==n and all(len(d)<=8 for d in ds) and ds[inp['root']]==[F(0)]
  for law in ['learned','independent']:
   for i,row in enumerate(inp['raw_laws'][law]['edges']):
    for es in row:
     for probability,j,fee in es:
      assert j>i and inp['states'][j]['tick']>inp['states'][i]['tick'];edges+=1
  changed=[i for i,(x,y) in enumerate(zip(acts['r3'],acts['accepted_lp'])) if x!=y]
  for i in changed:
   assert inp['masks'][i][acts['r3'][i]] and inp['masks'][i][acts['accepted_lp'][i]]
   changes.append({'world':wi,'state_index':i,'tick':inp['states'][i]['tick'],'r3_action':acts['r3'][i],'lp_action':acts['accepted_lp'][i],
    'D_coefficients':[[hex(v.numerator),hex(v.denominator)] for v in ds[i]],'nonzero':ds[i]!=[F(0)],'not_root':i!=inp['root']})
  worlds.append({'world':wi,'states':n,'action_changes':changed,'root_difference_identically_zero':True,'nonzero_D_states':[i for i,d in enumerate(ds) if d!=[F(0)]]})
 assert total==6197 and len(changes)==1 and changes[0]['nonzero'] and changes[0]['not_root']
 result={'status':'SINGLE_ACTION_SPECIALIZATION_PREMISES_VERIFIED','posthoc':True,'worlds':16,'states':total,'action_difference_count':1,
  'all_root_D_zero_polynomials':True,'target_D_coefficients':changes[0]['D_coefficients'],'DAG_tick_and_index_increase':True,
  'raw_edges_inspected':edges,'saved_NPZ_containers_read':32,'saved_polynomial_files_read':16,
  'new_Actor':0,'new_DP':0,'new_polynomial_DP':0,'new_occupancy_DP':0,'new_RNG':0,
  'CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-wall,
  'conclusion':'Both frozen policies have identically zero root occupancy of their sole changed-action state for every common theta in the convex normalized-law family.',
  'scope':'Only old F64 LP versus R3 on these saved16; not a new F32 candidate or new-data claim.'}
 save('private/DETAILS.private.json',{'changes':changes,'worlds':worlds})
 save('public/RESULT.json',result);save('private/INPUT_MANIFEST.private.json',{'files':pins})
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()

