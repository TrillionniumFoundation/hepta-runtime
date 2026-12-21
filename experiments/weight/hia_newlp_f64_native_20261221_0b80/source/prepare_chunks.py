"""Pure byte partition of pinnedv1 preparations into existing1MiB ABI calls."""
from pathlib import Path
import gzip,hashlib,json,struct,time
OLD=Path('/tmp/wsp0b80-hia-residual-native-v1')
ROOT=Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def read(p):
 b=Path(p['path']).read_bytes();assert ident(b)=={k:p[k] for k in ('bytes','sha256')};return b
def save(name,b):
 p=ROOT/name
 with p.open('xb') as f:f.write(b)
 assert p.read_bytes()==b;return {'path':str(p),**ident(b)}
def main():
 c0,w0=time.process_time_ns(),time.monotonic_ns();raw=(OLD/'CASES.json').read_bytes();cases=json.loads(raw);new=[]
 for c in cases:
  wire=gzip.decompress(read(c['wire']));assert ident(wire)==c['wire_logical']
  if c['kind']=='synthetic':
   v=dict(c);v['wire']=save('inputs/'+Path(c['wire']['path']).name,read(c['wire']));v['expected_output']=save('inputs/'+Path(c['expected_output']['path']).name,read(c['expected_output']));new.append(v);continue
  n=c['states'];q=gzip.decompress(read(c['expected_q']));a=read(c['expected_actions']);assert ident(q)==c['expected_q_logical']
  count=(n+511)//512;allrows=[];allq=[];alla=[]
  for j in range(count):
   lo=j*512;hi=min(n,lo+512);m=hi-lo;w=bytearray(wire[:760]);struct.pack_into('<Q',w,16,m);w.extend(wire[760+lo*736:760+hi*736]);w=bytes(w)
   qq=q[lo*48:hi*48];aa=a[lo:hi];name=c['name']+'_chunk_'+str(j).zfill(2);prefix='inputs/'+name
   assert len(w)==760+m*736 and 64+m*1440<=1<<20
   new.append({'kind':'frozen177','name':name,'group':c['name'],'group_part':j,'group_parts':count,'original_states':n,
    'states':m,'output_bytes':64+m*1440,'status':0,'wire':save(prefix+'.wire.gz',gzip.compress(w,mtime=0)),
    'wire_logical':ident(w),'expected_q':save(prefix+'.expected_Q6.gz',gzip.compress(qq,mtime=0)),
    'expected_q_logical':ident(qq),'expected_actions':save(prefix+'.expected_ACTIONS.u8',aa),
    'expected_trace_sha256':c['expected_trace_sha256'],'expected_full_active':c['expected_active'],
    'original_frozen_case':c})
   allrows.append(w[760:]);allq.append(qq);alla.append(aa)
  assert b''.join(allrows)==wire[760:] and b''.join(allq)==q and b''.join(alla)==a
 assert len(new)==240 and sum(c['states'] for c in new if c['kind']=='frozen177')==76984
 save('CASES.json',(json.dumps(new,sort_keys=True,indent=2)+'\n').encode())
 save('inputs/LP_PARAMETERS.f64le',(OLD/'inputs/LP_PARAMETERS.f64le').read_bytes())
 rec={'schema':'wsp-native-LP-ABI-byte-chunk-preparation-v1','original_cases_identity':ident(raw),'native_chunks':230,'real_worlds':177,'real_states':76984,'synthetic_cases':10,'maximum_chunk':512,'original_rows_Q_actions_exact_byte_partition':True,'real_gate_or_model_or_DP_calls':0,'compiler_calls':0,'native_calls':0,'CPU_ns':time.process_time_ns()-c0,'wall_ns':time.monotonic_ns()-w0}
 save('CHUNK_PREPARATION_RESULT.json',(json.dumps(rec,sort_keys=True,indent=2)+'\n').encode());print(json.dumps(rec))
if __name__=='__main__':main()
