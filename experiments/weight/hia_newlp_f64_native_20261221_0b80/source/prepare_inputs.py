"""Copy frozen177 inputs; no real gate/model/DP evaluation. Four tiny scalar fixtures."""
from pathlib import Path
import ast, ctypes, gzip, hashlib, json, math, os, struct, sys, time, zipfile
ROOT=Path(__file__).resolve().parents[1]
REAL=Path('/workspace/scratch/0b80cd98f64f/root_aware_edit')
RELOCATION={'/workspace/scratch/601614ff46a5/root_wsp_v57_recovery/envelope177_original_recovery/Hepta_Sole_E6_Fixed177_Complete_Original_OUTPUTS_20261220.private.zip': '/tmp/wsp601614-root-e6-retained-copy-v61/Hepta_Sole_E6_Fixed177_Complete_Original_OUTPUTS_20261220.private.zip'}

def need(ok,msg):
 if not ok:raise ValueError(msg)
def identity(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def read(p,pin=None):
 p=Path(RELOCATION.get(str(p),str(p)));before=p.stat();b=p.read_bytes();after=p.stat()
 need((before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns),'stable input')
 if pin is not None:need(identity(b)==pin,'original pin '+str(p))
 return b
def save(name,b):
 p=ROOT/name;p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(b)
 need(p.read_bytes()==b,'prepared full readback');return {'path':str(p),**identity(b)}
def jb(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()

def main():
 start=time.process_time_ns();wall=time.monotonic_ns();sys.path.insert(0,str(ROOT/'source'))
 from generate import MAGIC,OUT_MAGIC,IN_RECORD,OUT_RECORD
 protocol_raw=read(REAL/'EVALUATION_PROTOCOL.json');p=json.loads(protocol_raw)
 for path,pin in p['inputs'].items():read(path,pin)
 p['e6_archive']=RELOCATION.get(p['e6_archive'],p['e6_archive'])
 index_raw=read(p['index']);index=json.loads(index_raw)['cases'];need(len(index)==177,'all177')
 output_manifest_raw=read(Path(p['output'])/'OUTPUT_MANIFEST.json');output_pins={r['path']:{k:r[k] for k in ('bytes','sha256')} for r in json.loads(output_manifest_raw)}
 summary_path=Path(p['output'])/'ALL_CASE_SUMMARIES.json';summary_raw=read(summary_path,output_pins[str(summary_path)]);summaries=json.loads(summary_raw)
 previous_raw=read(p['previous_outputs']);previous_pins={r['path']:{k:r[k] for k in ('bytes','sha256')} for r in json.loads(previous_raw)}
 param=read(p['parameters']['lp_linf']);need(identity(param)=={'bytes':696,'sha256':'145bd594ca6072789b31e08791abdbeebea298f9fa9cadc3c1dede7962b98c67'},'same frozen newLP')
 need(read(REAL/'lp_linf_PARAMETERS.f64le')==param and struct.unpack_from('<Q',param,688)[0]==0x3ff0000000000000,'root copy and alpha1')
 save('inputs/LP_PARAMETERS.f64le',param)
 for name,b in [('EVALUATION_PROTOCOL.json',protocol_raw),('INPUT_INDEX.json',index_raw),('OUTPUT_MANIFEST.json',output_manifest_raw),('SAVED_SUMMARIES.json',summary_raw),('PREVIOUS_OUTPUT_MANIFEST.json',previous_raw)]:save('binding/'+name,b)
 sources={'evaluation_protocol':{'path':str(REAL/'EVALUATION_PROTOCOL.json'),**identity(protocol_raw)},'gate_core':{'path':p['gate_core'],**identity(read(p['gate_core']))},'world_archive':{'path':p['world_archive'],**identity(read(p['world_archive']))},'e6_archive':{'path':p['e6_archive'],**identity(read(p['e6_archive']))}}
 cases=[];nall=0;activeall=0
 with zipfile.ZipFile(p['world_archive']) as wz,zipfile.ZipFile(p['e6_archive']) as ez:
  for c,s in zip(index,summaries):
   need(c['ordinal']==s['ordinal'] and c['case_id']==s['case_id'] and c['states']==s['states'],'same complete case order')
   n=c['states'];prefix=str(c['ordinal']).zfill(3)+'_'+c['case_id'];need(1<=n<=5461,'native cap')
   wraw=wz.read(c['world_entry']);need(identity(wraw)==c['world_pin'],'world member');world=json.loads(gzip.decompress(wraw))
   fr=ez.read(c['e6_forward_entry']);need(identity(fr)==c['e6_forward_pin'] and len(fr)==n*400,'saved actualE6 forward')
   xp=Path(p['previous_bulk'])/prefix/'X85.f64le.gz';xgz=read(xp,previous_pins[str(xp)]);xs=gzip.decompress(xgz);need(len(xs)==n*680,'saved X85')
   qp=Path(p['output'])/prefix/'lp_linf_Q6.f64le.gz';qgz=read(qp,output_pins[str(qp)]);qs=gzip.decompress(qgz);need(len(qs)==n*48,'saved actualnewLP Q6')
   ap=Path(p['output'])/prefix/'lp_linf_ACTIONS.u8';actions=read(ap,output_pins[str(ap)]);need(len(actions)==n,'saved actualnewLP action')
   wire=bytearray(struct.pack('<8Q',MAGIC,1,n,696,IN_RECORD,OUT_RECORD,85,0)+param)
   for i,mask in enumerate(world['masks']):
    need(len(mask)==6 and all(type(x)is bool for x in mask),'boolean legalmask')
    maskword=sum(int(x)<<j for j,x in enumerate(mask));need(1<=maskword<=63,'nonempty legalmask')
    x=xs[i*680:(i+1)*680];q=fr[i*400:i*400+48]
    need(all(math.isfinite(v) for v in struct.unpack('<91d',x+q)),'allfinite frozen row')
    wire.extend(x+q+struct.pack('<Q',maskword))
   need(len(wire)==760+n*736,'complete packedwire')
   prefix2='inputs/'+str(c['ordinal']).zfill(3)
   wpin=save(prefix2+'.wire.gz',gzip.compress(bytes(wire),mtime=0));qpin=save(prefix2+'.expected_Q6.gz',qgz);apin=save(prefix2+'.expected_ACTIONS.u8',actions)
   a=s['arms']['lp_linf'];activeall+=a['activated_states'];nall+=n
   cases.append({'name':prefix,'kind':'frozen177','states':n,'wire':wpin,'wire_logical':identity(bytes(wire)),'output_bytes':64+n*1440,'status':0,'expected_q':qpin,'expected_q_logical':identity(qs),'expected_actions':apin,'expected_trace_sha256':a['gate_trace_sha256'],'expected_active':a['activated_states'],'original_inputs':{'X85_gzip':{'path':str(xp),**identity(xgz)},'X85_logical':identity(xs),'parent_forward':c['e6_forward_pin'],'world':c['world_pin'],'newLP_Q6_gzip':{'path':str(qp),**identity(qgz)},'newLP_actions':{'path':str(ap),**identity(actions)}}})
 need(nall==76984,'full76984states');need(ctypes.CDLL(None).fegetround()==0,'fixture RNE')
 tiny=[]
 def fixture(name,ds,xs,qs,mask,roundmode=0):
  direction=list(ds)+[0.]*(86-len(ds));x=list(xs)+[0.]*(85-len(xs));param=struct.pack('<87d',*(direction+[1.]));parent=struct.pack('<6d',*qs)
  w=struct.pack('<8Q',MAGIC,1,1,696,736,1440,85,0)+param+struct.pack('<85d',*x)+parent+struct.pack('<Q',mask)
  z=0.;trace=bytearray()
  for u,v in zip(direction[:85],x):
   t=u*v;trace.extend(struct.pack('<d',t));z=z+t;trace.extend(struct.pack('<d',z))
  z=z+direction[85];trace.extend(struct.pack('<d',z));active=int(z>0.)
  q=list(qs)
  if active:q[1]=q[1]+1.*z
  legal=[i for i in range(6) if mask>>i&1];best=legal[0]
  for i in legal[1:]:
   if q[i]>q[best]:best=i
  qraw=parent if not active else parent[:8]+struct.pack('<d',q[1])+parent[16:]
  expected=struct.pack('<8Q',OUT_MAGIC,1,1,1440,active,85,171,1)+qraw+struct.pack('<dQQ',z,best,active)+trace
  need(len(expected)==1504,'fixture output extent');tiny.append((name,w,expected,0,roundmode))
 fixture('ordered_cancellation',[1.,1.,1.]+[0.]*82+[.5],[2.**53,1.,-2.**53],[-0.,-.5,0.,-2.,-.25,0.],38,0x400)
 fixture('gradual_subnormal',[.5],[float.fromhex('0x1p-1022')],[0.,-0.,-1.,-2.,-3.,-4.],63,0x800)
 fixture('inactive_signed_zero',[-1.],[1.],[-0.,0.,-1.,-2.,-3.,-4.],3)
 fixture('zero_dot_first_tie',[-0.]+[0.]*84+[-0.],[1.],[-0.,0.,-1.,-2.,-3.,-4.],3)
 seed=bytearray(tiny[0][1]);a5=b'\xa5'*1504
 w=bytearray(seed);struct.pack_into('<Q',w,64,0x7ff8000000000001);tiny.append(('reject_nan_parameter',bytes(w),a5,4,0))
 w=bytearray(seed);struct.pack_into('<Q',w,752,0);tiny.append(('reject_alpha_zero',bytes(w),a5,5,0))
 w=bytearray(seed);struct.pack_into('<Q',w,760,0x7ff0000000000000);tiny.append(('reject_infinite_input',bytes(w),a5,6,0))
 w=bytearray(seed);struct.pack_into('<Q',w,760+728,0);tiny.append(('reject_empty_mask',bytes(w),a5,7,0))
 tiny.append(('reject_short_wire',bytes(seed[:-1]),a5,1,0))
 w=bytearray(seed);struct.pack_into('<Q',w,64,0x7fefffffffffffff);struct.pack_into('<d',w,760,2.)
 partial=struct.pack('<8Q',OUT_MAGIC,1,1,1440,0,85,171,0)+b'\xa5'*1440;tiny.append(('reject_product_overflow',bytes(w),partial,8,0))
 for i,(name,w,expected,status,roundmode) in enumerate(tiny):
  cases.append({'name':name,'kind':'synthetic','states':1,'wire':save('inputs/test%02d.wire.gz'%i,gzip.compress(w,mtime=0)),'wire_logical':identity(w),'output_bytes':len(expected),'expected_output':save('inputs/test%02d.expected'%i,expected),'status':status,'ambient_round_mode':roundmode})
 save('CASES.json',jb(cases));receipt={'schema':'wsp-hia-newLP-preparation-v1','real_worlds':177,'real_states':nall,'actual_candidate_parameters':identity(read(ROOT/'inputs/LP_PARAMETERS.f64le')),'real_active_states':activeall,'real_reference_gate_calls':0,'parent_Actor_calls':0,'value_DP_calls':0,'tiny_reference_gate_calls':4,'synthetic_native_cases':len(tiny),'compiler_calls':0,'native_calls':0,'sources':sources,'CPU_ns':time.process_time_ns()-start,'wall_ns':time.monotonic_ns()-wall}
 save('PREPARATION_RESULT.json',jb(receipt));print(json.dumps(receipt),flush=True)

if __name__=='__main__':main()
