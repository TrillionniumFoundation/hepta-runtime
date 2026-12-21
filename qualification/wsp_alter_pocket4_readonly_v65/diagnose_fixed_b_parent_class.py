"""SOURCE_ONLY: exact small stored-factor rank check; root admission pending.
No model, BLAS, moments, forward, optimizer, or input writes. F32 integers use
the common 2^-149 grid. The output is create-only; no retry is performed.
"""
import hashlib,itertools,json,os,stat,struct,sys,time,resource
from pathlib import Path
PARENT_SHA='52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73'
CHILD_SHA='94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
SHAPES={'model.scorer.1.A':[2,768],'model.scorer.1.B':[4,2],
 'model.scorer.3.A':[1,768],'model.scorer.3.B':[1,1],
 'model.act_head.2.A':[1,64],'model.act_head.2.B':[2,1]}
PKEYS={k for k in SHAPES if '.scorer.' in k}
COUNTS={'words':0,'minor_checks':0,'integer_products':0,'max_bits':0}
def need(x,msg):
 if not x:raise ValueError(msg)
def sha(x):return hashlib.sha256(x).hexdigest()
def unique(pairs):
 out={}
 for k,v in pairs:need(k not in out,'duplicate JSON key');out[k]=v
 return out
def read_pin(path,expected,size):
 with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as f:
  before=os.fstat(f.fileno());need(stat.S_ISREG(before.st_mode) and before.st_size==size,'regular size')
  raw=f.read(size+1);after=os.fstat(f.fileno())
 fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
 need(fields(before)==fields(after) and len(raw)==size and sha(raw)==expected,'complete stable input pin')
 return raw
def checked(x):
 COUNTS['max_bits']=max(COUNTS['max_bits'],abs(x).bit_length());need(COUNTS['max_bits']<=1113,'integer capacity')
 return x
def integer32(w):
 e,f=(w>>23)&255,w&((1<<23)-1);need(e!=255,'finite F32')
 v=f if e==0 else ((1<<23)|f)<<(e-1);COUNTS['words']+=1
 return checked(-v if w>>31 else v)
def decode(raw,keys):
 n=struct.unpack_from('<Q',raw)[0];need(n<=65536 and 8+n<=len(raw),'header bound')
 h=json.loads(raw[8:8+n],object_pairs_hook=unique);need(set(h)==keys,'factor names')
 data=raw[8+n:];out={};spans=[]
 for k,s in sorted(h.items()):
  need(set(s)=={'dtype','shape','data_offsets'} and s['dtype']=='F32' and s['shape']==SHAPES[k],'shape/dtype')
  lo,hi=s['data_offsets'];nr,nc=s['shape']
  need(type(lo) is int and type(hi) is int and 0<=lo<=hi<=len(data) and hi-lo==4*nr*nc,'extent')
  v=data[lo:hi];a=tuple(integer32(w) for w in struct.unpack('<'+str(nr*nc)+'I',v))
  out[k]=(tuple(a[i:i+nc] for i in range(0,len(a),nc)),v);spans.append((lo,hi))
 spans.sort();need(spans[0][0]==0 and spans[-1][1]==len(data) and all(a[1]==b[0] for a,b in zip(spans,spans[1:])),'complete spans')
 return out
def det(a):
 n=len(a);COUNTS['minor_checks']+=1;need(COUNTS['minor_checks']<=2048,'minor budget');s=0
 for p in itertools.permutations(range(n)):
  t=1
  for i,j in enumerate(p):
   t=checked(t*a[i][j]);COUNTS['integer_products']+=1;need(COUNTS['integer_products']<=7000,'product budget')
  parity=sum(p[i]>p[j] for i in range(n) for j in range(i+1,n))&1
  s=checked(s-t if parity else s+t)
 return s
def rank_small(a):
 for k in range(min(len(a),len(a[0])),0,-1):
  for rows in itertools.combinations(range(len(a)),k):
   for cols in itertools.combinations(range(len(a[0])),k):
    d=det(tuple(tuple(a[i][j] for j in cols) for i in rows))
    if d:return {'rank':k,'rows':list(rows),'cols':list(cols),'minor':str(d),'larger_minors_all_zero':True}
 return {'rank':0,'rows':[],'cols':[],'minor':'0','larger_minors_all_zero':True}
def rank_a(a):
 need(len(a)==2 and all(len(r)==768 for r in a),'A 2x768')
 first=next((j for j in range(768) if a[0][j] or a[1][j]),None)
 if first is None:return {'rank':0,'cols':[],'minor':'0'}
 for j in range(first+1,768):
  d=det(((a[0][first],a[0][j]),(a[1][first],a[1][j])))
  if d:return {'rank':2,'cols':[first,j],'minor':str(d),'lexicographically_first_nonzero_minor':True}
 return {'rank':1,'first_nonzero_column':first,'cols':[],'minor':'0'}

def main(argv):
 need(len(argv)==4,'parent.safetensors child.safetensors create-only-result.json')
 pp,cp,op=map(Path,argv[1:]);need(not op.exists(),'output exists: do not retry')
 start,cpu=time.monotonic(),time.process_time()
 result={'schema':'pocket4.fixed-b-parent-class-exact-diagnostic.v1','status':'STARTED',
  'scope':'Stored factors only; no guard-activation infeasibility conclusion',
  'parent_sha256':PARENT_SHA,'child_sha256':CHILD_SHA,'integer_grid':'2^-149',
  'model_forwards':0,'covariance_computations':0,'gradient_steps':0,'parameter_writes':0,'counts':COUNTS}
 code=1
 try:
  pbytes=read_pin(pp,PARENT_SHA,9572);cbytes=read_pin(cp,CHILD_SHA,9988)
  p,c=decode(pbytes,PKEYS),decode(cbytes,set(SHAPES))
  bp,bc=p['model.scorer.1.B'][0],c['model.scorer.1.B'][0]
  rp,rc,rj=rank_small(bp),rank_small(bc),rank_small(tuple(bp[i]+bc[i] for i in range(4)))
  ap,ac=rank_a(p['model.scorer.1.A'][0]),rank_a(c['model.scorer.1.A'][0])
  result['scorer.1']={'B_parent':rp,'B_current':rc,'B_parent_current_join':rj,'A_parent':ap,'A_current':ac,
   'A_word_identical':p['model.scorer.1.A'][1]==c['model.scorer.1.A'][1],
   'whole_parent_update_outside_fixed_current_B_class_proved':ap['rank']==2 and rj['rank']>rc['rank'],
   'guard_sample_infeasibility_proved':False}
  result['scorer.3']={'B_parent_nonzero':p['model.scorer.3.B'][0][0][0]!=0,
   'B_current_nonzero':c['model.scorer.3.B'][0][0][0]!=0,
   'A_word_identical':p['model.scorer.3.A'][1]==c['model.scorer.3.A'][1]}
  need(COUNTS['words']==4692,'complete word count')
  need(read_pin(pp,PARENT_SHA,9572)==pbytes and read_pin(cp,CHILD_SHA,9988)==cbytes,'unchanged inputs')
  result['status']='PASSED';code=0
 except BaseException as exc:
  result.update(status='FAILED',error_type=type(exc).__name__,error=str(exc))
 result.update(cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-start,
  max_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
 raw=(json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+'\n').encode();need(len(raw)<=32768,'output cap')
 fd=os.open(op,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 print(json.dumps({'status':result['status'],'result_bytes':len(raw),'result_sha256':sha(raw)}))
 return code
if __name__=='__main__':raise SystemExit(main(sys.argv))
