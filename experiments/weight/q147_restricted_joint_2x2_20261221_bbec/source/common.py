"""Immutable research IO, byte bindings and explicit cost records."""
import contextlib,gzip,hashlib,importlib.util,json,os,struct,sys,time
from collections import Counter
from fractions import Fraction as F
from io import BytesIO
from pathlib import Path

LAWS=('independent','learned')
BASELINES=('parent','reference_r3','e6')
TARGETS=('raw','aligned')
FITS=tuple('restricted_'+t+'_'+m for t in TARGETS for m in ('ridge','adam'))
SEEDS=(20261221,20261222,20261223)
RANDOMS=tuple('random_'+t+'_'+str(s) for t in TARGETS for s in SEEDS)
ARMS=BASELINES+FITS+RANDOMS
def need(ok,why):
 if not ok:raise ValueError(why)
def canonical(x):return (json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def file_pin(p):return {'path':str(p),**pin(Path(p).read_bytes())}
def write(p,raw):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(raw)
 return {'path':str(p),**pin(raw)}
def save(p,x):return write(p,canonical(x))
def save_gz(p,x):return write(p,gzip.compress(canonical(x),compresslevel=6,mtime=0))
def fraction_text(x):
 if isinstance(x,F):return str(x)
 if isinstance(x,dict):return {k:fraction_text(v) for k,v in x.items()}
 if isinstance(x,(list,tuple)):return [fraction_text(v) for v in x]
 return x
def obj(p):
 p=Path(p);raw=p.read_bytes();return json.loads(gzip.decompress(raw) if p.suffix=='.gz' else raw)
def checked(p,expected):
 raw=Path(p).read_bytes();need(pin(raw)=={k:expected[k] for k in ['bytes','sha256']},'input byte binding '+str(p));return raw
def load_module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
def save_npz(np,p,**arrays):
 stream=BytesIO();np.savez(stream,**arrays);return write(p,stream.getvalue())
def q147(np,model):return np.asarray([r+[b] for r,b in zip(model['network']['w2'][:3],model['network']['b2'][:3])],dtype='<f8')
def full_head(np,model):return np.asarray([r+[b] for r,b in zip(model['network']['w2'],model['network']['b2'])],dtype='<f8').reshape(196)
def encode_fraction(x):return str(x)
def fstats(values):
 values=list(values);return {'count':len(values),'negative':sum(x<0 for x in values),'zero':sum(x==0 for x in values),'positive':sum(x>0 for x in values),'minimum_exact':str(min(values)),'maximum_exact':str(max(values)),'mean_exact':str(sum(values,F(0))/len(values)),'mean_display':float(sum(values,F(0))/len(values))}
class Ledger:
 def __init__(self):self.counts=Counter();self.costs=[]
 @contextlib.contextmanager
 def block(self,name,**info):
  c=time.process_time();w=time.monotonic();ok=False
  try:yield;ok=True
  finally:self.costs.append({'name':name,**info,'completed':ok,'CPU_seconds':time.process_time()-c,'wall_seconds':time.monotonic()-w})
 def snapshot(self):return {'counts':dict(self.counts),'costs':list(self.costs)}
class Assets:
 def __init__(self,root):
  self.root=Path(root);self.receipt=obj(self.root/'ASSETS_FROZEN.json');self.cases=self.receipt['cases'];self.byid={c['case_id']:c for c in self.cases}
 def path(self,pin_or_path):
  s=pin_or_path['path'] if isinstance(pin_or_path,dict) else str(pin_or_path)
  marker='/q147_joint_2x2_preparation/'
  need(marker in s,'asset relocation boundary');return self.root/s.split(marker,1)[1]
 def read(self,p):return checked(self.path(p),p)
 def model(self,role):return json.loads(gzip.decompress(self.read(self.receipt['input_pins'][role])))
 def world(self,rec):
  world=json.loads(gzip.decompress(self.read(rec['world'])))
  need(world['root']==0 and len(world['states'])==len(world['masks'])==rec['states'],'bound root0 and complete world extent')
  return world
 def cases_for(self,role):return [c for c in self.cases if c['role']==role]
 def input(self,name):return self.read(self.receipt['input_pins'][name])
def readonly_profile(np,torch):
 from threadpoolctl import threadpool_info
 import platform,ctypes
 need(ctypes.CDLL(None).fegetround()==0,'round-to-nearest current epoch')
 return {'FE_TONEAREST':True,'python':sys.version,'executable':sys.executable,'numpy':np.__version__,'torch':torch.__version__,'machine':platform.machine(),'platform':platform.platform(),'byteorder':sys.byteorder,'numpy_core':file_pin(np._core._multiarray_umath.__file__),'torch_C':file_pin(torch._C.__file__),'threadpools':[{k:v for k,v in d.items() if k!='filepath'} for d in threadpool_info()],'libraries':[file_pin(d['filepath']) for d in threadpool_info()],'torch_threads':torch.get_num_threads()}
