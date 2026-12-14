"""Independent PyTorch check of every emitted F32 adapter on the same raw Z packet.

Usage: python verify_forward.py OUTPUT_DIR < the private source configuration.
Only aggregate numerical diagnostics leave the authorized archive host.
"""
from pathlib import Path
import os,sys,json,struct,hashlib,time
os.environ.update(OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1')
import numpy as np
import torch
from torch.nn import functional as F
from safetensors import safe_open
from safetensors.torch import load
cfg=json.load(sys.stdin);out=Path(sys.argv[1]);root=out.parent
torch.set_num_threads(1)
packet=(root/'panel02.bin').read_bytes();length=struct.unpack('<Q',packet[8:16])[0];meta=json.loads(packet[16:16+length])
x=np.frombuffer(packet[16+length:],dtype='<f4').copy().reshape(-1,768)
X=torch.from_numpy(x)
with safe_open(cfg['base'],framework='pt',device='cpu')as f:
 w1=f.get_tensor('scorer.1.weight').float();b1=f.get_tensor('scorer.1.bias').float()
 w3=f.get_tensor('scorer.3.weight').float();b3=f.get_tensor('scorer.3.bias').float()
raw=(out/'all_candidates.bin').read_bytes();n=len(raw)//9988;assert len(raw)==n*9988
native=np.fromfile(out/'all_logits.f64',dtype='<f8').reshape(n,-1,7)
report=json.loads((out/'report.json').read_bytes());source=Path(cfg['adapter']).read_bytes()
B=np.array([meta['hours'][r['slot']//4]['phase']=='B'for r in meta['records']])
spread=np.array([20000*(r['quotes'][-1][2]-r['quotes'][-1][1])/(r['quotes'][-1][2]+r['quotes'][-1][1])for r in meta['records']]);median_spread=np.median(spread[B])
def state(z):
 p=np.exp(z-z.max(-1,keepdims=True));p/=p.sum(-1,keepdims=True);d=p@np.array([-13,-6,-2,0,2,6,13]);threshold=np.median(d[B]);return 2*(d>threshold)+(spread>median_spread),d
rows=[];start=time.perf_counter()
with torch.inference_mode():
 for j in range(n):
  image=raw[j*9988:(j+1)*9988];assert hashlib.sha256(image).hexdigest()==report['candidates'][j]['sha256']
  assert image[:6912]==source[:6912]and image[-4:]==source[-4:]
  a=load(image)
  hidden=F.linear(X,w1,b1)
  hidden[:,:4]+=F.linear(F.linear(X,a['model.scorer.1.A']),a['model.scorer.1.B'])
  hidden=F.gelu(hidden,approximate='none')
  value=(F.linear(hidden,w3,b3)+F.linear(F.linear(hidden,a['model.scorer.3.A']),a['model.scorer.3.B'])).numpy().reshape(-1,7).astype(float)
  error=np.abs(value-native[j]);nt,nd=state(native[j]);tt,td=state(value)
  rows.append(dict(candidate=j,max_abs=float(error.max()),mean_abs=float(error.mean()),argmax_disagreements=int((value.argmax(-1)!=native[j].argmax(-1)).sum()),partition_disagreements=int((nt!=tt).sum()),price_expectation_max_abs=float(np.abs(nd-td).max())))
assert all(r['max_abs']<=1e-4 for r in rows)
result=dict(schema='hepta.wsp.pytorch-forward-check.v1',torch_version=torch.__version__,rows=len(native[0]),candidates=n,full_scorer=True,upstream_encoder_and_layernorm='frozen packet',backend='single-thread CPU PyTorch; independent dense GEMM and GELU',max_abs=max(r['max_abs']for r in rows),argmax_disagreements=sum(r['argmax_disagreements']for r in rows),numerical_scope='F32 reduction orders may differ; no bitwise equivalence claim',diagnostics=rows,seconds=time.perf_counter()-start)
(out/'forward_check.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
