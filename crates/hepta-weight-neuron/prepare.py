"""Bind original scorer inputs, chronological hours, quotes and settlement in one packet.

Run on the authorized archive host with the R17 configuration on stdin.
The output path is the single positional argument and must be a new file.
"""
from pathlib import Path
import sys,json,gzip,hashlib,io,struct,datetime,os
os.environ.update(OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1')
import numpy as np
cfg=json.load(sys.stdin);cache=Path(cfg['cache']);root=Path(cfg['workspace'])
sha=lambda b:hashlib.sha256(b).hexdigest()
def pin(p,h):
 b=p.read_bytes();assert sha(b)==h;return b
settled=pin(root/'private.npz',cfg['settled']);a=np.load(io.BytesIO(settled),allow_pickle=False)
manifest=pin(cache/'merged/merged.json','8158b1401ffff610e3fd720e4f2d442775a9b4f3d324b1f45f910e22f74bf21b')
doc=json.loads(manifest);base='9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204'
adapter='94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
rows=[];identities=[]
for folder,digest in [(cache,'f4d4724c28bb2a3e4af53b7e4ff44af027df5718252a2eaaba190ff235bb53ea'),(cache/'merged','3620228dfce035b4881ad0cdd42f300d9dc8f44ab41ffd104d7e331d80cab175')]:
 m=json.loads(gzip.decompress(pin(folder/'panel1248.gz',digest)))
 assert m['meta']['base']==base and m['meta']['adapter']==adapter
 assert m['inputs']==sha((folder/'inputs.json').read_bytes())
 identities.append(digest)
 for filename,s in m['blocks']:
  with np.load(io.BytesIO(pin(folder/filename,s)),allow_pickle=False)as q:
   rows.extend((int(i),x.copy())for i,x in zip(q['ix'],q['Z'],strict=True))
rows.sort(key=lambda x:x[0]);ix=np.array([r[0]for r in rows])
assert np.array_equal(ix,a['ix']) and len(rows)==935
x=np.stack([r[1]for r in rows]).astype('<f4')
assert x.shape==(935,7,768) and np.isfinite(x).all()
days={s:i for i,s in enumerate(sorted({h['day']for h in doc['days']}))}
epoch=lambda s:int(datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.timezone.utc).timestamp()*1000)
hours=[dict(day=days[h['day']],phase=h['part'],start_ms=epoch(h['day'])+int(h['start_hour'])*3600000)for h in doc['days']]
assert len(hours)==312 and all(hours[k]['start_ms']<hours[k+1]['start_ms']for k in range(311))
records=[]
for j,i in enumerate(ix):
 h=hours[int(i)//4];assert h['phase']==a['part'][j]and h['day']==days[a['day'][j]]
 quotes=a['raw'][j].tolist();assert len(quotes)==24 and all(-900000<=q[0]<=0 for q in quotes)and quotes[-1][0]==0
 pay=[[float(g),float(c)]if np.isfinite(g)and np.isfinite(c)else[None,None]for g,c in a['pay'][j]]
 records.append(dict(slot=int(i),anchor=int(a['anchor'][j]),y=int(a['y'][j,0]),quotes=quotes,pay=pay))
payload=x.tobytes()
meta=dict(schema='hepta.wsp.ndu.panel.v1',quote_clock='relative_to_anchor_ms',base_sha256=base,adapter_sha256=adapter,settled_sha256=cfg['settled'],cache_sha256=identities,manifest_sha256=sha(manifest),x_sha256=sha(payload),hours=hours,records=records)
header=json.dumps(meta,separators=(',',':'),allow_nan=False).encode()
packet=b'W18NDU01'+struct.pack('<Q',len(header))+header+payload
path=Path(sys.argv[1]);path.parent.mkdir(exist_ok=True,parents=True)
with path.open('xb')as f:f.write(packet)
print(json.dumps(dict(packet_sha256=sha(packet),bytes=len(packet),records=len(records),hours=len(hours),x_sha256=sha(payload))))
