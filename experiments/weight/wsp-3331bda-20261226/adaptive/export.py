"""Build a non-deployed binary fixture from the sibling E6 study."""
import sys,struct,zlib,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).resolve()/'circuit_e6'))
from study import data,BASE,KEYS,np
train,root,rest,_=data(812023509)
x,legal,_=[np.vstack([a,b[:16],c[:16],b[16:48],c[16:48]]) if i!=2 else None
          for i,(a,b,c) in enumerate(zip(train,root,rest,strict=True))]
assert x.shape==(128,85) and legal.shape==(128,6) and len(set(map(tuple,x)))==128
p=BASE.network
arr=[p[k] for k in KEYS]+[x]
assert all(np.isfinite(a).all() for a in arr)
data=b''.join(a.astype('<f8').tobytes() for a in arr)+legal.astype('u1').tobytes()
assert len(data)==(4324+128*85)*8+128*6
print(hashlib.sha256(data).hexdigest())
Path(sys.argv[2]).write_bytes(zlib.compress(data,9))
