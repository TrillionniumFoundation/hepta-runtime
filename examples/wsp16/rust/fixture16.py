"""Prepare a private T/N Rust test archive. The Rust test independently pins four hashes."""
import sys
from pathlib import Path
import numpy as np
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from engine import digest,C,I,require
from replay16 import load,panel

def main(source,law_path,out):
    z=load(source)
    law=np.load(law_path,allow_pickle=False)
    require(law.shape==(2,8)and law.dtype==I and np.all(law.sum(1)==C),"Q20 endpoints")
    out.mkdir(exist_ok=True,parents=True)
    for name,w in zip(("base","proposal"),law):
        b=(w/C).astype("<f4").tobytes()
        (out/(name+".f32")).write_bytes(b)
        print(name,digest(b))
    for name in ("T","N"):
        p=panel(None,z,name)
        times=z["T_t"] if name=="T" else z["A_t"][z["A_t"]//86400000<20788]
        require(np.all(np.diff(times.reshape(-1,4),axis=1)>0),"episode order")
        b=np.r_[1602001,p.n,len(p.idx),times,p.idx,np.c_[p.h.reshape(-1,14),p.p].ravel(),
                p.rewards[:,:,:,1:].ravel()].astype(I).tobytes()
        (out/(name+".i64")).write_bytes(b)
        print(name,digest(b))

if __name__=="__main__":main(*map(Path,sys.argv[1:]))
