"""Produce a private timestamp-only quote query. No outcome array is opened."""
from pathlib import Path
import argparse
import hashlib
import json
import numpy as np

OLD = "d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a"
NEW = "1bc69f7c57198431b5fece813609f05d97ec54c895f57cf65a3c0481fa678e87"
KEYS = "TNDYWXZBCF"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def require(x,msg):
    if not x:
        raise ValueError(msg)


def causal(source,view):
    require(sha(source.read_bytes())==OLD and sha(view.read_bytes())==NEW,"source pin")
    old,new = [np.load(f,allow_pickle=False) for f in (source,view)]
    panels = {}
    for k in KEYS:
        z = new if k in "BCF" else old
        s = "A" if k in "ND" else k
        times,ix = [z[s+"_"+field]for field in ("t","ix")]
        keep = ((times//86400000 < 20788)==(k=="N")) if s=="A" else np.ones(len(times),bool)
        on = keep[ix]
        p = {key:z[s+"_"+key][on]for key in ("age","cost","code","post","z")}
        p.update(t=times[keep],ix=(keep.cumsum()[ix]-1)[on])
        p.update({name:z[name] for name in ("V","M","alpha","beta")})
        require(np.all(p["age"]>=0) and np.all(p["age"]<=5000),"age")
        panels[k] = p
    return panels


def timestamps(panels):
    data = sorted([int(t),int(age),k] for k,x in panels.items()
                  for t,age in zip(x["t"][x["ix"]],x["age"]))
    require(len(data)==len(set(t for t,_,_ in data))==2569,"unique events")
    return (json.dumps(data,separators=(",",":"))+"\n").encode()


def main():
    p = argparse.ArgumentParser()
    for key in ("source","view","out"):
        p.add_argument(key,type=Path)
    a = p.parse_args()
    q = timestamps(causal(a.source,a.view))
    with a.out.open("xb") as f:
        f.write(q)
    print(sha(q),len(q))


if __name__=="__main__":
    main()
