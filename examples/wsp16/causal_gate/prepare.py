"""Materialize the causal view. The forecasting program receives only this view."""
from pathlib import Path
import argparse
import base64
import gzip
import json
import numpy as np

from request import sha,require,causal,timestamps,KEYS

D = Path(__file__).resolve().parent
DT = np.dtype([("n300","<u2"),("n60","<u2"),("gap","<u4"),("late","<u4"),("ambiguous","u1")])
QUERY = "0afced4551f3d6f6b29320b14f2769150afda32e1240a0dc23a8cc4eb96d6048"
QUOTES = "7e5196142240f9cdff0b52360cb7f8e9d60bc36b9d95a67a4bf7570ff102e413"
ARCHIVE = "bf586815abb27b82673262f8ffe41417d94b84358528ab0bc963fd42c1f54100"


def parse(file):
    lines = file.read_text().splitlines()
    meta = json.loads(lines[0])
    require(meta["archive"]==ARCHIVE and meta["batch"]==QUERY and meta["issues"]=={} and
            meta["counts"]["rows"]==2569 and meta["hours"]==648,"archive pin")
    data = ""
    for line in lines[1:]:
        offset,piece = line.split()
        require(int(offset)==len(data),"transfer order")
        data += piece
    require(meta["chars"]==len(data),"transfer length")
    raw = gzip.decompress(base64.b64decode(data,validate=True))
    require(sha(raw)==meta["sha256"]==QUOTES,"quote digest")
    y = np.frombuffer(raw,DT)
    require(len(y)==2569 and not np.any(y["ambiguous"]),"quote layout")
    return np.column_stack([y[k] for k in DT.names]).astype("<i8")


def main():
    p = argparse.ArgumentParser()
    for k in ("source","view","quotes","out"):
        p.add_argument(k,type=Path)
    a = p.parse_args()
    rows = causal(a.source,a.view)
    query = timestamps(rows)
    require(sha(query)==QUERY,"timestamp pin")
    history = parse(a.quotes)
    lookup = {q:row for (q,_,_),row in zip(json.loads(query),history)}
    payload = {}
    for k in KEYS:
        x = rows[k]
        x["statistics"] = np.stack([lookup[t] for t in x["t"][x["ix"]]])
        require(np.all(x["statistics"][:,2]>=x["age"]),"last quote age")
        for key,value in x.items():
            payload[k+"_"+key] = value
    with a.out.open("xb") as f:
        np.savez_compressed(f,**payload)
    print(sha(a.out.read_bytes()))


if __name__=="__main__":
    main()
