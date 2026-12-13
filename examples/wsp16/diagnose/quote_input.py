"""Generate compact private quote-check input, with same-hour paid controls."""
import json,sys,hashlib
from pathlib import Path
import numpy as np
def prepare(source,requests):
    if hashlib.sha256(source.read_bytes()).hexdigest()!="d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a":
        raise ValueError("sample mismatch")
    selected={r["decision_ms"]for r in json.loads(requests.read_text())}
    z=np.load(source)
    times=z["T_t"];idx=z["T_ix"];pay=z["T_pay"][idx]
    controls=set()
    for q in sorted(selected):
        mask=(times[idx]//3600000==q//3600000)&np.all(np.isfinite(pay),axis=(1,2))
        if mask.any():
            possible=times[idx][mask]
            controls.add(int(possible[np.argmin(abs(possible-q))]))
    data=[]
    for i,q in enumerate(times[idx].tolist()):
        if q not in selected|controls:continue
        values=[None if not np.isfinite(x)else [round(x*1e8),round(c*1e8)]for x,c in pay[i]]
        data.append([q,q-int(z["T_age"][i]),int(q in selected),values])
    if len(data)!=len(selected|controls):raise ValueError("intent coverage")
    return data

if __name__=="__main__":print(json.dumps(prepare(*map(Path,sys.argv[1:])),separators=(",",":")))
