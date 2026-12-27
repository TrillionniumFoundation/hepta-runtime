"""Secondary cost analysis. No inference on held-out task quality."""
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
import math,json,sys
HERE=Path(__file__).resolve().parent


def compare(previous,current):
    old=previous["receipt"]
    new=current["receipt"]
    assert old["tape"]==new["inputs"][0]
    assert old["runtime"]==new["runtime"]
    checked={(r["case"],r["target"]):r for r in current["actor_checks"]}
    costs=[Counter(),Counter()]
    buckets=[Counter(),Counter()]
    admitted=[]
    n=0
    for a,b in zip(old["records"],new["records"][:13],strict=True):
        for k in ("case","q","required","verified","prior","actions"):
            assert a[k]==b[k]
        ok=a["required"] and a["verified"]==a["required"]
        expected=F(0)
        for x,y in zip(a["records"],b["records"],strict=True):
            assert x["target"]==y["target"] and x["allow"]==y["allowed"]
            z=checked[(b["case"],y["target"])]
            n+=1
            for bucket,r in zip(buckets,(x,y)):
                bucket[r["words"]]+=1
            if not ok:
                continue
            q=F(a["q"])
            weight=q if x["target"] else 1-q
            expected+=weight
            for c,r,total,margin in zip(costs,(x,y),(x["squared"],z["squared"]),
                                        (x["margin"],z["full_margin"])):
                c["words"]+=weight*r["words"]
                c["squared"]+=weight*F(total)
                c["radius"]+=weight*math.sqrt(F(total))
                c["margin"]+=weight*margin
        if ok:
            assert expected==1
            admitted.append(a["case"])
    records={}
    for name,c,counts in zip(("sparse","reserve"),costs,buckets):
        records[name]={"probed_support":{str(k):v for k,v in counts.items()},
                       "expected_on_admitted":{k:float(v/len(admitted)) for k,v in c.items()}}
    times=new["benchmark"]
    ratios={key:times["sparse_memory"]["median_cpu_us"]/d["median_cpu_us"]
            for key,d in times.items() if key!="sparse_memory"}
    return dict(admitted=admitted,proposals=n,costs=records,median_cpu_ratio=ratios,
                previous_upper_median_roundtrip_ms=old["median_roundtrip_ms"])


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    res=compare(json.loads((HERE.parent/"sparse_runtime"/"result.json").read_bytes()),
                json.loads((HERE/"result.json").read_bytes()))
    if "--check" in sys.argv:
        assert res==json.loads((HERE/"costs.json").read_bytes())
        print("cost check OK")
    else:
        print(json.dumps(res,sort_keys=True,indent=1,allow_nan=False))
