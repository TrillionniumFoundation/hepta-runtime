"""Project previously disclosed E6 aggregates to the fixed, integer planner ABI."""
from fractions import Fraction
from hashlib import sha256
from math import ceil, floor, inf, nextafter
from pathlib import Path
import argparse
import json

SCALE = 10**9
BASE = "da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d"
# Input records are read only, no open-ended discovery or model execution.
SOURCES = (
    ("static_e6/result.json", "53e6693ade1cc3f4883ef07671e40aa717e993689ea9cb222f6bac90aa6dd091",
     ("static", "full_bias", "guarded", "decoder_only")),
    ("native_e6/separate.json", "1ce4b1e72ea9fc54b4e60b681078cb2f4b86ab6d899843de9486376f32f882da",
     ("selected", "selected_guarded", "guarded", "decoder_only")),
)


def directed(candidate, baseline, upper):
    # Buffer each reported scalar by one adjacent floating value. This controls
    # final reporting precision, not sampling error or unmodeled computation.
    toward = inf if upper else -inf
    d = Fraction(nextafter(candidate,toward))-Fraction(nextafter(baseline,-toward))
    return (ceil if upper else floor)(SCALE*d)


def row(d, label, words, unsafe):
    projected = [31, words, unsafe]
    for law in ("learned","independent"):
        tab = d["metrics"][law]
        x, parent = tab[label], tab["e6"]
        m, r, n = [directed(x[k],parent[k],upper) for k,upper in
                   (("mean",False),("pooled_CVaR95",True),("calls",True))]
        delta = (100*m - 25*r - n)/(100*SCALE)
        if not 0 < x["delta"]["J"] - delta < 2e-9:
            raise ValueError("inconsistent E6 aggregate")
        projected += [m,r,n,d["checks"][law][label]["mean_drop"],-1]
    return projected


def extract(root):
    result = []
    for name,digest,labels in SOURCES:
        raw=(root/name).read_bytes()
        if sha256(raw).hexdigest()!=digest:
            raise ValueError("unexpected aggregate digest")
        d=json.loads(raw)
        if d["receipt"]["base"]["sha256"]!=BASE or d["restored"] is not True:
            raise ValueError("wrong parent or restoration record")
        if labels[0]=="static":
            bad=[d["static"]["violation"],d["full_bias"]["violation"],0,0]
            changed=[d["receipt"]["changed_saved_coordinates"],3,3,0]
        else:
            # Positive counts overlap. Their maximum is a lower bound, enough
            # to reject but not an estimate of the size of their union.
            bad=[max(d["counts"]["unsafe_change"],d["counts"]["different_continuation"]),0,0,0]
            changed=[d["receipt"]["changed_saved_coordinates"]]*2+[3,0]
        rows=[row(d,label,w,u) for label,w,u in zip(labels,changed,bad,strict=True)]
        result.append(dict(source=name,sha256=digest,worlds=d["test"][1],
                           methods=labels,rows=rows))
    return dict(parent_sha256=BASE,scale=SCALE,cohorts=result)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("study_root",type=Path)
    print(json.dumps(extract(parser.parse_args().study_root),sort_keys=True,indent=2))
