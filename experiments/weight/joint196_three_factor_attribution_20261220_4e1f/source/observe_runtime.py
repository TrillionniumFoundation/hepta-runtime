"""Named numerical environment observation; imports only, no Actor/DP/RNG calls."""
from pathlib import Path
import os,json
from attribution_core import canonical,need
ROOT=Path(__file__).resolve().parent
THREAD_KEYS=("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS")
def actual():
    import numpy as np
    import scipy
    from scipy.linalg import expm
    from pinned_numeric_profile import observe,RoundingGuard
    guard=RoundingGuard()
    return observe(np,scipy,guard),guard,np
def main():
    for k in THREAD_KEYS:os.environ[k]="1"
    expected=json.loads((ROOT/"EXPECTED_NUMERIC_PROFILE.json").read_bytes())
    need(set(expected["affinity"])<=set(os.sched_getaffinity(0)),"original affinity available")
    os.sched_setaffinity(0,expected["affinity"])
    profile,guard,_=actual()
    need(canonical(profile)==canonical(expected),"same original numeric environment for cached endpoints")
    with (ROOT/"NUMERIC_PROFILE.json").open("xb") as f:f.write(canonical(profile))
    print(json.dumps({"status":"MATCHED_ORIGINAL_NUMERIC_PROFILE","Actor":0,"DP":0,"RNG":0,"affinity":profile["affinity"]}))
if __name__=="__main__":main()

