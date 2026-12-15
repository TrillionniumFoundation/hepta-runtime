"""Explicit metadata-only capture for a future prebound numerical contract."""
import argparse,json,os,resource,signal
from actor import THREAD_KEYS,numeric_profile
def main():
    p=argparse.ArgumentParser();p.add_argument("--cpu",type=int,required=True);a=p.parse_args()
    if a.cpu not in os.sched_getaffinity(0):raise ValueError("available fixed CPU required")
    os.sched_setaffinity(0,{a.cpu})
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(15)
    for k in THREAD_KEYS:os.environ[k]="1"
    import numpy as np
    print(json.dumps({"kind":"root-observed-runtime-manifest",
      "numerical_contract":numeric_profile(np,None),
      "scope":"metadata only; no model/array input/DP/solver/provider; not an OCI image digest"}))
if __name__=="__main__":main()
