"""Exactly one existing WSP29 numeric_lp call after a supervised READY/GO boundary."""
from pathlib import Path
from fractions import Fraction as F
import argparse
import gzip
import json
import os
import sys
from common import bound, parse, sha, write

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ("protocol","input","output"):
        ap.add_argument("--"+name,type=Path,required=True)
    ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--input-sha256",required=True)
    args=ap.parse_args()
    protocol=parse(bound(args.protocol,args.protocol_sha256))
    here=Path(__file__).resolve().parent
    for name,expected in protocol["source_sha256"].items():
        bound(here/name,expected)
    if protocol["schema"]!="wsp35-frozen-snapshot-belief-capacity-v1":
        raise ValueError("wrong protocol")
    if list(os.sched_getaffinity(0))!=[0]:
        raise ValueError("CPU affinity")
    import numpy as np
    import scipy
    import certificate as cert
    import diagnose
    if list(sys.version_info[:2])!=[3,12] or np.__version__!=protocol["numpy"] or scipy.__version__!=protocol["scipy"]:
        raise ValueError("numerical version")
    backend=diagnose.backend_identity()
    if backend!=protocol["backend_identity"]:
        raise ValueError("bundled HiGHS identity")
    data=parse(gzip.decompress(bound(args.input,args.input_sha256)))
    if data["protocol_sha256"]!=args.protocol_sha256 or data["law"]!="independent" or data["width"]!=49:
        raise ValueError("input binding")
    G=[tuple(F(v) for v in row) for row in data["G"]]
    cert.check_rows(G,49)
    if len(G)!=1004 or cert.digest(data["G"])!=data["exact_G_sha256"]:
        raise ValueError("fixed independent G")
    called=0
    def before_solve():
        nonlocal called
        called+=1
        if called!=1:
            raise ValueError("single numerical call budget")
        print(json.dumps(dict(event="READY",law="independent",rows=len(G),width=49,
            exact_G_sha256=data["exact_G_sha256"],input_sha256=args.input_sha256,
            backend_identity=backend),sort_keys=True),flush=True)
        line=sys.stdin.buffer.readline(4097)
        if len(line)>4096 or parse(line)!=dict(event="GO",input_sha256=args.input_sha256):
            raise ValueError("missing exact numerical-call release")
    beta,marginals,search=diagnose.numeric_lp(G,49,protocol["solver_options"],before_solve)
    if called!=1 or search["solver_calls"]!=1:
        raise ValueError("actual call counter")
    result=dict(schema="wsp35-one-numerical-result-v1",protocol_sha256=args.protocol_sha256,
        input_sha256=args.input_sha256,exact_G_sha256=data["exact_G_sha256"],
        beta_hex=None if beta is None else [float(v).hex() for v in beta],
        marginals_hex=None if marginals is None else [float(v).hex() for v in marginals],
        solver=search,backend_identity=backend)
    write(args.output,result)
    raw=args.output.read_bytes()
    print(json.dumps(dict(event="RESULT",bytes=len(raw),sha256=sha(raw),
        solver_calls=1),sort_keys=True),flush=True)

if __name__=="__main__":
    main()
