# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Choose only among explicit agent proposals, using the six-target stdio service."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok,detail):
    if not ok:
        raise ValueError(detail)


def unique(pairs):
    obj=dict(pairs)
    require(len(obj)==len(pairs),"duplicate JSON field")
    return obj


def select(client,request):
    require(type(request) is dict and set(request)=={"source","target","minimum_saving","plans"},"fields")
    src,target,minimum,plans=(request[k] for k in ("source","target","minimum_saving","plans"))
    require(type(src) is str and 0<len(src.encode())<=65536,"source length")
    require(type(target) is str and target in client.description["verify_proposal"]["targets"],"target")
    require(type(minimum) is int and 1<=minimum<=1048576,"minimum_saving")
    require(type(plans) is list and 1<=len(plans)<=8 and
            all(type(p) is str and 0<len(p.encode())<=4096 for p in plans) and
            len(plans)==len(set(plans)),"plans")
    base,original,original_text=client.fetch(dict(mode="flow",source=src,target=target))
    attempts=[]
    winner=None
    chosen=original
    short=len(original_text)
    for i,plan in enumerate(plans):
        req=dict(target=target,source=src,objective="text_bytes",minimum_saving=minimum,proposal=plan)
        meta,obj,text=client.fetch(req,live=True)
        dec=meta["decision"]
        require(dec["baseline_sha256"]==digest(original) and dec["baseline_text"]==len(original_text),
                "inconsistent baseline")
        note={"index":i,"plan_sha256":digest(plan.encode()),"reason":dec["reason"],
              "proof_input_sha256":dec["proof_input_sha256"],"proof":dec["proof"],
              "candidate_bytes":dec["candidate_text"],"candidate_sha256":dec["candidate_sha256"]}
        if "witness" in dec:
            note["witness"]=dec["witness"]
        attempts.append(note)
        if dec["action"]=="KeepBaseline":
            require(obj==original and text==original_text,"fallback")
            continue
        require(dec["action"]=="Replace" and dec["proof"]=="live_u32_return" and
                digest(obj)==dec["candidate_sha256"] and len(text)==dec["candidate_text"] and
                len(original_text)-len(text)>=minimum,"decision")
        # An exact tie preserves the agent's order. Copy the current bytes
        # before any later call invalidates this server generation.
        if len(text)<short:
            chosen,short,winner=obj,len(text),i
    return dict(source_sha256=digest(src.encode()),target=target,minimum_saving=minimum,
                action="KeepBaseline" if winner is None else "Replace",index=winner,
                baseline_sha256=digest(original),baseline_bytes=len(original_text),
                selected_sha256=digest(chosen),selected_bytes=short,attempts=attempts,
                measured_speed=False,executed=False),chosen


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("home",type=Path,help="trusted extracted local six-target installation")
    parser.add_argument("--object",action="store_true",help="write only the selected object to stdout")
    args=parser.parse_args()
    home=args.home.resolve(strict=True)
    sys.path.insert(0,str(home))
    from client import Client
    raw=sys.stdin.buffer.read(524289)
    require(0<len(raw)<=524288,"input")
    request=json.loads(raw,object_pairs_hook=unique)
    with Client(home,home) as c:
        report,data=select(c,request)
    if args.object:
        sys.stdout.buffer.write(data)
    else:
        print(json.dumps(report,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
