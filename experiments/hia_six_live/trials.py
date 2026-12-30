# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the same three proposals on each target and test threshold and ties."""
import json
from pathlib import Path
import sys

here=Path(__file__).resolve().parent
sys.path.insert(0,str(here))
from choose import select,require,digest


def replay(home):
    sys.path.insert(0,str(home))
    from client import Client
    req=json.loads((here/"choices.json").read_bytes())
    outcomes=[]
    with Client(home,home) as c:
        for t in c.description["verify_proposal"]["targets"]:
            active={**req,"target":t}
            r,obj=select(c,active)
            wrong,adds,mul=r["attempts"]
            require(wrong["reason"]=="different_return" and "witness" in wrong,"counterexample")
            require(all(x["proof"]=="live_u32_return" for x in (adds,mul)),"both proofs")
            require(r["selected_bytes"]==min(adds["candidate_bytes"],mul["candidate_bytes"]) and
                    r["index"]==(1 if adds["candidate_bytes"]<=mul["candidate_bytes"] else 2),"selection")
            dropped,original=select(c,{**active,"minimum_saving":r["baseline_bytes"]})
            require(dropped["index"] is None and digest(original)==r["baseline_sha256"],"threshold")
            reverse,second=select(c,{**active,"plans":list(reversed(active["plans"]))})
            if adds["candidate_bytes"]!=mul["candidate_bytes"]:
                require(second==obj,"order")
            else:
                require(reverse["index"]==0,"tie")
            first=active["plans"][1]
            alternate=first.replace("add r0 r0","add r0 r1")
            tie={**active,"plans":[first,alternate]}
            left,chosen1=select(c,tie)
            right,chosen2=select(c,{**tie,"plans":[alternate,first]})
            require(left["index"]==right["index"]==0 and left["selected_bytes"]==right["selected_bytes"]
                    and chosen1!=chosen2 and all(p["proof"]=="live_u32_return" for p in left["attempts"]),
                    "stable tie with distinct opcodes")
            r.update(tie_order_verified=True,reversed_index=reverse["index"],threshold_action=dropped["action"])
            outcomes.append(r)
    require(len(outcomes)==6,"target count")
    return outcomes


if __name__=="__main__":
    print(json.dumps(replay(Path(sys.argv[1]).resolve(strict=True)),sort_keys=True,indent=2))
