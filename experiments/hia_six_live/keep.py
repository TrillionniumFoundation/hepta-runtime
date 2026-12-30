# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run with an isolated Python installation that does not have z3 installed."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys


def main(home):
    if importlib.util.find_spec("z3") is not None:
        raise ValueError("expected a Python environment without z3")
    sys.path.insert(0,str(home))
    from client import Client
    req=json.loads((home/"example.json").read_bytes())
    rows=[]
    with Client(home,home) as c:
        for t in c.description["verify_proposal"]["targets"]:
            kw=dict(target=t,source=req["source"],mode="flow")
            orig,base,text=c.fetch(kw)
            out,image,selected=c.fetch(dict(req,target=t),live=True)
            d=out["decision"]
            if not (image==base and selected==text and d["action"]=="KeepBaseline"
                    and d["reason"]=="proof_unavailable" and d["proof"]=="none"
                    and out["sha256"]==orig["sha256"]==sha256(base).hexdigest()):
                raise ValueError(t)
            rows.append([t,out["sha256"],d["reason"]])
    if len(rows)!=6:
        raise ValueError("target count")
    print(json.dumps(rows,indent=2))


if __name__=="__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
