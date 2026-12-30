# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Append an explicit fourth plan, preserving the original request and tie-breaking."""
from pathlib import Path
import sys
import json
import z3 as z

sys.path.insert(0,str(Path(__file__).resolve().parent))
from corpus import HERE,TARGET,FIXED,digest,dump,need,pin
from fetch import identity,derive


def collect(hepta,archive,six,kit,seed,machine,work):
    identity(archive,six,kit,seed,machine)
    sys.path[:0] = [str(archive),str(hepta),str(machine)]
    from graph import setup,select_for,query
    r = json.loads((archive/"pair.json").read_bytes())
    plans = r["plans"]+[(HERE/"balanced.hiareg").read_text()]
    records = {}
    with setup(hepta,six,kit) as c:
        from register_check import decode
        for target in c.description["verify_proposal"]["targets"]:
            report,obj = select_for(c,r["original"].encode(),r["flow"].encode(),target,plans,1)
            selection = report["selection"]
            attempts = selection["attempts"]
            need(len(attempts)==4 and attempts[0]["reason"]=="different_return","wrong proposal")
            need(all(a["proof"]=="live_u32_return" for a in attempts[1:]),"proof")
            need(selection["index"]==(3 if target.startswith("x86_64") else 1),"target choice")
            records[target] = selection
            if target==TARGET:
                need(digest(obj)==FIXED["pair"]["balanced"],target)
                need(attempts[2]["candidate_sha256"]==FIXED["pair"]["chosen"],"previous")
                words = [z.BitVec(f"v{i}",64) for i in range(2)]
                actual,_ = decode(obj,"pair",words)
                expected = derive("pair",[z.Extract(31,0,w) for w in words])
                need(query(actual!=z.ZeroExt(32,expected),words) is None,"pair vs formula")
                (work/"pair_balanced.o").write_bytes(obj)
    need(len(records)==6,"targets")
    dump(work/"choices.json",records)
    print(digest((work/"choices.json").read_bytes()))


if __name__=="__main__":
    collect(*(Path(v).resolve(strict=True) for v in sys.argv[1:]))
