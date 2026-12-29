# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check full-size Core transport and negative controls without a native build."""
import argparse
import asyncio
import json
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from proof_server import Prover, TOOL, digest, guide, require, wire
from proof_trial import connect, validate, render
from proved_schedule_server import attest


def large():
    # Reconstruct the exact input and output bytes in the archived 8,192-row trial.
    params = [dict(name=k,type="u64") for k in ("arg0","arg1")]
    rows = []
    ids = [0]

    def op(kind,a,b):
        out = "x"+str(len(rows))
        rows.append(dict(args=[a,b],attrs={},op=kind,out=[dict(name=out,type="u64")]))
        return out

    leaves = [op("int.add.wrap" if i%2 else "bit.xor","arg0","arg1") for i in range(4096)]
    result = leaves[0]
    for i,term in enumerate(leaves[1:],1):
        ids.extend((i,len(rows)))
        result = op("int.sub.wrap",result,term)
    ids.append(len(rows))
    result = op("int.add.wrap",result,"arg1")
    ret = dict(op="ret",values=[result])
    block = dict(id="start",params=params,ops=rows,term=ret)
    before = dict(blocks=[block],effects=[],entry="start",name="calculate",params=params,returns=["u64"])
    updated = [dict(op=rows[i]["op"],args=rows[i]["args"],out=rows[i]["out"],attrs={}) for i in ids]
    after = dict(name="calculate",params=params,returns=["u64"],effects=[],entry="start",
                 blocks=[dict(id="start",params=params,ops=updated,term=ret)])

    def doc(fn):
        core = dict(schema="hepta.hia.program.v8",module="ops",exports=["calculate"],functions=[fn])
        return json.dumps(core,separators=(",",":"))

    return dict(before=doc(before),after=doc(after),mode="schedule",order=ids)


def controls(root):
    prover = Prover(root)
    example = guide()["example"]
    before,after = example["before"].encode(),example["after"].encode()
    ids = example["order"]
    scheduled = render(example["before"],ids).encode()
    a,b,c = map(digest,(before,scheduled,after))
    first = dict(core=a,target=b,proof=dict(schedule=digest(wire(ids))))
    second = dict(core=b,target=c)
    edits = [first,second]

    def prove(order=ids, path=edits, end=c):
        return attest(prover,before,after,order,"schedule_prune",end,path)

    validate(prove())
    blocked = []
    for wrong,reason in ((dict(order=[2,0,3,4,1]),"dependency"),(dict(order=ids[:3]),"permutation"),
                         (dict(order=[2,1,0,3,4]),"proof_path"),(dict(end=a),"proof_destination"),
                         (dict(path=[first]),"edit_count"),(dict(path=[first,dict(second,core=a)]),"proof_path"),
                         (dict(path=[dict(first,proof=dict(schedule=digest(wire(ids[::-1])))),second]),
                          "order_receipt")):
        try:
            prove(**wrong)
        except ValueError as err:
            require(str(err)==reason,str(err))
            blocked.append(reason)
        else:
            raise ValueError(reason)
    # The actual solver runs in all successful requests. These two non-success
    # replies are simulated only to exercise the service acceptance decision.
    for result in ("sat","unknown"):
        with patch.object(prover.solver,"solve",return_value=result):
            refused = prover.handle(TOOL,example)
        require(refused["status"]=="rejected" and
                refused["result"]==dict(reason="counterexample_not_excluded"),"solver_decision")
    validate(prove())
    return dict(rejected=blocked,simulated_solver_results_refused=["sat","unknown"])


async def run(root):
    row = large()
    source = json.loads((root/"examples/hia_selfhost_capacity/live/scalar-trials.json").read_bytes())["largest"]
    require(digest(row["before"].encode())==source["source"] and
            digest(row["after"].encode())==source["target"],"archived_pair")
    records = {}
    for mode in ("json","mcp"):
        async with connect(mode,"proof_server.py",["--hepta",root]) as (ask,_,info):
            response = await ask(TOOL,row)
            require(response["status"]=="proved","large_pair")
            proof = response["result"]["proof"]
            validate(proof)
            require(proof["query_sha256"]==source["smt2"] and proof["check"]["input_bits"]==128 and
                    proof["check"]["order"]==source["order"] and proof["check"]["before"]==8192,"boundary")
            bad = dict(row,order=row["order"][:-2]+row["order"][-2:][::-1])
            refused = await ask(TOOL,bad)
            require(refused["status"]=="rejected" and refused["result"]==dict(reason="dependency"),"last_step")
            records[mode] = [digest(wire(response)),digest(wire(refused))]
    require(records["json"]==records["mcp"],"transport")
    return dict(schema="hepta.runtime.hia-core-proof-boundary.v1",script=digest(Path(__file__).read_bytes()),
                request_bytes=len(wire(dict(tool=TOOL,arguments=row)))+1,proof=proof,
                transport=records,controls=controls(root),compiled=False,executed_requested_function=False)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta",type=Path,required=True)
    args = parser.parse_args()
    print(json.dumps(asyncio.run(run(args.hepta.resolve(strict=True))),indent=2,sort_keys=True))
