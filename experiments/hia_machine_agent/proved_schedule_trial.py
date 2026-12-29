# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check that live Core proofs bind each candidate, offer, and reconstructed result."""
import argparse
import asyncio
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import proved_schedule_server as server
from proof_server import guide, wire, digest, require, SCOPE
from proof_trial import connect, validate, repeat

SCRIPT = "proved_schedule_server.py"
OPTIONS, PRODUCT = server.prior.OPTIONS,server.prior.PRODUCT


async def trial(mode,paths):
    root,compiler = paths
    events,counts,verified = [],Counter(),Counter()
    params = ["--hepta",root,"--compiler",compiler]
    async with connect(mode,SCRIPT,params) as (ask,catalog,info):
        if mode=="mcp":
            require([row.name for row in catalog]==[OPTIONS,PRODUCT],"catalog")

        async def call(tool,fields,status,reason=None):
            response = await ask(tool,fields)
            result = response["result"]
            require(server.prior.base.OUTPUT.is_valid(response) and response["status"]==status,
                    (status,response["status"],result.get("reason")))
            require(response["identity"]["proof_adapter"]==digest((HERE/SCRIPT).read_bytes()),"adapter")
            if reason:
                require(result==dict(reason=reason),result)
            events.append([tool,digest(wire(fields)),status,digest(wire(response))])
            counts[status]+=1
            return result

        async def offer(args):
            data = await call(OPTIONS,args,"options")
            visible = {k:v for k,v in data.items() if k not in ("offer_sha256","choices")}
            checksum = digest(wire(visible))
            require(checksum==data["offer_sha256"] and
                    all(c["offer_sha256"]==checksum for c in data["choices"]),"proved_offer")
            for row in data["plans"]:
                proof = row["scalar_proof"]
                validate(proof)
                plan = row["plan"]
                require(proof["before_core_sha256"]==data["base"]["flat_core"] and
                        proof["after_core_sha256"]==row["core"] and
                        proof["check"]["after"]==row["ops"],"candidate")
                if plan.startswith("schedule"):
                    require(proof["check"]["order"]==digest(wire(args["order"])),"schedule")
                verified[plan]+=1
            return data

        async def request(args,data,name):
            choice, = [c for c in data["choices"] if c["plan"]==name]
            row, = [r for r in data["plans"] if r["plan"]==name]
            item = await call(PRODUCT,dict(args,choice=choice),"object")
            proof = item["scalar_proof"]
            validate(proof)
            require(proof==row["scalar_proof"] and proof["after_core_sha256"]==item["target_core"]
                    and proof["check"]["target"]==item["target_sha256"] and
                    item["choice"]==choice and item["request_sha256"]==data["request_sha256"]
                    and not item["emission"]["executed"] and not item["emission"]["adopted"],"replayed")
            if name=="schedule_prune":
                first,second = item["edits"]
                require(first["target"]==second["core"]==proof["scheduled_core_sha256"],"intermediate")
            return proof

        start = await call(OPTIONS,{},"guide")
        require(start["proof_scope"]==SCOPE,"discovery")
        example = start["example"]
        require((await offer(example))["available"]==0,"proof_even_without_choices")
        demo = guide()["example"]
        args = dict(source=demo["before"],order=demo["order"],target=example["target"],max_stack=0)
        first = await offer(args)
        require(first["available"]==4,"four_plans")
        for name in ("ordered","prune","schedule"):
            await request(args,first,name)
        accepted = await request(args,first,"schedule_prune")
        previous, = [c for c in first["choices"] if c["plan"]=="schedule_prune"]
        updated = dict(args,order=[2,1,0,3,4])
        next_offer = await offer(updated)
        second = await request(updated,next_offer,"schedule_prune")
        require(second["query_sha256"]==accepted["query_sha256"] and
                second["proof_sha256"]!=accepted["proof_sha256"] and
                second["scheduled_core_sha256"]!=accepted["scheduled_core_sha256"] and
                second["after_core_sha256"]==accepted["after_core_sha256"],"same_observation_different_schedule")
        await call(PRODUCT,dict(updated,choice=previous),"rejected","stale_or_ineligible_choice")
        bad = dict(args,order=[2,0,3,4,1])
        await call(OPTIONS,bad,"rejected","order_dependency")
        await call(PRODUCT,dict(bad,choice=previous),"rejected","order_dependency")
        await call(OPTIONS,dict(args,order=[2,0,3]),"rejected","order_permutation")
        proj = dict(args,source=args["source"].replace('["answer"]','["x"]'))
        proof = await request(proj,await offer(proj),"schedule_prune")
        require(proof["check"]["after"]==0,"projection")
    return dict(requests=len(events),status=counts,plans_proved=verified,example=accepted,
                transcript=digest(wire(events))),info


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta",type=Path,required=True)
    parser.add_argument("--compiler",type=Path,required=True)
    args = parser.parse_args()
    report = asyncio.run(repeat((args.hepta.resolve(strict=True),args.compiler.resolve(strict=True)),trial))
    report.update(schema="hepta.runtime.hia-proved-schedule-test.v1",
                  files={k:digest((HERE/k).read_bytes()) for k in
                         ("proof_server.py","proof_trial.py",SCRIPT,"proved_schedule_trial.py")})
    print(json.dumps(report,indent=2,sort_keys=True))
