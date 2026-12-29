# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise discovery, agent reordering, resource constraints and cold replay."""
import asyncio
from collections import Counter
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from schedule_example import connect, digest, need, options, verify_product, wire, propose
import schedule_server as server


async def exercise(args,mode,old):
    transcript,choices,products = [],[],[]
    counts = Counter()
    async with connect(args,mode) as (send,names,metadata):
        options_name,product_name = names
        need(names==[server.OPTIONS,server.PRODUCT],"catalog")

        async def ask(name,fields,status,reason=None):
            out = await send(name,fields)
            need(server.base.OUTPUT.is_valid(out) and out["status"]==status and
                 out["identity"]["scheduler"]==digest((HERE/"schedule_server.py").read_bytes()),
                 (status,out["status"],out["result"].get("reason")))
            if reason is not None:
                need(out["result"].get("reason")==reason,(out["result"],reason))
            counts[status] += 1
            transcript.append([name,digest(wire(fields)),digest(wire(out))])
            return out["result"]

        async def exercise_options(fields):
            result = await ask(options_name,fields,"options")
            need(result["request_sha256"]==digest(wire(fields)) and
                 result["available"]==len(result["choices"]) and
                 result["source_sha256"]==digest(fields["source"].encode()),"offer")
            for c in result["choices"]:
                if old is not None:
                    need(c==old[len(choices)],"prior selection")
                    c = old[len(choices)]
                choices.append(c)
                item = await ask(product_name,dict(fields,choice=c),"object")
                obj = verify_product(item)
                row = next(v for v in result["plans"] if v["plan"]==c["plan"])
                emission = item["emission"]
                need(item["choice"]==c and row["eligible"] and
                     item["request_sha256"]==result["request_sha256"] and
                     item["target_core"]==emission["core"]==row["core"] and
                     row["stack_bytes"]==emission["proof"].get("frame_bytes",0) and
                     row["stack_bytes"]<=fields["max_stack"]==emission["stack_limit"] and
                     row["text_bytes"]==emission["proof"]["text_bytes"]<=result["max_text"],"receipt")
                prev = item["base"]["flat_core"]
                for edit in item["edits"]:
                    need(prev==edit["core"] and not edit["executed"] and not edit["adopted"],"edit")
                    prev = edit["target"]
                need(prev==item["target_core"],"origin")
                products.append([c["plan"],digest(obj),row["text_bytes"],row["stack_bytes"]])
            return result

        guide = await ask(options_name,{},"guide")
        first = guide["example"]
        baseline = await exercise_options(first)
        need(baseline["available"]==0 and baseline["plans"][0]["stack_bytes"]==48,"no budget")
        ids = propose(baseline["graph"])
        proposed = dict(first,order=ids)
        reduced = await exercise_options(proposed)
        need([v["text_bytes"] for v in reduced["plans"]]==[174,174,107,107] and
             [v["plan"] for v in reduced["choices"]]==["schedule","schedule_prune"],"reduced")
        selected = reduced["choices"][0]
        larger = await exercise_options(dict(proposed,max_stack=48))
        need(larger["available"]==4,"exact stack")
        too_small = await exercise_options(dict(proposed,max_text=106))
        exact = await exercise_options(dict(proposed,max_text=107))
        need((too_small["available"],exact["available"])==(0,2),"text ceiling")
        for different in (dict(max_text=107),dict(max_stack=1),dict(source=first["source"]+"# new\n"),
                          dict(order=[1,0]+ids[2:])):
            await ask(product_name,dict({**proposed,**different},choice=selected),"rejected",
                      "stale_or_ineligible_choice")
        await ask(product_name,dict(proposed,choice=dict(selected,plan="ordered")),"rejected",
                  "stale_or_ineligible_choice")
        for bad,reason in (([ids[2],*ids[:2],*ids[3:]],"order_dependency"),
                           (ids[:-1],"order_permutation"),([1]+ids[1:],"order_permutation"),
                           ([True]+ids[1:],"arguments"),([0.0]+ids[1:],"order_permutation"),
                           ([8192]+ids[1:],"arguments")):
            await ask(options_name,dict(first,order=bad),"rejected",reason)
        for patch in (dict(target="other"),dict(max_stack=True),dict(max_text=0),dict(order=[]),
                      dict(max_stack=-1),dict(file="file")):
            await ask(options_name,dict(first,**patch),"rejected","arguments")
        for word in ("u8","u32","u64","usize"):
            src = first["source"].replace("u32",word)
            # The scheduled but unpruned intermediate requires a stack. Only
            # the final object is subject to the requested resource budget.
            for name,operations in (("v1",1),("x",0)):
                raw = src.replace("ret(a11)","ret("+name+")")
                result = await exercise_options(dict(first,source=raw,order=list(range(len(ids)))))
                need(result["available"]==2 and
                     [r["ops"] for r in result["plans"] if r["eligible"]]==[operations]*2,"trim")
        need(old is None or choices==old,"cold choices")
    result = dict(status=counts,requests=len(transcript),products=len(products),
                  distinct_objects=len({v[1] for v in products}),original_text=174,scheduled_text=107,
                  original_stack=48,scheduled_stack=0,submitted_order=ids,
                  transcript=digest(wire(transcript)),ordered_products=digest(wire(products)))
    return metadata,result,choices


async def run(args):
    baseline = None
    choices = None
    protocols = {}
    for mode in ("json","mcp"):
        for _ in range(2):
            metadata,data,choices = await exercise(args,mode,choices)
            if baseline is None:
                baseline = data
            need(data==baseline and protocols.setdefault(mode,metadata)==metadata,"cold replay")
    return dict(schema="hepta.runtime.hia-schedule.checks.v1",hepta=server.REVISION,
                sessions=4,requests=4*baseline["requests"],per_session=baseline,
                identical_after_restart=True,protocols=protocols,
                executed_requested_function=False,adopted=False,
                files={f:digest((HERE/f).read_bytes()) for f in ("server.py","schedule_server.py","schedule_example.py","schedule_trial.py")})


if __name__=="__main__":
    print(json.dumps(asyncio.run(run(options(test=True))),indent=2,sort_keys=True))
