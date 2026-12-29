# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise cold discovery, source-to-object replay, plan choice and stale choices."""
import asyncio
from collections import Counter
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from example import connect, digest, need, options, verify_product, wire
import server


def fanout(word,duplicates):
    values = ["term"+str(i) for i in range(20)]
    lines = ["hia-asm.v2 hepta.hia.program.v8 multiple","exports(compute)",
             f"fn compute(x:{word},y:{word}) -> ({word}) effects() entry(begin)","block begin(*)"]
    for i,k in enumerate(values):
        left = "x" if duplicates or not i else values[i-1]
        lines.append(f"  {k}:{word} = bit.xor({left},y)")
    prior = values[0]
    for i,k in enumerate(values[1:]):
        label = "total"+str(i)
        lines.append(f"  {label}:{word} = int.sub.wrap({prior},{k})")
        prior = label
    return "\n".join(lines+[f"  ret({prior})","end",""])


async def exercise(args,mode,old):
    transcript,choices,products = [],[],[]
    counts = Counter()
    async with connect(args,mode) as (send,names,metadata):
        options_name,product_name = names

        async def ask(name,fields,status):
            out = await send(name,fields)
            need(server.OUTPUT.is_valid(out) and out["status"]==status and
                 out["identity"]["server"]==digest((HERE/"server.py").read_bytes()),
                 (status,out["status"],out["result"].get("reason")))
            counts[status] += 1
            transcript.append([name,digest(wire(fields)),digest(wire(out))])
            return out["result"]

        async def plans(fields):
            result = await ask(options_name,fields,"options")
            opts = result["choices"]
            need(result["available"]==len(opts) and
                 result["source_sha256"]==digest(fields["source"].encode()),"source binding")
            for c in opts:
                index = len(choices)
                if old is not None:
                    need(c==old[index],"stale cold selection")
                    c = old[index]
                choices.append(c)
                item = await ask(product_name,dict(fields,choice=c),"object")
                obj = verify_product(item)
                record = next(r for r in result["plans"] if r["plan"]==c["plan"])
                evidence = item["emission"]
                need(evidence["proof"]["text_bytes"]==record["text_bytes"] and record["eligible"]
                     and evidence["core"]==record["core"] and evidence["stack_limit"]==fields["max_stack"]
                     and evidence["proof"].get("frame_bytes",0)==record["stack_bytes"]
                     and record["stack_bytes"]<=fields["max_stack"] and
                     (item["sharing"] is not None)==(c["plan"]=="share"),"rechecked choice")
                products.append([c["plan"],digest(obj),record["text_bytes"],record["stack_bytes"]])
            return result

        intro = await ask(options_name,{},"guide")
        example = intro["example"]
        case = await plans(example)
        need([p["text_bytes"] for p in case["plans"]]==[16,13],"guide plans")
        selected = case["choices"][1]
        for arg in (dict(example,source=example["source"]+"# edit\n"),dict(example,max_stack=8)):
            reject = await ask(product_name,dict(arg,choice=selected),"rejected")
            need(reject["reason"]=="stale_or_ineligible_choice","wrong stale reason")
        for k,v in (("plan","ordered"),("offer_sha256","f"*64),("object_sha256","0"*64)):
            wrong = dict(selected,**{k:v})
            await ask(product_name,dict(example,choice=wrong),"rejected")
        for change in (dict(target="linux-aarch64"),dict(max_stack=-1),dict(max_stack=True),
                       dict(max_stack=65537),dict(source="wrong"),dict(helper="absent"),
                       dict(source=example["source"].replace("int.add.wrap","int.add.checked"))):
            await ask(options_name,dict(example,**change),"rejected")
        declined = []
        for word in intro["types"]:
            duplicate = dict(example,source=fanout(word,True))
            shared = await plans(duplicate)
            need([r["plan"] for r in shared["choices"]]==["share"],"zero stack helps sharing")
            need([r["ops"] for r in shared["plans"]]==[39,20],"expression sharing")
            plain = dict(example,source=fanout(word,False))
            constrained = await plans(plain)
            need(not constrained["choices"],"no implicit relaxation")
            peak = max(p["stack_bytes"] for p in constrained["plans"])
            relaxed = await plans(dict(plain,max_stack=peak))
            need(len(relaxed["choices"])==2 and peak>0,"positive budget")
            await ask(product_name,dict(plain,choice=relaxed["choices"][0]),"rejected")
            declined.append([word,peak,shared["plans"][0]["stack_bytes"]])

        grouped = (args.hepta/"examples/hia_selfhost_capacity/live/grouped.v4.fixture").read_bytes()
        need(digest(grouped)=="27e5a109f5a39ba9a95be9dc59211fb3cba68de84a53ed59c1123322dcac65d9",
             "grouped fixture")
        pair = dict(example,source=grouped.decode())
        await ask(options_name,pair,"rejected")
        result = await plans(dict(pair,helper="combine"))
        need(result["base"]["expansion"]["width"]==124 and
             {p["text_bytes"] for p in result["plans"]}=={373},"grouped edit")
        need(len(set(c["object_sha256"] for c in result["choices"]))==1,"equal products retained")
        need(old is None or choices==old,"selection identity")
    result = dict(status=counts,requests=len(transcript),products=len(products),
                  distinct_objects=len({v[1] for v in products}),workloads=declined,
                  guard_cases="max_stack zero, exact, changed and outside profile",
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
    return dict(schema="hepta.runtime.hia-machine.checks.v1",hepta=server.REVISION,
                sessions=4,requests=4*baseline["requests"],per_session=baseline,
                identical_after_restart=True,protocols=protocols,
                executed_requested_function=False,adopted=False,
                files={f:digest((HERE/f).read_bytes()) for f in ("server.py","example.py","trial.py")})


if __name__=="__main__":
    print(json.dumps(asyncio.run(run(options(test=True))),indent=2,sort_keys=True))
