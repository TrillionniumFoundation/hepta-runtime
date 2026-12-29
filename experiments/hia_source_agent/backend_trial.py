# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover, rebuild and independently compare complete HIA compiler images."""
import argparse
import asyncio
import base64
from contextlib import asynccontextmanager
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

D = Path(__file__).resolve().parent
GUIDE,PLAN,BUILD,READ=("hia_backend_"+n for n in ("guide","plan","rebuild","read"))
NAMES=["bootstrap","compiler","wide","full","both"]
MIB=1048576

def digest(b):
    return sha256(b).hexdigest()


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def need(cond, message):
    if not cond:
        raise AssertionError(message)


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(D/"backend.py"), "--hepta", str(opts.hepta),
            "--standalone",str(opts.standalone),"--profile",str(opts.profile), "--transport", mode]
    with TemporaryDirectory() as tmp:
        env = {"PATH":"/usr/bin:/bin", "LC_ALL":"C", "HOME":tmp, "TMPDIR":tmp}
        if mode == "json":
            proc = await asyncio.create_subprocess_exec(
                sys.executable, *args, cwd=tmp, env=env, limit=14*MIB,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
            async def send(name, args):
                proc.stdin.write(wire(dict(tool=name, arguments=args))+b"\n")
                await proc.stdin.drain()
                line = await asyncio.wait_for(proc.stdout.readline(), timeout=1200)
                value = json.loads(line)
                need(wire(value)+b"\n" == line, "line encoding")
                return value
            try:
                yield send
            finally:
                proc.stdin.close()
                need(await asyncio.wait_for(proc.wait(),timeout=10) == 0, "shutdown")
        else:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            conf = StdioServerParameters(command=sys.executable, args=args, cwd=tmp, env=env)
            async with stdio_client(conf) as streams, ClientSession(*streams) as client:
                await client.initialize()
                catalog = (await client.list_tools()).tools
                need([c.name for c in catalog] == [GUIDE, PLAN, BUILD, READ], "catalog")
                need(all(c.annotations.readOnlyHint==(c.name!=BUILD) and not c.annotations.destructiveHint
                         and not c.annotations.openWorldHint for c in catalog), "annotations")
                async def send(name, args):
                    response = await client.call_tool(name, args)
                    result = response.structuredContent
                    need(response.isError != result["ok"] and
                         response.content[0].text.encode() == wire(result), "RPC reply")
                    return result
                yield send



async def trial(opts):
    mode=opts.transport
    selected=opts.recipes
    count=refused=0
    outcomes={}
    plans={}
    chunks=0
    async def call(name,args,reason=None):
        nonlocal count,refused
        result=await send(name,args)
        count+=1
        if reason:
            need(result==dict(ok=False,error=reason),(name,reason,result.get("error")))
            refused+=1
            return
        need(result.get("ok") is True,(name,result.get("error")))
        return result["result"]

    async with connect(opts,mode) as send:
        guide=await call(GUIDE,{})
        need(sorted(guide["recipes"])==sorted(NAMES) and guide["steps"]==[PLAN,BUILD,READ],"guide")
        for recipe in NAMES:
            plan=await call(PLAN,dict(recipe=recipe))
            tag=plan.pop("plan_sha256")
            need(tag==digest(wire(plan)),"independent plan")
            plan["plan_sha256"]=tag
            plans[recipe]=plan
        await call(PLAN,{"recipe":"unknown"},"unknown_recipe")
        await call(PLAN,{"recipe":"full","source":"x"},"fields")
        await call(BUILD,dict(recipe="full",plan_sha256=plans["wide"]["plan_sha256"]),"stale_plan")
        request=dict(plan_sha256=plans["both"]["plan_sha256"],image_sha256=plans["both"]["image_sha256"],chunk=0)
        await call(READ,request,"no_artifact")
        previous=None
        for recipe in selected:
            plan=plans[recipe]
            tag=plan["plan_sha256"]
            result=await call(BUILD,dict(recipe=recipe,plan_sha256=tag))
            if previous:
                await call(READ,previous,"artifact_identity")
            record=result["checks"]
            need(record["source_sha256"]==plan["source_sha256"] and record["core_sha256"]==plan["core_sha256"],
                 "source/core")
            need(result["plan_sha256"]==tag and result["image_sha256"]==plan["image_sha256"],"artifact")
            need(not any(result[k] for k in ("installed","rebuilt_image_executed","machine_equivalence_proved")),"claims")
            previous=dict(plan_sha256=tag,image_sha256=plan["image_sha256"],chunk=0)
            await call(READ,dict(previous,chunk=True),"chunk_range")
            await call(READ,dict(previous,chunk=-1),"chunk_range")
            await call(READ,dict(previous,chunk=result["chunks"]),"chunk_range")
            await call(READ,dict(previous,image_sha256="0"*64),"artifact_identity")
            await call(READ,dict(previous,plan_sha256="0"*64),"artifact_identity")
            await call(BUILD,dict(recipe=recipe,plan_sha256="0"*64),"stale_plan")
            parts={}
            for i in reversed(range(result["chunks"])):
                part=await call(READ,dict(previous,chunk=i))
                need(part["chunk"]==i and part["offset"]==i*plan["chunk_bytes"] and
                     part["eof"]==(i==result["chunks"]-1),"index")
                data=base64.b64decode(part["data_base64"],validate=True)
                need(len(data)==min(plan["chunk_bytes"],result["image_bytes"]-part["offset"]) and
                     digest(data)==part["chunk_sha256"],"chunk")
                parts[i]=data
                chunks+=1
            need(digest(parts[0])==(await call(READ,previous))["chunk_sha256"],"read again")
            artifact=b"".join(parts[i] for i in range(len(parts)))
            image_path=opts.dual/"both" if recipe=="both" else opts.profile/("seed" if recipe=="bootstrap" else recipe)
            need(artifact==image_path.read_bytes() and len(artifact)==result["image_bytes"] and
                 digest(artifact)==plan["image_sha256"],"independent build")
            outcomes[recipe]=dict(report=digest(wire(result)),plan=tag,functions=record["functions"],
                  imports=record["imports"],calls=record["calls"],groups=len(record["groups"]),
                  image_sha256=digest(artifact),bytes=len(artifact),chunks=len(parts))
            print(recipe,count,len(artifact),file=sys.stderr,flush=True)
    async with connect(opts,mode) as send:
        await call(READ,previous,"no_artifact")
        for recipe in selected:
            need(await call(PLAN,dict(recipe=recipe))==plans[recipe],"cold restart")
    return dict(schema="hepta.runtime.hia-backend-trial.v1",sessions=2,recipes=selected,images=outcomes,
                requested=count,refused=refused,successful=count-refused,downloaded_chunks=chunks,
                guide=digest(wire(guide)),driver=digest(Path(__file__).read_bytes()),
                service=digest((D/"backend.py").read_bytes()),client_executed_images=False)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for opt in ("hepta","standalone","profile","dual"):
        parser.add_argument("--"+opt,type=lambda p:Path(p).resolve(strict=True),required=True)
    parser.add_argument("--transport",choices=["json","mcp"],required=True)
    parser.add_argument("--recipes",choices=NAMES,nargs="+",default=NAMES)
    opts=parser.parse_args()
    need(len(set(opts.recipes))==len(opts.recipes),"repeated recipe")
    print(json.dumps(asyncio.run(trial(opts)),indent=2,sort_keys=True))
