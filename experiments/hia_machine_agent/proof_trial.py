# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cross-check standalone proofs across two fresh stdio sessions per transport."""
import argparse
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from importlib.metadata import version
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import proof_server as tool
from proof_server import digest, wire, require


@asynccontextmanager
async def connect(mode, script, args):
    argv = ["-IB",str(HERE/script),"--transport",mode,*map(str,args)]
    env = {"PATH":"/usr/bin:/bin"}
    with TemporaryDirectory(prefix="hia-core-client-") as folder:
        if mode == "json":
            proc = await asyncio.create_subprocess_exec(sys.executable,*argv,env=env,cwd=folder,
                     limit=(2<<20)+2,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)

            async def ask(name,fields):
                proc.stdin.write(wire(dict(tool=name,arguments=fields))+b"\n")
                await proc.stdin.drain()
                line = await asyncio.wait_for(proc.stdout.readline(),180)
                reply = json.loads(line)
                require(line == wire(reply)+b"\n","json_encoding")
                return reply
            try:
                yield ask,[],{}
            finally:
                proc.stdin.close()
                require(await asyncio.wait_for(proc.wait(),60)==0 and not await proc.stdout.read(),"exit")
        else:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            config = StdioServerParameters(command=sys.executable,args=argv,cwd=folder,env=env)
            async with stdio_client(config) as streams, ClientSession(*streams) as client:
                intro = await client.initialize()
                catalog = (await client.list_tools()).tools
                require(all(t.annotations.readOnlyHint and t.annotations.idempotentHint
                            and not t.annotations.openWorldHint and not t.annotations.destructiveHint
                            for t in catalog),"tool_metadata")

                async def ask(name,fields):
                    reply = await client.call_tool(name,arguments=fields)
                    body = reply.structuredContent
                    require(isinstance(body,dict) and reply.isError == (body["status"] == "rejected")
                            and len(reply.content)==1 and reply.content[0].text.encode()==wire(body),"sdk_result")
                    return body
                yield ask,catalog,dict(protocol=intro.protocolVersion,sdk=version("mcp"))


def validate(proof):
    bare = {k:v for k,v in proof.items() if k!="proof_sha256"}
    settings = proof["identity"]
    require(digest(wire(bare))==proof["proof_sha256"] and proof["scope"]==tool.SCOPE
            and proof["counterexample"]=="unsat" and proof["status"]=="proved"
            and settings["service_sha256"]==digest((HERE/"proof_server.py").read_bytes())
            and settings["checker_sources"]==tool.CHECKERS
            and settings["solver_config_sha256"]==digest(wire(settings["solver"]))
            and settings["solver"]["logic"]=="QF_BV" and settings["solver"]["name"]=="Z3","proof_identity")


def render(before,order,values=None):
    doc = json.loads(before)
    block = doc["functions"][0]["blocks"][0]
    if values is not None:
        block["term"]["values"] = values
    block["ops"] = [block["ops"][i] for i in order]
    return wire(doc).decode()


async def trial(mode,root):
    events, counts, proof = [], Counter(), None
    async with connect(mode,"proof_server.py",["--hepta",root]) as (ask,catalog,info):
        if mode == "mcp":
            service, = catalog
            require(service.name == tool.TOOL and service.inputSchema == tool.SPEC and
                    service.outputSchema == tool.OUTPUT and "{}" in service.description,"discovery")

        async def request(args,status,reason=None):
            result = await ask(tool.TOOL,args)
            data = result["result"]
            require(tool.REPLY.is_valid(result) and result["status"]==status,
                    (status,result["status"],data.get("reason")))
            if reason:
                require(data==dict(reason=reason),data)
            if status == "proved":
                p = data["proof"]
                validate(p)
                require(p["identity"]==result["identity"] and data["request_sha256"]==digest(wire(args))
                        and p["check"]["mode"]==args["mode"],"request")
                for field,checked in (("before","source"),("after","target")):
                    require(p["check"][checked]==digest(args[field].encode()) and
                            p[field+"_core_sha256"]==digest(wire(json.loads(args[field]))),"program")
                if "order" in args:
                    require(p["check"]["order"]==digest(wire(args["order"])),"order")
                middle = digest(render(args["before"],args["order"]).encode()) if args["mode"]=="schedule_prune" else None
                require(middle==p["scheduled_core_sha256"],"intermediate")
            events.append((digest(wire(args)),digest(wire(result))))
            counts[status] += 1
            return data

        demo = (await request({},"guide"))["example"]
        for word in ("u8","u32","u64","usize"):
            a,b = [demo[k].replace('"u8"',f'"{word}"') for k in ("before","after")]
            plan = demo["order"]
            raw = dict(before=a,after=b,order=plan,mode="schedule_prune")
            example = (await request(raw,"proved"))["proof"]
            if word=="u8":
                proof = example
            scheduled = render(a,plan)
            await request(dict(raw,mode="schedule",after=scheduled),"proved")
            await request(dict(before=scheduled,after=b,mode="prune"),"proved")
            projection = dict(raw,before=render(a,range(5),["x"]),after=render(a,[],["x"]))
            p = (await request(projection,"proved"))["proof"]
            require(p["check"]["after"]==0 and p["check"]["input_bits"]==example["check"]["input_bits"],
                    "projection")
        alternate = (await request(dict(demo,order=[2,1,0,3,4]),"proved"))["proof"]
        require(alternate["query_sha256"]==proof["query_sha256"] and
                alternate["proof_sha256"]!=proof["proof_sha256"] and
                alternate["scheduled_core_sha256"]!=proof["scheduled_core_sha256"],"different_erased_orders")
        for bad,reason in (([2,0,3,4,1],"dependency"),([2,0,3],"permutation"),([2,0,3,1,1],"permutation"),
                           ([2,0,3,1,5],"permutation"),([2,0,3,True,4],"arguments"),
                           ([2,0,3,1.0,4],"permutation"),([0,2,3,1,4],"undeclared edit")):
            await request(dict(demo,order=bad),"rejected",reason)
        await request(dict(demo,mode="prune"),"rejected","order_presence")
        await request({k:v for k,v in demo.items() if k!="order"},"rejected","order_presence")
        await request(dict(demo,after=demo["after"].replace('["sum","mix"]','["mix","sum"]')),
                      "rejected","undeclared edit")
        await request(dict(demo,after=demo["after"].replace("int.sub.wrap","int.mul.wrap")),
                      "rejected","undeclared edit")
        await request(dict(demo,before=demo["before"].replace("int.mul.wrap","int.mul.checked")),
                      "rejected","total scalar operation")
        await request(dict(demo,adopt=True),"rejected","arguments")
        await request(dict(demo,path="x"),"rejected","arguments")
    return dict(status=counts,requests=len(events),transcript=digest(wire(events)),example=proof),info


async def repeat(root,run):
    data = None
    versions = {}
    for mode in ("json","mcp"):
        for _ in range(2):
            now,meta = await run(mode,root)
            if data is None:
                data = now
            require(data==now and versions.setdefault(mode,meta)==meta,"cold_replay")
    return dict(sessions=4,requests=4*data["requests"],per_session=data,protocols=versions,
                executed_requested_function=False,identical_after_restart=True)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta",type=Path,required=True)
    args = parser.parse_args()
    report = asyncio.run(repeat(args.hepta.resolve(strict=True),trial))
    report.update(schema="hepta.runtime.hia-scalar-proof-test.v1",trial_sha256=digest(Path(__file__).read_bytes()))
    print(json.dumps(report,indent=2,sort_keys=True))
