# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive a postorder schedule from the returned graph without reading a language manual."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import base64
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory


def wire(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False,ensure_ascii=True).encode()


def digest(x):
    return hashlib.sha256(x).hexdigest()


def need(ok,what):
    if not ok:
        raise ValueError(what)


def options(test=False):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--hepta",type=Path,required=True)
    cli.add_argument("--compiler",type=Path,required=True)
    if not test:
        cli.add_argument("--transport",choices=("json","mcp"),default="mcp")
    return cli.parse_args()


@asynccontextmanager
async def connect(args,mode):
    server = Path(__file__).resolve().with_name("schedule_server.py")
    argv = ["-IB",str(server),"--transport",mode,"--hepta",str(args.hepta.resolve(strict=True)),
            "--compiler",str(args.compiler.resolve(strict=True))]
    env = {"PATH":"/usr/bin:/bin"}
    with TemporaryDirectory(prefix="hia-client-") as folder:
        if mode=="json":
            proc = await asyncio.create_subprocess_exec(sys.executable,*argv,env=env,cwd=folder,
                     limit=(2<<20)+2,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)
            async def request(name,fields):
                proc.stdin.write(wire(dict(tool=name,arguments=fields))+b"\n")
                await proc.stdin.drain()
                line = await asyncio.wait_for(proc.stdout.readline(),180)
                data = json.loads(line)
                need(line==wire(data)+b"\n","JSON encoding")
                return data
            try:
                yield request,["hia_schedule_options","hia_schedule_object"],{}
            finally:
                proc.stdin.close()
                need(await asyncio.wait_for(proc.wait(),60)==0 and not await proc.stdout.read(),"server exit")
        else:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            params = StdioServerParameters(command=sys.executable,args=argv,cwd=folder,env=env)
            async with stdio_client(params) as streams, ClientSession(*streams) as client:
                info = await client.initialize()
                catalog = (await client.list_tools()).tools
                need(len(catalog)==2 and all(t.annotations.readOnlyHint and
                     not t.annotations.destructiveHint and not t.annotations.openWorldHint and
                     t.annotations.idempotentHint for t in catalog),"MCP metadata")
                start, = [t.name for t in catalog if t.name in info.instructions and "{}" in t.description]
                product, = [t.name for t in catalog if "choice" in t.inputSchema.get("required",[])]
                async def request(name,fields):
                    reply = await client.call_tool(name,arguments=fields)
                    body = reply.structuredContent
                    need(isinstance(body,dict) and reply.isError==(body["status"]=="rejected")
                         and json.loads(reply.content[0].text)==body,"MCP reply")
                    return body
                yield request,[start,product],dict(sdk=version("mcp"),protocol=info.protocolVersion)


def verify_product(result):
    obj = base64.b64decode(result["object_base64"],validate=True)
    evidence = result["emission"]
    need(obj.startswith(b"\x7fELF") and len(obj)==evidence["object_bytes"] and
         digest(obj)==evidence["object_sha256"]==result["choice"]["object_sha256"] and
         not evidence["executed"] and not evidence["adopted"],"returned object")
    return obj


def propose(graph):
    """Visit operands left-first before scheduling the consumer. Include dead subgraphs."""
    rows = graph["nodes"]
    result,done = [],set()
    for root in [graph["result"],*range(len(rows))]:
        pending = [(root,False)]
        while pending:
            i,ready = pending.pop()
            if i<0 or i in done:
                continue
            _,a,b = rows[i]
            need(a<i and b<i,"acyclic graph")
            if ready:
                result.append(i)
                done.add(i)
            else:
                pending.extend([(i,True),(b,False),(a,False)])
    need(len(result)==len(rows),"all operations")
    return result


async def example(args):
    async with connect(args,args.transport) as (send,names,metadata):
        intro = await send(names[0],{})
        need(intro["status"]=="guide","tool guide")
        fields = intro["result"]["example"]
        initial = await send(names[0],fields)
        need(initial["status"]=="options","options")
        graph = initial["result"]["graph"]
        fields["order"] = propose(graph)
        offered = await send(names[0],fields)
        need(offered["status"]=="options","proposed order")
        choices = offered["result"]["choices"]
        plans = offered["result"]["plans"]
        sizes = {p["plan"]:p["text_bytes"] for p in plans}
        if not choices:
            return dict(chosen=False,plans=plans,executed=False)
        choice = min(choices,key=lambda c:sizes[c["plan"]])
        rebuilt = await send(names[1],dict(**fields,choice=choice))
        need(rebuilt["status"]=="object","reconstruction")
        data = rebuilt["result"]
        blob = verify_product(data)
        return dict(executed=False,tools=names,order=fields["order"],choice=choice,bytes=len(blob),
                    text_bytes=sizes,stack_bytes={p["plan"]:p["stack_bytes"] for p in plans},
                    initial_choices=initial["result"]["available"],metadata=metadata)


if __name__=="__main__":
    print(json.dumps(asyncio.run(example(options())),indent=2,sort_keys=True))
