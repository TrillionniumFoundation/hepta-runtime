# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify all Linux file pairs and companions from two fresh bridge sessions."""
import asyncio
from collections import Counter
from importlib.metadata import version
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from base64 import b64decode, b64encode
from pair_bridge import (HEAD, PROFILE, PREFIX, CONTEXT, DIGESTS, PRODUCTS,
                         options, trusted, request, receipt, bounds, tools, load_compiler)


def review(a,gate,inspector,wd,req,built,compiler):
    products = []
    for name in PRODUCTS:
        data = built[name+"_base64"]
        a.check(type(data) is str and 0<len(data)<=88000,"extent")
        body = b64decode(data,validate=True)
        a.check(b64encode(body).decode("ascii")==data and a.pin(body)==built[name+"_sha256"],"identity")
        products.append(body)
    report = receipt(a,gate,inspector,req,products,wd,compiler)
    a.check(built["status"]=="verified" and a.encoded(report)==a.encoded(built["receipt"]),"receipt")
    return dict(zip(DIGESTS,map(a.pin,(*products,a.encoded(report))),strict=True))


async def session(opts):
    a,native = trusted(opts.hepta)
    bounds(a)
    from typed_proof_trial import source
    calls,rows,choices,logs = Counter(),[],Counter(),[]
    with TemporaryDirectory() as work:
        compiler = load_compiler(a,opts.assembler)
        _,inspector,_ = tools(a,native,compiler)
        server = StdioServerParameters(command=sys.executable,cwd=work,env={"PATH":"/usr/bin:/bin"},
            args=["-IB",str(HERE/"pair_bridge.py"),"--hepta",str(opts.hepta.resolve(strict=True)),
                  "--assembler",str(opts.assembler.resolve(strict=True))])
        async with stdio_client(server) as streams,ClientSession(*streams) as sdk:
            info = await sdk.initialize()
            catalog = [t.name for t in (await sdk.list_tools()).tools]
            a.check(catalog==[PREFIX+op for op in ("guide","inspect","build","check")],"catalog")

            async def call(op,args,reason=None):
                answer = await sdk.call_tool(PREFIX+op,args)
                obj = answer.structuredContent
                a.check(bool(answer.isError)==bool(reason) and obj and obj.get("schema")==PROFILE
                        and obj["hepta"]==HEAD and obj["inspector_sha256"]==native.PROGRAM
                        and json.loads(answer.content[0].text)==obj
                        and all(obj[k]==v for k,v in a.AUTHORITY.items()),"envelope")
                if reason:
                    a.check(obj["status"]=="rejected" and obj["reason"]==reason and
                            not any(k.endswith("_base64") for k in obj),"refusal")
                calls[reason or op] += 1
                logs.append([op,a.pin(a.encoded(args)),a.pin(a.encoded(obj))])
                return obj

            guide = await call("guide",{})
            a.check(guide["requires_confirmed_policy"] is True and guide["context"]==CONTEXT,"opt_in")
            for width in (32,64):
                for i,plan in enumerate(a.loop.proof.PLANS):
                    text = source(plan,width).decode()
                    if i%2:
                        text = a.loop.render_assembly(a.loop.assemble_program(text.encode()))
                    for mode in a.loop.base.MODES:
                        hint = await call("inspect",dict(source=text,mode=mode))
                        _,core,w,_ = a.analyze(text)
                        suggestion = hint["x86_companion_hint"]
                        expected = a.policy.verify(core,w,plan,mode,bytes.fromhex(suggestion["packet"]))
                        req = request(a,text,mode,expected["strategy"])
                        a.check(hint["status"]=="suggested" and hint["selector"]==a.policy.SELECTOR
                                and hint["policy"]==a.policy.POLICY and a.encoded(suggestion)==a.encoded(expected)
                                and a.encoded(req)==a.encoded(hint["proposed_build"]),"proposal")
                        a.check(req["width"]==width and req["plan"]==plan,"original")
                        strategy = req["strategy"]
                        choices[strategy] += 1
                        other = "split" if strategy=="serial" else "serial"
                        await call("build",dict(req,strategy=other),"policy_disagreement")
                        built = await call("build",req)
                        hashes = review(a,native,inspector,Path(work),req,built,a.pin(compiler))
                        x86 = built["receipt"]["binding"]["x86"]["object_binding"]
                        a.check(all(x86[k]==suggestion[k] for k in a.DIGESTS[:2]),"companion_forecast")
                        confirm = await call("check",dict(req,**hashes))
                        blobs = {k:v for k,v in built.items() if k.endswith("_base64")}
                        a.check(len(blobs)==4 and dict(confirm,status="verified",**blobs)==built,"recheck")
                        rows.append([width,plan,mode,strategy,*hashes.values()])
                        if not i:
                            for key in DIGESTS:
                                await call("check",{**req,**hashes,key:"0"*64},"client_digest_mismatch")
                            await call("build",dict(req,source_sha256="0"*64),"request_identity")
            a.check(built==await call("build",req) and not list(Path(work).iterdir()),"stateless")
            a.check(len(rows)==248 and choices=={"serial":4,"split":244},"coverage")
            return dict(protocol=info.protocolVersion,catalog=catalog,requests=len(logs),calls=calls,
                        choices=choices,pairs=len(rows),inspector=native.PROGRAM,
                        assembler=a.pin(compiler),
                        products_sha256=a.pin(a.encoded([row[:-1] for row in rows])),
                        transcript_sha256=a.pin(a.encoded(logs)),index_sha256=a.pin(a.encoded(rows)))


async def main(opts):
    a,_ = trusted(opts.hepta)
    first = await session(opts)
    a.check(first==await session(opts),"restart")
    return dict(schema="hepta.runtime.paired-loop-test.v1",hepta=HEAD,sessions=2,
                requests=2*first["requests"],session=first,sdk=version("mcp"),
                scripts={p.name:a.pin(p.read_bytes()) for p in [HERE/"pair_bridge.py",Path(__file__)]},
                **a.AUTHORITY)


if __name__=="__main__":
    print(json.dumps(asyncio.run(main(options())),indent=2,sort_keys=True))
