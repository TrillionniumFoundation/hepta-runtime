# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cold JSON-lines and MCP clients for the source-based assembler."""
import argparse
import asyncio
import base64
from contextlib import asynccontextmanager
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory

D = Path(__file__).resolve().parent
GUIDE, PLAN, BUILD, CHECK = ("hia_source_"+n for n in ("guide","plan","assemble","check"))
MIB = 1048576
CAPS = {"compact": (MIB, MIB, MIB), "large": (8*MIB, 8*MIB, 16*MIB)}
LENGTHS = {"compact":"0870952cddb217040125203dca6c459cc83ed6b8cb0dc53a291bc882018aaf99",
           "large":"ef5ac45236cd8b855d5e53db4ff9ef7260aff69d376d9a2d64bbfab3cd16be49"}
SUM = {"compact":"920ea6a91cf94fdeedb444284632a79daa151dbd27d0fa5ca3eb04d52328b86b",
       "large":"13c03c58870dd08b6b28fd8d3284c6784c8906cbf11bdbaac8d1727907dfae04"}


def digest(b):
    return sha256(b).hexdigest()


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def need(cond, message):
    if not cond:
        raise AssertionError(message)


@asynccontextmanager
async def connect(hepta, tools, mode):
    args = ["-IB", str(D/"server.py"), "--hepta", str(hepta),
            "--tools", str(tools), "--transport", mode]
    with TemporaryDirectory() as tmp:
        env = {"PATH":"/usr/bin:/bin", "LC_ALL":"C", "HOME":tmp, "TMPDIR":tmp}
        if mode == "json":
            proc = await asyncio.create_subprocess_exec(
                sys.executable, *args, cwd=tmp, env=env, limit=14*MIB,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
            async def send(name, args):
                proc.stdin.write(wire(dict(tool=name, arguments=args))+b"\n")
                await proc.stdin.drain()
                line = await asyncio.wait_for(proc.stdout.readline(), timeout=120)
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
                need([c.name for c in catalog] == [GUIDE, PLAN, BUILD, CHECK], "catalog")
                need(all(c.annotations.readOnlyHint and not c.annotations.destructiveHint
                         and not c.annotations.openWorldHint for c in catalog), "annotations")
                async def send(name, args):
                    response = await client.call_tool(name, args)
                    result = response.structuredContent
                    need(response.isError != result["ok"] and
                         response.content[0].text.encode() == wire(result), "RPC reply")
                    return result
                yield send


def decode(result, tag):
    data = base64.b64decode(result["elf_base64"], validate=True)
    need(digest(data) == result["elf_sha256"] == tag, "artifact identity")
    need(result["elf_bytes"] == len(data) and not result["executed"] and
         not result["machine_equivalence_proved"], "scope")
    return data


def observe(products):
    # Only the two fixed, hash-checked test programs are launched by this driver.
    results = {}
    with TemporaryDirectory() as tmp:
        for label, (limit, output, scratch) in CAPS.items():
            sizes = [0,1,7,8,limit-1,limit,limit+1]
            for name,pins in [("lengths", LENGTHS),("sum",SUM)]:
                product = products[label,name]
                need(digest(product) == pins[label], "unrecognized test")
                path = Path(tmp)/(label+name)
                path.write_bytes(product)
                path.chmod(0o500)
                observations = []
                for n in sizes:
                    data = b"\xff" * n
                    result = subprocess.run([str(path)], input=data, env={"PATH":""},
                                            capture_output=True, timeout=12)
                    code = 3 if n>limit else 0
                    wanted = b""
                    if not code:
                        if name == "lengths":
                            wanted = pack("<QQQ", n, output, scratch)
                        elif n>=8:
                            wanted = pack("<Q",16)
                    need((result.returncode,result.stdout,result.stderr)==(code,wanted,b""),
                         (label,name,n,code,result.returncode,result.stdout[:32]))
                    observations.append([n,code,wanted.hex()])
                results[label+"_"+name] = observations
    return results


async def trial(send):
    ledger = sha256()
    counts = {"ok":0, "refused":0}
    async def call(name, error=None, **args):
        out = await send(name, args)
        ledger.update(wire([name,args,out]))
        if error:
            need(out == dict(ok=False,error=error), (name,error,str(out)[:160]))
            counts["refused"] += 1
        else:
            need(out["ok"], (name,out.get("error")))
            counts["ok"] += 1
            return out["result"]

    guide = await call(GUIDE)
    sample = guide["example"]
    need(sample == (D/"sum.hia.inc").read_text("ascii"), "guide")
    samples = {"sum":sample, "lengths":(D/"lengths.hia.inc").read_text("ascii")}
    products = {}
    core = {}
    for name,src in samples.items():
        plan = await call(PLAN,source=src)
        need(plan["source_sha256"] == digest(src.encode("ascii")), "source")
        token = plan.pop("plan_sha256")
        need(token == digest(wire(plan)), "plan")
        core[name] = plan["core_sha256"]
        request = dict(source=src, plan_sha256=token)
        await call(BUILD,"profile",profile="default",**request)
        await call(BUILD,"stale_plan",source=src+"\n",profile="large",plan_sha256=token)
        for profile,cap in CAPS.items():
            props = plan["profiles"][profile]
            need(tuple(props[k] for k in ("stdin","output","scratch"))==cap,"process ABI")
            args = dict(request,profile=profile)
            image = await call(BUILD,**args)
            data = decode(image,(SUM if name=="sum" else LENGTHS)[profile])
            products[profile,name] = data
            result = await call(CHECK,elf_sha256=digest(data),**args)
            need(result["reproduced"] and "elf_base64" not in result,"recheck")
            need({k:v for k,v in image.items() if k!="elf_base64"} ==
                 {k:v for k,v in result.items() if k!="reproduced"},"metadata")
            await call(CHECK,"different_digest",elf_sha256="0"*64,**args)
        await call(CHECK,"different_digest",profile="large",elf_sha256=digest(products["compact",name]),**request)
    # Derive a distinct authoring form and compare products.
    v1=(D/"sum.v1.inc").read_text("ascii")
    plan=await call(PLAN,source=v1)
    need(plan["core_sha256"]==core["sum"], "v1 core")
    for label in CAPS:
        other = await call(BUILD,source=v1,plan_sha256=plan["plan_sha256"],profile=label)
        need(decode(other,SUM[label])==products[label,"sum"],"v1 and v2")
    await call(PLAN,"source_size_or_encoding",source="")
    await call(PLAN,"source_size_or_encoding",source="x"*65537)
    await call(PLAN,"source_header",source=sample.replace("v9","v8",1))
    await call(PLAN,"hosted_language_check",source=sample.replace("ret(count)","ret(undefined)"))
    await call(BUILD,"fields",source=sample)
    await call(GUIDE,"fields",extra=True)
    return dict(counts=counts,ledger=ledger.hexdigest(),core=core,tools=guide["tools"]),products


async def main(hepta, tools):
    verified = None
    sessions = []
    for mode in ("json","mcp","json","mcp"):
        async with connect(hepta,tools,mode) as send:
            report, images = await trial(send)
            if verified is None:
                verified = report, images
            need(verified == (report,images), "session replay")
            sessions.append(mode)
    return dict(schema="hepta.runtime.hia.source-trial.v1",per_session=report,sessions=sessions,
                native=observe(images), native_calls=28,
                service_executes_products=False, service_writes_sources=False,
                total_requests=len(sessions)*sum(report["counts"].values()),
                files={n:digest((D/n).read_bytes()) for n in
                       ("server.py","trial.py","sum.hia.inc","sum.v1.inc","lengths.hia.inc")})


if __name__ == "__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--hepta", required=True, type=Path)
    cli.add_argument("--tools", required=True, type=Path)
    opts=cli.parse_args()
    print(json.dumps(asyncio.run(main(opts.hepta.resolve(),opts.tools.resolve())),sort_keys=True,indent=2))
