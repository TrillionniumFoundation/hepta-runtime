# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build one of five fixed HIA tools and return checked chunks to an agent."""
import argparse
import asyncio
import base64
from importlib.metadata import version
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from server import digest, need, Refused, run_lines, wire

GROUP_DRIVER = "41046a1f881513f8af5b2d19c6eda9e436fa2e938741b4400efd73b756ca91ab"
DUAL_SOURCE = "b4631a2ac2be4cdc120090b93235ba2375536d3a90dd36cd1109d976f9cf65db"
DUAL_CORE = "4a3f88fe511d5bea07f9571ba22119da1db24f2843b3677f0f3437d5e18c5dad"
DUAL_IMAGE = "986982eda17cef23296746c3d85f0b8a240de74cea97a1e77a9e7c014795270f"
CHUNK = 49152
NAMES = {
    "bootstrap":"126-function seed. Use for rendered assembly v1 in the bootstrap subset.",
    "compiler":"Ordinary startup profiles, dispatch by request and module shape.",
    "wide":"Ordinary dispatch, large process startup in the large emitter.",
    "full":"Direct large emitter. Restricted unprefixed requests only.",
    "both":"Ordinary dispatch with large process startup in both emitters."
}
GUIDE,PLAN,BUILD,READ = ("hia_backend_"+x for x in ("guide","plan","rebuild","read"))
TAG = dict(type="string",pattern="^[a-f0-9]{64}$")
FIELDS = dict(recipe=dict(type="string",enum=list(NAMES)), plan_sha256=TAG, image_sha256=TAG,
              chunk=dict(type="integer",minimum=0,maximum=255))
TOOLS = {
    GUIDE: ("Read recipe choices, assumptions and call order.",()),
    PLAN: ("Materialize the selected HIA source in memory and report all expected identities.",("recipe",)),
    BUILD: ("Run grouped public checks, compare complete Core, rebuild with HIA and stage one image.",
            ("recipe","plan_sha256")),
    READ: ("Read a numbered chunk of the last checked image in this session.",
           ("plan_sha256","image_sha256","chunk"))
}


def source(d,name):
    if name=="bootstrap":
        return (d/"bootstrap.hepta").read_bytes()
    def part(key):
        return (d/"src"/(key+".hia.inc")).read_bytes()
    main="ordinary" if name=="compiler" else "wide"
    parts=["command","core","reader","large",main,"exports","assembly","small",
           "calls","composite","frames","types","layout","lower","origin"]
    data=b"".join(map(part,parts))
    if name=="full":
        header,body=data.split(b"\n",1)
        data=header+b"\n"+(d/"full.hia.inc").read_bytes()+body
    if name=="both":
        small=part("ordinary").replace(b"modulem0_",b"")
        large=part("wide").replace(b"modulem0_",b"")
        need(data.count(small)==1 and large not in data,"small_emitter")
        data=data.replace(small,large)
    return data


class Backend:
    def __init__(self,root,d,profile,work):
        need(digest((d/"groups.py").read_bytes())==GROUP_DRIVER,"group_checker")
        sys.path[:0]=[str(root),str(d)]
        from hepta import hia_agent_assembly as a, hia_program as c
        import groups
        need(Path(groups.__file__).resolve()==(d/"groups.py").resolve(),"group_import")
        self.a,self.c,self.g=a,c,groups
        self.d=d
        self.expected=dict(groups.SOURCES,both=(DUAL_SOURCE,DUAL_CORE))
        self.tools={}
        for k in ("reader","canonical","full"):
            raw=(profile/k).read_bytes()
            need(digest(raw)==groups.PINS[k],k)
            dest=work/k
            dest.write_bytes(raw)
            dest.chmod(0o500)
            self.tools[k]=dest
        self.generator=work/"partition"
        self.staged=None

    def plan(self,name):
        need(type(name) is str and name in NAMES,"unknown_recipe")
        src=source(self.d,name)
        expected,core=self.expected[name]
        need(digest(src)==expected,"source_identity")
        g=self.g
        tag=DUAL_IMAGE if name=="both" else g.PINS["seed" if name=="bootstrap" else name]
        plan=dict(recipe=name,description=NAMES[name],target="linux-x86_64-selfhost_exec",
                  source_bytes=len(src),source_sha256=expected,core_sha256=core,image_sha256=tag,
                  group_driver=GROUP_DRIVER,partition_sha256=g.GROUP_IMAGE,partition_source=g.GROUP_TEXT,
                  host_limits=g.budget(self.a,self.c),tools={k:g.PINS[k] for k in self.tools},
                  chunk_bytes=CHUNK,server_sha256=digest(Path(__file__).read_bytes()))
        plan["plan_sha256"]=digest(wire(plan))
        return plan,src

    def admit(self,data):
        checked=self.a.assemble_program(data)
        need(self.c.verify_program(checked.canonical_bytes).canonical_bytes==checked.canonical_bytes,
             "public_core")
        return checked

    def partition(self):
        g=self.g
        if not self.generator.is_file():
            src=(self.d/"groups.hia.inc").read_bytes()
            need(digest(src)==g.GROUP_TEXT,"partition_source")
            checked=self.admit(src)
            machine=g.native(self.tools["full"],src)
            need(digest(machine)==g.GROUP_IMAGE and
                 g.native(self.tools["full"],checked.canonical_bytes)==machine,"partition_image")
            self.generator.write_bytes(machine)
            self.generator.chmod(0o500)
        need(digest(self.generator.read_bytes())==g.GROUP_IMAGE,"partition_image")
        return self.generator

    def rebuild(self,plan,src):
        g=self.g
        need(g.budget(self.a,self.c)==[1048576,16384,256,4096,16384,262144],"public_limits")
        frames=g.unpack(g.native(self.partition(),src))
        need(frames==g.reference(src),"partition_plan")
        ordered=g.native(self.tools["reader"],src)
        expected=g.native(self.tools["canonical"],ordered)
        need(digest(expected)==plan["core_sha256"],"canonical_identity")
        record,core=g.verify(src,frames,self.admit,expected)
        image=g.native(self.tools["full"],core)
        need(digest(image)==plan["image_sha256"],"image_identity")
        count=(len(image)+CHUNK-1)//CHUNK
        result=dict(recipe=plan["recipe"],plan_sha256=plan["plan_sha256"],
                    image_sha256=digest(image),image_bytes=len(image),ordered_sha256=digest(ordered),
                    chunk_bytes=CHUNK,chunks=count,checks=record,installed=False,
                    rebuilt_image_executed=False,machine_equivalence_proved=False)
        self.staged=(result,image)
        return result

    def dispatch(self,name,args):
        need(type(name) is str and name in TOOLS,"unknown_tool")
        need(type(args) is dict and set(args)==set(TOOLS[name][1]),"fields")
        if name==GUIDE:
            return dict(recipes=NAMES,steps=[PLAN,BUILD,READ],target="Linux x86-64",
                        example={"tool":PLAN,"arguments":{"recipe":"both"}},
                        flow=["Use plan_sha256 from plan for rebuild.",
                              "Use plan_sha256 and image_sha256 for read, starting at chunk 0.",
                              "Decode data_base64, concatenate chunks in order, check total length and SHA-256."],
                        assumptions=["Pinned local tools and verifier package. No first-seed bootstrap.",
                                     "Only one successful artifact per session. Rebuild after restart.",
                                     "Check startup capacity explicitly. Programs can observe buffer lengths.",
                                     "No install, execution of rebuilt images or behavioral proof."])
        if name==READ:
            need(self.staged is not None,"no_artifact")
            result,image=self.staged
            need(args["plan_sha256"]==result["plan_sha256"] and
                 args["image_sha256"]==result["image_sha256"],"artifact_identity")
            index=args["chunk"]
            need(type(index) is int and 0<=index<result["chunks"],"chunk_range")
            data=image[index*CHUNK:(index+1)*CHUNK]
            return dict(chunk=index,offset=index*CHUNK,eof=index+1==result["chunks"],
                        chunk_sha256=digest(data),data_base64=base64.b64encode(data).decode("ascii"))
        plan,src=self.plan(args["recipe"])
        if name==PLAN:
            return plan
        need(args["plan_sha256"]==plan["plan_sha256"],"stale_plan")
        return self.rebuild(plan,src)

    def answer(self,name,args):
        try:
            return dict(ok=True,result=self.dispatch(name,args))
        except Refused as exc:
            return dict(ok=False,error=str(exc))
        except (ValueError,OSError,subprocess.TimeoutExpired):
            return dict(ok=False,error="rebuild_or_check_failed")


async def serve(engine):
    need(version("mcp")=="1.29.0","sdk_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app=Server("hepta-hia-backend",version="1.0.0",instructions="Call hia_backend_guide first.")
    lock=asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=n,description=doc,
                inputSchema=dict(type="object",properties={k:FIELDS[k] for k in keys},
                                 additionalProperties=False,required=list(keys)),
                annotations=types.ToolAnnotations(readOnlyHint=n!=BUILD,destructiveHint=False,
                                                  idempotentHint=True,openWorldHint=False))
                for n,(doc,keys) in TOOLS.items()]

    @app.call_tool(validate_input=False)
    async def call(name,arguments):
        async with lock:
            reply=await asyncio.to_thread(engine.answer,name,arguments)
            return types.CallToolResult(isError=not reply["ok"],structuredContent=reply,
                       content=[types.TextContent(type="text",text=wire(reply).decode("ascii"))])

    async with stdio_server() as (reader,writer):
        await app.run(reader,writer,app.create_initialization_options())


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta",type=Path,required=True)
    parser.add_argument("--standalone",type=Path,required=True)
    parser.add_argument("--profile",type=Path,required=True)
    parser.add_argument("--transport",choices=("mcp","json"),default="json")
    args=parser.parse_args()
    with TemporaryDirectory() as private:
        engine=Backend(args.hepta.resolve(strict=True),args.standalone.resolve(strict=True),
                       args.profile.resolve(strict=True),Path(private))
        if args.transport=="json":
            run_lines(engine)
        else:
            asyncio.run(serve(engine))
