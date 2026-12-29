# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offer and recheck explicit HIA arithmetic plans without invoking the caller's function."""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from jsonschema import Draft202012Validator

PROFILE = "hepta.runtime.hia-machine.v1"
TARGET = "linux-x86-64-sysv"
OPTIONS, PRODUCT = "hia_machine_options", "hia_machine_object"
PACKAGE = "170f183e1a29b3d0d380ad16a95cfb4441784d5a26b368128b9e1c4839c28a1d"
COMPILER = "358139bfd33e803577c05c7913ccf1304984b3a7901862955a35ba9caecc29db"
REVISION = "25d57f8435b4d1f4370accd74641620c7948e09d"
PINS = {
    "experiments/hia_multi_leaf/native/object.hepta": "e660b129e6ae9b558d43a14c460d33cef6b194867c8a3b731b2b3015d370c1ea",
    "examples/hia_selfhost_capacity/frames/fields.py": "5d517f1f2c0b8dd5bb32abbd94ba4dce5d93fa586559ddb4ceab8a9dc6852d8c",
    "examples/hia_selfhost_capacity/live/inline.py": "cd7fb59f5d1e34a38891943ef8a317547b7a5fb1be49865de398b0c6ebe98354",
    "examples/hia_selfhost_capacity/live/grouped.py": "a07421a75f8862f75eaa9dd5cf6904fde214edba924394de32c3abc14fda03e5",
    "examples/hia_selfhost_capacity/live/share.py": "130ef9eb251d1a3f3b3dac62baecb40f413fc5745572bb3aec84099e355fbcc6",
    "examples/hia_selfhost_capacity/live/registers.py": "b297ddc1604db1ed7ca3c72c7ab57146b4caa1b8ecde92e9e49a1cc1ba0cd868",
    "examples/hia_selfhost_capacity/live/machine.py": "4cce0ce9793655dff1a4b1e707db97073a7eda919ba939f5047cafa7c1025361",
    "examples/hia_selfhost_capacity/live/pressure.py": "feb593e6aa4551e114f4755d5f0538ffd7459b7381533592b97693cead9a922e",
    "examples/hia_selfhost_capacity/live/certificate.py": "673ba89560ec8c7789f16e30b52734345fc31041cb939f167c6380823d24631a",
    "examples/hia_selfhost_capacity/live/inline.hepta": "88df27ddea412f3c0edb4565af678d8213cfd373850a8110d15a1c974221df5e",
    "examples/hia_selfhost_capacity/live/grouped.hia.inc": "45f62feb0991849ea53b0eeaa55845a318a38bb9f1b203c70599757da9067b8c",
    "examples/hia_selfhost_capacity/live/share.hepta": "d31357288ee6cc69b758111144582230cc945761c830836107faa5bf4641854f",
    "examples/hia_selfhost_capacity/live/registers.hia.inc": "5c383f745baee6985603835be9e26d0d1b100b65660a4f4d14ea4c123b4ff1ab",
    "examples/hia_selfhost_capacity/live/spill.hia.inc": "a7f1f695c6a7d4b8a428d1d916c0c17e1469a5570dc2486b1f7c8a43103213fd"
}
SDK = "1.29.0"
MAX_INPUT = 1 << 20
MAX_MESSAGE = 8 << 20
MAX_REPLY = 2 << 20
AUTHORITY = dict(executes_requested_function=False, writes_user_files=False,
                 installs=False, deploys=False, activates=False, timing_measured=False)
SAMPLE = """hia-asm.v2 hepta.hia.program.v8 pair
exports(combine)
fn combine(x:u32,y:u32) -> (u32) effects() entry(begin)
block begin(*)
  sum:u32 = int.add.wrap(x,y)
  twice:u32 = int.add.wrap(x,y)
  result:u32 = int.mul.wrap(sum,twice)
  ret(result)
end
"""
HEX = dict(type="string",minLength=64,maxLength=64,pattern="^[0-9a-f]{64}$")
FIELDS = dict(source=dict(type="string",minLength=1,maxLength=MAX_INPUT,
                          description="Exact HIA v1/v2 text targeting v8, or v8/v4 JSON as a string."),
              target=dict(const=TARGET),
              max_stack=dict(type="integer",minimum=0,maximum=65536,
                             description="Writable private bytes below function entry RSP."),
              helper=dict(type="string",minLength=1,maxLength=128,pattern="^[A-Za-z_][A-Za-z0-9_]*$"))
REQUIRED = ["source","target","max_stack"]
CHOICES = ("ordered","share")
REQUESTS = {
    OPTIONS: ("Start with {} to learn this HIA profile. With source and ABI budget, compare "
              "ordered arithmetic and HIA common-expression sharing. Inspect exact text and frame sizes.",
              dict(type="object",properties=FIELDS,additionalProperties=False,
                   anyOf=[dict(maxProperties=0),dict(required=REQUIRED)])),
    PRODUCT: ("Pick a feasible plan from hia_machine_options. Send the same inputs and returned "
              "choice to reconstruct and verify the object. Returns base64 ELF and a proof receipt.",
              dict(type="object",additionalProperties=False,
                   properties=dict(**FIELDS,choice=dict(type="object",additionalProperties=False,
                       properties=dict(plan=dict(enum=list(CHOICES)),offer_sha256=HEX,object_sha256=HEX),
                       required=["plan","offer_sha256","object_sha256"])),
                   required=REQUIRED+["choice"]))
}
VALIDATORS = {k:Draft202012Validator(v[1]) for k,v in REQUESTS.items()}
RESPONSE = dict(type="object",additionalProperties=False,
                properties=dict(schema=dict(const=PROFILE),status=dict(enum=["guide","options","object","rejected"]),
                                result=dict(type="object"),identity=dict(type="object"),authority=dict(const=AUTHORITY)),
                required=["schema","status","result","identity","authority"])
OUTPUT = Draft202012Validator(RESPONSE)


def wire(x):
    return json.dumps(x,ensure_ascii=True,allow_nan=False,separators=(",",":"),sort_keys=True).encode()


def digest(x):
    return hashlib.sha256(x).hexdigest()


class Declined(ValueError):
    pass


def need(ok,reason):
    if not ok:
        raise Declined(reason)


def arguments(service=True):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--hepta",type=Path,required=True)
    cli.add_argument("--compiler",type=Path,required=True)
    if service:
        cli.add_argument("--transport",choices=("mcp","json"),required=True)
    return cli.parse_args()


def guide():
    return dict(example=dict(source=SAMPLE,target=TARGET,max_stack=0),
                steps=["Copy example into hia_machine_options.",
                       "Inspect text_bytes and stack_bytes for each eligible plan.",
                       "Choose a plan using your own workload constraints or retain the current implementation.",
                       "Repeat the request with the selected choice in hia_machine_object."],
                types=["u8","u32","u64","usize"],arity=[1,6],
                operations=["int.add.wrap","int.sub.wrap","int.mul.wrap","bit.and","bit.xor","bit.or"],
                shapes=["One pure v8 export with one block, 1 to 8192 binary operations, one shared word type.",
                        "An explicit private scalar helper before the export, or the grouped v4 record subset. "
                        "Supply helper to request exact inlining before both plans."],
                choice="ordered keeps operation order. share can merge repeated equal inputs to the same operation.",
                limits="No timing, loading or adoption. A smaller text section does not establish faster execution.")


class Engine:
    def __init__(self,args,working):
        need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"use_python_IB")
        need(sys.platform=="linux" and os.uname().machine=="x86_64","host")
        need(not any(k.startswith("HEPTA_") for k in os.environ),"clean_environment")
        self.root = args.hepta.resolve(strict=True)
        self.compiler = args.compiler.resolve(strict=True)
        self.folder = working
        self.check_pins()
        modules = sorted((self.root/"hepta").rglob("*.py"))
        need(len(modules)==329 and all(p.is_file() and not p.is_symlink() for p in modules),"inventory")
        inventory = b"".join(p.relative_to(self.root).as_posix().encode()+b"\0"+
                             digest(p.read_bytes()).encode()+b"\n" for p in modules)
        need(digest(inventory)==PACKAGE,"package")
        self.identity = dict(hepta=REVISION,package=PACKAGE,compiler=COMPILER,tools=digest(wire(PINS)),
                             server=digest(Path(__file__).read_bytes()))
        os.chdir(self.root)
        live = self.root/"examples/hia_selfhost_capacity/live"
        sys.path.insert(0,str(live))
        import pressure, registers, share, grouped, inline
        from hepta.hia_agent_assembly import assemble_program, HIAAssemblyRejected
        self.plan,self.reg,self.share = pressure,registers,share
        self.grouped,self.inline = grouped,inline
        self.assemble,self.assembly_error = assemble_program,HIAAssemblyRejected
        for label,module in (("register",registers),("spill",pressure),("share",share),
                             ("inline",inline),("grouped",grouped)):
            module.build(self.compiler,working/label)

    def check_pins(self):
        need(self.compiler.is_file() and digest(self.compiler.read_bytes())==COMPILER,"compiler")
        for name,pin in PINS.items():
            path = self.root/name
            need(path.is_file() and not path.is_symlink() and digest(path.read_bytes())==pin,"tool_inputs")

    def flatten(self,raw,helper):
        if raw.lstrip().startswith(b"{"):
            original = self.reg.verify_program(raw)
            form = json.loads(raw)["schema"]
            need(form in ("hepta.hia.program.v8","hepta.hia.composite.v4"),"core_version")
            core = raw
            front = "hosted_core"
        else:
            original = self.assemble(raw)
            doc = original.as_dict()
            need(doc["schema"]=="hepta.hia.program.v8","core_version")
            form = doc["schema"]
            core = self.inline.encode(doc)
            front = "hosted_assembly"
        need(len(core)<=MAX_INPUT,"core_budget")
        edit = None
        if helper is not None:
            module,tool = ((self.grouped,"grouped") if form.endswith(".v4") else (self.inline,"inline"))
            left,program,ordered,_,edit = module.transform(
                self.compiler,self.folder/tool,core,helper,False)
            need(left.sha256==original.sha256,"helper_origin")
        else:
            need(form.endswith(".v8"),"explicit_helper_required")
            program,_,ordered = self.reg.prepare(core)
        source,word,again = self.reg.prepare(ordered)
        need(again==ordered and source.sha256==program.sha256,"flat_identity")
        return ordered,dict(frontend=front,original_core=original.sha256,flat_core=source.sha256,
                            flat_sha256=digest(ordered),word=word,helper=helper,expansion=edit)

    def offer(self,args):
        raw = args["source"].encode("utf-8")
        limit = args["max_stack"]
        need(type(limit) is int,"whole_byte_budget")
        need(len(raw)<=MAX_INPUT,"source_bytes")
        straight,base = self.flatten(raw,args.get("helper"))
        first,second,shared,_,edit = self.share.transform(
            self.compiler,self.folder/"share",straight,emit=False)
        need(first.sha256==base["flat_core"] and edit["target"]==second.sha256,"share_origin")
        variants,artifacts = [],{}
        for plan,program in (("ordered",straight),("share",shared)):
            admitted,blob,r = self.plan.emit(self.compiler,self.folder,program,65536)
            expected = first if plan=="ordered" else second
            need(admitted.sha256==expected.sha256,"candidate_core")
            frame = r["proof"].get("frame_bytes",0)
            ok = frame<=limit
            variants.append(dict(plan=plan,eligible=ok,route=r["route"],object_sha256=digest(blob),
                                 text_bytes=r["proof"]["text_bytes"],stack_bytes=frame,
                                 register_demand=r["register_demand"],object_bytes=len(blob),
                                 ops=r["proof"]["operations"],core=admitted.sha256))
            if ok:
                artifacts[plan] = (program,blob,edit if plan=="share" else None)
        offer = dict(source_sha256=digest(raw),target=TARGET,max_stack=limit,base=base,plans=variants,
                     available=len(artifacts),identity=self.identity)
        checksum = digest(wire(offer))
        choices = [dict(plan=v["plan"],offer_sha256=checksum,object_sha256=v["object_sha256"])
                   for v in variants if v["eligible"]]
        return dict(**offer,offer_sha256=checksum,choices=choices),artifacts

    def dispatch(self,tool,args):
        need(type(tool) is str and tool in REQUESTS,"unknown_tool")
        need(type(args) is dict and VALIDATORS[tool].is_valid(args),"arguments")
        self.check_pins()
        if not args:
            return "guide",guide()
        options,artifacts = self.offer(args)
        if tool==OPTIONS:
            return "options",options
        choice = args["choice"]
        need(choice in options["choices"],"stale_or_ineligible_choice")
        program,previous,edit = artifacts[choice["plan"]]
        _,blob,proof = self.plan.emit(self.compiler,self.folder,program,args["max_stack"])
        need(blob==previous and digest(blob)==choice["object_sha256"],"reconstruction")
        self.check_pins()
        return "object",dict(choice=choice,source_sha256=options["source_sha256"],
                             base=options["base"],sharing=edit,emission=proof,
                             object_base64=base64.b64encode(blob).decode("ascii"))

    def reply(self,status,payload):
        return dict(schema=PROFILE,status=status,identity=self.identity,authority=AUTHORITY,result=payload)

    def answer(self,tool,args):
        try:
            out = self.reply(*self.dispatch(tool,args))
            need(OUTPUT.is_valid(out) and len(wire(out))<=MAX_REPLY,"response")
            return out
        except Declined as exc:
            return self.reply("rejected",dict(reason=str(exc)))
        except self.assembly_error as exc:
            return self.reply("rejected",dict(reason="assembly",line=exc.line,column=exc.column,code=exc.code))
        except (ValueError,TypeError,IndexError,KeyError,OverflowError,RecursionError,OSError,
                subprocess.TimeoutExpired):
            return self.reply("rejected",dict(reason="outside_profile_or_failed_check"))


def json_stdio(engine):
    while line := sys.stdin.buffer.readline(MAX_MESSAGE+1):
        try:
            need(len(line)<=MAX_MESSAGE,"request_limit")
            row = json.loads(line)
            need(type(row) is dict and set(row)=={"tool","arguments"},"request")
            out = engine.answer(row["tool"],row["arguments"])
        except (ValueError,TypeError,OverflowError,RecursionError):
            out = engine.reply("rejected",dict(reason="request"))
        sys.stdout.buffer.write(wire(out)+b"\n")
        sys.stdout.buffer.flush()
        if len(line)>MAX_MESSAGE:
            return


async def mcp_stdio(engine):
    need(version("mcp")==SDK,"mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-hia-machine",version="1.0.0",
                 instructions="Begin with hia_machine_options and {}. Request an object only after inspecting a choice.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=k,description=doc,inputSchema=spec,outputSchema=RESPONSE,
                           annotations=types.ToolAnnotations(readOnlyHint=True,destructiveHint=False,
                                                            idempotentHint=True,openWorldHint=False))
                for k,(doc,spec) in REQUESTS.items()]

    @app.call_tool(validate_input=False)
    async def call(name,arguments):
        async with lock:
            reply = engine.answer(name,arguments)
            return types.CallToolResult(isError=reply["status"]=="rejected",structuredContent=reply,
                                        content=[types.TextContent(type="text",text=wire(reply).decode("ascii"))])

    async with stdio_server() as (reader,writer):
        await app.run(reader,writer,app.create_initialization_options())


if __name__=="__main__":
    try:
        args = arguments()
        with TemporaryDirectory(prefix="hia-plan-") as td:
            service = Engine(args,Path(td).resolve())
            if args.transport=="mcp":
                asyncio.run(mcp_stdio(service))
            else:
                json_stdio(service)
    except Declined as exc:
        raise SystemExit(str(exc))
