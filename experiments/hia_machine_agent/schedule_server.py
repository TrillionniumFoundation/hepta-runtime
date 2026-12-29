# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover the graph, submit a schedule and request its checked object."""
import asyncio
import base64
from importlib.metadata import version
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import server as base
from server import digest, need, wire, Declined, TARGET, HEX, RESPONSE

REVISION = "18068db1e91f44a6599ed0ed7d6df29fead72660"
PARENT = "93f7188797c1bb6a879cd3e1f761ac192bbf0fb8dd951fdfa0574fcdc3235c06"
EXTRA = {
    "prune.py":"616984fcb3f1b6ee6b64e5bb62764bc15312be0e28ffba92e7952eb17adc99f7",
    "prune.hia.inc":"34c47958d1102039d76791c83819f6985a1d778c37a20459fc1bb0efc9eb14db",
    "schedule.py":"0ac780fe6c86a5e9b66b6727773cf1d169736ce0be23fdf3c07e0eabbaf9f1da",
    "schedule.hia.inc":"1c418f3ed364a18925ac2e970066bc0e452fac9136066f80db16da1585ab438f"
}
OPTIONS, PRODUCT = "hia_schedule_options", "hia_schedule_object"
PLANS = ["ordered","prune","schedule","schedule_prune"]
FIELDS = dict(**base.FIELDS,
              max_text=dict(type="integer",minimum=1,maximum=1048576,
                            description="Maximum size of the .text section in bytes."),
              order=dict(type="array",minItems=1,maxItems=8192,
                         items=dict(type="integer",minimum=0,maximum=8191),
                         description="Optional permutation of all graph node IDs. Dependencies first."))
FIELDS["source"] = dict(base.FIELDS["source"],description="HIA text or JSON. Inspect the graph before ordering.")
REQUESTS = {
    OPTIONS: ("Begin with {}. Submit the example to inspect node IDs and measured byte counts. "
              "Then supply your own topological order. No code from the submitted function is run.",
              dict(type="object",properties=FIELDS,additionalProperties=False,
                   anyOf=[dict(maxProperties=0),dict(required=base.REQUIRED)])),
    PRODUCT: ("Repeat the same request with an eligible choice from hia_schedule_options. "
              "Reconstruct the edit and return a checked SysV ELF object and receipts.",
              dict(type="object",additionalProperties=False,
                   properties=dict(**FIELDS,choice=dict(type="object",additionalProperties=False,
                       properties=dict(plan=dict(enum=PLANS),offer_sha256=HEX,object_sha256=HEX),
                       required=["plan","offer_sha256","object_sha256"])),
                   required=base.REQUIRED+["choice"]))
}
VALIDATORS = {k:Draft202012Validator(v[1]) for k,v in REQUESTS.items()}


def guide():
    leaves = ["v"+str(i) for i in range(12)]
    lines = ["hia-asm.v2 hepta.hia.program.v8 example","exports(reduce)",
             "fn reduce(x:u32,y:u32) -> (u32) effects() entry(start)","block start(*)"]
    for i,name in enumerate(leaves):
        op = base.guide()["operations"][i%6]
        left,right = ("x","y") if i<6 else ("y","x")
        lines.append(f"  {name}:u32 = {op}({left},{right})")
    acc = leaves[0]
    for i,term in enumerate(leaves[1:],1):
        name = "a"+str(i)
        lines.append(f"  {name}:u32 = int.sub.wrap({acc},{term})")
        acc = name
    source = "\n".join(lines+[f"  ret({acc})","end",""])
    return dict(example=dict(source=source,target=TARGET,max_stack=0),
                steps=["Request hia_schedule_options with the example. A graph is available even with zero choices.",
                       "Read graph.nodes as [opcode, left, right]. Index i produces value i. Parameter k is -1-k.",
                       "Propose an order of all indices, placing both operands before each consumer.",
                       "Repeat the request with order. Inspect actual stack and code sizes. You may decline.",
                       "To recover an object, repeat all inputs and one eligible choice in hia_schedule_object."],
                gates="max_stack bounds the final function, max_text bounds its .text. Omit max_text for 1 MiB.",
                plans=dict(ordered="original order",prune="remove unused total operations",
                           schedule="your order",schedule_prune="your order followed by pruning"),
                admission=base.guide()["shapes"],types=base.guide()["types"],operations=base.guide()["operations"],
                limits="The order header and ordered Core must fit in 1 MiB. No CPU timing or adoption.")


class Engine(base.Engine):
    def check_pins(self):
        super().check_pins()
        need(digest((HERE/"server.py").read_bytes())==PARENT,"parent")
        for name,pin in EXTRA.items():
            file = self.root/"examples/hia_selfhost_capacity/live"/name
            need(file.is_file() and not file.is_symlink() and digest(file.read_bytes())==pin,"schedule_inputs")

    def __init__(self,args,working):
        super().__init__(args,working)
        import schedule, prune
        self.sched,self.trim = schedule,prune
        schedule.build(self.compiler,working)
        prune.build(self.compiler,working)
        self.identity.update(hepta=REVISION,additional=digest(wire(EXTRA)),
                             scheduler=digest(Path(__file__).read_bytes()))

    def construct(self,raw,ids,plan,limit):
        program,_,_ = self.reg.prepare(raw)
        body = raw
        edits = []
        image = report = None
        if plan.startswith("schedule"):
            start,next_program,body,image,edit = self.sched.transform(self.compiler,self.folder,body,ids,
                                                                     65536 if plan=="schedule_prune" else limit)
            need(start.sha256==program.sha256,"schedule_origin")
            program = next_program
            edits.append(edit)
            report = edit["emission"]
        if plan.endswith("prune"):
            start,next_program,body,image,edit = self.trim.transform(self.compiler,self.folder,body,limit)
            need(start.sha256==program.sha256,"prune_origin")
            program = next_program
            edits.append(edit)
            report = edit["emission"]
        if plan=="ordered":
            program,image,report = self.plan.emit(self.compiler,self.folder,raw,limit)
        return program.sha256,body,image,report,edits

    def compare(self,args):
        raw = args["source"].encode("utf-8")
        stack = args["max_stack"]
        ceiling = args.get("max_text",base.MAX_INPUT)
        ids = args.get("order")
        need(type(stack) is int and type(ceiling) is int,"byte_limits")
        need(len(raw)<=base.MAX_INPUT,"source_bytes")
        body,origin = self.flatten(raw,args.get("helper"))
        original,word,ordered = self.reg.prepare(body)
        header,nodes,value = self.sched.trace(original.as_dict())
        graph = dict(word=word,params=header[2],nodes=[[op,a,b] for op,_,a,b in nodes],result=value)
        if ids is not None:
            try:
                self.sched.expected(original.as_dict(),ids)
                self.sched.packet(ids,ordered)
            except ValueError as exc:
                raise Declined("order_"+str(exc).replace(" ","_")) from exc
        variants,kept = [],{}
        for name in PLANS if ids is not None else PLANS[:2]:
            target,edited,image,r,edits = self.construct(body,ids,name,65536)
            proof = r["proof"]
            frame = proof.get("frame_bytes",0)
            allowed = frame<=stack and proof["text_bytes"]<=ceiling
            item = dict(plan=name,eligible=allowed,route=r["route"],core=target,object_sha256=digest(image),
                        stack_bytes=frame,text_bytes=proof["text_bytes"],object_bytes=len(image),
                        ops=proof["operations"],register_demand=r.get("register_demand",1))
            variants.append(item)
            if allowed:
                kept[name] = (edited,image)
        offer = dict(source_sha256=digest(raw),request_sha256=digest(wire({k:v for k,v in args.items() if k!="choice"})),
                     target=TARGET,base=origin,identity=self.identity,graph=graph,plans=variants,
                     max_stack=stack,max_text=ceiling,available=len(kept))
        checksum = digest(wire(offer))
        choices = [dict(plan=v["plan"],offer_sha256=checksum,object_sha256=v["object_sha256"])
                   for v in variants if v["eligible"]]
        return dict(**offer,offer_sha256=checksum,choices=choices),body,kept

    def dispatch(self,tool,args):
        need(type(tool) is str and tool in REQUESTS,"unknown_tool")
        need(type(args) is dict and VALIDATORS[tool].is_valid(args),"arguments")
        self.check_pins()
        if not args:
            return "guide",guide()
        offer,body,kept = self.compare(args)
        if tool==OPTIONS:
            return "options",offer
        choice = args["choice"]
        need(choice in offer["choices"],"stale_or_ineligible_choice")
        name = choice["plan"]
        core,edited,blob,report,edits = self.construct(body,args.get("order"),name,args["max_stack"])
        if report["route"]=="projection":
            report = dict(report,object_bytes=len(blob),object_sha256=digest(blob),stack_limit=args["max_stack"],
                          core=core,executed=False,adopted=False)
        need(kept[name]==(edited,blob) and digest(blob)==choice["object_sha256"],"reconstruction")
        self.check_pins()
        return "object",dict(choice=choice,source_sha256=offer["source_sha256"],base=offer["base"],
                             request_sha256=offer["request_sha256"],target_core=core,
                             target_sha256=digest(edited),edits=edits,emission=report,
                             object_base64=base64.b64encode(blob).decode("ascii"))


async def mcp_stdio(engine):
    need(version("mcp")==base.SDK,"mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-hia-schedule",version="1.0.0",
                 instructions="Begin with hia_schedule_options and {}. Request an object only after inspecting a choice.")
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
        args = base.arguments()
        with TemporaryDirectory(prefix="hia-plan-") as td:
            service = Engine(args,Path(td).resolve())
            if args.transport=="mcp":
                asyncio.run(mcp_stdio(service))
            else:
                base.json_stdio(service)
    except Declined as exc:
        raise SystemExit(str(exc))
