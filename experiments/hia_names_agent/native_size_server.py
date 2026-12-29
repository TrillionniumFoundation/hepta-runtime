# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Let an agent select native HIA suggestions and compare the resulting complete FRAMES product."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import recent_server as recent
from server import HASH, SOURCE, Rejected, digest, need, wire

BASE = "905c4b10ea9fca89920d41a2df488a281502869fc699eee71c7ed6de35d9d485"
NATIVE = "a766e955b2ba4ada12b662364ea4977fb66335bcf9bccdfaafca6e0134c13a74"
AUTHOR = {"native_size.py":"4dd58bc182792d788c214195a63727534594eb520e18278cd764ae325e1b780a",
          "native-size-indexes.json":"b6d4b1fc75d7cd3adc7826343e84860abff0c3397d18399a6fbc36ac69f9e738"}
MEASURE = "hia_native_size"
SCHEMA = {"type":"object","additionalProperties":False,
          "properties":{"source":SOURCE,"source_sha256":HASH,"native_sha256":HASH,
                        "goal":{"const":recent.batch.size.GOAL},
                        "indexes":{"type":"array","items":{"type":"integer","minimum":0},
                                   "minItems":1,"maxItems":1024,"uniqueItems":True}},
          "oneOf":[{"maxProperties":0},{"required":["source","source_sha256","native_sha256","goal"]}]}
REQUESTS = {**recent.REQUESTS,MEASURE:(
    "Start with {}. Use source and native digests from hia_recent_swaps. Select zero-based indexes or "
    "use all recent suggestions. HIA creates the candidate, measures both complete direct FRAMES products "
    "and accepts only a strict size reduction. No loading, writing or execution of products.",SCHEMA)}
api = recent.api
INPUT = api.server.Draft202012Validator(SCHEMA)
RESPONSE = recent.RESPONSE
OUTPUT = recent.OUTPUT
PATHS = (*recent.PATHS,"native_size")


def options(trial=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PATHS:
        parser.add_argument("--"+name.replace("_","-"),dest=name,type=Path,required=True)
    parser.add_argument("--transport",choices=["json","mcp","both"] if trial else ["json","mcp"],
                        default="both" if trial else "json")
    return parser.parse_args()


class Engine(recent.Engine):
    def __init__(self,opts):
        api.server.verify(HERE/"recent_server.py",BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.native_operator = opts.native_size.absolute()
        self.pins.update({base/name:pin for name,pin in AUTHOR.items()})
        self.pins[self.native_operator] = NATIVE
        self.check()
        import native_size
        self.nsize = native_size
        self.example_positions = self.r.decode((base/"native-size-indexes.json").read_bytes())
        self.identity = dict(self.identity,native_size_drivers=AUTHOR,native_size_sha256=NATIVE,
                             native_size_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        data["native_size_start"] = dict(tool=recent.RECENT,
                                         arguments=dict(source=self.batch_text.decode(),
                                                        source_sha256=digest(self.batch_text)))
        data["native_size_indexes"] = self.example_positions
        data["native_size_steps"] = [
            "Call native_size_start to inspect native suggestions and positions.",
            "Review the global index of each site, given by the page offset plus its zero-based page index.",
            "Add the original source to result.native_size.arguments. Include indexes for a subset, or omit for all.",
            "Use native_size_indexes for the example subset. Keep source_sha256, native_sha256 and goal.",
            "Send to hia_native_size. Review selected, decision, sites, cost and returned source.",
            "The HIA proposal must match the independent whole Core check before a candidate reaches FRAMES.",
            "For a three-input cross-check provide the exact same sites and original source to hia_measure_swap_batch."]
        return data

    def discover(self,args):
        result = super().discover(args)
        result["native_size"] = dict(tool=MEASURE,arguments=dict(source_sha256=result["source_sha256"],
                                     native_sha256=result["native_sha256"],goal=self.nsize.GOAL))
        return result

    def measured(self,args):
        raw,pin = args["source"].encode(),args["source_sha256"]
        need(digest(raw)==pin,"stale_source")
        need(len(raw)<=api.server.LIMIT-16,"source_bytes")
        try:
            table = self.reader.inspect(self.recent_tool,raw,pin)
            need(args["native_sha256"]==table["native_sha256"],"stale_proposals")
            indices = args.get("indexes")
            if indices is None:
                need(table["count"]<=1024,"site_count")
                sites = table["sites"]
            else:
                need(all(type(i) is int and i<table["count"] for i in indices),"site_index")
                sites = [table["sites"][i] for i in sorted(indices)]
            result = self.nsize.preview(self.native_operator,self.checker,self.compiler,raw,pin,args["goal"],indices)
            need(result["sites"]==sites and result["available"]==table["count"],"native_selection")
        except (self.asm.HIAAssemblyRejected,Rejected):
            raise
        except ValueError as exc:
            reason = str(exc)
            if reason not in {"site_index","backend_refused","product_bytes","native_packet_bytes"}:
                reason = "native_size_refused"
            raise Rejected(reason) from exc
        return dict(result,native_sha256=table["native_sha256"],discovery_calls=1,
                    discovery_bytes=table["native_bytes"],selection_checked=True)

    def dispatch(self,tool,args):
        if tool != MEASURE:
            return super().dispatch(tool,args)
        need(type(args) is dict and INPUT.is_valid(args),"arguments")
        self.check()
        result = ("preview",self.measured(args)) if args else ("guide",self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-native-size", version="1.0.0",
                 instructions="Call hia_native_size with {}. Follow result.native_size_steps.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=schema, outputSchema=RESPONSE,
                           annotations=types.ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                                            idempotentHint=True, openWorldHint=False))
                for name, (doc, schema) in REQUESTS.items()]

    @app.call_tool(validate_input=False)
    async def handle(name, arguments):
        async with lock:
            result = engine.answer(name, arguments)
            return types.CallToolResult(
                isError=not result["ok"], structuredContent=result,
                content=[types.TextContent(type="text", text=wire(result).decode("ascii"))])

    async with stdio_server() as (reader, writer):
        await app.run(reader, writer, app.create_initialization_options())


if __name__ == "__main__":
    try:
        opts = options()
        engine = Engine(opts)
        if opts.transport == "json":
            api.server.json_stdio(engine)
        else:
            asyncio.run(mcp_stdio(engine))
    except Rejected as exc:
        raise SystemExit(str(exc))
