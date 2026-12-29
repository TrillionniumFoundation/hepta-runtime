# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose native HIA swap windows and compare the complete direct output with the original."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import size_server as size
from server import HASH, SOURCE, Rejected, digest, need, wire

BASE = "7607780721472d6c99cd56ba270349e973fef65d305ecf76d1aeaad29c64b245"
AUTHOR = {"batch_preview.py":"a5b383cf73ab3ce8e5636a66708e43b0540b6fa9249b554bd51441df78292619",
          "size_batches.py":"2f3cbdbfbbfd51df6c13a02b97fc908b851f7b950beaf182490316e7a8e0c81c",
          "batch-example.hia.inc":"c992c36dddd9c5df2f9953533df3de6a6982df790dd4b63cfe040e817ca08ce8"}
BATCH = "hia_measure_swap_batch"
SCHEMA = {"type":"object","additionalProperties":False,
          "properties":{"source":SOURCE,"source_sha256":HASH,"goal":{"const":size.GOAL},
                        "sites":{"type":"array","items":size.whole.commute.SITE,"minItems":1,"maxItems":1024}},
          "oneOf":[{"maxProperties":0},{"required":["source","source_sha256","goal"]}]}
REQUESTS = {**size.REQUESTS,BATCH:(
    "Start with {}. Treat 1 to 1024 swap sites as one proposal. Omit sites to try every recent right-hand "
    "result within the limit. Keep only a strictly shorter direct FRAMES product. No execution.", SCHEMA)}
api = size.api
INPUT = api.server.Draft202012Validator(SCHEMA)
RESPONSE = size.RESPONSE
OUTPUT = size.OUTPUT
PATHS = size.PATHS


def options(trial=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PATHS:
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--transport",choices=["json","mcp","both"] if trial else ["json","mcp"],
                        default="both" if trial else "json")
    return parser.parse_args()


class Engine(size.Engine):
    def __init__(self,opts):
        api.server.verify(HERE/"size_server.py",BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.pins.update({base/name:pin for name,pin in AUTHOR.items()})
        self.check()
        import batch_preview
        self.batch = batch_preview
        self.batch_text = (base/"batch-example.hia.inc").read_bytes()
        self.identity = dict(self.identity,batch_drivers=AUTHOR,
                             batch_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        args = dict(source=self.batch_text.decode(),source_sha256=digest(self.batch_text),goal=size.GOAL)
        data["batch"] = dict(tool=BATCH,arguments=args)
        data["batch_steps"] = [
            "Use batch to preview the complete 20-site example with goal=whole_product_bytes.",
            "With your own source include its exact source_sha256 and the same goal.",
            "For a specific proposal supply sites naming each function, block and output.",
            "All 1 to 1024 sites comprise one proposal. The native checker takes up to 16 sites per window.",
            "Without sites the proposal uses all recent right-hand results and rejects an empty or excessive set.",
            "Review proof, sites, selected, saved_bytes, cost and source. A tie retains the original.",
            "For a sequential cross-check call hia_check_swaps on groups of up to 16 sites, each on the last preview.",
            "The whole Core and full source must agree. The check neither executes code nor establishes speed."]
        return data

    def dispatch(self,tool,args):
        if tool != BATCH:
            return super().dispatch(tool,args)
        need(type(args) is dict and INPUT.is_valid(args),"arguments")
        self.check()
        if not args:
            result = "guide",self.guide()
        else:
            try:
                data = self.batch.preview(self.compiler,self.checker,self.meter,self.extractor,
                                          args["source"].encode(),args["source_sha256"],args["goal"],args.get("sites"))
            except self.asm.HIAAssemblyRejected:
                raise
            except self.h.Refused as exc:
                raise Rejected(str(exc)) from exc
            except ValueError as exc:
                reason = str(exc)
                if reason not in {"stale_source","source_bytes","unknown_result","repeated_site","batch_count",
                                  "packet_bytes","unsupported_operation","distinct_operands","native_source_refusal"}:
                    reason = "batch_preview_refused"
                raise Rejected(reason) from exc
            result = "preview",data
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-batch", version="1.0.0",
                 instructions="Call hia_measure_swap_batch with {}. Follow result.batch_steps.")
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
