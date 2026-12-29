# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Measure proposed commutative exchanges and retain only a strictly shorter whole x86-64 product."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import whole_server as whole
from server import HASH, SOURCE, Rejected, digest, need, wire

BASE = "2d4996de4fd7b1cdbcf83b9634e309517412c73ed2f77e2e79cab4780842a773"
AUTHOR = {"size_preview.py":"61bd69253976d066813db13651503eed8f29845141a658ebb62afb3ceeb3d3e5",
          "size-example.groups.json":"c426219e322b5409fc0d6e74ead809e44dfc12701154ba98523f4c34f97d511e",
          "size-example.hia.inc":"eb6a999e32624bbaea6b07d5de5affb0744db16dc8a546b6491eb2f644cedeeb",
          "commute_size.py":"07b9e76093656c2f0363a3fe0df47e4c9fec8d68c1956e14692561ee0fced57b",
          "commute_corpus.py":"dbd92b7c597e240b2e3a39c640ebe54c73f0e302be170ac80517547e0a95e8f3",
          "payload_wide.py":"bbe5e32d6b483f0f9f03e3c9c84f94882f8a15b89554b334640adda463b5b24f",
          "rename_corpus.py":"0de0efee6f912ac7c40c14df716fe362b278801cbdb563c7c1cc956c613ba4f4"}
SIZE = "hia_select_smaller"
GOAL = "whole_product_bytes"
SCHEMA = {"type":"object", "additionalProperties":False,
          "properties":{"source":SOURCE, "source_sha256":HASH, "goal":{"const":GOAL},
                        "groups":{"type":"array","items":whole.commute.SCHEMA["properties"]["sites"],
                                  "minItems":1,"maxItems":2}},
          "oneOf":[{"maxProperties":0},{"required":["source","source_sha256","goal"]}]}
REQUESTS = {**whole.REQUESTS, SIZE: (
    "Start with {}. Choose goal=whole_product_bytes. Offer one or two groups of 1 to 16 commutative swaps "
    "or use two built-in proposals. Measure all direct FRAMES outputs. Return a reversible preview only "
    "when strictly smaller, otherwise retain the original. No time estimates or execution.", SCHEMA)}
api = whole.api
INPUT = api.server.Draft202012Validator(SCHEMA)
RESPONSE = whole.RESPONSE
OUTPUT = whole.OUTPUT
PATHS = whole.PATHS


def options(trial=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PATHS:
        parser.add_argument("--" + name,type=Path,required=True)
    parser.add_argument("--transport",choices=["json","mcp","both"] if trial else ["json","mcp"],
                        default="both" if trial else "json")
    return parser.parse_args()


class Engine(whole.Engine):
    def __init__(self, opts):
        api.server.verify(HERE/"whole_server.py",BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.pins.update({base/name:pin for name,pin in AUTHOR.items()})
        self.check()
        import size_preview
        self.sizing = size_preview
        self.sizing_text = (base/"size-example.hia.inc").read_bytes()
        self.sizing_groups = self.r.decode((base/"size-example.groups.json").read_bytes())
        self.identity = dict(self.identity,size_drivers=AUTHOR,
                             size_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        args = dict(source=self.sizing_text.decode(),source_sha256=digest(self.sizing_text),goal=GOAL)
        data["size"] = dict(tool=SIZE, arguments=dict(args,groups=self.sizing_groups))
        data["size_steps"] = [
            "Start with size for two proposals. For other inputs retain source and use source_sha256 from hia_bindings.",
            "Set goal to whole_product_bytes. Each group is an independent proposal against the same source.",
            "For your own proposals use function, block and output sites as for hia_check_swaps.",
            "Omit groups to try an operation sample and a group using recent right-hand results.",
            "Review trials, cost, selected and saved_bytes. Ties retain the previous choice.",
            "To recheck the result pass the selected sites, original and returned candidate to hia_check_swaps.",
            "Each measured choice costs three FRAMES calls. The limit is nine calls per request.",
            "This measures a direct x86-64 Linux product, including headers and padding. Speed is unknown."]
        return data

    def dispatch(self, tool, args):
        if tool != SIZE:
            return super().dispatch(tool,args)
        need(type(args) is dict and INPUT.is_valid(args),"arguments")
        self.check()
        if not args:
            result = "guide",self.guide()
        else:
            try:
                preview = self.sizing.preview(self.compiler,self.checker,self.meter,self.extractor,
                                              args["source"].encode(),args["source_sha256"],args["goal"],
                                              args.get("groups"))
            except self.asm.HIAAssemblyRejected:
                raise
            except self.h.Refused as exc:
                raise Rejected(str(exc)) from exc
            except ValueError as exc:
                reason = str(exc)
                if reason not in {"stale_source","source_bytes","unknown_result","repeated_site","repeated_group",
                                  "packet_bytes","unsupported_operation","distinct_operands","native_source_refusal"}:
                    reason = "size_preview_refused"
                raise Rejected(reason) from exc
            result = "preview",preview
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-size", version="1.0.0",
                 instructions="Call hia_select_smaller with {}. Follow result.size_steps.")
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
