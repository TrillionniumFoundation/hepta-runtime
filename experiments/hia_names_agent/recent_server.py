# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover native HIA suggestions and forward only agent-selected sites to a separate size measurement."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import batch_server as batch
from server import HASH, SOURCE, Rejected, digest, need, wire

BASE = "9b1c09ea2efebfb4951cee8c5bd6363b592b930f65db6f547219aa6567269e0d"
NATIVE = "788b09c14768adc3572eea1298f3d926c9a9359e8e248a2cedadbab1da85fe75"
AUTHOR = {"recent.py":"54911d0d68696f14b1d1d8115229201f9adcbfa3e7eb8b1b3af2c60c3a68d845"}
RECENT = "hia_recent_swaps"
SCHEMA = {"type":"object","additionalProperties":False,
          "properties":{"source":SOURCE,"source_sha256":HASH,
                        "offset":{"type":"integer","minimum":0},
                        "limit":{"type":"integer","minimum":1,"maximum":1024}},
          "oneOf":[{"maxProperties":0},{"required":["source","source_sha256"]}]}
REQUESTS = {**batch.REQUESTS, RECENT: (
    "Start with {}. Find exact HIA-native recent-result swap candidates on admitted source. "
    "Return checked selectors, defining positions and input byte ranges. No product request or edit. "
    "Use source, source_sha256, optional offset and limit to page suggestions.",SCHEMA)}
api = batch.api
INPUT = api.server.Draft202012Validator(SCHEMA)
RESPONSE = batch.RESPONSE
OUTPUT = batch.OUTPUT
PATHS = (*batch.PATHS,"recent")


def options(trial=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PATHS:
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--transport",choices=["json","mcp","both"] if trial else ["json","mcp"],
                        default="both" if trial else "json")
    return parser.parse_args()


class Engine(batch.Engine):
    def __init__(self,opts):
        api.server.verify(HERE/"batch_server.py",BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.recent_tool = opts.recent.absolute()
        self.pins.update({base/name:pin for name,pin in AUTHOR.items()})
        self.pins[self.recent_tool] = NATIVE
        self.check()
        import recent
        self.reader = recent
        self.identity = dict(self.identity,recent_drivers=AUTHOR,recent_native_sha256=NATIVE,
                             recent_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        data["recent"] = dict(tool=RECENT,arguments=dict(source=self.batch_text.decode(),
                              source_sha256=digest(self.batch_text),limit=7))
        data["recent_steps"] = [
            "Use recent to inspect the first seven native proposals. The source stays unchanged.",
            "Review sites and positions. Each right operand names the prior nonconstant result of the same block.",
            "With next, add the unchanged source to the supplied arguments for another page.",
            "Keep a subset or combine up to 1024 distinct sites from pages of the same source.",
            "For a size check put chosen sites and the exact source into measure.arguments and call measure.tool.",
            "The selected preview is separate from discovery. A suggestion alone promises no saving."]
        return data

    def discover(self,args):
        source = args["source"].encode()
        pin = args["source_sha256"]
        need(len(source)<=api.server.LIMIT,"source_bytes")
        need(digest(source)==pin,"stale_source")
        try:
            result = self.reader.inspect(self.recent_tool,source,pin)
        except self.asm.HIAAssemblyRejected:
            raise
        except ValueError as exc:
            raise Rejected("native_proposal_refused") from exc
        total = result["count"]
        offset,limit = args.get("offset",0),args.get("limit",64)
        need(type(offset) is int and type(limit) is int,"arguments")
        need(offset==0 or offset<total,"offset")
        end = min(total,offset+limit)
        sites = result["sites"][offset:end]
        positions = result["positions"][offset:end]
        following = None
        if end < total:
            following = dict(tool=RECENT,arguments=dict(source_sha256=pin,offset=end,limit=limit))
        measure = None
        if sites:
            measure = dict(tool=batch.BATCH,arguments=dict(source_sha256=pin,sites=sites,goal=batch.size.GOAL))
        return dict(result,scope="recent_result_suggestions",offset=offset,returned=len(sites),
                    sites=sites,positions=positions,next=following,measure=measure,
                    positions_unit="Original UTF-8 byte offsets and half-open operand ranges")

    def dispatch(self,tool,args):
        if tool != RECENT:
            return super().dispatch(tool,args)
        need(type(args) is dict and INPUT.is_valid(args),"arguments")
        self.check()
        result = ("def_use",self.discover(args)) if args else ("guide",self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-recent", version="1.0.0",
                 instructions="Call hia_recent_swaps with {}. Follow result.recent_steps.")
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
