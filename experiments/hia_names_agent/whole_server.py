# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Provide explicit full-module context and patch previews for cyclic or acyclic HIA instructions."""
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import commute_server as commute
from server import HASH, SOURCE, Rejected, digest, need, wire

BASE = "6beaf13bd0cfa5c5a0b783d5380ccb4d0ce0de7423873d7c5ad7b5528c62f86f"
AUTHOR = {"whole_context.py":"5c5ca54b89ee01bc5557b2168efb51868e48921756105979de06f3bd090328e9",
          "whole-example.hia.inc":"fd065472005aea5fc6479ba8cd11d86a85638869ea4327487583d902259c7dc3",
          "whole-example.sites.json":"dbf532890549b7f5e727690d743f7b6e6a11016107a52609b4886bcc9f35c0bd"}
WHOLE = "hia_whole_module"
context = commute.context
SCHEMA = {"type":"object", "additionalProperties":False,
          "properties":{"source":SOURCE, "source_sha256":HASH, "query_sha256":HASH,
                        "sites":context.SCHEMA["properties"]["sites"],
                        "edits":context.PREVIEW["properties"]["edits"]},
          "oneOf":[{"maxProperties":0},
                   {"required":["source","source_sha256","sites"], "maxProperties":3},
                   {"required":["source","source_sha256","query_sha256","edits"], "maxProperties":4}]}
REQUESTS = {**commute.REQUESTS, WHOLE: (
    "Start with {}. Explicit whole-module alternative when hia_edit_context cannot display a loop. "
    "Inspect source and 1 to 16 sites, then submit the filled template with source for a checked preview. "
    "This may change behavior. No implicit fallback and no execution.", SCHEMA)}
api = commute.api
INPUT = api.server.Draft202012Validator(SCHEMA)
RESPONSE = commute.RESPONSE
OUTPUT = commute.OUTPUT
PATHS = commute.PATHS
options = commute.options


class Engine(commute.Engine):
    def __init__(self, opts):
        api.server.verify(HERE/"commute_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.pins.update({base/name:pin for name,pin in AUTHOR.items()})
        self.check()
        import whole_context
        self.whole = whole_context
        self.loop = (base/"whole-example.hia.inc").read_bytes()
        self.loop_sites = self.r.decode((base/"whole-example.sites.json").read_bytes())
        self.identity = dict(self.identity, whole_drivers=AUTHOR,
                             whole_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        data["whole"] = dict(tool=WHOLE, arguments=dict(source=self.loop.decode(), source_sha256=digest(self.loop),
                                                       sites=self.loop_sites))
        data["whole_steps"] = [
            "Use whole for a loop example. For your own code reuse hia_edit_context inspection arguments.",
            "Review the entire source, selected instructions and any cfg_cycle. A path may be infeasible.",
            "For the example reverse changes.args on the first template edit. Retain all selectors and digests.",
            "Add the original source to the template and send it back to hia_whole_module. Review the new source.",
            "For an exact swap, use each site's selection with hia_check_swaps on the original and candidate.",
            "A whole-module preview alone does not establish behavior. The bounded tool still refuses the loop."]
        return data

    def dispatch(self, tool, args):
        if tool != WHOLE:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        if not args:
            result = "guide", self.guide()
        else:
            raw, expected = args["source"].encode(), args["source_sha256"]
            need(len(raw) <= api.server.LIMIT, "source_bytes")
            need(digest(raw) == expected, "stale_source")
            try:
                if "sites" in args:
                    view = self.whole.prepare(self.tool, raw, expected, args["sites"])
                    result = "def_use", dict(view, preview_tool=WHOLE)
                else:
                    preview = self.whole.apply(self.tool, self.local_tool, raw, expected, args["query_sha256"],
                                               args["edits"])
                    result = "preview", preview
            except self.asm.HIAAssemblyRejected:
                raise
            except ValueError as exc:
                reason = getattr(exc, "code", None) or str(exc).partition(":")[0]
                if reason not in {"stale_context", "repeated_instruction", "unchanged_site", "E_HIA_SSA",
                                  "E_HIA_TYPE", "select_instruction_result", "expected one logical value",
                                  "unknown function", "local packet bytes"}:
                    reason = "whole_edit_refused"
                raise Rejected(reason) from exc
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-whole", version="1.0.0",
                 instructions="Call hia_whole_module with {}. Follow result.whole_steps.")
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
