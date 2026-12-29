# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare exact native code sizes for an explicit order without loading either ELF object."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import moves_server as ms
from server import Rejected, digest, need, wire

BASE = "09c24a7cc098101f002e81946e81d3d23a95f7d89103605b8f172e9301ce3dfa"
COMPILER = "358139bfd33e803577c05c7913ccf1304984b3a7901862955a35ba9caecc29db"
NATIVE = "adc848acfd8c67e514b8e44b8dd7e8539bdd8011dbe309d75ba37692e6b9f034"
AUTHOR = {"order_compare.py": "ecd84abb4db96def73b62d791f6273ebf0d0a0a5c309326b018f07ed3664df86"}
ORDER = "hia_compare_order"
PATHS = (*ms.PATHS, "compiler", "meter")
REQUESTS = {**ms.REQUESTS, ORDER: (
    "Start with {}. For explicitly exported scalar HIA code, compare an original order and one "
    "same-block move on the pinned x86-64 Linux backend. Pass source, moving and before as for "
    "hia_move_before. Returns exact .text and ELF sizes and digests. Never loads the objects, runs "
    "submitted code or predicts runtime speed.", ms.hs.SCHEMA)}
api = ms.api


def options(trial=False):
    cli = argparse.ArgumentParser(description=__doc__)
    for key in PATHS:
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                     default="both" if trial else "json")
    return cli.parse_args()


class Engine(ms.Engine):
    def __init__(self, opts):
        api.server.verify(HERE / "moves_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.compiler = opts.compiler.absolute()
        self.meter = opts.meter.absolute()
        self.pins.update({base / name: pin for name, pin in AUTHOR.items()})
        self.pins[self.compiler] = COMPILER
        self.pins[self.meter] = NATIVE
        self.check()
        import order_compare
        self.backend = order_compare
        self.identity = dict(self.identity, meter_sha256=NATIVE, order_drivers=AUTHOR,
                             compiler_sha256=COMPILER, order_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        data["compare"] = dict(tool=ORDER, arguments=data["move"]["arguments"])
        data["compare_steps"] = [
            "Call compare.tool with compare.arguments. Inspect candidate_minus_original.text_bytes.",
            "For your source use hia_move_options. Choose a moving result and one before selection.",
            "Pass the same source, moving and before to hia_compare_order. Explicit scalar exports are required.",
            "Inspect original and candidate. The compiler emits each order from v1, v2 and canonical Core.",
            "Review .text separately from whole-ELF size. Each public export names a wrapper.",
            "The private prefix combines all function bodies. Runtime performance is not measured.",
            "Use candidate_source with an updated selection for further inspection."]
        data["compare_limits"] = dict(target="x86_64-unknown-linux-gnu", format="ELF64 ET_REL",
                                      packet_bytes=1 << 20, compiler_calls=6, executes_inputs=False,
                                      objects_loaded=False, writes_files=False)
        return data

    def compare(self, args):
        _, preview = self.move(args)
        try:
            report = self.backend.compare(self.compiler, self.meter, args["source"].encode(),
                                          preview["source"].encode(), preview)
        except self.h.Refused as exc:
            raise Rejected(str(exc)) from exc
        return "preview", dict(**report, scope="order_comparison", candidate_source=preview["source"],
                               updated=preview["updated"], requires_review=True)

    def dispatch(self, tool, args):
        if tool != ORDER:
            return super().dispatch(tool, args)
        need(type(args) is dict and ms.hs.INPUT.is_valid(args), "arguments")
        self.check()
        result = self.compare(args) if args else ("guide", self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-order", version="1.0.0",
                 instructions="Call hia_compare_order with {}. Use result.compare for a comparison.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=schema, outputSchema=api.RESPONSE,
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
