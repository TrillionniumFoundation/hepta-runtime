# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inspect unexported direct HIA products, including the sectionless executable envelope."""
import argparse
import asyncio
from copy import deepcopy
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import order_server as order
from server import Rejected, digest, need, wire

BASE = "6aa5980b51d7684e95d70fa1c03b893af21c7ce4018165de01387940acb8ce60"
NATIVE = "5250effd0a4b54cf2566cb92fd424ebecbd476a01db81e36ee032d40cc4ffd47"
AUTHOR = {"payload_compare.py": "5f93cb963c290530d8830bd3cff9c41624bef756eb126e472419c415d2b70ae6",
          "payload_pair.py": "1d3bba7d19902089c06870d6c91a8acdc5d6f308ed73e1a3d8c3d824205a546f",
          "payload-example.hia.inc": "417e8718c86b8a3a858e7a0564f676436bafa52c1a24e01917e8da26c57bf730"}
PAYLOAD = "hia_compare_payload"
PATHS = (*order.PATHS, "payload")
SCHEMA = deepcopy(order.ms.hs.SCHEMA)
SCHEMA["properties"]["inputs"] = {"enum": ["all", "assembly_pair"]}
REQUESTS = {**order.REQUESTS, PAYLOAD: (
    "Start with {}. Compare direct FRAMES outputs without explicit exports. Send source, moving and "
    "before as for hia_move_before. Default inputs=all compares both assemblies and Core JSON. "
    "Use inputs=assembly_pair for a smaller packet when hosted Core exceeds 1 MiB. Returns sizes and "
    "digests without executing a product or estimating speed.", SCHEMA)}
api = order.api
INPUT = api.server.Draft202012Validator(SCHEMA)


def options(trial=False):
    cli = argparse.ArgumentParser(description=__doc__)
    for key in PATHS:
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                     default="both" if trial else "json")
    return cli.parse_args()


class Engine(order.Engine):
    def __init__(self, opts):
        api.server.verify(HERE / "order_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.extractor = opts.payload.absolute()
        self.pins.update({base / name: pin for name, pin in AUTHOR.items()})
        self.pins[self.extractor] = NATIVE
        self.check()
        import payload_compare
        import payload_pair
        self.compare_direct = payload_compare.compare
        self.compare_pair = payload_pair.compare_pair
        self.direct_example = (base / "payload-example.hia.inc").read_bytes()
        self.identity = dict(self.identity, payload_sha256=NATIVE, payload_drivers=AUTHOR,
                             payload_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        state = self.snapshot(self.direct_example)
        def choose(name):
            return self.selection(state[4], state[2]["count", name])
        data["payload"] = dict(tool=PAYLOAD, arguments=dict(source=self.direct_example.decode(),
                               moving=choose("pair"), before=choose("one")))
        data["payload_steps"] = [
            "Call payload.tool with payload.arguments. Check format and candidate_minus_original.",
            "Use hia_move_options to discover other orders. Keep the same source and both selections.",
            "Modules with explicit scalar exports use hia_compare_order.",
            "This direct route uses no additional command prefix, ABI adapter or implicit export.",
            "Use inputs=all for both assembly spellings and canonical Core JSON, the default.",
            "Use inputs=assembly_pair to compare only v1 and v2. Hosted Core still checks the order.",
            "Payload counts include runtime support and any embedded data. Speed is not measured."]
        data["payload_limits"] = dict(packet_bytes=1 << 20, compiler_calls=dict(all=6, assembly_pair=4),
                                      formats=["unframed", "sectionless_elf64_exec"])
        return data

    def payload(self, args):
        _, preview = self.move(args)
        mode = args.get("inputs", "all")
        compare = self.compare_direct if mode == "all" else self.compare_pair
        try:
            report = compare(self.compiler, self.extractor, args["source"].encode(),
                             preview["source"].encode(), preview)
        except self.h.Refused as exc:
            raise Rejected(str(exc)) from exc
        return "preview", dict(**report, scope="payload_comparison", inputs=mode,
                               candidate_source=preview["source"], updated=preview["updated"],
                               requires_review=True)

    def dispatch(self, tool, args):
        if tool != PAYLOAD:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        result = self.payload(args) if args else ("guide", self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-payload", version="1.0.0",
                 instructions="Call hia_compare_payload with {}. Use result.payload for a comparison.")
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
