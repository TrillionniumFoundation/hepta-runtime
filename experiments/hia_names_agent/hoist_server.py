# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Preview an agent-requested local HIA instruction move and return fresh selections."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import slice_server as sl
from server import HASH, NAME, SOURCE, Rejected, digest, need, wire

BASE = "f3cb0f98fe586a21e543fb7836ada29c377f3196b00a4619985c1c57c0e27ed2"
NATIVE = "aaef9e999a1f324a26b0ddf655eabcac59e4927b28355bcae0363c79281c1c23"
AUTHOR = {"hoist.py": "664637bfa474d9bde7683d27f94aa7e8ef5e8a81f428f9b8ec4a5634b28b133c",
          "hoist-example.hia.inc": "f0b781d3c3ab6ea1f43dca5bc0ad5691672c7bfe4a336b896b3356dd311c7a13"}
MOVE = "hia_move_before"
PATHS = ("hepta", "author", "editor", "bindings", "defuse", "index", "many", "slice", "hoist")
SELECTION = {"type": "object", "additionalProperties": False,
             "properties": {"function": NAME, "old": NAME, "source_sha256": HASH,
                            "binding_sha256": HASH},
             "required": ["function", "old", "source_sha256", "binding_sha256"]}
SCHEMA = {"type": "object", "additionalProperties": False,
          "properties": {"source": SOURCE, "moving": SELECTION, "before": SELECTION},
          "anyOf": [{"maxProperties": 0}, {"required": ["source", "moving", "before"]}]}
REQUESTS = {**sl.REQUESTS, MOVE: (
    "Start with {} for a complete call. Preview moving one later scalar instruction directly before "
    "another in its block. Send moving and before as two selections from hia_bindings for the same "
    "source. Native HIA and hosted Core check the order. This never writes or runs your source.",
    SCHEMA)}
INPUT = sl.ws.usage.server.Draft202012Validator(SCHEMA)


def options(trial=False):
    cli = argparse.ArgumentParser(description=__doc__)
    for key in PATHS:
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                     default="both" if trial else "json")
    return cli.parse_args()


class Engine(sl.Engine):
    def __init__(self, opts):
        sl.ws.usage.server.verify(HERE / "slice_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.mover = opts.hoist.absolute()
        self.pins.update({base / name: pin for name, pin in AUTHOR.items()})
        self.pins[self.mover] = NATIVE
        self.check()
        import hoist
        self.h = hoist
        self.move_example = (base / "hoist-example.hia.inc").read_bytes()
        self.identity = dict(self.identity, hoist_sha256=NATIVE, hoist_drivers=AUTHOR,
                             hoist_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        state = self.snapshot(self.move_example)
        def select(name):
            return self.selection(state[4], state[2]["mix", name])
        data["move"] = dict(tool=MOVE, arguments=dict(source=self.move_example.decode(),
                           moving=select("independent"), before=select("sum")))
        data["move_steps"] = [
            "Send move.arguments to move.tool. The example moves bit.xor before two additions.",
            "For other programs, call hia_bindings and take two result selections from one block.",
            "Use the later one as moving, the earlier as before. Keep the source string exact.",
            "All instructions from before through moving must be on move_opcodes. No blank lines.",
            "Each operand of moving must already be available before the earlier instruction.",
            "Review source and evidence. Consecutive leading # comments follow the next instruction.",
            "For further inspection use the new source and one selection from updated.",
            "A successful preview gives no performance guarantee. Measure separately."]
        data["move_opcodes"] = sorted(self.h.PURE)
        data["move_limits"] = dict(positions=61438, return_slots=63, packet_bytes=1 << 20,
                                   lines=16384, queried_positions_per_result=7680)
        return data

    def move(self, args):
        raw = args["source"].encode()
        request = {key: args[key] for key in ("moving", "before")}
        need(len(raw) <= sl.ws.usage.server.LIMIT, "source_bytes")
        pin = digest(raw)
        need(all(row["source_sha256"] == pin for row in request.values()), "stale_source")
        fn, name = request["moving"]["function"], request["moving"]["old"]
        need(request["before"]["function"] == fn, "different_functions")
        state = self.snapshot(raw)
        for item in request.values():
            self.verified(state, raw, item)
        try:
            candidate, report = self.h.checked(self.mover, raw, state[0], state[1], fn, name,
                                               request["before"]["old"])
        except self.h.Refused as exc:
            raise Rejected(str(exc)) from exc
        changed = self.snapshot(candidate)
        need(changed[4]["core_sha256"] == report["core_sha256"], "reassembled_core")
        updated = {}
        for key, info in request.items():
            binding = (fn, info["old"])
            original = state[2][binding]
            row = changed[2][binding]
            need(all(original[f] == row[f] for f in ("type", "uses", "block", "loan_origins")),
                 "binding_changed")
            selection = self.selection(changed[4], row)
            self.verified(changed, candidate, selection)
            updated[key] = selection
        return "preview", dict(**report, source=candidate.decode(), updated=updated,
                               scope="same_block_move", original=request)

    def dispatch(self, tool, args):
        if tool != MOVE:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        result = self.move(args) if args else ("guide", self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == sl.ws.usage.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-hoist", version="1.0.0",
                 instructions="Call hia_move_before with {}. Use result.move for a preview.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=schema, outputSchema=sl.ws.usage.RESPONSE,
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
            sl.ws.usage.server.json_stdio(engine)
        else:
            asyncio.run(mcp_stdio(engine))
    except Rejected as exc:
        raise SystemExit(str(exc))
