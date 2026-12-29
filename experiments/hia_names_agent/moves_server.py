# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""List checked same-block instruction ranges and page through the actual destinations."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hoist_server as hs
from server import HASH, NAME, PAGE, SOURCE, Rejected, digest, need, wire

BASE = "1b862ed2fb71c4b38324387533c0b00eeb3437e3d2865e8d1ca424aef8a29abc"
NATIVE = "6011e8f9c63e23902aea4f63d448780d198bf6833830f7931e88b5c341937715"
AUTHOR = {"moves.py": "ab985535575f80e0a27325f5efadb87065dffc6190cc95e3c19316c2a2cc4036"}
OPTIONS = "hia_move_options"
PATHS = (*hs.PATHS, "moves")
SCHEMA = {"type": "object", "additionalProperties": False,
          "properties": {"source": SOURCE, "function": NAME, "moving": hs.SELECTION,
                         "include_stationary": {"type": "boolean"}, "query_sha256": HASH,
                         "offset": {"type": "integer", "minimum": 0},
                         "limit": {"type": "integer", "minimum": 1, "maximum": PAGE}},
          "anyOf": [{"maxProperties": 0}, {"required": ["source"]}],
          "dependentRequired": {"offset": ["query_sha256"]},
          "not": {"required": ["moving"], "anyOf": [{"required": ["function"]},
                                                      {"required": ["include_stationary"]}]}}
REQUESTS = {**hs.REQUESTS, OPTIONS: (
    "Start with {} for a complete call. Send source to see movable instructions in source order. "
    "Add a moving selection for its destinations. Use one destination with hia_move_before for a "
    "checked preview. The order expresses no performance ranking.", SCHEMA)}
api = hs.sl.ws.usage
INPUT = api.server.Draft202012Validator(SCHEMA)


def options(trial=False):
    cli = argparse.ArgumentParser(description=__doc__)
    for key in PATHS:
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                     default="both" if trial else "json")
    return cli.parse_args()


class Engine(hs.Engine):
    def __init__(self, opts):
        api.server.verify(HERE / "hoist_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.range_reader = opts.moves.absolute()
        self.pins.update({base / name: pin for name, pin in AUTHOR.items()})
        self.pins[self.range_reader] = NATIVE
        self.check()
        import moves
        self.ranges = moves
        self.identity = dict(self.identity, moves_sha256=NATIVE, moves_drivers=AUTHOR,
                             moves_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        data["options"] = dict(tool=OPTIONS, arguments=dict(source=self.move_example.decode()))
        data["option_steps"] = [
            "Send options.arguments to options.tool. Items are in source order.",
            "Choose a row. Send its selection as moving along with the same source to hia_move_options.",
            "Read each page by adding the exact source to next. Choose one destination item.",
            "Send source, moving and the destination's before selection to hia_move_before.",
            "The order gives no speed estimates. Use updated selections after a preview.",
            "To inspect a blocked result, start with source and include_stationary set to true."]
        return data

    def options(self, args):
        raw = args["source"].encode()
        need(len(raw)+6 <= api.server.LIMIT, "command_bytes")
        selected = args.get("moving")
        fn = args.get("function")
        stationary = args.get("include_stationary", False)
        source_pin = digest(raw)
        if selected:
            need(selected["source_sha256"] == source_pin, "stale_source")
        offset, limit = args.get("offset", 0), args.get("limit", PAGE)
        need(type(offset) is int and type(limit) is int, "page_integer")
        state = self.snapshot(raw)
        program, positions, values, _, info = state
        if fn:
            need(any(f["name"] == fn for f in program.as_dict()["functions"]), "unknown_function")
        index = self.ranges.Index(raw, program, positions)
        summary = index.verify(self.range_reader)
        pin = digest(wire([self.identity, summary, fn, stationary, selected]))
        need(args.get("query_sha256", pin) == pin, "stale_query")

        def selection(row):
            return self.selection(info, values[row["function"], row["name"]])

        current = None
        if selected:
            key = selected["function"], selected["old"]
            need(key in index.results, "instruction_results")
            current = index.results[key]
            need(selection(current) == selected, "binding_selection")
            names = index.destinations(current)
            total = len(names)
            view = "destinations"
        else:
            rows = index.results.values() if stationary else index.eligible
            rows = [r for r in rows if not fn or r["function"] == fn]
            total = len(rows)
            view = "results"
        need(offset < total or offset == total == 0, "offset_range")
        end = min(offset+limit, total)
        if current:
            items = []
            for name in names[offset:end]:
                row = index.results[current["function"], name]
                items.append(dict(before=selection(row), opcode=row["opcode"], op=row["op"],
                                  distance=current["op"]-row["op"], start=row["start"], end=row["end"]))
        else:
            items = [dict(r, selection=selection(r)) for r in rows[offset:end]]
        after = None
        if end < total:
            after = {k: v for k, v in args.items() if k != "source"}
            after.update(offset=end, limit=limit, query_sha256=pin)
        return "def_use", dict(scope="move_options", source_sha256=source_pin, summary=summary,
                               view=view, items=items, moving=selected, result=current, total=total,
                               next=after, offset=offset, query_sha256=pin, ranked=False,
                               preview_tool=hs.MOVE, move_applied=False)

    def dispatch(self, tool, args):
        if tool != OPTIONS:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        result = self.options(args) if args else ("guide", self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-moves", version="1.0.0",
                 instructions="Call hia_move_options with {}. Use result.options for a first query.")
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
