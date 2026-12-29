# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inspect a native backward data slice without requesting a source transformation."""
import argparse
import asyncio
from copy import deepcopy
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import workspace_server as ws
from server import Rejected, digest, need, wire

BASE = "2c76fbe0e314515e55094096d42a533491b133f6812e3ce8af5472f78748da56"
NATIVE = "fc04d9509303bbdfa6162c3675b0d7c8719afbde7068797503c6bb6ccdcfd793"
AUTHOR = {"value_slice.py": "6222df876b9b092dcd45f054297af538e4593226d346bc5459fb7fa6ed875d2f",
          "slice_report.py": "0bbb4c1b4430835bff85597b49e4eed9aa969207a1caeb49d3dfe21fe2c646ca",
          "slice-example.hia.inc": "57c021a8c3d1b011dfb061fedf4faf32b0e86d2f29c4166336fdf8fbcb52bb4e"}
SLICE = "hia_backward_slice"
VIEWS = ["definitions", "operations", "edges", "masks", "other_observations",
         "branch_conditions", "effect_or_resource_barriers"]
SCHEMA = deepcopy(ws.usage.USAGE_SCHEMA)
SCHEMA["properties"].update(view={"enum": VIEWS}, shape_sha256=ws.usage.server.HASH)
SCHEMA["dependentRequired"] = {"offset": ["shape_sha256"]}
REQUESTS = {**ws.REQUESTS, SLICE: (
    "Start with {} for a complete request. With source and a binding selection, inspect the least "
    "structural data dependencies verified by native HIA and hosted Core. Check branch conditions, "
    "effects and other observations separately. Never authorizes removal, reordering or execution.",
    SCHEMA)}
INPUT = ws.usage.server.Draft202012Validator(SCHEMA)


def options(trial=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("hepta", "author", "editor", "bindings", "defuse", "index", "many", "slice"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                        default="both" if trial else "json")
    return parser.parse_args()


class Engine(ws.Engine):
    def __init__(self, opts):
        ws.usage.server.verify(HERE / "workspace_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.cutter = opts.slice.absolute()
        self.pins.update({base / name: pin for name, pin in AUTHOR.items()})
        self.pins[self.cutter] = NATIVE
        self.check()
        import value_slice
        import slice_report
        self.graph = value_slice
        self.analysis = slice_report
        self.example = (base / "slice-example.hia.inc").read_bytes()
        self.identity = dict(self.identity, slice_sha256=NATIVE, slice_drivers=AUTHOR,
                             slice_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        state = self.snapshot(self.example)
        row = state[2]["run", "result"]
        args = dict(source=self.example.decode(), **self.selection(state[4], row))
        data["slice"] = dict(tool=SLICE, arguments=args)
        data["slice_views"] = VIEWS
        data["slice_steps"] = [
            "Call slice.tool with slice.arguments. Review the two distinct calls in source.",
            "Choose a binding from hia_bindings or hia_find_values and include its exact source.",
            "Inspect definitions, operations and edges. Read every page using source and next.",
            "Consult other_observations, branch_conditions and effect_or_resource_barriers separately.",
            "Keep all call operands, sibling outputs, guards and resource actions. No edits are authorized."]
        data["slice_limits"] = dict(positions=61438, return_slots=63, packet_bytes=1 << 20,
                                    line_limit=16384, sweep_limit=65536)
        return data

    def analyze(self, args):
        raw = args["source"].encode()
        fn, old = args["function"], args["old"]
        packet_bytes = len(raw) + len(f"slice {fn} {old}\n")
        need(packet_bytes <= ws.usage.server.LIMIT, "command_bytes")
        need(digest(raw) == args["source_sha256"], "stale_source")
        program, locations, values, _, info = self.snapshot(raw)
        need((fn, old) in values, "binding_selection")
        selection = self.selection(info, values[fn, old])
        need(selection["binding_sha256"] == args["binding_sha256"], "binding_selection")
        graph = self.graph.Graph(raw, program, locations)
        query = self.graph.Closure(graph, fn, old)
        report = self.analysis.report(query, query.verify(self.cutter))
        pin = report["shape_sha256"]
        need(args.get("shape_sha256", pin) == pin, "stale_shape")
        offset, limit = args.get("offset", 0), args.get("limit", ws.usage.server.PAGE)
        need(type(offset) is int and type(limit) is int, "page_integer")
        view = args.get("view", "definitions")
        tables = {key: report["shape"][key] if key in ("edges", "masks") else report[key]
                  for key in VIEWS}
        totals = {key: len(rows) for key, rows in tables.items()}
        total = totals[view]
        need(offset < total or offset == total == 0, "offset_range")
        end = min(offset+limit, total)
        items = tables[view][offset:end]
        if view == "masks":
            # Fixed-width hex survives clients whose JSON integers are binary64.
            items = [dict(path=path, mask=f"{mask:016x}", contexts=self.analysis.contexts(mask))
                     for path, mask in items]
        elif view == "edges":
            fields = ("consumer", "consumer_context", "via", "dependency", "dependency_context",
                      "reason", "formal")
            items = [dict(zip(fields, edge, strict=True)) for edge in items]
        after = None if end == total else dict(selection, view=view, offset=end, limit=limit,
                                               shape_sha256=pin)
        return "def_use", dict(scope="backward_slice", selection=selection, view=view, items=items,
                               totals=totals, total=total, offset=offset, next=after,
                               source_sha256=info["source_sha256"], core_sha256=program.sha256,
                               root=query.root, root_inputs=report["root_inputs"],
                               definition=values[fn, old], shape_sha256=pin,
                               native_sha256=report["native_sha256"], structural_data_only=True,
                               context_key="Edge context -1 is the root. Other integers are return slots.",
                               memory_dependences_modeled=False, rewrite_authorized=False)

    def dispatch(self, tool, args):
        if tool != SLICE:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        result = self.analyze(args) if args else ("guide", self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == ws.usage.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-slice", version="1.0.0",
                 instructions="Call hia_backward_slice with {}. Send result.slice as the first query.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=schema, outputSchema=ws.usage.RESPONSE,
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
            ws.usage.server.json_stdio(engine)
        else:
            asyncio.run(mcp_stdio(engine))
    except Rejected as exc:
        raise SystemExit(str(exc))
