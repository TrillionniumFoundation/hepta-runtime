# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Optional three-tool extension to the local authoring server."""
import argparse
import asyncio
from copy import deepcopy
from importlib.metadata import version
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server
from server import NAMES, RENAME, Rejected, digest, need, wire

BASE = "f5cbfe41335397b4526fc3a5b5b167984b9b5d9db040c886e2856c3d13e74063"
CHECKER = "32e4a41ef234374edf57bd476e77c42783463b3e80f2acfe45d78bfbcffa781d"
NATIVE = "7d5f7aae3956dd5569a16f3cb8960ba6f44e4a7490711e52a70452dec8b97c68"
USES = "hia_def_use"
PROFILE = "hepta.runtime.hia-defuse.v1"
USAGE_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "properties": {"source": server.SOURCE, "source_sha256": server.HASH,
                   "function": server.NAME, "old": server.NAME, "binding_sha256": server.HASH,
                   "offset": {"type": "integer", "minimum": 0},
                   "limit": {"type": "integer", "minimum": 1, "maximum": server.PAGE}},
    "anyOf": [{"maxProperties": 0},
              {"required": ["source", "source_sha256", "function", "old", "binding_sha256"]}]}
REQUESTS = {
    NAMES: ("Start with {} for runnable calls. List typed HIA bindings, then pass source and an "
            "item's selection to hia_def_use. Add new to those arguments for a rename preview.",
            server.REQUESTS[NAMES][1]),
    USES: ("Start with {} for runnable calls. With source and the selection from hia_bindings, "
           "inspect a typed definition, repeated entry declarations, operands and returned loans "
           "by block, operation and original UTF-8 byte range. Keep source for the next page.",
           USAGE_SCHEMA),
    RENAME: server.REQUESTS[RENAME],
}
RESPONSE = deepcopy(server.RESPONSE)
RESPONSE["properties"]["schema"]["const"] = PROFILE
RESPONSE["properties"]["status"]["enum"].append("def_use")
INPUT = server.Draft202012Validator(USAGE_SCHEMA)
OUTPUT = server.Draft202012Validator(RESPONSE)


def options(trial=False):
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("hepta", "author", "editor", "bindings", "defuse"):
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                     default="both" if trial else "json")
    return cli.parse_args()


class Engine(server.Engine):
    def __init__(self, opts):
        server.verify(HERE / "server.py", BASE)
        super().__init__(opts)
        self.tool = opts.defuse.absolute()
        self.pins[opts.author.resolve(strict=True) / "defuse.py"] = CHECKER
        self.pins[self.tool] = NATIVE
        self.check()
        import defuse
        self.du = defuse
        # Keep the base selection domain. The same revision and selection
        # from the two-tool server can go straight to hia_def_use.
        self.identity = dict(self.identity, usage_server_sha256=digest(Path(__file__).read_bytes()),
                             defuse_sha256=NATIVE, defuse_checker_sha256=CHECKER)

    def guide(self):
        data = super().guide()
        example = data["examples"][0]
        choice = data["example_choice"]
        state = self.snapshot(example["source"].encode())
        row = state[2][choice["function"], choice["old"]]
        args = {**example, **self.selection(state[4], row)}
        data["walkthrough"] = [dict(tool=NAMES, arguments=example),
                               dict(tool=USES, arguments=args),
                               dict(tool=RENAME, arguments={**args, "new": choice["new"]})]
        data["steps"].insert(2, "Call hia_def_use with source and the selection. Inspect every page.")
        data["roles"] += (" Each def_use query has exactly one def. A repeated entry is echo. "
                          "Uses are real operands. A loan identifies a return contract.")
        data["def_use"] = dict(item="Zero-based operand, result, edge argument or contract slot.",
                               op="Zero-based instruction index within block, null elsewhere.",
                               line_start="Original byte including indentation.",
                               line_end="Exclusive byte including comments and excluding CRLF or LF.",
                               next="Add the same complete source to all fields of next.",
                               max_positions=7680, native_packet_bytes=server.LIMIT)
        return data

    def verified(self, state, raw, args):
        program, locations, values, _, info = state
        key = (args["function"], args["old"])
        need(key in values, "binding_selection")
        row = values[key]
        selection = self.selection(info, row)
        need(args["binding_sha256"] == selection["binding_sha256"], "binding_selection")
        need(len(raw) + len(f"uses {key[0]} {key[1]}\n") <= server.LIMIT, "command_bytes")
        rows = self.du.checked(self.tool, raw, program, locations, *key)
        need(sum(r["kind"] == "use" for r in rows) == row["uses"] and
             sum(r["kind"] == "loan" for r in rows) == row["loan_origins"] and
             sum(r["kind"] in ("echo", "def") for r in rows) == len(row["declarations"]),
             "usage_totals")
        return rows, selection

    def preview(self, snapshot, raw, args):
        rows, _ = self.verified(snapshot, raw, args)
        status, data = super().preview(snapshot, raw, args)
        need(self.du.edit(raw, rows, args["new"]) == data["source"].encode() and
             [(r["start"], r["end"]) for r in rows] ==
             [(e["start"], e["end"]) for e in data["edits"]], "usage_edit_disagreement")
        data["def_use_sha256"] = digest(self.du.table(rows))
        return status, data

    def uses(self, state, raw, args):
        rows, selection = self.verified(state, raw, args)
        start, limit = args.get("offset", 0), args.get("limit", server.PAGE)
        need(type(start) is int and type(limit) is int, "page_integer")
        need(start < len(rows), "offset_range")
        end = min(start + limit, len(rows))
        following = None if end == len(rows) else dict(selection, offset=end, limit=limit)

        def visible(r):
            a, b = r["start"], r["end"]
            prefix = raw[r["line_start"]:a].decode()
            token = raw[a:b].decode()
            suffix = raw[b:r["line_end"]].decode()
            return dict(r, column=1 + len(prefix), spelling=token, before=prefix[-96:], after=suffix[:96],
                        clipped_left=len(prefix) > 96, clipped_right=len(suffix) > 96)

        definition, = (r for r in rows if r["kind"] == "def")
        return "def_use", dict(**state[4], selection=selection, definition=visible(definition),
                               items=[visible(r) for r in rows[start:end]], total=len(rows),
                               offset=start, next=following, def_use_sha256=digest(self.du.table(rows)),
                               uses=sum(r["kind"] == "use" for r in rows),
                               loan_origins=sum(r["kind"] == "loan" for r in rows),
                               entry_repeats=sum(r["kind"] == "echo" for r in rows))

    def dispatch(self, tool, args):
        if tool != USES:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        if not args:
            return "guide", self.guide()
        raw = args["source"].encode()
        need(len(raw) <= server.LIMIT, "source_bytes")
        need(digest(raw) == args["source_sha256"], "stale_source")
        result = self.uses(self.snapshot(raw), raw, args)
        self.check()
        return result

    def envelope(self, status, payload):
        return dict(super().envelope(status, payload), schema=PROFILE)

    def answer(self, tool, args):
        try:
            out = self.envelope(*self.dispatch(tool, args))
            need(OUTPUT.is_valid(out), "reply_schema")
            need(len(wire(out)) <= server.MAX_REPLY, "reply_bytes")
            return out
        except Rejected as error:
            return self.envelope("rejected", dict(reason=str(error)))
        except self.asm.HIAAssemblyRejected as error:
            return self.envelope("rejected", dict(reason="assembly", code=error.code,
                                                  line=error.line, column=error.column))
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError, OSError,
                subprocess.TimeoutExpired):
            return self.envelope("rejected", dict(reason="analysis_unavailable"))


async def mcp_stdio(engine):
    need(version("mcp") == server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-defuse", version="1.0.0",
                 instructions="Call hia_bindings with {}. Follow result.walkthrough in order.")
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
            server.json_stdio(engine)
        else:
            asyncio.run(mcp_stdio(engine))
    except Rejected as exc:
        raise SystemExit(str(exc))
