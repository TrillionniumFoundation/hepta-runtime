# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add local, read-only searches across a batch of independent inline HIA texts."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import usage_server as usage
from server import Rejected, digest, need, wire

BASE = "1381a7f863925748786ffda3e3bae69312399017018740412594561230526965"
CHECKER = "924893c11efd7037c4d4c11d720bfda83875892fe54f56f98f6c2b94ff229cf8"
INDEX = "695853e9d574425075b3519ac1b58c29e48fe3ae473fc71c3f44ae2e10119075"
MANY = "e286810589358685ec3410c95da3e785c5313ef15e31b6a91b8fa4b5a8d2e65c"
FIND = "hia_find_values"
DOCUMENT = {"type": "object", "required": ["id", "source"], "additionalProperties": False,
            "properties": {"source": usage.server.SOURCE, "id": {"type": "string", "minLength": 1,
                           "maxLength": 128, "description": "A unique in-memory label, never opened."}}}
SCHEMA = {"type": "object", "additionalProperties": False,
          "properties": {"documents": {"type": "array", "minItems": 1, "maxItems": 256, "items": DOCUMENT},
                         "function": usage.server.NAME, "name": usage.server.NAME,
                         "offset": {"type": "integer", "minimum": 0},
                         "limit": {"type": "integer", "minimum": 1, "maximum": usage.server.PAGE},
                         "query_sha256": usage.server.HASH},
          "anyOf": [{"maxProperties": 0}, {"required": ["documents", "function", "name"]}],
          "dependentRequired": {"offset": ["query_sha256"]}}
REQUESTS = {**usage.REQUESTS, FIND: (
    "Start with {} to get a complete search request. Find the same function and value name in inline "
    "HIA modules. Each match is a separate selection. Combine one selection with that document's "
    "source for hia_def_use, or also add new for a single hia_rename preview.", SCHEMA)}
INPUT = usage.server.Draft202012Validator(SCHEMA)


def options(trial=False):
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("hepta", "author", "editor", "bindings", "defuse", "index", "many"):
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                     default="both" if trial else "json")
    return cli.parse_args()


class Engine(usage.Engine):
    def __init__(self, opts):
        usage.server.verify(HERE / "usage_server.py", BASE)
        super().__init__(opts)
        self.index = opts.index.absolute()
        self.many = opts.many.absolute()
        self.pins[opts.author.resolve(strict=True) / "value_index.py"] = CHECKER
        self.pins[self.index] = INDEX
        self.pins[self.many] = MANY
        self.check()
        import value_index
        self.vi = value_index
        self.identity = dict(self.identity, value_index_sha256=INDEX, defuse_many_sha256=MANY,
                             value_index_checker_sha256=CHECKER,
                             workspace_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        first, second = data["examples"]
        docs = [dict(id="author.hepta", source=first["source"]),
                dict(id="canonical.hepta", source=second["source"])]
        data["search"] = dict(tool=FIND, arguments=dict(documents=docs, function="blend", name="x"))
        data["search_steps"] = [
            "Send search.arguments to hia_find_values. Your own documents need unique id labels.",
            "Add the same ordered documents to the fields of next to read another page.",
            "Choose a match. Send its selection and the source from documents[match.document] "
            "to hia_def_use. Add new to preview a rename with hia_rename.",
            "A preview covers only that source. Other modules with the same names remain independent."]
        data["search_limits"] = dict(documents=256, packet_bytes=1 << 20, lines=16384,
                                     total_positions=61438, matches_per_document=7679,
                                     output_bytes=1 << 20, max_page_size=usage.server.PAGE)
        return data

    def find(self, args):
        docs = args["documents"]
        fn, name = args["function"], args["name"]
        limit, offset = args.get("limit", usage.server.PAGE), args.get("offset", 0)
        need(type(limit) is int and type(offset) is int, "page_integer")
        need(len({d["id"] for d in docs}) == len(docs), "duplicate_document")
        raw = [doc["source"].encode() for doc in docs]
        labels = [[doc["id"], digest(src)] for doc, src in zip(docs, raw, strict=True)]
        query = digest(wire([self.identity, fn, name, labels]))
        need(args.get("query_sha256", query) == query, "stale_query")
        command = f"uses {fn} {name}\n".encode("ascii")
        packet = command + b"".join(map(self.vi.frame, raw))
        need(len(packet) <= usage.server.LIMIT and packet.count(b"\n") < 16384, "batch_budget")
        index = bytearray()
        table = bytearray(b"doc\t" + self.du.HEADER)
        matches, items = [], []
        total = 0
        for doc, src in enumerate(raw):
            try:
                state = self.snapshot(src)
            except self.asm.HIAAssemblyRejected as exc:
                raise Rejected("assembly_document_" + str(doc)) from exc
            program, locations, values, _, info = state
            payload, _stats = self.vi.expected(program, locations, doc)
            index.extend(payload)
            need(len(index) <= 61438*16, "index_budget")
            if (fn, name) not in values:
                continue
            binding = values[fn, name]
            rows = self.du.expected(src, program.as_dict(), locations, fn, name)
            need(len(rows) <= 7679, "match_budget")
            single = self.du.table(rows)
            identity = dict(document=doc, id=docs[doc]["id"])
            selection = self.selection(info, binding)
            matches.append(dict(identity, selection=selection, type=binding["type"],
                                core_sha256=info["core_sha256"], definition=rows[0]["start"],
                                uses=binding["uses"], loan_origins=binding["loan_origins"],
                                first=total, count=len(rows), def_use_sha256=digest(single)))
            for line in single[len(self.du.HEADER):].splitlines(keepends=True):
                need(len(table)+768 <= usage.server.LIMIT, "table_budget")
                table.extend(str(doc).encode("ascii")+b"\t"+line)
            for row in rows:
                if offset <= total < offset+limit:
                    a, b = row["start"], row["end"]
                    items.append(dict(row, **identity, definition=rows[0]["start"],
                                      column=1 + len(src[row["line_start"]:a].decode()),
                                      spelling=src[a:b].decode()))
                total += 1
        need(offset < total or offset == total == 0, "offset_range")
        actual_index = self.vi.native(self.index, raw)
        need(actual_index == index, "index_mismatch")
        observed = self.r.invoke(self.many, packet)
        need(observed == table, "multi_query_mismatch")
        end = offset + len(items)
        following = None if end == total else dict(query_sha256=query, function=fn, name=name,
                                                   offset=end, limit=limit)
        return "def_use", dict(scope="documents", function=fn, name=name, query_sha256=query,
                               index_sha256=digest(self.vi.header(len(docs))+actual_index),
                               table_sha256=digest(observed), documents=len(docs), indexed=len(index)//16,
                               matches=matches, total=total, items=items, offset=offset, next=following)

    def dispatch(self, tool, args):
        if tool != FIND:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        result = self.find(args) if args else ("guide", self.guide())
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == usage.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-workspace", version="1.0.0",
                 instructions="Call hia_find_values with {}. Send result.search as the first search.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [types.Tool(name=name, description=doc, inputSchema=schema, outputSchema=usage.RESPONSE,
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
            usage.server.json_stdio(engine)
        else:
            asyncio.run(mcp_stdio(engine))
    except Rejected as exc:
        raise SystemExit(str(exc))
