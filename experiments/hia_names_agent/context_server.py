# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read checked instruction contexts and bind a later local edit to the displayed request."""
import asyncio
from copy import deepcopy
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import local_server as local
from server import HASH, NAME, SOURCE, Rejected, digest, need, wire

BASE = "76c862ec0e0a18b78be7e0e6e4f2788b0072b2714e9ab7b4e3ce1e2d4b1a16be"
AUTHOR = {"edit_context.py": "247f364802e823676381389661b8fe965056784350ee07b4d7aba9c72f856d45",
          "context-example.sites.json": "4bb372e145dae3bf901ae225a2a2182fe567ce12483e93186bdce1ed812df6a1"}
CONTEXT = "hia_edit_context"
SITE = {"type": "object", "additionalProperties": False,
        "required": ["function", "output", "fields"],
        "properties": {"function": NAME, "output": NAME,
                       "fields": {"type": "array", "items": {"enum": ["op", "args", "attrs"]},
                                  "minItems": 1, "maxItems": 3, "uniqueItems": True}}}
SCHEMA = {"type": "object", "additionalProperties": False,
          "properties": {"source": SOURCE, "source_sha256": HASH,
                         "sites": {"type": "array", "minItems": 1, "maxItems": 16, "items": SITE}},
          "oneOf": [{"maxProperties": 0}, {"required": ["source", "source_sha256", "sites"]}]}
PREVIEW = deepcopy(local.PREVIEW)
PREVIEW["properties"]["query_sha256"] = HASH
PREVIEW["dependentRequired"] = {"query_sha256": ["edits"]}
REQUESTS = {**local.REQUESTS,
            CONTEXT: ("Start with {}. Select 1 to 16 HIA results by function, output and fields. "
                      "Return the Core view, original lines and a template for hia_edit_fields. "
                      "The shorter display text is for review only.", SCHEMA),
            local.EDIT: (local.REQUESTS[local.EDIT][0] + " Keep query_sha256 from hia_edit_context "
                         "to bind this edit to its original selections and fields.", PREVIEW)}
api = local.api
INPUT = api.server.Draft202012Validator(SCHEMA)
EDIT_INPUT = api.server.Draft202012Validator(PREVIEW)
RESPONSE = local.RESPONSE
OUTPUT = local.OUTPUT
PATHS = local.PATHS
options = local.options


class Engine(local.Engine):
    def __init__(self, opts):
        api.server.verify(HERE/"local_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.pins.update({base/name: pin for name,pin in AUTHOR.items()})
        self.check()
        import edit_context
        self.prepare = edit_context.prepare
        self.context_example = self.r.decode((base/"context-example.sites.json").read_bytes())
        self.identity = dict(self.identity, context_drivers=AUTHOR,
                             context_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        data["edit_context"] = dict(tool=CONTEXT, arguments=dict(source=self.local_example.decode(),
                                    source_sha256=digest(self.local_example), sites=self.context_example))
        data["context_steps"] = [
            "Use edit_context to inspect the example. Review each exact source_line, site and the Core view.",
            "Read template.edits in the original request order. Each changes object contains current values.",
            "Replace the values for every site. Keep the function, block, output, field names and query_sha256.",
            "Add the exact source to the template. Send it to hia_edit_fields. Review the returned preview.",
            "To reproduce this example use the changes from edit_fields in the guide.",
            "For a different source, get source_sha256 and result names from hia_bindings or hia_def_use.",
            "The view is a bounded SSA context. It does not establish behavioral equivalence."]
        return data

    def context(self, args):
        raw = args["source"].encode()
        need(len(raw) <= api.server.LIMIT, "source_bytes")
        need(digest(raw) == args["source_sha256"], "stale_source")
        try:
            data = self.prepare(self.tool, raw, args["source_sha256"], args["sites"])
        except self.asm.HIAAssemblyRejected:
            raise
        except ValueError as exc:
            reason = str(exc).partition(":")[0]
            if reason not in {"select_instruction_result", "E_HIA_QUERY", "E_HIA_EDIT_BATCH",
                              "expected one logical value", "unknown function"}:
                reason = "context_unavailable"
            raise Rejected(reason) from exc
        data["template"]["query_sha256"] = data["query_sha256"]
        return dict(data, scope="edit_context", preview_tool=local.EDIT)

    def dispatch(self, tool, args):
        if tool == CONTEXT:
            need(type(args) is dict and INPUT.is_valid(args), "arguments")
            self.check()
            result = ("def_use", self.context(args)) if args else ("guide", self.guide())
            self.check()
            return result
        if tool == local.EDIT and type(args) is dict and "query_sha256" in args:
            need(EDIT_INPUT.is_valid(args), "arguments")
            request = dict(args)
            pin = request.pop("query_sha256")
            self.check()
            sites = [dict(function=e["function"], output=e["output"], fields=sorted(e["changes"]))
                     for e in request["edits"]]
            context = self.context(dict(source=request["source"], source_sha256=request["source_sha256"],
                                        sites=sites))
            need(pin == context["query_sha256"] and
                 all(original["block"] == change["block"] for original, change in
                     zip(context["template"]["edits"], request["edits"], strict=True)), "stale_context")
            status, preview = super().dispatch(tool, request)
            need(preview["batch"]["query_sha256"] == pin, "different_query")
            return status, dict(preview, context_checked=True)
        return super().dispatch(tool, args)


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-context", version="1.0.0",
                 instructions="Call hia_edit_context with {}. Follow result.context_steps.")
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
