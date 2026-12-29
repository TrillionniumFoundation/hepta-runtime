# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Version-aware HIA diagnostics and source-preserving simultaneous instruction edits."""
import argparse
import asyncio
from copy import deepcopy
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import extended_server as extended
from server import HASH, NAME, PAGE, SOURCE, Rejected, digest, need, wire

api = extended.base.api
PATHS = (*extended.base.PATHS, "local")
BASE = "b5db278038d523575b82727eef4d50d96c448f364f7c4db42c6592e745e1e045"
NATIVE = "85ed6b95ca7640afea8ce4dcc4f1752d0f3ae0ef970d0243bb90fde45f82b57b"
AUTHOR = {"local_edit.py": "bb5026a493d2cdac259dcb59a6fc9d045daa658a9c3934c742ad0a6a5b9b805d",
          "local_diagnose.py": "cfd249211834dc5ad51f015afac3c53474a16e4cad30f36207a51c4a6cf74f4c",
          "local-example.hia.inc": "6542123ab2151dbdb4d8211efb00505236eb9270cde43741c919ff27a038c99e",
          "local-example.edits.json": "db40aef212d5a33e4f29041808bb275841eb820b03ebb24821ff21e57663a72a"}
DIAGNOSE = "hia_diagnose_source"
EDIT = "hia_edit_fields"
CHANGES = {"type": "object", "additionalProperties": False, "minProperties": 1,
           "properties": {"op": {"type": "string", "minLength": 1, "maxLength": 128},
                          "args": {"type": "array", "items": NAME, "maxItems": 256},
                          "attrs": {"type": "object"}}}
SITE = {"type": "object", "additionalProperties": False,
        "required": ["function", "block", "output", "changes"],
        "properties": {"function": NAME, "block": NAME, "output": NAME, "changes": CHANGES}}
PREVIEW = {"type": "object", "additionalProperties": False,
           "properties": {"source": SOURCE, "source_sha256": HASH,
                          "edits": {"type": "array", "minItems": 1, "maxItems": 16, "items": SITE},
                          "header_revision_sha256": HASH},
           "oneOf": [{"maxProperties": 0}, {"required": ["source", "source_sha256", "edits"]},
                     {"required": ["source", "source_sha256", "header_revision_sha256"]}]}
INSPECT = {"type": "object", "additionalProperties": False,
           "properties": {"source": SOURCE, "source_sha256": HASH,
                          "offset": {"type": "integer", "minimum": 0},
                          "limit": {"type": "integer", "minimum": 1, "maximum": PAGE}},
           "anyOf": [{"maxProperties": 0}, {"required": ["source"]}],
           "dependentRequired": {"offset": ["source_sha256"]}}
REQUESTS = {**extended.base.REQUESTS,
            DIAGNOSE: ("Start with {}. Give source to preserve the original HIA diagnostic, locate multiple "
                       "version and SSA name issues, and get an optional checked header preview request. "
                       "Inspect original.accepted. A successful query may describe rejected code.", INSPECT),
            EDIT: ("Start with {}. Preview changes to op, args or attrs at 1 to 16 named instructions. "
                   "Use source_sha256 from hia_diagnose_source and exact HIA source text. Retains comments "
                   "and verifies the full Core change. A valid edit may change behavior.", PREVIEW)}
VALIDATION = {name: api.server.Draft202012Validator(REQUESTS[name][1]) for name in (DIAGNOSE, EDIT)}
RESPONSE = deepcopy(api.RESPONSE)
RESPONSE["properties"]["status"]["enum"].append("diagnostic")
OUTPUT = api.server.Draft202012Validator(RESPONSE)


def options(trial=False):
    cli = argparse.ArgumentParser(description=__doc__)
    for name in PATHS:
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                     default="both" if trial else "json")
    return cli.parse_args()


class Engine(extended.Engine):
    def __init__(self, opts):
        api.server.verify(HERE/"extended_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.local_tool = opts.local.absolute()
        self.pins.update({base / name: pin for name, pin in AUTHOR.items()})
        self.pins[self.local_tool] = NATIVE
        self.check()
        import local_diagnose
        import local_edit
        self.analyze = local_diagnose.diagnose
        self.local = local_edit
        self.local_example = (base/"local-example.hia.inc").read_bytes()
        self.local_edits = self.r.decode((base/"local-example.edits.json").read_bytes())
        self.identity = dict(self.identity, local_native_sha256=NATIVE, local_drivers=AUTHOR,
                             local_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        text = self.local_example.decode()
        data["diagnose"] = dict(tool=DIAGNOSE, arguments=dict(source=text.replace("hia-asm.v2", "hia-asm.v1", 1)))
        data["edit_fields"] = dict(tool=EDIT, arguments=dict(source=text, source_sha256=digest(self.local_example),
                                                           edits=self.local_edits))
        data["local_steps"] = [
            "Start with diagnose. Read original.accepted, original.diagnostic and the additional notes.",
            "When header_preview is present, supply its arguments with the same source to its tool.",
            "Inspect the preview and use edit_fields for the checked three-instruction example.",
            "For your source, use hia_bindings to find a function, block and instruction result name.",
            "Pass function, block, output and changes for every site, with exact source and source_sha256.",
            "Each changes object replaces whole op, args or attrs fields. Repeated instructions are refused.",
            "Review each candidate. An admitted Core change can change observable behavior."]
        return data

    def diagnostic(self, raw, args):
        data = self.analyze(raw, args.get("offset", 0), args.get("limit", PAGE))
        if data["next_offset"] is not None:
            data["next"] = dict(offset=data["next_offset"], source_sha256=data["source_sha256"],
                                limit=args.get("limit", PAGE))
        if data["proposal"]:
            data["header_preview"] = dict(tool=EDIT, arguments=dict(
                source_sha256=data["source_sha256"], header_revision_sha256=data["proposal"]["revised_sha256"]))
        return data

    def header(self, raw, args):
        proposal = self.analyze(raw)["proposal"]
        need(proposal and args["header_revision_sha256"] == proposal["revised_sha256"], "header_revision")
        source, inverse = self.local.splice(self.local_tool, raw, [proposal["edit"]])
        previous, _ = self.local.splice(self.local_tool, source, inverse)
        admitted = self.asm.assemble_program(source)
        need(previous == raw and digest(source) == proposal["revised_sha256"] and
             admitted.sha256 == proposal["revised_core_sha256"], "header_mismatch")
        return dict(scope="header_revision", source=source.decode(), original_sha256=digest(raw),
                    source_sha256=digest(source), core_sha256=admitted.sha256, edit=proposal["edit"],
                    exact_inverse=True, requires_review=True, equivalence_proved=False)

    def dispatch(self, tool, args):
        if tool not in (EDIT, DIAGNOSE):
            return super().dispatch(tool, args)
        need(type(args) is dict and VALIDATION[tool].is_valid(args), "arguments")
        self.check()
        if not args:
            result = "guide", self.guide()
        else:
            raw = args["source"].encode()
            need(len(raw) <= api.server.LIMIT, "source_bytes")
            need(args.get("source_sha256", digest(raw)) == digest(raw), "stale_source")
            if tool == DIAGNOSE:
                # Keep the original response validator in the inherited
                # dispatcher. The public status is assigned in answer().
                result = "def_use", self.diagnostic(raw, args)
            elif "header_revision_sha256" in args:
                result = "preview", self.header(raw, args)
            else:
                try:
                    data = self.local.preview(self.local_tool, raw, args["source_sha256"], args["edits"])
                except self.asm.HIAAssemblyRejected:
                    raise
                except ValueError as exc:
                    code = getattr(exc, "code", None) or str(exc).partition(":")[0]
                    if code not in {"E_HIA_EDIT_BATCH", "E_HIA_QUERY", "E_HIA_TYPE", "E_HIA_SSA",
                                    "unchanged site", "local packet bytes"}:
                        code = "edit_refused"
                    raise Rejected(code) from exc
                result = "preview", dict(data, scope="instruction_fields")
        self.check()
        return result

    def answer(self, tool, args):
        result = super().answer(tool, args)
        if tool == DIAGNOSE and result["status"] == "def_use":
            result["status"] = "diagnostic"
            if not OUTPUT.is_valid(result) or len(wire(result)) > api.server.MAX_REPLY:
                return self.envelope("rejected", dict(reason="diagnostic_reply"))
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-local", version="1.0.0",
                 instructions="Call hia_diagnose_source with {}. Follow result.local_steps.")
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
