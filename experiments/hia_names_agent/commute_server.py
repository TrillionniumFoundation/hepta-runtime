# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Validate exact operand-swap edits against the original text and the entire primitive Core."""
import argparse
import asyncio
from importlib.metadata import version
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import context_server as context
from server import HASH, NAME, SOURCE, Rejected, digest, need, wire

BASE = "71dbe7fef2de9db12869c416c75f50fafdb3948466c47dacbd51317688f89f2c"
NATIVE = "22850fc9957ec9652fc0b7003eae221cc4f2f0a42217d3748b912725d83909d5"
AUTHOR = {"commute.py":"26575e0379b279c8685cb8d24ff8d27aaba9a7bfef6d7da9ccd788bc5832e025",
          "commute_rules.py":"f962a3c290907856c073883f829be1a47a8c6fc3f3c6f405b2da2e5c1583544e",
          "commute-laws.json":"150d97bf090483ddff13e47ab576d2b12c6439c4a4868dc6ad5805c42f5a094d",
          "commute.smt2":"d8e4a98a7c1b796d0fa67a3eebfb49e6b512a7212f29d606cbe99ed54d9cc3fc",
          "commute-example.sites.json":"243e4512238471ca95522e9aee189e01fb09e1d93e0e9de7447cb3049d6dc119"}
SWAP = "hia_check_swaps"
SITE = {"type": "object", "additionalProperties": False,
        "properties": {"function": NAME, "block": NAME, "output": NAME},
        "required": ["function", "block", "output"]}
SCHEMA = {"type": "object", "additionalProperties": False,
          "properties": {"source": SOURCE, "source_sha256": HASH, "candidate": SOURCE,
                         "candidate_sha256": HASH,
                         "sites": {"type": "array", "minItems": 1, "maxItems": 16, "items": SITE}},
          "oneOf": [{"maxProperties": 0}, {"required": ["source", "source_sha256", "sites"]}],
          "dependentRequired": {"candidate": ["candidate_sha256"], "candidate_sha256": ["candidate"]}}
REQUESTS = {**context.REQUESTS, SWAP: (
    "Start with {}. Check distinct operand swaps for 1 to 16 named pure scalar results, preserving every "
    "other Core field and every other source byte. For a proposed edit add candidate and candidate_sha256. "
    "Returns a Core rewrite check using fixed laws. Never runs a submitted program.", SCHEMA)}
api = context.api
INPUT = api.server.Draft202012Validator(SCHEMA)
RESPONSE = context.RESPONSE
OUTPUT = context.OUTPUT
PATHS = (*context.PATHS, "commute")


def options(trial=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PATHS:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--transport", choices=["json", "mcp", "both"] if trial else ["json", "mcp"],
                        default="both" if trial else "json")
    return parser.parse_args()


class Engine(context.Engine):
    def __init__(self, opts):
        api.server.verify(HERE/"context_server.py", BASE)
        super().__init__(opts)
        base = opts.author.resolve(strict=True)
        self.checker = opts.commute.absolute()
        self.pins.update({base/name:pin for name,pin in AUTHOR.items()})
        self.pins[self.checker] = NATIVE
        self.check()
        import commute
        self.operation = commute
        self.example_swaps = self.r.decode((base/"commute-example.sites.json").read_bytes())
        self.identity = dict(self.identity, swap_drivers=AUTHOR, commute_native_sha256=NATIVE,
                             commute_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        shared = dict(source=self.local_example.decode(), source_sha256=digest(self.local_example))
        data["swaps"] = dict(tool=SWAP, arguments=dict(shared, sites=self.example_swaps))
        data["swap_context"] = dict(tool=context.CONTEXT, arguments=dict(shared, sites=[
            dict(function=r["function"], output=r["output"], fields=["args"]) for r in self.example_swaps]))
        data["swap_opcodes"] = sorted(self.operation.RULES)
        data["swap_steps"] = [
            "Use swaps for a direct preview. Sites name a function, block and output.",
            "To review the context first, call swap_context. Reverse each args list in template.edits.",
            "Add source and call hia_edit_fields. Use the returned source and source_sha256 as candidate "
            "and candidate_sha256 alongside the original swaps arguments.",
            "Only these exact token swaps can pass. Additional program or comment changes are refused.",
            "The result relies on a saved SMT check of primitive Core laws. It grants no machine-code guarantee."]
        return data

    def dispatch(self, tool, args):
        if tool != SWAP:
            return super().dispatch(tool, args)
        need(type(args) is dict and INPUT.is_valid(args), "arguments")
        self.check()
        if not args:
            result = "guide", self.guide()
        else:
            raw = args["source"].encode()
            need(len(raw) <= api.server.LIMIT, "source_bytes")
            proposed = None
            if "candidate" in args:
                proposed = args["candidate"].encode()
                need(len(proposed) <= api.server.LIMIT, "candidate_bytes")
                need(digest(proposed) == args["candidate_sha256"], "stale_candidate")
            try:
                revised, proof = self.operation.certify(self.checker, raw, args["source_sha256"],
                                                        args["sites"], proposed)
            except self.asm.HIAAssemblyRejected:
                raise
            except ValueError as exc:
                reason = str(exc)
                if reason not in {"stale_source", "unknown_result", "repeated_site", "packet_bytes",
                                  "unsupported_operation", "distinct_operands", "other_core_changes",
                                  "other_source_changes", "native_source_refusal"}:
                    reason = "swap_refused"
                raise Rejected(reason) from exc
            result = "preview", dict(scope="commutative_operand_swap", source=revised.decode(),
                                     proof=proof, supplied_candidate_checked=proposed is not None,
                                     source_sha256=proof["candidate_sha256"], requires_review=True)
        self.check()
        return result


async def mcp_stdio(engine):
    need(version("mcp") == api.server.SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-runtime-hia-commute", version="1.0.0",
                 instructions="Call hia_check_swaps with {}. Follow result.swap_steps.")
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
