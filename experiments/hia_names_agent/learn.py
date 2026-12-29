# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offer compact HIA lessons and the 18 checked operations behind one local stdio tool."""
import argparse
import asyncio
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAUNCHER = "a9c9547087668f816a9b8f2f1280357c9a4c2a5d19967a0233d12e496ca9abb5"
if sha256((HERE / "onboard.py").read_bytes()).hexdigest() != LAUNCHER:
    raise SystemExit("unexpected onboard.py")
sys.path.insert(0, str(HERE))
import onboard
server = onboard.runtime()
from server import AUTHORITY, MAX_REPLY, MAX_REQUEST, SDK, digest, need, wire

NAME = "hia"
DESCRIPTION = ("Start with {} for a working typed assembly example and a lesson index. "
               "Send one lesson, one schema query or one complete tool call at a time. "
               "Previews only. Never executes submitted code.")
PROFILE = "hepta.runtime.hia-learn.v1"
LESSONS = {
    "syntax": ("Compare v2 shorthand with explicit v1. The header names a surface and a Core revision. "
               "The examples define typed parameters and one typed SSA result, then return that value. "
               "In v2 the entry block can inherit its parameters with (*). Only v2 accepts # comments. "
               "Here both forms have identical Core. Try changing the result name together with its use.", ()),
    "rename": ("Inspect one definition and its uses, then preview a binding-specific rename. "
               "For your own code keep source byte-exact and use one item's selection from hia_bindings.", ()),
    "workspace": ("Search scoped bindings in a list of complete source documents with unique labels.",
                  ("search",)),
    "slice": ("The function pair returns two values. Follow the chosen return slots to the inputs a and d. "
              "Ask for other observations, control and effects separately. A slice cannot authorize deletion.",
              ("slice",)),
    "loop": ("A jump supplies the typed arguments of the target block. A conditional branch supplies "
             "each successor separately. Inspect the complete loop, including its back edge.", ("whole",)),
    "move": ("Inspect legal moves first. The independent XOR can move before the sum. "
             "Only request an order after reviewing dependencies and comments.", ("options", "move")),
    "object": ("Compare an explicit scalar export before and after a move, including .text and "
               "the complete x86-64 relocatable object.", ("compare",)),
    "payload": ("Use the direct FRAMES payload path for this alternate module shape. "
                "Inspect the product delta. Execution time is unknown.", ("payload",)),
    "diagnose": ("Read the exact line and span of the first error. A v2 program has the v1 header. "
                 "If a header_preview exists, add the original source to its arguments and review the edit.",
                 ("diagnose",)),
    "edit": ("Review the selected operands and attributes, then preview three local field edits. "
             "The untouched text must agree byte for byte. A valid edit can change behavior.",
             ("edit_context", "edit_fields")),
    "swaps": ("Review the two instruction sites before exchanging the operands. "
              "The checker requires every other typed Core field to stay unchanged.", ("swap_context", "swaps")),
    "size": ("Measure independent proposals against the same source. Only accept strictly smaller "
             "whole products. The output includes compiler call counts.", ("size",)),
    "batch": ("Use the same proposals together. This path compares three representations per choice "
              "and measures the complete product.", ("batch",)),
    "recent": ("Inspect seven positions in the first page. For another page add the exact source to "
               "next.arguments and preserve the source digest.", ("recent",)),
    "native": ("Run the discovery call. Add its original source to result.native_size.arguments, then "
               "send result.native_size. Optional indexes select a subset. Review decision and cost. "
               "The size target is whole_product_bytes. The independent Core check remains mandatory.",
               ("native_size_start",)),
}
INPUT = {
    "type": "object", "additionalProperties": False,
    "properties": {"lesson": {"type": "string"}, "schema": {"type": "string"}, "identity": {"const": True},
                   "tool": {"type": "string"}, "arguments": {"type": "object"}, "expand": {"type": "boolean"}},
    "oneOf": [{"maxProperties": 0}, *[{"required": [k], "maxProperties": 1}
                                      for k in ("lesson", "schema", "identity")],
              {"required": ["tool", "arguments"], "not": {"anyOf": [{"required": [k]}
                                                                    for k in ("lesson", "schema", "identity")]}}],
}
CHECK = server.api.server.Draft202012Validator(INPUT)
OUTPUT = {"type": "object", "required": ["schema", "ok", "status", "result", "authority"],
          "properties": {"schema": {"type": "string"}, "ok": {"type": "boolean"},
                         "status": {"type": "string"}, "result": {"type": "object"},
                         "authority": {"type": "object"}}}


def engine_at(tools):
    paths = json.loads((tools / "settings.json").read_bytes())
    need(type(paths) is dict and set(paths) == set(onboard.SETTINGS) and
         all(type(v) is str and Path(v).is_absolute() for v in paths.values()), "settings")
    options = argparse.Namespace(**{k: Path(v) for k, v in paths.items()})
    for key, filename in onboard.NAMES.items():
        setattr(options, key, tools / key / filename)
    return onboard.integrated(server, options)


class Tutor:
    def __init__(self, engine):
        self.engine = engine
        self.pin = digest(wire(engine.identity))
        self.guide = None

    def reply(self, status, result, **extra):
        return dict(schema=PROFILE, ok=status != "rejected", status=status, result=result, authority=AUTHORITY,
                    identity_sha256=self.pin, **extra)

    def examples(self):
        if self.guide is None:
            answer = self.engine.answer(server.MEASURE, {})
            need(answer["status"] == "guide", "guide")
            self.guide = answer["result"]
        return self.guide

    def dispatch(self, request):
        need(type(request) is dict and CHECK.is_valid(request), "request")
        self.engine.check()
        if not request:
            first = self.examples()["walkthrough"][0]
            return self.reply("start", dict(
                first=first, lessons=list(LESSONS), syntax={"lesson": "syntax"}, inspect={"schema": first["tool"]},
                how="Send first unchanged. Pick a lesson, send its calls in order or ask for a tool schema. "
                    "Keep source bytes and digests. Use identity=true for full pins or expand=true on a tool call."))
        if "lesson" in request:
            key = request["lesson"]
            need(key in LESSONS, "lesson")
            note, keys = LESSONS[key]
            guide = self.examples()
            calls = [guide[k] for k in keys]
            if key == "syntax":
                calls = [dict(tool="hia_bindings", arguments=e) for e in guide["examples"]]
            elif key == "rename":
                calls = guide["walkthrough"]
            details = dict(lesson=key, note=note, calls=calls)
            if key == "slice":
                details["views"] = guide["slice_views"]
            if key == "native":
                details["indexes"] = guide["native_size_indexes"]
            return self.reply("lesson", details)
        if "schema" in request:
            name = request["schema"]
            need(name in server.REQUESTS, "tool")
            description, schema = server.REQUESTS[name]
            return self.reply("schema", dict(tool=name, description=description, inputSchema=schema))
        if "identity" in request:
            return self.reply("identity", dict(identity=self.engine.identity, tools=list(server.REQUESTS)))
        name = request["tool"]
        need(name in server.REQUESTS, "tool")
        answer = self.engine.answer(name, request["arguments"])
        if request.get("expand"):
            return answer
        need(answer["authority"] == AUTHORITY and answer["identity"] == self.engine.identity, "identity")
        return self.reply(answer["status"], answer["result"], record_schema=answer["schema"],
                          reply_sha256=digest(wire(answer)))

    def answer(self, request):
        try:
            need(len(wire(request)) <= MAX_REQUEST, "request_bytes")
            answer = self.dispatch(request)
            need(len(wire(answer)) <= MAX_REPLY, "reply_bytes")
            return answer
        except server.Rejected as exc:
            return self.reply("rejected", dict(reason=str(exc)))
        except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
            return self.reply("rejected", dict(reason="request"))


def lines(tutor):
    while line := sys.stdin.buffer.readline(MAX_REQUEST + 1):
        try:
            parameters = tutor.engine.r.decode(line) if len(line) <= MAX_REQUEST else None
        except (ValueError, TypeError, RecursionError, OverflowError):
            parameters = None
        sys.stdout.buffer.write(wire(tutor.answer(parameters)) + b"\n")
        sys.stdout.buffer.flush()
        if len(line) > MAX_REQUEST:
            return


async def mcp(tutor):
    need(version("mcp") == SDK, "mcp_version")
    from mcp import types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    app = Server("hepta-hia-learn", version="1.0.0", instructions="Call hia with {}. Send result.first to hia.")
    lock = asyncio.Lock()

    @app.list_tools()
    async def catalog():
        return [types.Tool(name=NAME, description=DESCRIPTION, inputSchema=INPUT, outputSchema=OUTPUT,
                           annotations=types.ToolAnnotations(readOnlyHint=True, idempotentHint=True,
                                                            destructiveHint=False, openWorldHint=False))]

    @app.call_tool(validate_input=False)
    async def handle(name, arguments):
        async with lock:
            body = tutor.answer(arguments if name == NAME else None)
            return types.CallToolResult(isError=not body["ok"], structuredContent=body,
                                        content=[types.TextContent(type="text", text=wire(body).decode("ascii"))])

    async with stdio_server() as channels:
        await app.run(*channels, app.create_initialization_options())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["json", "mcp", "config"])
    parser.add_argument("--tools", required=True, type=Path)
    opts = parser.parse_args()
    tools = opts.tools.resolve(strict=True)
    tutor = Tutor(engine_at(tools))
    if opts.mode == "json":
        lines(tutor)
    elif opts.mode == "mcp":
        asyncio.run(mcp(tutor))
    else:
        params = dict(command=sys.executable, args=["-IB", str(Path(__file__).resolve()), "mcp", "--tools", str(tools)])
        print(json.dumps(dict(mcpServers=dict(hia=params)), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc))
