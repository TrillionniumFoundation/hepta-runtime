# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover a move and compare it with a large generated Core on ordinary FRAMES."""
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from importlib.metadata import version
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import extended_server as extended
s = extended.base
from server import digest, need, wire

SERVER = "b5db278038d523575b82727eef4d50d96c448f364f7c4db42c6592e745e1e045"
EXAMPLE = "4876454b9eaa1c58c6636aa9b4774282c5dfd373b421f02590a2af231660bb84"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "extended_server.py"), "--transport", mode]
    for name in s.PATHS:
        args.extend(["--" + name, str(getattr(opts, name).resolve(strict=True))])
    env = {"PATH": "/usr/bin:/bin"}
    with TemporaryDirectory() as tmp:
        if mode == "json":
            process = await asyncio.create_subprocess_exec(
                sys.executable, *args, cwd=tmp, env=env, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, limit=s.api.server.MAX_REPLY + 2)

            async def send(tool, arguments):
                process.stdin.write(wire(dict(tool=tool, arguments=arguments)) + b"\n")
                await process.stdin.drain()
                line = await asyncio.wait_for(process.stdout.readline(), timeout=420)
                body = json.loads(line)
                need(line == wire(body) + b"\n", "JSON response")
                return body

            try:
                yield send, s.PAYLOAD, {}
            finally:
                process.stdin.close()
                need(await asyncio.wait_for(process.wait(), timeout=30) == 0 and
                     not await process.stdout.read(), "JSON shutdown")
        else:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            config = StdioServerParameters(command=sys.executable, args=args, cwd=tmp, env=env)
            async with stdio_client(config) as streams, ClientSession(*streams) as client:
                hello = await client.initialize()
                tools = (await client.list_tools()).tools
                names = [t.name for t in tools]
                need(names == list(s.REQUESTS), "MCP catalog")
                for t in tools:
                    need(t.inputSchema == s.REQUESTS[t.name][1] and t.outputSchema == s.api.RESPONSE and
                         t.annotations.readOnlyHint and t.annotations.idempotentHint and
                         not t.annotations.destructiveHint and not t.annotations.openWorldHint, "metadata")
                starter = next(t.name for t in tools if t.name in hello.instructions and
                               "{}" in t.description)

                async def send(tool, arguments):
                    result = await client.call_tool(tool, arguments)
                    body = result.structuredContent
                    need(body is not None and len(result.content) == 1 and
                         result.content[0].text.encode() == wire(body) and
                         bool(result.isError) == (not body["ok"]), "MCP response")
                    return body

                yield send, starter, dict(sdk=version("mcp"), protocol=hello.protocolVersion, tools=names)
        need(not list(Path(tmp).iterdir()), "unexpected launch files")


SOURCE = "d4125428e3f940918c3eefb9446de93f9f4c1267343383a12366ca097d802b5a"
PRODUCT = "6d9c411529bfedda1c557912afd0e92e3e820e0d864d32c56978d0f8d8a76f91"


async def replay(opts, mode, source, saved):
    steps, statuses = [], Counter()
    async with connect(opts, mode) as (send, starter, metadata):
        async def ask(tool, args, status="preview", reason=None):
            body = await send(tool, args)
            need(s.api.OUTPUT.is_valid(body) and body["authority"] == s.api.server.AUTHORITY and
                 body["identity"]["payload_server_sha256"] == extended.BASE and
                 body["identity"]["extended_server_sha256"] == SERVER and
                 body["identity"]["extended_driver_sha256"] == extended.DRIVER and
                 body["identity"]["compiler_sha256"] == s.order.COMPILER and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, reason)
            statuses[status] += 1
            steps.append([tool, digest(wire(args)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        limits = guide["payload_limits"]
        need(limits["assembly_bytes"] == 1 << 20 and limits["generated_core_bytes"] == 8 << 20 and
             limits["compiler_sha256"] == s.order.COMPILER, "compiler profile")
        request = guide["payload"]
        sample = await ask(request["tool"], request["arguments"])
        expected = json.loads((opts.author / "payload-example.json").read_bytes())
        need({k: sample[k] for k in expected} == expected, "small comparison drift")
        options = guide["options"]["tool"]
        first = await ask(options, dict(source=source, limit=1), "def_use")
        moving = first["items"][0]["selection"]
        places = await ask(options, dict(source=source, moving=moving, limit=1), "def_use")
        before = places["items"][0]["before"]
        args = dict(source=source, moving=moving, before=before)
        if saved is not None:
            need(saved == args, "cold replay")
            args = saved
        tool = request["tool"]
        measured = await ask(tool, args)
        need(measured["scope"] == "payload_comparison" and measured["compiler_sha256"] == s.order.COMPILER and
             measured["inputs"] == "all" and measured["backend_core_submitted"] and
             measured["three_inputs_identical_per_order"] and measured["generated_core_limit"] == 8 << 20 and
             measured["format"] == "sectionless_elf64_exec" and measured["original"]["product_sha256"] == PRODUCT
             and not measured["products_written"] and not measured["inputs_executed"] and
             not measured["products_loaded"] and not measured["speedup_claimed"], "large comparison")
        for side in ("original", "candidate"):
            values = measured[side]
            need((1 << 20) < values["core_bytes"] <= (8 << 20) and
                 values["core_sha256"] == values["wire_sha256"]["core"] and
                 set(values["wire_sha256"]) == {"hia-asm.v1", "hia-asm.v2", "core"}, "generated packet")
        await ask(tool, dict(args, source=measured["candidate_source"]), "rejected", "stale_source")
        await ask(tool, dict(args, inputs="wide"), "rejected", "arguments")
        await ask(tool, dict(args, execute=True), "rejected", "arguments")
        pair = await ask(tool, dict(request["arguments"], inputs="assembly_pair"))
        need(not pair["backend_core_submitted"] and
             pair["candidate"]["product_sha256"] == sample["candidate"]["product_sha256"], "assembly pair")
    keys = ("format", "compiler_sha256", "original", "candidate", "candidate_minus_original",
            "payload_changed", "comparison_sha256", "assembly_candidate_sha256")
    return dict(requests=len(steps), transcript=digest(wire(steps)), statuses=statuses,
                selected=dict(function=moving["function"], moving=moving["old"], before=before["old"]),
                comparison={k: measured[k] for k in keys}), args, metadata


async def main(opts):
    s.api.server.verify(HERE / "extended_server.py", SERVER)
    s.api.server.verify(opts.author / "payload-example.json", EXAMPLE)
    s.api.server.verify(opts.fixture, SOURCE)
    source = opts.fixture.read_bytes().decode()
    baseline, choice = None, None
    modes = ["json", "mcp"] if opts.transport == "both" else [opts.transport]
    protocols = {}
    for mode in modes:
        for i in range(2):
            result, saved, metadata = await replay(opts, mode, source, choice)
            if baseline is None:
                baseline, choice = result, saved
            need(result == baseline and saved == choice, "cold replay")
            need(protocols.setdefault(mode, metadata) == metadata, "protocol")
            print(mode, i+1, result["transcript"], file=sys.stderr, flush=True)
    count = len(modes)*2
    return dict(schema="hepta.runtime.hia-extended-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, meter=s.NATIVE, compiler=s.order.COMPILER,
                author_driver=extended.DRIVER, fixture_sha256=SOURCE,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("extended_server.py", "extended_trial.py", "payload_server.py", "order_server.py",
                          "moves_server.py", "hoist_server.py", "slice_server.py",
                          "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(extended.options(trial=True))), sort_keys=True, indent=2))
