# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Open four cold sessions through onboard.py and exercise every tool in the same process."""
import argparse
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import onboard
from server import MAX_REPLY, digest, need, wire

PIN = "696b09143e75c2d8192403d39cbb535e68df009b7e17fa0bf187165a0bd84c55"
CLEAN = {"PATH": "/usr/bin:/bin"}


@asynccontextmanager
async def connect(tools, mode, expected):
    def command(action):
        return [sys.executable, "-IB", str(HERE / "onboard.py"), action, "--tools", str(tools)]

    with TemporaryDirectory() as tmp:
        if mode == "json":
            process = await asyncio.create_subprocess_exec(
                *command(mode), cwd=tmp, env=CLEAN, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, limit=MAX_REPLY + 2)

            async def send(tool, arguments):
                process.stdin.write(wire(dict(tool=tool, arguments=arguments)) + b"\n")
                await process.stdin.drain()
                line = await asyncio.wait_for(process.stdout.readline(), timeout=180)
                reply = json.loads(line)
                need(line == wire(reply) + b"\n", "JSON reply")
                return reply

            try:
                yield send, "hia_native_size", {}
            finally:
                process.stdin.close()
                need(await asyncio.wait_for(process.wait(), timeout=30) == 0 and
                     not await process.stdout.read(), "JSON shutdown")
        else:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            config = subprocess.check_output(command("config"), cwd=tmp, env=CLEAN, timeout=60)
            entry = json.loads(config)["mcpServers"]["hia"]
            need([entry["command"], *entry["args"]] == command(mode), "MCP command")
            params = StdioServerParameters(**entry, cwd=tmp, env=CLEAN)
            async with stdio_client(params) as streams, ClientSession(*streams) as client:
                hello = await client.initialize()
                items = (await client.list_tools()).tools
                need([t.name for t in items] == expected["tools"], "tool catalog")
                start = next(t.name for t in items if t.name in hello.instructions and "{}" in t.description)

                async def send(tool, arguments):
                    reply = await client.call_tool(tool, arguments)
                    body = reply.structuredContent
                    need(body is not None and len(reply.content) == 1 and
                         reply.content[0].text.encode() == wire(body) and
                         bool(reply.isError) == (not body["ok"]), "MCP reply")
                    return body

                yield send, start, dict(sdk=version("mcp"), protocol=hello.protocolVersion)
        need(not list(Path(tmp).iterdir()), "launch directory changed")


async def session(tools, mode, expected, server):
    trace, counts, states = [], Counter(), Counter()
    async with connect(tools, mode, expected) as (send, start, metadata):
        async def ask(tool, arguments, refuse=None):
            reply = await send(tool, arguments)
            body = reply["result"]
            need(server.OUTPUT.is_valid(reply) and reply["identity"]["onboard_sha256"] == expected["launcher"],
                 (tool, "envelope"))
            need(reply["ok"] == (refuse is None) and
                 (not refuse or (reply["status"] == "rejected" and body["reason"] == refuse)),
                 (tool, reply["status"], body.get("reason")))
            need(not any(body.get(key) for key in ("inputs_executed", "executes_input", "objects_loaded",
                                                    "products_loaded", "writes_sources", "source_written")),
                 (tool, "side effects"))
            if arguments and not refuse:
                need(reply["status"] != "guide", "empty example")
                counts[tool] += 1
            states[reply["status"]] += 1
            trace.append([tool, digest(wire(arguments)), digest(wire(reply))])
            return body

        guide = await ask(start, {})
        names, usage, rename = [await ask(**row) for row in guide["walkthrough"]]
        need(names["core_sha256"] == usage["core_sha256"] == rename["original_core_sha256"]
             and rename["alpha_checked"], "rename from example")
        restored = await ask("hia_rename", dict(rename["inverse"], source=rename["source"]))
        need(restored["source"] == guide["examples"][0]["source"], "rename inverse")
        first = await ask(**guide["slice"])
        need(first["root_inputs"] == ["a", "d"] and first["totals"]["definitions"] == 7 and
             first["totals"]["edges"] == 6 and not first["rewrite_authorized"], "data flow")
        report = await ask(**guide["diagnose"])
        action = report["header_preview"]
        original = guide["diagnose"]["arguments"]["source"]
        header = await ask(action["tool"], dict(action["arguments"], source=original))
        need(not report["original"]["accepted"] and header["exact_inverse"] and
             header["source"] == original.replace("hia-asm.v1", "hia-asm.v2", 1), "header preview")
        sliced = guide["slice"]
        for view in guide["slice_views"]:
            row = await ask(sliced["tool"], dict(sliced["arguments"], view=view))
            need(row["shape_sha256"] == first["shape_sha256"] and row["total"] == first["totals"][view],
                 ("slice view", view))
        await ask(sliced["tool"], dict(sliced["arguments"], source_sha256="0"*64), "stale_source")
        await ask(sliced["tool"], dict(sliced["arguments"], view="missing"), "arguments")
        need(report == await ask(**guide["diagnose"]) and first == await ask(**sliced), "alternating replay")
        for key in ("search", "move", "options", "compare", "payload", "edit_fields", "edit_context",
                    "swaps", "whole", "size"):
            await ask(**guide[key])
        independent = await ask(**guide["batch"])
        page = await ask(**guide["native_size_start"])
        source = guide["native_size_start"]["arguments"]["source"]
        template = page["native_size"]
        params = dict(template["arguments"], source=source)
        choice = await ask(template["tool"], dict(params, indexes=guide["native_size_indexes"]))
        result = await ask(template["tool"], params)
        need(choice["decision"]["saved_bytes"] == 72 and result["decision"]["saved_bytes"] == 144
             and independent["selected_product_sha256"] == result["candidate_products"][0]["sha256"]
             and independent["source"] == result["source"], "native decision")
        need(set(counts) == set(expected["tools"]), "unexercised tools")
    return dict(requests=len(trace), successful_nonempty=counts, statuses=states,
                slice_totals=first["totals"], saved_bytes=result["decision"]["saved_bytes"],
                transcript=digest(wire(trace))), metadata


async def replay(tools):
    onboard.checked(HERE / "onboard-result.json", PIN)
    expected = json.loads((HERE / "onboard-result.json").read_bytes())
    onboard.checked(HERE / "onboard.py", expected["launcher"])
    server = onboard.runtime()
    baseline, protocols = None, {}
    for mode in ("json", "mcp", "json", "mcp"):
        result, metadata = await session(tools, mode, expected, server)
        if not baseline:
            baseline = result
        need((baseline, protocols.setdefault(mode, metadata)) == (result, metadata), "cold replay")
    return dict(schema="hepta.runtime.hia-onboard-checks.v1", build_receipt=PIN,
                trial=digest(Path(__file__).read_bytes()), protocols=protocols, sessions=4,
                requests=4*baseline["requests"], per_session=baseline, submitted_programs_executed=False,
                source_written=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, required=True)
    path = parser.parse_args().tools.resolve(strict=True)
    print(json.dumps(asyncio.run(replay(path)), sort_keys=True, indent=2))
