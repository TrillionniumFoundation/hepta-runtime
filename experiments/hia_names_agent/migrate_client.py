# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Preview a v2 migration, recover the original and replay both operations in cold sessions."""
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
import migrate
from migrate import learn
import onboard_trial as direct
from server import AUTHORITY, MAX_REPLY, digest, need, wire

PIN = "06ac12ff1e4b0807def47a0f10dc83b3028569561abec1514c1408c4e6a81598"


@asynccontextmanager
async def connect(tools, mode):
    def command(action):
        return [sys.executable, "-IB", str(HERE / "migrate.py"), action, "--tools", str(tools)]

    with TemporaryDirectory() as tmp:
        if mode == "json":
            process = await asyncio.create_subprocess_exec(
                *command(mode), cwd=tmp, env=direct.CLEAN, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, limit=MAX_REPLY + 2)

            async def send(args):
                process.stdin.write(wire(args) + b"\n")
                await process.stdin.drain()
                data = await asyncio.wait_for(process.stdout.readline(), timeout=180)
                reply = json.loads(data)
                need(data == wire(reply) + b"\n", "JSON bytes")
                return reply

            try:
                yield send, {}
            finally:
                process.stdin.close()
                need(await asyncio.wait_for(process.wait(), timeout=30) == 0 and
                     not await process.stdout.read(), "JSON shutdown")
        else:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            config = subprocess.check_output(command("config"), cwd=tmp, env=direct.CLEAN, timeout=60)
            entry = json.loads(config)["mcpServers"]["hia"]
            need([entry["command"], *entry["args"]] == command(mode), "MCP command")
            params = StdioServerParameters(**entry, cwd=tmp, env=direct.CLEAN)
            async with stdio_client(params) as streams, ClientSession(*streams) as client:
                hello = await client.initialize()
                item, = (await client.list_tools()).tools
                need(item.name in hello.instructions and "{}" in hello.instructions and
                     item.inputSchema == learn.INPUT and item.outputSchema == learn.OUTPUT and
                     item.annotations.readOnlyHint and not item.annotations.destructiveHint, "catalog")
                async def send(args):
                    reply = await client.call_tool(item.name, args)
                    body = reply.structuredContent
                    need(body is not None and len(reply.content) == 1 and
                         reply.content[0].text.encode() == wire(body) and
                         bool(reply.isError) == (not body["ok"]), "MCP reply")
                    return body

                yield send, dict(sdk=version("mcp"), protocol=hello.protocolVersion)
        need(not list(Path(tmp).iterdir()), "unexpected launch files")


async def walkthrough(send, trial, saved):
    trace, statuses = [], Counter()

    async def ask(params, refusal=None):
        reply = await send(params)
        need(reply["authority"] == AUTHORITY and reply["ok"] == (refusal is None) and
             (not refusal or reply["result"]["reason"] == refusal),
             (params.get("tool"), reply["status"], reply["result"].get("reason")))
        trace.append([digest(wire(params)), digest(wire(reply))])
        statuses[reply["status"]] += 1
        return reply["result"]

    start = await ask({})
    need("migration" in start["lessons"], "migration lesson")
    lesson = await ask(dict(lesson="migration"))
    request, = lesson["calls"]
    source = request["arguments"]["source"]
    compact = await ask(request)
    inverse = dict(tool=lesson["restore"],
                   arguments={key:compact[key] for key in lesson["restore_fields"]})
    if saved:
        need(inverse == saved, "inverse identity")
        inverse = saved
    recovered = await ask(inverse)
    need(compact["exact_inverse"] and compact["identical_core"] and compact["idempotent"]
         and compact["changed"] and compact["source"].startswith("hia-asm.v2 ")
         and compact["direct"] == recovered["direct"] and compact["direct"]["same_bytes"]
         and compact["direct"]["bytes"] == 832 and compact["direct"]["compiler_calls"] == 2
         and source == recovered["source"] and compact["core_sha256"] == recovered["core_sha256"],
         "original bytes")
    example = dict(source=source, preview=compact["source"], saved_source_bytes=compact["saved_source_bytes"],
                   direct=compact["direct"], inverse=compact["inverse"], recovered_exactly=True,
                   core_sha256=compact["core_sha256"])
    if not trial:
        return example, inverse

    for name in (request["tool"], lesson["restore"]):
        info = await ask(dict(schema=name))
        need(info["inputSchema"] == migrate.SCHEMAS[name], "input schema")
    identity = await ask(dict(identity=True))
    need(len(identity["tools"]) == 20 and identity["identity"]["migration"]["operator"] == migrate.IMAGE,
         "tool inventory")

    async def propose(text, check, refuse=None):
        return await ask(dict(tool=request["tool"], arguments=dict(
            source=text, source_sha256=digest(text.encode()), check=check)), refuse)

    again = await propose(compact["source"], "direct")
    need(not again["changed"] and not again["inverse"] and again["direct"]["compiler_calls"] == 1
         and again["direct"]["sha256"] == compact["direct"]["sha256"], "identity")
    # Core-only mode also supports an unexported example. Direct mode must
    # refuse it rather than silently substituting a command prefix.
    hidden = source.replace("exports(blend)\n", "")
    check = await propose(hidden, "core")
    need(check["identical_core"] and not check["machine_code_checked"] and check["direct"] is None,
         "Core-only mode")
    await propose(hidden, "direct", "direct_unavailable")
    await propose(source, "speed", "arguments")
    await propose(source.replace("v:u8", "v:bool"), "core", "assembly")
    await ask(dict(tool=request["tool"], arguments=dict(request["arguments"], source_sha256="0"*64)),
              "stale_source")
    for data in ([], compact["inverse"][::-1], [[0, len(compact["source"].encode()), source]]):
        await ask(dict(tool=lesson["restore"], arguments=dict(inverse["arguments"], inverse=data)),
                  "restore_refused")
    await ask(dict(tool=lesson["restore"], arguments=dict(inverse["arguments"], source_sha256="0"*64)),
              "stale_source")
    await ask(dict(request, expand=True), "arguments")
    sample = (await ask(dict(lesson="edit")))["calls"][0]["arguments"]["source"]
    sample = sample.replace("const 1", 'const() {"value":1}').replace("\n", "\r\n")
    migrated = await propose(sample, "core")
    need(migrated["changed"] and migrated["source"] == sample.replace('const() {"value":1}', "const 1"),
         "source trivia")
    back = await ask(dict(tool=lesson["restore"],
                          arguments={k:migrated[k] for k in lesson["restore_fields"]}))
    need(back["source"] == sample, "CRLF recovery")
    binding = await ask(dict(tool="hia_bindings", arguments=dict(source=compact["source"])))
    need(binding["core_sha256"] == compact["core_sha256"] and await ask(inverse) == recovered, "readback")
    return dict(requests=len(trace), example_sha256=digest(wire(example)), statuses=statuses,
                transcript=digest(wire(trace)), product=compact["direct"]), inverse


async def run(tools, trial, transport):
    learn.onboard.checked(HERE / "migrate.py", PIN)
    modes = ("json", "mcp", "json", "mcp") if trial else (transport,)
    protocols, first, saved = {}, None, None
    for mode in modes:
        async with connect(tools, mode) as (send, metadata):
            result, saved = await walkthrough(send, trial, saved)
        first = first or result
        need(result == first and protocols.setdefault(mode, metadata) == metadata, "session mismatch")
    if not trial:
        return first
    return dict(schema="hepta.runtime.hia-migration-checks.v1", sessions=len(modes), protocols=protocols,
                server=PIN, driver=migrate.DRIVER, operator=migrate.IMAGE, learner=migrate.LEARN,
                client=digest(Path(__file__).read_bytes()), requests=len(modes)*first["requests"],
                per_session=first, submitted_programs_executed=False, products_loaded=False, source_written=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--transport", choices=["json", "mcp"], default="json")
    group.add_argument("--trial", action="store_true")
    args = parser.parse_args()
    output = asyncio.run(run(args.tools.resolve(strict=True), args.trial, args.transport))
    print(json.dumps(output, sort_keys=True, indent=2))
