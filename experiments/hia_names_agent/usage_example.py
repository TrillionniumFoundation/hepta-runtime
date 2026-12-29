# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover a typed example and preview an edit. No HIA source is built into this client."""
import asyncio
from contextlib import asynccontextmanager
from importlib.metadata import version
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import usage_server as u
from server import digest, need, wire


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "usage_server.py"), "--transport", mode]
    for name in ("hepta", "author", "editor", "bindings", "defuse"):
        args.extend(["--" + name, str(getattr(opts, name).resolve(strict=True))])
    env = {"PATH": "/usr/bin:/bin"}
    with TemporaryDirectory() as tmp:
        if mode == "json":
            process = await asyncio.create_subprocess_exec(
                sys.executable, *args, cwd=tmp, env=env, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, limit=u.server.MAX_REPLY + 2)

            async def send(tool, arguments):
                process.stdin.write(wire(dict(tool=tool, arguments=arguments)) + b"\n")
                await process.stdin.drain()
                line = await asyncio.wait_for(process.stdout.readline(), timeout=180)
                body = json.loads(line)
                need(line == wire(body) + b"\n", "JSON response")
                return body

            try:
                yield send, u.NAMES, {}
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
                need(names == list(u.REQUESTS), "MCP catalog")
                for t in tools:
                    need(t.inputSchema == u.REQUESTS[t.name][1] and t.outputSchema == u.RESPONSE and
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


async def walk(send, starter):
    intro = await send(starter, {})
    need(intro["status"] == "guide" and intro["ok"], "empty request")
    calls = intro["result"]["walkthrough"]
    need([c["tool"] for c in calls] == [u.NAMES, u.USES, u.RENAME], "example verbs")
    results = []
    for call in calls:
        answer = await send(**call)
        need(answer["ok"], "example call")
        results.append(answer["result"])
    names, sites, edit = results
    need(any(x["selection"] == sites["selection"] for x in names["items"]) and
         names["core_sha256"] == sites["core_sha256"] == edit["original_core_sha256"] and
         sites["def_use_sha256"] == edit["def_use_sha256"] and
         sites["total"] == len(edit["edits"]) and edit["alpha_checked"], "example review")
    return dict(definition=sites["definition"], uses=sites["uses"], sites=sites["items"],
                source=edit["source"], changed_spans=edit["edits"], requires_review=edit["requires_review"])


async def main(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        return await walk(send, starter)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(u.options())), indent=2, sort_keys=True))
