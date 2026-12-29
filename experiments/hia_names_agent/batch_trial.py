# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify a whole proposal against sequential HIA windows and an independent CLI receipt."""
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
import batch_server as s
from server import digest, need, wire

SERVER = "9b1c09ea2efebfb4951cee8c5bd6363b592b930f65db6f547219aa6567269e0d"
EXAMPLE = "02807513230fe531b38b1ad8f63d56002204addfa73884dc5cafdf4031ccba67"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "batch_server.py"), "--transport", mode]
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
                line = await asyncio.wait_for(process.stdout.readline(), timeout=180)
                body = json.loads(line)
                need(line == wire(body) + b"\n", "JSON response")
                return body

            try:
                yield send, s.BATCH, {}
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
                    need(t.inputSchema == s.REQUESTS[t.name][1] and t.outputSchema == s.RESPONSE and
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


async def replay(opts, mode, saved):
    steps, statuses = [], Counter()
    async with connect(opts, mode) as (send, starter, metadata):
        async def ask(tool, arguments, status="preview", reason=None):
            body = await send(tool, arguments)
            need(s.OUTPUT.is_valid(body) and body["authority"] == s.api.server.AUTHORITY and
                 body["identity"]["batch_server_sha256"] == SERVER and
                 body["identity"]["batch_drivers"] == s.AUTHOR and body["status"] == status and
                 body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(arguments)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter,{}, "guide")
        request = guide["batch"]
        tool,args = request["tool"],request["arguments"]
        automatic = await ask(tool,args)
        expected = json.loads((opts.author/"batch-example.json").read_bytes())
        need(automatic == expected and automatic["proof"]["batches"]==2 and automatic["saved_bytes"]==144
             and automatic["cost"]["compiler_calls"]==6,"CLI result")
        sites = automatic["sites"]
        supplied = dict(args,sites=list(reversed(sites)))
        if saved is not None:
            need(supplied==saved,"stable selection")
            supplied=saved
        manual = await ask(tool,supplied)
        need(manual["proposal_source"]=="agent" and manual["source"]==automatic["source"] and
             manual["selected_product_sha256"]==automatic["selected_product_sha256"],"manual proposal")
        step = dict(source=args["source"],source_sha256=args["source_sha256"])
        for start in range(0,len(sites),16):
            part = await ask(guide["swaps"]["tool"],dict(step,sites=sites[start:start+16]))
            step = dict(source=part["source"],source_sha256=part["source_sha256"])
        need(step["source"]==manual["source"] and part["proof"]["candidate_core_sha256"]==manual["core_sha256"],
             "sequential cross-check")
        back = await ask(tool,dict(step,goal=args["goal"],sites=sites))
        need(back["verdict"]=="larger" and back["source"]==step["source"] and
             back["proof"]["candidate_sha256"]==args["source_sha256"], "original retained")
        prefix = await ask(guide["size"]["tool"],dict(args,groups=[sites[:16]]))
        need(prefix["saved_bytes"] < automatic["saved_bytes"] and prefix["selected"]=="agent0", "first window")
        await ask(tool,dict(args,goal="speed"),"rejected","arguments")
        await ask(tool,dict(args,source_sha256="0"*64),"rejected","stale_source")
        await ask(tool,dict(args,execute=True),"rejected","arguments")
        await ask(tool,dict(args,sites=[]),"rejected","arguments")
        await ask(tool,dict(args,sites=sites+[sites[0]]),"rejected","repeated_site")
        await ask(tool,dict(args,sites=sites+[dict(sites[0],output="a0")]),"rejected","unsupported_operation")
        await ask(tool,dict(args,sites=sites+[dict(sites[0],function="other")]),"rejected","unknown_result")
        await ask(tool,dict(args,sites=[sites[0]]*1025),"rejected","arguments")
        await ask(tool,dict(step,goal=args["goal"]),"rejected","batch_count")
        need(await ask(tool,supplied)==manual,"post-refusal replay")
    return dict(requests=len(steps),statuses=statuses,transcript=digest(wire(steps)),
                original_bytes=automatic["original_bytes"],selected_bytes=automatic["selected_product_bytes"],
                prefix_bytes=prefix["selected_product_bytes"],checked_sites=len(sites),cost=automatic["cost"],
                selected_product_sha256=automatic["selected_product_sha256"]),supplied,metadata


async def main(opts):
    s.api.server.verify(HERE/"batch_server.py", SERVER)
    s.api.server.verify(opts.author/"batch-example.json", EXAMPLE)
    baseline, choice = None, None
    modes = ["json", "mcp"] if opts.transport == "both" else [opts.transport]
    protocols = {}
    for mode in modes:
        for _ in range(2):
            result, saved, metadata = await replay(opts, mode, choice)
            if baseline is None:
                baseline, choice = result, saved
            need(result == baseline and saved == choice, "cold replay")
            need(protocols.setdefault(mode, metadata) == metadata, "protocol")
    count = len(modes)*2
    return dict(schema="hepta.runtime.hia-batch-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, author=s.AUTHOR, cli_example_sha256=EXAMPLE, native_checker=s.size.whole.commute.NATIVE,
                drivers={name:digest((HERE/name).read_bytes()) for name in
                         ("batch_server.py", "batch_trial.py", "size_server.py", "whole_server.py", "commute_server.py", "context_server.py", "local_server.py",
                          "extended_server.py", "payload_server.py", "order_server.py", "moves_server.py",
                          "hoist_server.py", "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
