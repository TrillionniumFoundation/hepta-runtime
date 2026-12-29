# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reconcile native HIA discovery pages with the CLI and measure a client-selected proposal."""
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
import recent_server as s
from server import digest, need, wire

SERVER = "905c4b10ea9fca89920d41a2df488a281502869fc699eee71c7ed6de35d9d485"
EXAMPLE = "b0b5a2b08aab9918f5933aeb68426b391b8a9b7176a792a52e3e399e0764ff34"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "recent_server.py"), "--transport", mode]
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
                yield send, s.RECENT, {}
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
    steps,statuses = [],Counter()
    async with connect(opts,mode) as (send,starter,metadata):
        async def ask(tool, arguments, status="def_use",reason=None):
            body = await send(tool,arguments)
            need(s.OUTPUT.is_valid(body) and body["authority"] == s.api.server.AUTHORITY and
                 body["identity"]["recent_server_sha256"] == SERVER and
                 body["identity"]["recent_drivers"] == s.AUTHOR and
                 body["identity"]["recent_native_sha256"] == s.NATIVE and body["status"] == status and
                 body["ok"] == (status != "rejected"),(tool,status,body["status"],body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason,(reason,body["result"]["reason"]))
            statuses[status]+=1
            steps.append([tool,digest(wire(arguments)),digest(wire(body))])
            return body["result"]

        guide=await ask(starter,{},"guide")
        call=guide["recent"]
        tool,args=call["tool"],call["arguments"]
        expected=json.loads((opts.author/"recent-example.json").read_bytes())
        sites,positions,pages=[],[],[]
        first=None
        while call:
            page=await ask(**call)
            need(page["count"]==20 and page["offset"]==len(sites) and
                 page["measure"]["arguments"]["sites"]==page["sites"] and
                 page["native_sha256"]==expected["native_sha256"] and page["source_positions_checked"]
                 and not page["selects_winner"] and not page["measures_products"],"native proposal")
            if first is None:
                first=page
            sites.extend(page["sites"])
            positions.extend(page["positions"])
            pages.append(page["returned"])
            call=page["next"]
            if call:
                call["arguments"]["source"]=args["source"]
        need(sites==expected["sites"] and positions==expected["positions"] and pages==[7,7,6],"CLI pages")
        combined=await ask(tool,dict(args,limit=1024))
        need(combined["sites"]==sites and combined["positions"]==positions and not combined["next"],"single page")
        selected=first["measure"]
        selection=dict(selected["arguments"],source=args["source"],sites=sites)
        if saved is not None:
            need(selection==saved,"cold proposal")
            selection=saved
        full=await ask(selected["tool"],selection,"preview")
        need(full["proof"]["batches"]==2 and full["saved_bytes"]==144 and full["proposal_source"]=="agent",
             "client-selected proposal")
        partial=await ask(selected["tool"],dict(selection,sites=sites[:16]),"preview")
        need(partial["saved_bytes"]==112 and partial["source"]!=full["source"],"client subset")
        revised=dict(source=full["source"],source_sha256=full["source_sha256"])
        empty=await ask(tool,revised)
        need(empty["count"]==0 and not empty["next"] and not empty["measure"] and not empty["positions"],
             "empty result")
        await ask(tool,dict(args,source_sha256="0"*64),"rejected","stale_source")
        await ask(tool,dict(args,source=full["source"]),"rejected","stale_source")
        await ask(tool,dict(args,offset=20),"rejected","offset")
        await ask(tool,dict(args,limit=1025),"rejected","arguments")
        await ask(tool,dict(args,offset=-1),"rejected","arguments")
        await ask(tool,dict(args,execute=True),"rejected","arguments")
        await ask(tool,dict(args,goal="speed"),"rejected","arguments")
        need(combined==await ask(tool,dict(args,limit=1024)),"post-refusal replay")
    return dict(requests=len(steps),statuses=statuses,transcript=digest(wire(steps)),pages=pages,
                proposal_sha256=expected["native_sha256"],measured_sites=len(sites),
                prefix_bytes=partial["selected_product_bytes"],selected_bytes=full["selected_product_bytes"],
                original_bytes=full["original_bytes"]),selection,metadata


async def main(opts):
    s.api.server.verify(HERE/"recent_server.py", SERVER)
    s.api.server.verify(opts.author/"recent-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-recent-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, author=s.AUTHOR, cli_example_sha256=EXAMPLE, native_reader=s.NATIVE,
                drivers={name:digest((HERE/name).read_bytes()) for name in
                         ("recent_server.py", "recent_trial.py", "batch_server.py", "size_server.py", "whole_server.py", "commute_server.py", "context_server.py", "local_server.py",
                          "extended_server.py", "payload_server.py", "order_server.py", "moves_server.py",
                          "hoist_server.py", "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
