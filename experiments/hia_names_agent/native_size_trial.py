# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check a HIA-native selected subset and full proposal through JSON Lines and MCP."""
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
import native_size_server as s
from server import digest, need, wire

SERVER = "3b17407a932c3b7454ab39a42ad977e7684067f2a5f22879562c06a8d129181d"
EXAMPLE = "1b344cb106c9c8646c792cdf98e2fb2cfe6835bbdf4e1804819c156eab43fcc3"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "native_size_server.py"), "--transport", mode]
    for name in s.PATHS:
        args.extend(["--" + name.replace("_","-"), str(getattr(opts, name).resolve(strict=True))])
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
                yield send, s.MEASURE, {}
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


async def replay(opts,mode,saved):
    steps,statuses = [],Counter()
    async with connect(opts,mode) as (send,starter,metadata):
        async def ask(tool,arguments,status="preview",reason=None):
            body = await send(tool,arguments)
            need(s.OUTPUT.is_valid(body) and body["authority"] == s.api.server.AUTHORITY and
                 body["identity"]["native_size_server_sha256"] == SERVER and
                 body["identity"]["native_size_drivers"] == s.AUTHOR and
                 body["identity"]["native_size_sha256"] == s.NATIVE and body["status"] == status and
                 body["ok"] == (status != "rejected"),(tool,status,body["status"],body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"]==reason,(reason,body["result"]["reason"]))
            statuses[status]+=1
            steps.append([tool,digest(wire(arguments)),digest(wire(body))])
            return body["result"]

        guide=await ask(starter,{},"guide")
        call=guide["native_size_start"]
        source=call["arguments"]["source"]
        page=await ask(**call,status="def_use")
        tool=page["native_size"]["tool"]
        base=dict(page["native_size"]["arguments"],source=source)
        subset=dict(base,indexes=guide["native_size_indexes"])
        if saved is not None:
            need(subset==saved,"same submission")
            subset=saved
        half=await ask(tool,subset)
        expected=json.loads((opts.author/"native-size-subset.json").read_bytes())
        need(half==dict(expected,selection_checked=True,discovery_calls=1,discovery_bytes=page["native_bytes"],
                        native_sha256=page["native_sha256"]) and half["decision"]["saved_bytes"]==72,
             "standalone comparison")
        complete=await ask(tool,base)
        need(complete["sites"]==page["sites"] and complete["decision"]["saved_bytes"]==144
             and complete["cost"]["compiler_calls"]==2 and complete["decision"]["take_candidate"]
             and complete["proof"]["all_other_core_fields_unchanged"],"all suggestions")
        for answer in (half,complete):
            request=dict(page["measure"]["arguments"],source=source,sites=answer["sites"])
            checked=await ask(page["measure"]["tool"],request)
            need(checked["source"]==answer["source"] and checked["proof"]==answer["proof"] and
                 checked["selected_product_sha256"]==answer["candidate_products"][0]["sha256"] and
                 checked["saved_bytes"]==answer["decision"]["saved_bytes"],"three-form comparison")
        revised=await ask(call["tool"],dict(source=complete["source"],source_sha256=complete["source_sha256"]),
                          "def_use")
        none=await ask(tool,dict(revised["native_size"]["arguments"],source=complete["source"]))
        need(none["selected"]=="original" and not none["sites"] and none["cost"]["compiler_calls"]==1
             and none["source"]==complete["source"] and not none["decision"]["take_candidate"],"empty set")
        await ask(tool,dict(base,native_sha256="0"*64),"rejected","stale_proposals")
        await ask(tool,dict(base,source_sha256="0"*64),"rejected","stale_source")
        await ask(tool,dict(base,goal="speed"),"rejected","arguments")
        await ask(tool,dict(base,execute=True),"rejected","arguments")
        await ask(tool,dict(base,indexes=[20]),"rejected","site_index")
        await ask(tool,dict(base,indexes=[5,5]),"rejected","arguments")
        await ask(tool,dict(base,indexes=[]),"rejected","arguments")
        await ask(tool,dict(base,indexes=[-1]),"rejected","arguments")
        need(half==await ask(tool,subset),"post-refusal replay")
    return dict(requests=len(steps),statuses=statuses,transcript=digest(wire(steps)),
                full=complete["decision"],subset=half["decision"],empty=none["decision"],
                full_cost=complete["cost"]),subset,metadata


async def main(opts):
    s.api.server.verify(HERE/"native_size_server.py", SERVER)
    s.api.server.verify(opts.author/"native-size-subset.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-native-size-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, author=s.AUTHOR, cli_example_sha256=EXAMPLE, native_operator=s.NATIVE,
                drivers={name:digest((HERE/name).read_bytes()) for name in
                         ("native_size_server.py", "native_size_trial.py", "recent_server.py", "batch_server.py", "size_server.py", "whole_server.py", "commute_server.py", "context_server.py", "local_server.py",
                          "extended_server.py", "payload_server.py", "order_server.py", "moves_server.py",
                          "hoist_server.py", "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
