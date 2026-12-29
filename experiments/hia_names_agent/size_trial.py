# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare two explicit size proposals, exercise the built-in policy and verify the winning Core swap."""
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
import size_server as s
from server import digest, need, wire

SERVER = "7607780721472d6c99cd56ba270349e973fef65d305ecf76d1aeaad29c64b245"
EXAMPLE = "3a2417509f28a58b87e1f24b925f89834d3dbcdf0204bc5909316c0dad98038e"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "size_server.py"), "--transport", mode]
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
                yield send, s.SIZE, {}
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
                 body["identity"]["size_server_sha256"] == SERVER and
                 body["identity"]["size_drivers"] == s.AUTHOR and body["status"] == status and
                 body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(arguments)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        call = guide["size"]
        args, select = call["arguments"],call["tool"]
        if saved is not None:
            need(saved == args,"same proposals")
            args = saved
        result = await ask(select,args)
        expected = json.loads((opts.author/"size-agent-example.json").read_bytes())
        need(result == expected and result["selected"] == "agent1" and
             result["cost"]["compiler_calls"] == 9 and result["saved_bytes"] == 8 and
             result["selected_product_bytes"] == 864 and result["original"]["product_bytes"] == 872 and
             [t["delta"] for t in result["trials"]] == [8,-8] and not result["speedup_claimed"],
             "CLI size comparison")
        selected = result["trials"][1]
        swap = dict(source=args["source"],source_sha256=args["source_sha256"],sites=selected["sites"],
                    candidate=result["source"],candidate_sha256=result["source_sha256"])
        proof = await ask(guide["swaps"]["tool"],swap)
        need(proof["supplied_candidate_checked"] and proof["proof"] == selected["proof"] and
             proof["proof"]["candidate_core_sha256"] == result["core_sha256"],"winning swap")
        fallback = dict(args)
        groups = fallback.pop("groups")
        automatic = await ask(select,fallback)
        need(automatic["source"] == result["source"] and automatic["selected"] == "right" and
             result["selected_product_sha256"] == automatic["selected_product_sha256"],"same product")
        longer = await ask(select,dict(args,groups=groups[:1]))
        need(longer["selected"] == "original" and longer["source"] == args["source"] and
             not longer["saved_bytes"] and longer["trials"][0]["verdict"] == "larger","avoid growth")
        tie = await ask(select,dict(args,groups=[[dict(groups[0][0],output="sum")]]))
        need(tie["selected"] == "original" and tie["source"] == args["source"] and
             tie["trials"][0]["verdict"] == "tie", "keep equal size")
        plain = guide["payload"]["arguments"]["source"]
        plain_result = await ask(select,dict(source=plain,source_sha256=digest(plain.encode()),goal=args["goal"]))
        need(plain_result["selected"] == "original" and plain_result["trials"][0]["delta"] == 7,
             "direct payload")
        await ask(select, dict(args,goal="runtime_speed"), "rejected","arguments")
        await ask(select, dict(args,source_sha256="0"*64), "rejected","stale_source")
        await ask(select, dict(args,execute=True), "rejected","arguments")
        await ask(select, dict(args,groups=[]), "rejected","arguments")
        await ask(select, dict(args,groups=groups*2), "rejected","arguments")
        await ask(select, dict(args,groups=[groups[0]]*2), "rejected","repeated_group")
        await ask(select, dict(args,groups=[groups[0]*2]), "rejected","repeated_site")
        await ask(select, dict(args,groups=[[dict(groups[0][0],output="absent")]]), "rejected","unknown_result")
        need(result == await ask(select,args), "post-refusal replay")
    return dict(requests=len(steps), statuses=statuses, transcript=digest(wire(steps)),
                proof_sha256=digest(wire(proof["proof"])), selected_product_sha256=result["selected_product_sha256"],
                original_bytes=result["original"]["product_bytes"], selected_bytes=result["selected_product_bytes"],
                selected_request_cost=result["cost"]), args, metadata


async def main(opts):
    s.api.server.verify(HERE/"size_server.py", SERVER)
    s.api.server.verify(opts.author/"size-agent-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-size-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, author=s.AUTHOR, cli_example_sha256=EXAMPLE, native_checker=s.whole.commute.NATIVE,
                drivers={name:digest((HERE/name).read_bytes()) for name in
                         ("size_server.py", "size_trial.py", "whole_server.py", "commute_server.py", "context_server.py", "local_server.py",
                          "extended_server.py", "payload_server.py", "order_server.py", "moves_server.py",
                          "hoist_server.py", "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
