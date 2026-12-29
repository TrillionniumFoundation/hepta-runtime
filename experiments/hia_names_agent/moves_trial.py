# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover every allowed destination, then request both independent previews."""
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
import moves_server as s
from server import digest, need, wire

SERVER = "09c24a7cc098101f002e81946e81d3d23a95f7d89103605b8f172e9301ce3dfa"
EXAMPLE = "5194da1180368e3e118a29f646b8c2ddd411bfdf9f25d956306236d1cfb0333c"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "moves_server.py"), "--transport", mode]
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
                yield send, s.OPTIONS, {}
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


async def replay(opts, mode, saved):
    steps, statuses = [], Counter()
    async with connect(opts, mode) as (send, starter, metadata):
        async def ask(tool, args, status="def_use", reason=None):
            body = await send(tool, args)
            need(s.api.OUTPUT.is_valid(body) and body["authority"] == s.api.server.AUTHORITY and
                 body["identity"]["moves_server_sha256"] == SERVER and
                 body["identity"]["moves_sha256"] == s.NATIVE and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(args)), digest(wire(body))])
            return body["result"]

        async def pages(**request):
            request.update(limit=1)
            rows = []
            first = None
            while True:
                result = await ask(s.OPTIONS, request)
                if first is None:
                    first = result
                need(result["scope"] == "move_options" and result["offset"] == len(rows) and
                     result["query_sha256"] == first["query_sha256"] and not result["ranked"] and
                     not result["move_applied"], "page identity")
                rows.extend(result["items"])
                if result["next"] is None:
                    break
                need(len(result["items"]) == 1, "progress")
                request = dict(result["next"], source=request["source"])
            need(len(rows) == first["total"], "page total")
            return first, rows

        guide = await ask(starter, {}, "guide")
        call = guide["options"]
        need(call["tool"] == s.OPTIONS, "tool discovery")
        source = call["arguments"]["source"]
        catalog = await ask(call["tool"], call["arguments"])
        item, = catalog["items"]
        moving = item["selection"]
        if saved is not None:
            need(saved == moving, "saved selection")
            moving = saved
        detail, choices = await pages(source=source, moving=moving)
        expected = json.loads((opts.author / "moves-example.json").read_bytes())
        need({**detail["summary"], "result": detail["result"],
              "destinations": [r["before"]["old"] for r in choices]} == expected, "CLI agreement")
        need(detail["view"] == "destinations" and [r["distance"] for r in choices] == [2, 1],
             "ordered destinations")
        full, all_results = await pages(source=source, function="mix", include_stationary=True)
        need([r["count"] for r in all_results] == [0, 0, 2, 0], "stationary results")
        blocked = all_results[1]
        why, no_rows = await pages(source=source, moving=blocked["selection"])
        need(not no_rows and why["result"]["blocked_by"] == "sum", "dependency bound")
        before = choices[0]["before"]
        use = await ask(s.api.USES, dict(source=source, **before))
        need(use["definition"]["op"] == 0, "anchor identity")
        after = []
        for target in choices:
            request = dict(source=source, moving=moving, before=target["before"])
            preview = await ask(detail["preview_tool"], request, "preview")
            need(preview["evidence"]["crossed"] == target["distance"], "requested distance")
            changed = dict(source=preview["source"], moving=preview["updated"]["moving"])
            current = await ask(s.OPTIONS, changed)
            need(current["total"] == target["op"], "fresh interval")
            changed_slice = await ask(s.hs.sl.SLICE, dict(source=preview["source"], **changed["moving"]))
            need(changed_slice["root_inputs"] == ["x", "y"], "root inputs")
            after.append(preview["source_sha256"])
        need(len(set(after)) == 2, "two orders")
        single = await ask(s.OPTIONS, dict(source=guide["examples"][0]["source"]))
        need(single["total"] == single["summary"]["legal_destinations"] == 0, "no move")
        for request, reason in [
            (dict(source=source, function="other"), "unknown_function"),
            (dict(source=source, moving=moving, function="mix"), "arguments"),
            (dict(source=source, moving=moving, include_stationary=True), "arguments"),
            (dict(source=source, moving=dict(moving, old="sum")), "binding_selection"),
            (dict(source=source+"\n", moving=moving), "stale_source"),
            (dict(source=source, offset=1), "arguments"),
            (dict(source=source, **detail["next"], query_mismatch=True), "arguments"),
            (dict(source=source, **dict(detail["next"], offset=2)), "offset_range"),
            (dict(source=source, **dict(detail["next"], query_sha256=full["query_sha256"])), "stale_query")]:
            await ask(s.OPTIONS, request, "rejected", reason)
        need(await ask(s.OPTIONS, call["arguments"]) == catalog, "post-refusal replay")
    return dict(requests=len(steps), transcript=digest(wire(steps)), statuses=statuses,
                index_sha256=expected["index_sha256"], preview_sha256=after), moving, metadata


async def main(opts):
    s.api.server.verify(HERE / "moves_server.py", SERVER)
    s.api.server.verify(opts.author / "moves-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-moves-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, image=s.NATIVE, author=s.AUTHOR, cli_example_sha256=EXAMPLE,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("moves_server.py", "moves_trial.py", "hoist_server.py", "slice_server.py",
                          "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
