# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check emitted sizes, exact preview identities and visible refusal boundaries."""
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
import order_server as s
from server import digest, need, wire

SERVER = "6aa5980b51d7684e95d70fa1c03b893af21c7ce4018165de01387940acb8ce60"
EXAMPLE = "2a1f2425b9ffd0a024baacfebff11c188fe72842d9ad9f4b4a46c77266fc5b2c"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "order_server.py"), "--transport", mode]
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
                yield send, s.ORDER, {}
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
                 body["identity"]["order_server_sha256"] == SERVER and
                 body["identity"]["meter_sha256"] == s.NATIVE and
                 body["identity"]["compiler_sha256"] == s.COMPILER and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(args)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        call = guide["compare"]
        need(call["tool"] == s.ORDER, "discovery")
        args = call["arguments"]
        if saved is not None:
            need(saved == args, "cold selection")
            args = saved
        expected = json.loads((opts.author/"order-compare-example.json").read_bytes())
        measured = await ask(s.ORDER, args, "preview")
        need(measured["scope"] == "order_comparison" and
             {key: measured[key] for key in expected} == expected and
             measured["candidate_minus_original"]["text_bytes"] == -7 and
             measured["candidate_minus_original"]["elf_bytes"] == 0, "checked comparison")
        preview = await ask(s.ms.hs.MOVE, args, "preview")
        need(measured["candidate_source"] == preview["source"] and
             measured["updated"] == preview["updated"], "source preview identity")
        detail = await ask(s.ms.OPTIONS, dict(source=args["source"], moving=args["moving"]))
        sizes = []
        for choice in detail["items"]:
            proposal = dict(args, before=choice["before"])
            item = await ask(s.ORDER, proposal, "preview")
            need(item["original"] == measured["original"] and item["three_inputs_identical_per_order"]
                 and not any(item[key] for key in ("speedup_claimed", "objects_loaded", "objects_written",
                                                   "inputs_executed")), "scope")
            if proposal == args:
                need(item == measured, "identical comparison")
            sizes.append(item["candidate"]["text_bytes"])
            changed = dict(source=item["candidate_source"], **item["updated"]["moving"])
            usage = await ask(s.api.USES, changed)
            need(usage["definition"]["op"] == choice["op"], "candidate binding")
        listing = await ask(s.api.NAMES, dict(source=args["source"]), "bindings")
        doubled, = (r["selection"] for r in listing["items"] if r["name"] == "doubled")
        for patch, reason in [
            (dict(source=preview["source"]), "stale_source"),
            (dict(moving=doubled), "input_not_available"),
            (dict(moving=dict(args["moving"], old="result")), "binding_selection"),
            (dict(execute=True), "arguments")]:
            await ask(s.ORDER, dict(args, **patch), "rejected", reason)
        implicit = args["source"].replace("exports(mix)\n", "")
        options = await ask(s.ms.OPTIONS, dict(source=implicit))
        selected = options["items"][0]["selection"]
        targets = await ask(s.ms.OPTIONS, dict(source=implicit, moving=selected))
        unsupported = dict(source=implicit, moving=selected, before=targets["items"][0]["before"])
        await ask(s.ms.hs.MOVE, unsupported, "preview")
        await ask(s.ORDER, unsupported, "rejected", "explicit_exports")
        need(await ask(s.ORDER, args, "preview") == measured, "post-refusal replay")
    return dict(requests=len(steps), transcript=digest(wire(steps)), statuses=statuses,
                comparison_sha256=expected["comparison_sha256"],
                text_bytes=dict(original=expected["original"]["text_bytes"], alternatives=sizes)), args, metadata


async def main(opts):
    s.api.server.verify(HERE / "order_server.py", SERVER)
    s.api.server.verify(opts.author / "order-compare-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-order-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, meter=s.NATIVE, compiler=s.COMPILER, author=s.AUTHOR, cli_example_sha256=EXAMPLE,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("order_server.py", "order_trial.py", "moves_server.py", "hoist_server.py", "slice_server.py",
                          "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
