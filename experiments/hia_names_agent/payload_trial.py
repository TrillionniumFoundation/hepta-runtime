# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare direct products and exercise explicit two-input and three-input modes."""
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
import payload_server as s
from server import digest, need, wire

SERVER = "8cc1c62f1d9aab677774300b82146d9aa949a22efb8d7d4d67a05fa195617ead"
EXAMPLE = "4876454b9eaa1c58c6636aa9b4774282c5dfd373b421f02590a2af231660bb84"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "payload_server.py"), "--transport", mode]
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


async def replay(opts, mode, saved):
    steps, statuses = [], Counter()
    async with connect(opts, mode) as (send, starter, metadata):
        async def ask(tool, args, status="def_use", reason=None):
            body = await send(tool, args)
            need(s.api.OUTPUT.is_valid(body) and body["authority"] == s.api.server.AUTHORITY and
                 body["identity"]["payload_server_sha256"] == SERVER and
                 body["identity"]["payload_sha256"] == s.NATIVE and
                 body["identity"]["compiler_sha256"] == s.order.COMPILER and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(args)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        call = guide["payload"]
        need(call["tool"] == s.PAYLOAD, "discovery")
        args = call["arguments"]
        if saved is not None:
            need(saved == args, "cold selection")
            args = saved
        expected = json.loads((opts.author/"payload-example.json").read_bytes())
        measured = await ask(s.PAYLOAD, args, "preview")
        need(measured["scope"] == "payload_comparison" and
             {key: measured[key] for key in expected} == expected and
             measured["original"]["header_bytes"] == 176 and measured["payload_changed"],
             "checked comparison")
        preview = await ask(s.order.ms.hs.MOVE, args, "preview")
        need(measured["candidate_source"] == preview["source"] and
             measured["updated"] == preview["updated"], "exact source")
        pairs = []
        for name, source in (("sectionless_elf64_exec", args["source"]),
                             ("unframed", args["source"].replace(" selfhost_exec", " counter"))):
            choices = await ask(s.order.ms.OPTIONS, dict(source=source))
            item, = (r for r in choices["items"] if r["name"] == "pair")
            moving = item["selection"]
            targets = await ask(s.order.ms.OPTIONS, dict(source=source, moving=moving))
            before = targets["items"][0]["before"]
            request = dict(source=source, moving=moving, before=before)
            a = await ask(s.PAYLOAD, dict(request, inputs="all"), "preview")
            b = await ask(s.PAYLOAD, dict(request, inputs="assembly_pair"), "preview")
            need(a["format"] == b["format"] == name and a["three_inputs_identical_per_order"] and
                 b["hosted_core_checked"] and not b["backend_core_submitted"] and
                 b["assembly_pair_identical_per_order"], "input distinction")
            for side in ("original", "candidate"):
                need(a[side]["product_sha256"] == b[side]["product_sha256"] and
                     a[side]["payload_sha256"] == b[side]["payload_sha256"] and
                     a[side]["header_bytes"] == (176 if name.startswith("sectionless") else 0),
                     "paired product identity")
            need(a["candidate_source"] == b["candidate_source"] and not a["inputs_executed"]
                 and not b["products_loaded"] and not b["products_written"], "read only")
            pairs.append([a["comparison_sha256"], b["comparison_sha256"]])
        await ask(s.order.ORDER, args, "rejected", "explicit_exports")
        await ask(s.PAYLOAD, guide["compare"]["arguments"], "rejected", "use_hia_compare_order")
        exported = await ask(s.order.ORDER, guide["compare"]["arguments"], "preview")
        need(exported["format"] == "ELF64 ET_REL", "exported route")
        for patch, reason in [
            (dict(source=preview["source"]), "stale_source"),
            (dict(inputs="raw"), "arguments"),
            (dict(moving=dict(args["moving"], old="size")), "binding_selection"),
            (dict(execute=True), "arguments")]:
            await ask(s.PAYLOAD, dict(args, **patch), "rejected", reason)
        need(await ask(s.PAYLOAD, args, "preview") == measured, "post-refusal replay")
    return dict(requests=len(steps), transcript=digest(wire(steps)), statuses=statuses,
                comparison_sha256=expected["comparison_sha256"], pairs=pairs), args, metadata


async def main(opts):
    s.api.server.verify(HERE / "payload_server.py", SERVER)
    s.api.server.verify(opts.author / "payload-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-payload-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, meter=s.NATIVE, compiler=s.order.COMPILER, author=s.AUTHOR, cli_example_sha256=EXAMPLE,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("payload_server.py", "payload_trial.py", "order_server.py", "moves_server.py", "hoist_server.py", "slice_server.py",
                          "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
