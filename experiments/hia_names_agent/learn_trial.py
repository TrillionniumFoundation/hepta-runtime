# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check all compact lessons against a separate 18-tool launcher in four cold sessions."""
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
import learn
import onboard_trial as direct
from server import AUTHORITY, MAX_REPLY, digest, need, wire

PIN = "d39499a65a8d9e525e8e9c107356fe9f1959c166bd3e7734139a2b28f4d53d66"


@asynccontextmanager
async def connect(tools, mode):
    def command(action):
        return [sys.executable, "-IB", str(HERE / "learn.py"), action, "--tools", str(tools)]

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


async def lesson_run(send, compare, baseline):
    trace, requests, statuses = [], Counter(), Counter()
    totals = Counter()
    pin = identity = None

    async def ask(args, rejected=None):
        nonlocal pin
        body = await send(args)
        need(body["authority"] == AUTHORITY and body["ok"] == (rejected is None) and
             (not rejected or (body["status"] == "rejected" and body["result"]["reason"] == rejected)),
             (args.get("tool"), body["status"], body["result"].get("reason")))
        trace.append([digest(wire(args)), digest(wire(body))])
        statuses[body["status"]] += 1
        if not args.get("expand"):
            pin = pin or body["identity_sha256"]
            need(pin == body["identity_sha256"] and body["schema"] == learn.PROFILE, "compact envelope")
        if "reply_sha256" in body:
            ref = await compare(**args)
            rebuilt = dict(schema=body["record_schema"], identity=identity, authority=body["authority"],
                           status=body["status"], result=body["result"], ok=body["ok"])
            need(wire(ref) == wire(rebuilt) and digest(wire(rebuilt)) == body["reply_sha256"],
                 ("recovery", args["tool"]))
            if body["ok"]:
                requests[args["tool"]] += 1
            totals["standard_replies"] += len(wire(ref))
            totals["compact_replies"] += len(wire(body))
        return body

    initial = await ask({})
    start = initial["result"]
    need(len(wire(initial)) <= 1536 and start["first"]["tool"] == "hia_bindings", "discovery")
    details = await ask(dict(identity=True))
    identity = details["result"]["identity"]
    need(digest(wire(identity)) == pin and details["result"]["tools"] == baseline["tools"], "identity")
    first = await ask(start["first"])
    complete = await ask(dict(start["first"], expand=True))
    need(complete == await compare(**start["first"]) and complete["result"] == first["result"], "expansion")
    expanded = await ask(dict(tool="hia_native_size", arguments={}, expand=True))
    need(expanded == await compare("hia_native_size", {}), "legacy guide")
    totals.update(standard_guide=len(wire(expanded)), compact_start=len(wire(initial)),
                  identity_once=len(wire(details)))
    for name in baseline["tools"]:
        report = (await ask(dict(schema=name)))["result"]
        need((report["description"], report["inputSchema"]) == learn.server.REQUESTS[name], "input schema")
    need(len(set(start["lessons"])) == len(start["lessons"]) == 15, "lesson catalog")
    evidence = {}
    for key in start["lessons"]:
        data = (await ask(dict(lesson=key)))["result"]
        calls = data["calls"]
        rows = [(await ask(call))["result"] for call in calls]
        if key == "syntax":
            one, two = rows
            need(one["core_sha256"] == two["core_sha256"] and one["version"] != two["version"], "v1/v2")
            evidence["same_core"] = one["core_sha256"]
        elif key == "rename":
            need(rows[-1]["alpha_checked"] and rows[-1]["requires_review"], "rename")
        elif key == "slice":
            need(rows[0]["root_inputs"] == ["a", "d"] and not rows[0]["rewrite_authorized"], "slice")
        elif key == "diagnose":
            preview = rows[0]["header_preview"]
            fixed = await ask(dict(tool=preview["tool"], arguments=dict(
                preview["arguments"], source=calls[0]["arguments"]["source"])))
            need(fixed["result"]["exact_inverse"], "header")
        elif key == "batch":
            evidence["independent_full_product"] = rows[0]["selected_product_sha256"]
        elif key == "native":
            request = rows[0]["native_size"]
            params = dict(request["arguments"], source=calls[0]["arguments"]["source"])
            full = (await ask(dict(tool=request["tool"], arguments=params)))["result"]
            half = (await ask(dict(tool=request["tool"], arguments=dict(params, indexes=data["indexes"]))))["result"]
            evidence["native_full_product"] = full["candidate_products"][0]["sha256"]
            evidence["saved_bytes"] = [half["decision"]["saved_bytes"], full["decision"]["saved_bytes"]]
            await ask(dict(tool=request["tool"], arguments=dict(params, source_sha256="0"*64)), "stale_source")
    need(evidence["saved_bytes"] == [72,144] and
         evidence["native_full_product"] == evidence["independent_full_product"], "native")
    need(set(requests) == set(baseline["tools"]), "unexercised operation")
    await ask(dict(lesson="missing"), "lesson")
    await ask(dict(schema="missing"), "tool")
    await ask(dict(tool="missing", arguments={}), "tool")
    await ask(dict(lesson="slice", identity=True), "request")
    await ask(dict(arguments={}), "request")
    need(await ask({}) == initial, "replay")
    return dict(requests=len(trace), successful_by_tool=requests, statuses=statuses, transcript=digest(wire(trace)),
                canonical_reply_bytes=totals, evidence=evidence)


async def replay(tools):
    learn.onboard.checked(HERE / "learn.py", PIN)
    learn.onboard.checked(HERE / "onboard-result.json", direct.PIN)
    baseline = json.loads((HERE / "onboard-result.json").read_bytes())
    prior, protocols = None, {}
    for mode in ("json", "mcp", "json", "mcp"):
        async with direct.connect(tools, "json", baseline) as (compare, _, _):
            async with connect(tools, mode) as (send, metadata):
                run = await lesson_run(send, compare, baseline)
        if prior is None:
            prior = run
        need(prior == run and protocols.setdefault(mode, metadata) == metadata, "cold replay")
    return dict(schema="hepta.runtime.hia-learn-checks.v1", build=direct.PIN, driver=PIN,
                trial=digest(Path(__file__).read_bytes()), sessions=4, protocols=protocols,
                compact_requests=4*prior["requests"], per_session=prior, submitted_programs_executed=False,
                source_written=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, required=True)
    opts = parser.parse_args()
    print(json.dumps(asyncio.run(replay(opts.tools.resolve(strict=True))), sort_keys=True, indent=2))
