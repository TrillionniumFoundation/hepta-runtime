# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover a slice, replay all paged views and check structural boundaries."""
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
import slice_server as s
from server import digest, need, wire
from usage_trial import FLOW

SERVER = "f3cb0f98fe586a21e543fb7836ada29c377f3196b00a4619985c1c57c0e27ed2"
EFFECTS = """hia-asm.v2 hepta.hia.program.v9 observe
fn write(dst:mutbuf,x:u8,y:u8) -> (u8) effects(write,trap) entry(first)
block first(*)
  _ = buffer.fill(dst,x)
  result:u8 = int.add.wrap(x,x)
  extra:u8 = int.add.checked(result,y)
  ret(result)
end
"""


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "slice_server.py"), "--transport", mode]
    for name in ("hepta", "author", "editor", "bindings", "defuse", "index", "many", "slice"):
        args.extend(["--" + name, str(getattr(opts, name).resolve(strict=True))])
    env = {"PATH": "/usr/bin:/bin"}
    with TemporaryDirectory() as tmp:
        if mode == "json":
            process = await asyncio.create_subprocess_exec(
                sys.executable, *args, cwd=tmp, env=env, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, limit=s.ws.usage.server.MAX_REPLY + 2)

            async def send(tool, arguments):
                process.stdin.write(wire(dict(tool=tool, arguments=arguments)) + b"\n")
                await process.stdin.drain()
                line = await asyncio.wait_for(process.stdout.readline(), timeout=180)
                body = json.loads(line)
                need(line == wire(body) + b"\n", "JSON response")
                return body

            try:
                yield send, s.SLICE, {}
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
                    need(t.inputSchema == s.REQUESTS[t.name][1] and t.outputSchema == s.ws.usage.RESPONSE and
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
        async def ask(tool, arguments, status, reason=None):
            body = await send(tool, arguments)
            need(s.ws.usage.OUTPUT.is_valid(body) and body["authority"] == s.ws.usage.server.AUTHORITY and
                 body["identity"]["slice_server_sha256"] == SERVER and
                 body["identity"]["slice_sha256"] == s.NATIVE and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(reason == body["result"]["reason"], "refusal identity")
            statuses[status] += 1
            steps.append([tool, digest(wire(arguments)), digest(wire(body))])
            return body["result"]

        async def page(args, view, limit=3):
            params = dict(args, view=view, limit=limit)
            first, rows = None, []
            while True:
                data = await ask(s.SLICE, params, "def_use")
                if first is None:
                    first = data
                need(data["scope"] == "backward_slice" and data["view"] == view and
                     data["offset"] == len(rows) and data["structural_data_only"] and
                     not data["rewrite_authorized"] and not data["memory_dependences_modeled"] and
                     data["shape_sha256"] == first["shape_sha256"] and
                     data["native_sha256"] == first["native_sha256"], "slice context")
                rows.extend(data["items"])
                if data["next"] is None:
                    break
                need(data["items"] and len(rows) < data["total"], "page progress")
                params = dict(source=args["source"], **data["next"])
            need(len(rows) == data["total"] == data["totals"][view], "page coverage")
            return first, rows

        guide = await ask(starter, {}, "guide")
        call = guide["slice"]
        need(call["tool"] == s.SLICE, "discover tool")
        args = call["arguments"]
        if saved is not None:
            need(args == saved, "prior selection")
            args = saved
        first = await ask(s.SLICE, args, "def_use")
        need(first["root_inputs"] == ["a", "d"] and first["view"] == "definitions", "return matching")
        views = {}
        for view in guide["slice_views"]:
            detail, rows = await page(args, view)
            need(detail["shape_sha256"] == first["shape_sha256"], "common certificate")
            views[view] = rows
        need(views["definitions"] == first["items"] and not views["branch_conditions"] and
             len(views["effect_or_resource_barriers"]) == 2 and
             all(op["opcode"] == "call" for op in views["effect_or_resource_barriers"]), "call barriers")
        need(Counter(e["reason"] for e in views["edges"]) ==
             {"operand": 2, "call_argument": 2, "call_return": 2}, "witnesses")
        shape = dict(core_sha256=first["core_sha256"], root=first["root"],
                     masks=[[m["path"], int(m["mask"], 16)] for m in views["masks"]],
                     edges=[[e[k] for k in ("consumer", "consumer_context", "via", "dependency",
                                            "dependency_context", "reason", "formal")]
                            for e in views["edges"]])
        need(first["shape_sha256"] == digest(wire(shape)), "recover exact certificate from pages")
        listing = await ask(s.ws.usage.NAMES, dict(source=args["source"], function="run"), "bindings")
        selected, = (r for r in listing["items"] if r["name"] == "result")
        need(selected["selection"] == first["selection"], "single-source identity")
        renamed = await ask(s.ws.usage.RENAME, dict(args, new="sum"), "preview")
        updated = {k: v for k, v in renamed["inverse"].items() if k != "new"}
        report = await ask(s.SLICE, dict(source=renamed["source"], **updated), "def_use")
        need(report["root_inputs"] == first["root_inputs"] and
             report["shape_sha256"] != first["shape_sha256"], "source-specific proof")
        docs = [dict(id="double", source=args["source"]), dict(id="effects", source=EFFECTS)]
        findings = await ask(s.ws.FIND, dict(documents=docs, function="write", name="result"), "def_use")
        match, = findings["matches"]
        event = dict(source=docs[match["document"]]["source"], **match["selection"])
        result, sites = await page(event, "effect_or_resource_barriers")
        need(result["root_inputs"] == ["x"] and [x["effects"] for x in sites] == [["write"], ["trap"]]
             and all(not x["on_data_path"] for x in sites), "off-path effects")
        _, outside = await page(event, "other_observations")
        need([x["category"] for x in outside] == ["operand", "operand", "return"], "observations")
        flow = await ask(s.ws.usage.NAMES, dict(source=FLOW), "bindings")
        selected, = (r for r in flow["items"] if r["name"] == "a")
        query = dict(source=FLOW, **selected["selection"])
        condition, guards = await page(query, "branch_conditions")
        need(condition["root_inputs"] == ["x"] and len(guards) == 1 and
             guards[0]["then"] == "take" and guards[0]["otherwise"] == "skip", "separate branch")
        for patch, reason in [
            (dict(offset=1), "arguments"),
            (dict(source=args["source"]+"\n"), "stale_source"),
            (dict(old="a"), "binding_selection"),
            (dict(view="apply"), "arguments"),
            (dict(shape_sha256="0"*64), "stale_shape"),
            (dict(shape_sha256=first["shape_sha256"], offset=first["total"]), "offset_range")]:
            await ask(s.SLICE, {**args, **patch}, "rejected", reason)
        need(await ask(s.SLICE, args, "def_use") == first, "post-refusal replay")
    return dict(requests=len(steps), transcript=digest(wire(steps)), statuses=statuses,
                shape_sha256=first["shape_sha256"], totals=first["totals"]), args, metadata


async def main(opts):
    s.ws.usage.server.verify(HERE / "slice_server.py", SERVER)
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
    return dict(schema="hepta.runtime.hia-slice-checks.v1", revision=s.ws.usage.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, image=s.NATIVE, author=s.AUTHOR,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("slice_server.py", "slice_trial.py", "workspace_server.py",
                          "usage_server.py", "server.py", "usage_trial.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
