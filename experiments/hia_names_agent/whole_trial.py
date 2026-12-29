# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check a cyclic whole-module query, preview and separate operand-swap verification."""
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
import whole_server as s
from server import digest, need, wire

SERVER = "2d4996de4fd7b1cdbcf83b9634e309517412c73ed2f77e2e79cab4780842a773"
EXAMPLE = "513039ea20fb5a0261b6d00b59f3a21847bde9b918ee9f0e53467e047d1629cb"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "whole_server.py"), "--transport", mode]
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
                yield send, s.WHOLE, {}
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
                 body["identity"]["whole_server_sha256"] == SERVER and
                 body["identity"]["whole_drivers"] == s.AUTHOR and body["status"] == status and
                 body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(arguments)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        call = guide["whole"]
        args, full = call["arguments"], call["tool"]
        narrow = guide["edit_context"]["tool"]
        await ask(narrow, args, "rejected", "E_HIA_QUERY")
        view = await ask(**call, status="def_use")
        site = view["sites"][0]
        need(view["source"] == args["source"] and view["scope"] == "whole_module"
             and not view["bounded_slice"] and view["preview_tool"] == full and
             site["cfg_cycle"] == ["body","test","body"] and
             site["operation"]["op"] == "int.add.wrap", "source view")
        payload = dict(view["template"],source=view["source"])
        await ask(full, payload, "rejected", "unchanged_site")
        payload["edits"][0]["changes"]["args"].reverse()
        if saved is not None:
            need(payload == saved, "same edit")
            payload = saved
        preview = await ask(full, payload)
        expected = json.loads((opts.author/"whole-example.preview.json").read_bytes())
        need(preview == expected and preview["exact_inverse"] and preview["requires_review"] and
             not preview["bounded_slice"] and not preview["equivalence_proved"] and
             preview["receipt"]["claims"]["whole_module_rechecked"], "CLI comparison")
        proof = await ask(guide["swaps"]["tool"],dict(args, sites=[site["selection"]],
                          candidate=preview["source"],candidate_sha256=preview["source_sha256"]))
        need(proof["supplied_candidate_checked"] and proof["proof"]["candidate_core_sha256"] == preview["core_sha256"]
             and proof["proof"]["all_other_core_fields_unchanged"], "independent swap")
        after = await ask(full,dict(args,source=preview["source"],source_sha256=preview["source_sha256"]),"def_use")
        need(after["template"]["edits"] == payload["edits"] and after["sites"][0]["cfg_cycle"] == site["cfg_cycle"]
             and after["query_sha256"] != view["query_sha256"], "new query")
        await ask(full, dict(args,sites=args["sites"]*2), "rejected","repeated_instruction")
        await ask(full, dict(args,query_sha256=view["query_sha256"]), "rejected","arguments")
        await ask(full, dict(payload,sites=args["sites"]), "rejected","arguments")
        await ask(full, dict(payload,source_sha256="0"*64), "rejected","stale_source")
        await ask(full, dict(payload,query_sha256=after["query_sha256"]), "rejected","stale_context")
        await ask(full, dict(payload,edits=[dict(payload["edits"][0],block="start")]), "rejected","stale_context")
        await ask(full, dict(payload,edits=[dict(payload["edits"][0],changes={"op":"int.sub.wrap"})]),
                  "rejected","stale_context")
        await ask(full, dict(payload,edits=[dict(payload["edits"][0],changes={"args":["keep","one"]})]),
                  "rejected","E_HIA_SSA")
        await ask(full,dict(payload,execute=True),"rejected","arguments")
        # The same acyclic selector can use either mode. Digests are not interchangeable.
        control = guide["edit_context"]["arguments"]
        old = await ask(narrow,control,"def_use")
        new = await ask(full,control,"def_use")
        need(old["query_sha256"] != new["query_sha256"],"scope identity")
        edits = guide["edit_fields"]["arguments"]["edits"]
        request = dict(new["template"], source=control["source"], edits=edits)
        await ask(full,dict(request,query_sha256=old["query_sha256"]),"rejected","stale_context")
        whole = await ask(full,request)
        short = await ask(old["preview_tool"],dict(request,query_sha256=old["query_sha256"]))
        need(whole["core_sha256"] == short["core_sha256"] and whole["source"] == short["source"],
             "acyclic comparison")
        need(preview == await ask(full,payload), "post-refusal replay")
    return dict(requests=len(steps), statuses=statuses, transcript=digest(wire(steps)),
                proof_sha256=digest(wire(proof["proof"])), query_sha256=view["query_sha256"]), payload, metadata


async def main(opts):
    s.api.server.verify(HERE/"whole_server.py", SERVER)
    s.api.server.verify(opts.author/"whole-example.preview.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-whole-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, author=s.AUTHOR, cli_example_sha256=EXAMPLE, native_checker=s.commute.NATIVE,
                drivers={name:digest((HERE/name).read_bytes()) for name in
                         ("whole_server.py", "whole_trial.py", "commute_server.py", "context_server.py", "local_server.py",
                          "extended_server.py", "payload_server.py", "order_server.py", "moves_server.py",
                          "hoist_server.py", "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
