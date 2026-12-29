# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind a fresh edit preview to the selected field set and source context."""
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
import context_server as s
from server import digest, need, wire

SERVER = "71dbe7fef2de9db12869c416c75f50fafdb3948466c47dacbd51317688f89f2c"
EXAMPLE = "26779c6bfd0fd6a894a415d6f7d4f1f1ecaf91052fa8627437d250fd15ec42bc"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "context_server.py"), "--transport", mode]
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
                yield send, s.CONTEXT, {}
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
        async def ask(tool, args, status="def_use", reason=None):
            body = await send(tool, args)
            need(s.OUTPUT.is_valid(body) and body["authority"] == s.api.server.AUTHORITY and
                 body["identity"]["context_server_sha256"] == SERVER and
                 body["identity"]["context_drivers"] == s.AUTHOR and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(args)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        intro = guide["edit_context"]
        args = intro["arguments"]
        read = await ask(intro["tool"], args)
        expected = json.loads((opts.author/"context-example.json").read_bytes())
        need(read["scope"] == "edit_context" and
             all(read[k] == value for k,value in expected.items() if k != "template") and
             read["template"] == dict(expected["template"], query_sha256=expected["query_sha256"]),
             "CLI context")
        source = args["source"]
        submit = dict(read["template"], source=source)
        edit = read["preview_tool"]
        await ask(edit, submit, "rejected", "unchanged site")
        replacements = guide["edit_fields"]["arguments"]["edits"]
        submit["edits"] = [dict(item, changes=change["changes"]) for item, change in
                           zip(submit["edits"], replacements, strict=True)]
        if saved is not None:
            need(submit == saved, "cold replay")
            submit = saved
        revised = await ask(edit, submit, "preview")
        need(revised["context_checked"] and revised["batch"]["query_sha256"] == read["query_sha256"]
             and revised["exact_inverse"] and not revised["equivalence_proved"], "context checked")
        after = await ask(s.CONTEXT, dict(args, source=revised["source"], source_sha256=revised["source_sha256"]))
        need(after["query_sha256"] != read["query_sha256"] and
             after["template"]["edits"] == replacements, "fresh values")
        bindings = await ask("hia_bindings", dict(source=source, function="mix"), "bindings")
        for site in read["sites"]:
            name = site["definition"]["name"]
            item, = (row for row in bindings["items"] if row["name"] == name)
            result = await ask("hia_def_use", dict(item["selection"], source=source))
            need(result["def_use_sha256"] == site["def_use_sha256"], "native binding")
        await ask(edit, dict(submit, query_sha256="0"*64), "rejected", "stale_context")
        await ask(edit, dict(submit, edits=submit["edits"][::-1]), "rejected", "stale_context")
        reduced = [*submit["edits"][:-1], dict(submit["edits"][-1], changes=dict(op="int.sub.wrap"))]
        await ask(edit, dict(submit, edits=reduced), "rejected", "stale_context")
        moved = [dict(submit["edits"][0], block="another"), *submit["edits"][1:]]
        await ask(edit, dict(submit, edits=moved), "rejected", "stale_context")
        await ask(s.CONTEXT, dict(args, source=revised["source"]), "rejected", "stale_source")
        await ask(s.CONTEXT, dict(args, sites=[dict(args["sites"][0], output="x")]),
                  "rejected", "select_instruction_result")
        await ask(s.CONTEXT, dict(args, sites=args["sites"][:1]*2), "rejected", "E_HIA_EDIT_BATCH")
        await ask(s.CONTEXT, dict(args, sites=[dict(args["sites"][0], fields=["out"])]),
                  "rejected", "arguments")
        need(await ask(edit, submit, "preview") == revised, "post-refusal replay")
    return dict(requests=len(steps), statuses=statuses, transcript=digest(wire(steps)),
                revised_sha256=revised["source_sha256"], query_sha256=read["query_sha256"]), submit, metadata


async def main(opts):
    s.api.server.verify(HERE/"context_server.py", SERVER)
    s.api.server.verify(opts.author/"context-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-context-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, author=s.AUTHOR, cli_example_sha256=EXAMPLE,
                drivers={name:digest((HERE/name).read_bytes()) for name in
                         ("context_server.py", "context_trial.py", "local_server.py", "extended_server.py",
                          "payload_server.py", "order_server.py", "moves_server.py", "hoist_server.py",
                          "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
