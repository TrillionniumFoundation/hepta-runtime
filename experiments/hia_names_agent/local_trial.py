# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover and replay simultaneous field edits and source diagnostics in fresh processes."""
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
import local_server as s
from server import digest, need, wire

SERVER = "76c862ec0e0a18b78be7e0e6e4f2788b0072b2714e9ab7b4e3ce1e2d4b1a16be"
EXAMPLE = "7234fe4b148bf3de1b63dd45ddf085ea7754d10e640dc18baee0ecbc82005b51"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "local_server.py"), "--transport", mode]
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
                yield send, s.DIAGNOSE, {}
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
                 body["identity"]["local_server_sha256"] == SERVER and
                 body["identity"]["local_native_sha256"] == s.NATIVE and
                 body["identity"]["local_drivers"] == s.AUTHOR and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(arguments)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        error = guide["diagnose"]
        wrong = error["arguments"]["source"]
        diag = await ask(**error, status="diagnostic")
        need(not diag["original"]["accepted"] and diag["total"] == 9 and
             diag["notes"][0]["kind"] == "legacy_header", "diagnostic")
        rows, query = [], dict(source=wrong, limit=2)
        while query:
            page = await ask(error["tool"], query, "diagnostic")
            rows.extend(page["notes"])
            query = dict(page["next"], source=wrong) if "next" in page else None
        need(rows == diag["notes"], "pagination")
        fix = diag["header_preview"]
        proposal = dict(fix["arguments"], source=wrong)
        header = await ask(fix["tool"], proposal)
        edit = guide["edit_fields"]
        args = edit["arguments"]
        if saved is not None:
            need(args == saved, "cold replay")
            args = saved
        need(header["source"] == args["source"] and header["source_sha256"] == args["source_sha256"]
             and header["exact_inverse"], "header repair")
        revised = await ask(edit["tool"], args)
        expected = json.loads((opts.author/"local-example.json").read_bytes())
        need({key: revised[key] for key in expected} == expected and len(revised["edits"]) == 5
             and revised["batch"]["sites"] == 3 and not revised["equivalence_proved"], "field changes")
        valid = await ask(s.DIAGNOSE, dict(source=revised["source"]), "diagnostic")
        need(valid["original"]["accepted"] and valid["original"]["core_sha256"] == revised["core_sha256"]
             and not valid["notes"], "recheck")
        named = await ask("hia_bindings", dict(source=revised["source"], function="mix"), "bindings")
        item, = (row for row in named["items"] if row["name"] == "total")
        refs = await ask("hia_def_use", dict(item["selection"], source=revised["source"]), "def_use")
        need(refs["uses"] == 1, "revised def-use")
        bad = args["source"].replace(" x , one ", " unknown , missing ")
        problems = await ask(s.DIAGNOSE, dict(source=bad), "diagnostic")
        need([r["value"] for r in problems["notes"]] == ["unknown", "missing"]
             and not problems["proposal"] and not problems["original"]["accepted"], "both operands")
        await ask(s.EDIT, dict(proposal, header_revision_sha256="0"*64), "rejected", "header_revision")
        await ask(s.EDIT, dict(proposal, edits=args["edits"]), "rejected", "arguments")
        await ask(s.EDIT, dict(args, source=revised["source"]), "rejected", "stale_source")
        await ask(s.EDIT, dict(args, edits=args["edits"]*2), "rejected", "E_HIA_EDIT_BATCH")
        await ask(s.EDIT, dict(args, execute=True), "rejected", "arguments")
        await ask(s.DIAGNOSE, dict(source=bad, offset=1), "rejected", "arguments")
        await ask(s.DIAGNOSE, dict(source=bad, offset=1, source_sha256=args["source_sha256"]),
                  "rejected", "stale_source")
        need(await ask(s.EDIT, args) == revised, "replay after refusal")
    return dict(requests=len(steps), statuses=statuses, transcript=digest(wire(steps)),
                revised_sha256=revised["source_sha256"], notes_sha256=diag["notes_sha256"]), args, metadata


async def main(opts):
    s.api.server.verify(HERE / "local_server.py", SERVER)
    s.api.server.verify(opts.author / "local-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-local-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, native_editor=s.NATIVE, author=s.AUTHOR, cli_example_sha256=EXAMPLE,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("local_server.py", "local_trial.py", "extended_server.py",
                          "payload_server.py", "order_server.py", "moves_server.py", "hoist_server.py",
                          "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
