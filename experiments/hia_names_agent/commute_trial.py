# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check source and full Core equality outside proposed operand swaps."""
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
import commute_server as s
from server import digest, need, wire

SERVER = "6beaf13bd0cfa5c5a0b783d5380ccb4d0ce0de7423873d7c5ad7b5528c62f86f"
EXAMPLE = "ef9539b7a0f306523326208e069c25f350fa0e7f8c064c623ed0df5bd55fd881"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "commute_server.py"), "--transport", mode]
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
                yield send, s.SWAP, {}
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
                 body["identity"]["commute_server_sha256"] == SERVER and
                 body["identity"]["commute_native_sha256"] == s.NATIVE and
                 body["identity"]["swap_drivers"] == s.AUTHOR and body["status"] == status and
                 body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(arguments)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        call = guide["swaps"]
        args, check = call["arguments"], call["tool"]
        direct = await ask(**call)
        expected = json.loads((opts.author/"commute-example.json").read_bytes())
        need(direct["proof"] == expected["proof"] and direct["source"] == expected["source"] and
             not direct["supplied_candidate_checked"] and len(guide["swap_opcodes"]) == 9, "direct example")
        context = await ask(**guide["swap_context"], status="def_use")
        template = context["template"]
        for item in template["edits"]:
            item["changes"]["args"].reverse()
        edited = await ask(context["preview_tool"], dict(template, source=args["source"]))
        request = dict(args, candidate=edited["source"], candidate_sha256=edited["source_sha256"])
        if saved is not None:
            need(request == saved, "replayed candidate")
            request = saved
        verified = await ask(check, request)
        proof = verified["proof"]
        need(edited["context_checked"] and verified["supplied_candidate_checked"] and
             direct["proof"] == proof and verified["source"] == edited["source"] and
             proof["all_other_core_fields_unchanged"] and proof["exact_source_inverse"] and
             proof["candidate_core_sha256"] == edited["core_sha256"] and
             not proof["backend_equivalence_proved"] and not proof["inputs_executed"], "edit verification")
        restore = dict(source=verified["source"], source_sha256=verified["source_sha256"],
                       candidate=args["source"], candidate_sha256=args["source_sha256"], sites=args["sites"])
        inverse = await ask(check, restore)
        need(inverse["source"] == args["source"] and
             inverse["proof"]["candidate_core_sha256"] == proof["core_sha256"], "exact restoration")
        for before, after, reason in [
                ("const 1 ", "const 4 ", "other_core_changes"),
                ("# carry", "# review", "other_source_changes"),
                ("\n", "\r\n", "other_source_changes")]:
            source = verified["source"].replace(before,after)
            await ask(check, dict(request, candidate=source, candidate_sha256=digest(source.encode())),
                      "rejected", reason)
        await ask(check, dict(request, source_sha256="0"*64), "rejected", "stale_source")
        await ask(check, dict(request, candidate_sha256="0"*64), "rejected", "stale_candidate")
        await ask(check, dict(args, candidate=verified["source"]), "rejected", "arguments")
        await ask(check, dict(args, sites=args["sites"]*2), "rejected", "repeated_site")
        await ask(check, dict(args, sites=[dict(function="mix",block="start",output="result")]),
                  "rejected", "unsupported_operation")
        await ask(check, dict(request, execute=True), "rejected", "arguments")
        need(await ask(check, request) == verified, "post-refusal replay")
    return dict(requests=len(steps), statuses=statuses, transcript=digest(wire(steps)),
                proof_sha256=digest(wire(proof)), query_sha256=context["query_sha256"]), request, metadata


async def main(opts):
    s.api.server.verify(HERE/"commute_server.py", SERVER)
    s.api.server.verify(opts.author/"commute-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-commute-checks.v1", revision=s.api.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, author=s.AUTHOR, cli_example_sha256=EXAMPLE, native_checker=s.NATIVE,
                drivers={name:digest((HERE/name).read_bytes()) for name in
                         ("commute_server.py", "commute_trial.py", "context_server.py", "local_server.py",
                          "extended_server.py", "payload_server.py", "order_server.py", "moves_server.py",
                          "hoist_server.py", "slice_server.py", "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
