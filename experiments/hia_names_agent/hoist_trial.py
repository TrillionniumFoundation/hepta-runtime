# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover a move and check the same instruction preview in four clean processes."""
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
import hoist_server as s
from server import digest, need, wire

SERVER = "1b862ed2fb71c4b38324387533c0b00eeb3437e3d2865e8d1ca424aef8a29abc"
EXAMPLE = "dbad68e386b4fd57f45737cf705a67db6abf47df9cc81e24b41a45c17357adae"
EFFECTS = """hia-asm.v2 hepta.hia.program.v9 write
fn run(dst:mutbuf,x:u8,y:u8) -> (u8) effects(write) entry(first)
block first(*)
  a:u8 = bit.or(x,y)
  _ = buffer.fill(dst,a)
  b:u8 = bit.and(x,y)
  ret(b)
end
"""


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "hoist_server.py"), "--transport", mode]
    for name in s.PATHS:
        args.extend(["--" + name, str(getattr(opts, name).resolve(strict=True))])
    env = {"PATH": "/usr/bin:/bin"}
    with TemporaryDirectory() as tmp:
        if mode == "json":
            process = await asyncio.create_subprocess_exec(
                sys.executable, *args, cwd=tmp, env=env, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, limit=s.sl.ws.usage.server.MAX_REPLY + 2)

            async def send(tool, arguments):
                process.stdin.write(wire(dict(tool=tool, arguments=arguments)) + b"\n")
                await process.stdin.drain()
                line = await asyncio.wait_for(process.stdout.readline(), timeout=180)
                body = json.loads(line)
                need(line == wire(body) + b"\n", "JSON response")
                return body

            try:
                yield send, s.MOVE, {}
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
                    need(t.inputSchema == s.REQUESTS[t.name][1] and t.outputSchema == s.sl.ws.usage.RESPONSE and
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
    api = s.sl.ws.usage
    async with connect(opts, mode) as (send, starter, metadata):
        async def ask(tool, args, status, reason=None):
            body = await send(tool, args)
            need(api.OUTPUT.is_valid(body) and body["authority"] == api.server.AUTHORITY and
                 body["identity"]["hoist_server_sha256"] == SERVER and
                 body["identity"]["hoist_sha256"] == s.NATIVE and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason is not None:
                need(body["result"]["reason"] == reason, (reason, body["result"]["reason"]))
            statuses[status] += 1
            steps.append([tool, digest(wire(args)), digest(wire(body))])
            return body["result"]

        guide = await ask(starter, {}, "guide")
        call = guide["move"]
        need(call["tool"] == s.MOVE and "bit.xor" in guide["move_opcodes"], "discovery")
        args = call["arguments"]
        if saved is not None:
            need(saved == args, "cold selection")
            args = saved
        expected = json.loads((opts.author / "hoist-example.json").read_bytes())
        preview = await ask(s.MOVE, args, "preview")
        need(preview["scope"] == "same_block_move" and preview["original"] ==
             {k: args[k] for k in ("moving", "before")} and
             {k: preview[k] for k in expected} == expected, "CLI and tool agreement")
        evidence = preview["evidence"]
        original, candidate = args["source"].encode(), preview["source"].encode()
        a, b = evidence["source_span"]
        dest = evidence["insert_at"]
        need(candidate == original[:dest] + original[a:b] + original[dest:a] + original[b:] and
             evidence["crossed"] == 2 and not preview["speedup_claimed"], "source rotation")

        async def bindings(text):
            result = await ask(api.NAMES, dict(source=text), "bindings")
            return {item["name"]: item["selection"] for item in result["items"]}

        old = await bindings(args["source"])
        new = await bindings(preview["source"])
        for key in ("moving", "before"):
            name = args[key]["old"]
            need(old[name] == args[key] and new[name] == preview["updated"][key], "selections")
        source = preview["source"]
        for name in ("independent", "result"):
            pre = await ask(s.sl.SLICE, dict(source=args["source"], **old[name]), "def_use")
            post = await ask(s.sl.SLICE, dict(source=source, **new[name]), "def_use")
            need(pre["root_inputs"] == post["root_inputs"] == ["x", "y"] and
                 pre["shape_sha256"] != post["shape_sha256"], "fresh structural evidence")
        usage = await ask(api.USES, dict(source=source, **new["independent"]), "def_use")
        need(usage["definition"]["op"] == 0 and usage["uses"] == 1, "moved instruction")
        renamed = await ask(api.RENAME, dict(source=source, new="mask", **new["independent"]), "preview")
        need(renamed["alpha_checked"] and "mask:u32 = bit.xor" in renamed["source"], "rename")
        docs = [dict(id="original", source=args["source"]), dict(id="preview", source=source)]
        found = await ask(s.sl.ws.FIND, dict(documents=docs, function="mix", name="independent"), "def_use")
        left, right = found["matches"]
        need(left["selection"] == old["independent"] and right["selection"] == new["independent"],
             "scope identity")
        again = dict(args, moving=left["selection"])
        need(await ask(s.MOVE, again, "preview") == preview, "workspace selection")
        for patch, reason in [
            (dict(source=source), "stale_source"),
            (dict(before=new["sum"]), "stale_source"),
            (dict(moving=old["doubled"]), "input_not_available"),
            (dict(moving=old["sum"]), "move_earlier"),
            (dict(moving=old["sum"], before=old["independent"]), "move_earlier"),
            (dict(moving=old["x"]), "instruction_results"),
            (dict(moving=dict(old["independent"], old="result")), "binding_selection"),
            (dict(moving="independent"), "arguments"),
            (dict(apply=True), "arguments")]:
            await ask(s.MOVE, {**args, **patch}, "rejected", reason)
        for text, pin, target in [(EFFECTS, "instruction_barrier", "a"),
                                  (EFFECTS.replace("  _ = buffer.fill(dst,a)\n", "\n").replace(
                                      "effects(write)", "effects()"), "layout_barrier", "a")]:
            items = await bindings(text)
            await ask(s.MOVE, dict(source=text, moving=items["b"], before=items[target]), "rejected", pin)
        need(await ask(s.MOVE, args, "preview") == preview, "post-refusal replay")
    return dict(requests=len(steps), transcript=digest(wire(steps)), statuses=statuses,
                source_sha256=preview["source_sha256"], core_sha256=preview["core_sha256"],
                interval_sha256=evidence["interval_sha256"]), args, metadata


async def main(opts):
    s.sl.ws.usage.server.verify(HERE / "hoist_server.py", SERVER)
    s.sl.ws.usage.server.verify(opts.author / "hoist-example.json", EXAMPLE)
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
    return dict(schema="hepta.runtime.hia-hoist-checks.v1", revision=s.sl.ws.usage.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, image=s.NATIVE, author=s.AUTHOR, cli_example_sha256=EXAMPLE,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("hoist_server.py", "hoist_trial.py", "slice_server.py",
                          "workspace_server.py", "usage_server.py", "server.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(s.options(trial=True))), sort_keys=True, indent=2))
