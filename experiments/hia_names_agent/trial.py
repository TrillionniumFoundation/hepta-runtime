# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Drive two fresh JSON Lines and two fresh MCP sessions with one transcript."""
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
import server
from server import wire, digest, need, NAMES, RENAME, PROFILE

SERVER = "f5cbfe41335397b4526fc3a5b5b167984b9b5d9db040c886e2856c3d13e74063"
FIXTURE = "94fe113d0e6269632cfca215d9e6121e01d953cb70b9d888e065b8bae7916d92"
LOAN = r'''hia-asm.v2 hepta.hia.program.v9 borrow
fn view(x:readbuf,y:u8) -> (readbuf,u8) effects() entry(start) return_loans(["\u0078",null])
block start(*)
  ret(x,y)
end'''
ALIAS = """# Snow 雪
hia-asm.v2 hepta.hia.program.v9 alias
exports(run)
fn helper(left:u8,right:u8) -> (u8,u8) effects() entry(helper)
block helper(*)
  ret(left,right)
end
fn run(helper:u8,right:u8) -> (u8) effects() entry(helper)
block helper(*)
\tfirst:u8, last:u8 = call helper(helper,right)  # helper
  ret(last)
end""".replace("\n", "\r\n")
EMPTY = """hia-asm.v2 hepta.hia.program.v9 empty
fn run() -> () effects() entry(start)
block start(*)
  ret()
end
"""


def arguments(opts, mode):
    params = ["-IB", str(HERE / "server.py"), "--transport", mode]
    for flag in ("hepta", "author", "editor", "bindings"):
        params.extend(["--" + flag, str(getattr(opts, flag).resolve(strict=True))])
    return params


@asynccontextmanager
async def connect(opts, mode):
    with TemporaryDirectory() as tmp:
        args = arguments(opts, mode)
        env = {"PATH": "/usr/bin:/bin"}
        if mode == "json":
            with subprocess.Popen([sys.executable, *args], cwd=tmp, env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as proc:
                async def send(tool, payload):
                    proc.stdin.write(wire(dict(tool=tool, arguments=payload)) + b"\n")
                    proc.stdin.flush()
                    line = proc.stdout.readline(server.MAX_REPLY + 2)
                    body = json.loads(line)
                    need(line == wire(body) + b"\n", "JSON transport")
                    return body

                try:
                    yield send, {}
                finally:
                    proc.stdin.close()
                    need(proc.wait(timeout=30) == 0 and not proc.stdout.read(), "JSON shutdown")
        else:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
            config = StdioServerParameters(command=sys.executable, args=args, cwd=tmp, env=env)
            async with stdio_client(config) as streams, ClientSession(*streams) as client:
                hello = await client.initialize()
                catalog = (await client.list_tools()).tools
                need([t.name for t in catalog] == [NAMES, RENAME], "catalog")
                for tool in catalog:
                    need(tool.inputSchema == server.REQUESTS[tool.name][1]
                         and tool.outputSchema == server.RESPONSE
                         and tool.annotations.readOnlyHint and tool.annotations.idempotentHint
                         and not tool.annotations.destructiveHint and not tool.annotations.openWorldHint,
                         "MCP metadata")

                async def send(tool, payload):
                    reply = await client.call_tool(tool, payload)
                    body = reply.structuredContent
                    need(body is not None and len(reply.content) == 1 and
                         reply.content[0].text.encode() == wire(body) and
                         bool(reply.isError) == (not body["ok"]), "MCP transport")
                    return body

                yield send, dict(sdk=version("mcp"), protocol=hello.protocolVersion,
                                 tools=[x.name for x in catalog])
        need(not list(Path(tmp).iterdir()), "unexpected output in launch directory")


async def session(opts, mode, previous):
    from hepta.hia_agent_assembly import assemble_program
    counts = Counter()
    trace, saved = [], []
    spans = 0
    changed = 0
    exact = 0

    async with connect(opts, mode) as (send, metadata):
        async def ask(tool, args, status, reason=None):
            body = await send(tool, args)
            need(server.OUTPUT.is_valid(body) and body["schema"] == PROFILE and
                 body["authority"] == server.AUTHORITY and body["identity"]["server_sha256"] == SERVER
                 and body["identity"]["bindings_sha256"] == server.BINDINGS
                 and body["identity"]["editor_sha256"] == server.EDITOR, "envelope")
            need(body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            data = body["result"]
            if reason:
                need(data.get("reason") == reason, (reason, data))
            counts[reason or status] += 1
            trace.append([tool, digest(wire(args)), digest(wire(body))])
            return data

        async def pages(source, *, view="bindings", function=None, limit=2):
            args = dict(source=source, view=view, limit=limit)
            if function:
                args["function"] = function
            rows = []
            while True:
                info = await ask(NAMES, args, view)
                need(info["source_sha256"] == digest(source.encode()) and info["offset"] == len(rows),
                     "pagination position")
                rows.extend(info["items"])
                need(len(info["items"]) <= limit and len(rows) <= info["total"], "page range")
                if not info["next"]:
                    need(len(rows) == info["total"], "page coverage")
                    return rows
                need(info["items"] and info["next"]["offset"] == len(rows), "progress")
                args = dict(source=source, **info["next"])

        def check_splice(src, result):
            raw = src.encode()
            arr = bytearray()
            prev = 0
            for item in result["edits"]:
                a, b = item["start"], item["end"]
                need(prev <= a < b <= len(raw) and raw[a:b].decode() == item["before"], "span")
                arr.extend(raw[prev:a])
                arr.extend(item["after"].encode())
                prev = b
            arr.extend(raw[prev:])
            need(bytes(arr) == result["source"].encode() and
                 result["original_sha256"] == digest(raw) and result["source_sha256"] == digest(arr)
                 and result["alpha_checked"] and result["requires_review"], "exact splice")
            need(assemble_program(bytes(arr)).sha256 == result["core_sha256"]
                 and assemble_program(raw).sha256 == result["original_core_sha256"], "Core readback")

        async def review(src, selected, replacement, *, escaped=False):
            nonlocal spans, changed, exact
            args = dict(source=src, **selected["selection"], new=replacement)
            if previous is not None:
                earlier = previous[len(saved)]
                need(earlier == args, "changed selection across sessions")
                args = earlier
            saved.append(args)
            revised = await ask(RENAME, args, "preview")
            check_splice(src, revised)
            spans += len(revised["edits"])
            changed += 1
            view = await ask(NAMES, dict(source=revised["source"],
                                        source_sha256=revised["source_sha256"],
                                        function=args["function"]), "bindings")
            need(view["core_sha256"] == revised["core_sha256"] and
                 view["listing_sha256"] == revised["listing_sha256"], "new table")
            reverse = dict(source=revised["source"], **revised["inverse"])
            restored = await ask(RENAME, reverse, "preview")
            check_splice(revised["source"], restored)
            need(restored["core_sha256"] == revised["original_core_sha256"], "Core inverse")
            need((restored["source"] == src) != escaped, "source inverse")
            exact += int(not escaped)
            return revised

        guide = await ask(NAMES, {}, "guide")
        first, second = guide["examples"]
        v2, v1 = first["source"], second["source"]
        simple = await ask(NAMES, first, "bindings")
        visible = await ask(NAMES, second, "declarations")
        need(simple["core_sha256"] == visible["core_sha256"] and
             [x["name"] for x in simple["items"]] == ["x", "y", "v"] and
             visible["total"] == 5 and visible["logical_bindings"] == 3, "surface examples")
        need(visible["items"] == await pages(v1, view="declarations") and
             visible["items"][0]["selection"] == visible["items"][2]["selection"], "entry identity")
        need(simple["items"] == await pages(v2, limit=1), "logical pagination")
        example = await review(v2, simple["items"][2], guide["example_choice"]["new"])
        need("difference:u8" in example["source"] and "ret(difference)" in example["source"], "guide")
        a = await review(v2, simple["items"][0], "left")
        b = await review(v1, visible["items"][2], "left")
        need(a["core_sha256"] == b["core_sha256"] and (len(a["edits"]), len(b["edits"])) == (2, 3),
             "normalized formals")
        items = await pages(ALIAS, function="run")
        need(len(items) == 4, "filtered values")
        mixed = await review(ALIAS, items[0], "inputByte")
        need("call helper(inputByte,right)  # helper\r\n" in mixed["source"] and
             "entry(helper)\r\nblock helper(*)" in mixed["source"], "alias separation")
        await review(ALIAS, items[3], "secondByte")
        loans = await pages(LOAN)
        need(loans[0]["loan_origins"] == 1 and loans[0]["uses"] == 1, "loan count")
        await review(LOAN, loans[0], "data", escaped=True)
        need(not await pages(EMPTY, function="run"), "empty signature")
        text = (opts.author / "rename.hepta").read_bytes()
        need(digest(text) == FIXTURE, "fixture")
        source = text.decode("ascii")
        batch = await pages(source, function="rename", limit=29)
        need(len(batch) == 116 and len({x["name"] for x in batch}) == 116, "large function")
        await review(source, batch[0], "inputPacket")

        valid = saved[0]
        for extra, reason in [
            (dict(source=v2 + "# amended\n"), "stale_source"),
            (dict(binding_sha256="0" * 64), "binding_selection"),
            (dict(old="y"), "binding_selection"),
            (dict(new="x"), "rename_conflict"),
            (dict(new="v"), "rename_conflict"),
            (dict(new="__hia_reserved"), "rename_conflict"),
            (dict(new="3bad"), "arguments"),
            (dict(new="q"*129), "arguments"),
            (dict(unrequested=True), "arguments"),
        ]:
            await ask(RENAME, {**valid, **extra}, "rejected", reason)
        for args, reason in [
            (dict(source=v2, offset=1), "arguments"),
            (dict(source=v2, offset=3, source_sha256=simple["source_sha256"]), "offset_range"),
            (dict(source=v2, function="elsewhere"), "unknown_function"),
            (dict(source=v2, limit=65), "arguments"),
            (dict(source=v2, source_sha256="0"*64), "stale_source"),
            (dict(source=v2.replace("int.sub.wrap", "int.sub")), "assembly"),
            (dict(source="hia-asm.v3 hepta.hia.program.v9 demo"), "assembly"),
            (dict(source=v2, view="unknown"), "arguments"),
        ]:
            await ask(NAMES, args, "rejected", reason)
        need(await ask(NAMES, first, "bindings") == simple, "post-refusal replay")

    return dict(totals=dict(counts), requests=len(trace), transcript=digest(wire(trace)),
                changes=changed, forward_spans=spans, exact_inverse=exact,
                canonical_inverse=changed), saved, metadata


async def main(opts):
    server.verify(HERE / "server.py", SERVER)
    server.package(opts.hepta)
    sys.path.insert(0, str(opts.hepta.resolve(strict=True)))
    modes = ["json", "mcp"] if opts.transport == "both" else [opts.transport]
    baseline, choices = None, None
    transports = {}
    sessions = 0
    for mode in modes:
        for _ in range(2):
            result, selected, info = await session(opts, mode, choices)
            if baseline is None:
                baseline, choices = result, selected
            need(result == baseline and selected == choices, "cold transcript mismatch")
            need(transports.setdefault(mode, info) == info, "protocol changed")
            sessions += 1
    return dict(schema="hepta.runtime.hia-names-checks.v1", reference_revision=server.HEPTA,
                server_sha256=SERVER, trial_sha256=digest(Path(__file__).read_bytes()),
                package_sha256=server.PACKAGE, editor_sha256=server.EDITOR,
                bindings_sha256=server.BINDINGS, sessions=sessions, transports=transports,
                total_requests=sessions*baseline["requests"], per_session=baseline,
                source_files_written=False, submitted_programs_executed=False,
                production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(server.options(trial=True))), sort_keys=True, indent=2))
