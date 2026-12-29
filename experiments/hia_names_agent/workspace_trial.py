# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cold discovery, multi-document queries and selection-specific previews."""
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
import workspace_server as w
from server import digest, need, wire
from trial import ALIAS, LOAN, EMPTY
from usage_trial import FLOW, LONG

SERVER = "2c76fbe0e314515e55094096d42a533491b133f6812e3ce8af5472f78748da56"
SELF = "9773b7cb191b37cc636024d61262c2d7d6d1d8e1f608c40565133ae465888ad3"


@asynccontextmanager
async def connect(opts, mode):
    args = ["-IB", str(HERE / "workspace_server.py"), "--transport", mode]
    for name in ("hepta", "author", "editor", "bindings", "defuse", "index", "many"):
        args.extend(["--" + name, str(getattr(opts, name).resolve(strict=True))])
    env = {"PATH": "/usr/bin:/bin"}
    with TemporaryDirectory() as tmp:
        if mode == "json":
            process = await asyncio.create_subprocess_exec(
                sys.executable, *args, cwd=tmp, env=env, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, limit=w.usage.server.MAX_REPLY + 2)

            async def send(tool, arguments):
                process.stdin.write(wire(dict(tool=tool, arguments=arguments)) + b"\n")
                await process.stdin.drain()
                line = await asyncio.wait_for(process.stdout.readline(), timeout=180)
                body = json.loads(line)
                need(line == wire(body) + b"\n", "JSON response")
                return body

            try:
                yield send, w.FIND, {}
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
                need(names == list(w.REQUESTS), "MCP catalog")
                for t in tools:
                    need(t.inputSchema == w.REQUESTS[t.name][1] and t.outputSchema == w.usage.RESPONSE and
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


async def replay(opts, mode, previous, large_source):
    trace, calls, selections = [], Counter(), []
    async with connect(opts, mode) as (send, starter, metadata):
        async def ask(tool, args, status, reason=None):
            body = await send(tool, args)
            need(w.usage.OUTPUT.is_valid(body) and body["authority"] == w.usage.server.AUTHORITY and
                 body["identity"]["workspace_server_sha256"] == SERVER and
                 body["identity"]["defuse_many_sha256"] == w.MANY and
                 body["identity"]["value_index_sha256"] == w.INDEX and
                 body["status"] == status and body["ok"] == (status != "rejected"),
                 (tool, status, body["status"], body["result"].get("reason")))
            if reason:
                need(reason == body["result"]["reason"], "rejection reason")
            calls[status] += 1
            trace.append([tool, digest(wire(args)), digest(wire(body))])
            return body["result"]

        async def search(args):
            first, rows, page = None, [], args
            while True:
                result = await ask(w.FIND, page, "def_use")
                if first is None:
                    first = result
                need(result["scope"] == "documents" and result["matches"] == first["matches"] and
                     all(first[k] == result[k] for k in
                         ("index_sha256", "table_sha256", "query_sha256", "total")) and
                     result["offset"] == len(rows), "page consistency")
                for item in result["items"]:
                    doc = args["documents"][item["document"]]
                    raw = doc["source"].encode()
                    a, b = item["start"], item["end"]
                    need(doc["id"] == item["id"] and raw[a:b].decode() == item["spelling"] and
                         item["line"] == raw.count(b"\n", 0, a) + 1 and
                         item["column"] == len(raw[item["line_start"]:a].decode())+1, "local spans")
                rows.extend(result["items"])
                if result["next"] is None:
                    break
                need(result["items"] and len(rows) < result["total"], "page progress")
                page = dict(documents=args["documents"], **result["next"])
            need(len(rows) == first["total"] == sum(m["count"] for m in first["matches"]),
                 "occurrence total")
            for match in first["matches"]:
                a = match["first"]
                group = rows[a:a+match["count"]]
                need(group[0]["kind"] == "def" and group[0]["start"] == match["definition"] and
                     all(r["document"] == match["document"] and r["definition"] == match["definition"]
                         and r["type"] == match["type"] for r in group), "selection scope")
            return first, rows

        async def preview(request, match):
            source = request["documents"][match["document"]]["source"]
            args = dict(source=source, **match["selection"])
            if previous is not None:
                prior = previous[len(selections)]
                need(prior == args, "selection replay")
                args = prior
            selections.append(args)
            data = await ask(w.usage.USES, args, "def_use")
            change = await ask(w.usage.RENAME, dict(args, new="selectedInput"), "preview")
            need(data["def_use_sha256"] == match["def_use_sha256"] == change["def_use_sha256"]
                 and data["total"] == len(change["edits"]) == match["count"]
                 and change["original_sha256"] == match["selection"]["source_sha256"]
                 and change["alpha_checked"], "scope preview")
            return change

        guide = await ask(starter, {}, "guide")
        demo = guide["search"]
        need(demo["tool"] == w.FIND, "search guide")
        example = demo["arguments"]
        found, positions = await search(example)
        need(len(found["matches"]) == 2 and [m["count"] for m in found["matches"]] == [2, 3] and
             [r["kind"] for r in positions] == ["def", "use", "def", "echo", "use"], "v1/v2 pair")
        paged, rows = await search(dict(example, limit=1))
        need(paged["query_sha256"] == found["query_sha256"] and rows == positions, "pagination")
        revised = await preview(example, found["matches"][1])
        docs = [dict(x) for x in example["documents"]]
        docs[1]["source"] = revised["source"]
        after, _ = await search(dict(example, documents=docs))
        need(after["matches"] == found["matches"][:1], "other document preserved")
        changed, _ = await search(dict(example, documents=docs, name="selectedInput"))
        need(len(changed["matches"]) == 1 and changed["matches"][0]["document"] == 1,
             "new source identity")
        sample = [dict(id=str(i), source=src) for i, src in enumerate((EMPTY, ALIAS, FLOW, LOAN, FLOW))]
        for fn, name, expected in [
            ("run", "helper", [1]), ("choose", "x", [2, 4]), ("view", "x", [3]),
            ("choose", "finish", []), ("choose", "flag", [2, 4])]:
            args = dict(documents=sample, function=fn, name=name, limit=3)
            result, values = await search(args)
            need([m["document"] for m in result["matches"]] == expected, "matching docs")
            if expected:
                await preview(args, result["matches"][-1])
            if fn == "view":
                need(values[1]["spelling"] == r"\u0078" and values[1]["kind"] == "loan", "loan source")
        repeated = dict(documents=[dict(id="a", source=LONG), dict(id="b", source=LONG)],
                        function="f", name="x", limit=64)
        result, points = await search(repeated)
        need(len(points) == 282 and points[140]["document"] == 0 and points[141]["document"] == 1,
             "page boundary across two identical texts")
        large, _ = await search(dict(documents=[dict(id="unrelated", source=EMPTY),
                                                 dict(id="index", source=large_source)],
                                     function="catalogue", name="source"))
        need(large["indexed"] == 19196 and len(large["matches"]) == 1, "large native index")
        for extra, reason in [
            (dict(offset=1), "arguments"), (dict(limit=65), "arguments"),
            (dict(documents=[sample[0], sample[0]]), "duplicate_document"),
            (dict(documents=[dict(id="bad", source="hia-asm.v3 bad")]), "assembly_document_0"),
            (dict(query_sha256=found["query_sha256"], documents=example["documents"][::-1]), "stale_query"),
            (dict(query_sha256=found["query_sha256"], documents=docs), "stale_query"),
            (dict(query_sha256=found["query_sha256"], name="y"), "stale_query"),
            (dict(query_sha256=found["query_sha256"], offset=5), "offset_range")]:
            await ask(w.FIND, {**example, **extra}, "rejected", reason)
        need(await search(example) == (found, positions), "post-refusal replay")
    return dict(requests=len(trace), status=calls, transcript=digest(wire(trace)),
                selected=len(selections), large_positions=large["indexed"]), selections, metadata


async def main(opts):
    w.usage.server.verify(HERE / "workspace_server.py", SERVER)
    path = opts.index.with_name("value_index.hepta")
    w.usage.server.verify(path, SELF)
    src = path.read_bytes().decode()
    baseline, selections = None, None
    modes = ["json", "mcp"] if opts.transport == "both" else [opts.transport]
    protocols = {}
    for mode in modes:
        for _ in range(2):
            result, saved, metadata = await replay(opts, mode, selections, src)
            if baseline is None:
                baseline, selections = result, saved
            need(result == baseline and saved == selections, "cold replay")
            need(protocols.setdefault(mode, metadata) == metadata, "protocol")
    count = len(modes)*2
    return dict(schema="hepta.runtime.hia-workspace-checks.v1", revision=w.usage.server.HEPTA,
                sessions=count, protocols=protocols, total_requests=count*baseline["requests"],
                per_session=baseline, index=w.INDEX, many=w.MANY, checker=w.CHECKER,
                drivers={name: digest((HERE/name).read_bytes()) for name in
                         ("workspace_server.py", "workspace_trial.py", "usage_server.py",
                          "usage_trial.py", "server.py", "trial.py", "usage_example.py")},
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(w.options(trial=True))), sort_keys=True, indent=2))
