# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare discovery, typed def-use and edits across fresh JSON and MCP sessions."""
import asyncio
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from trial import ALIAS, LOAN
import usage_server as u
from usage_example import connect, walk
from server import digest, need, wire

SERVER = "1381a7f863925748786ffda3e3bae69312399017018740412594561230526965"
FLOW = """# 雪
hia-asm.v2 hepta.hia.program.v9 flow
fn choose(x:u8,flag:bool) -> (u8) effects() entry(x)
block x(*)
  doubled:u8 = int.add.wrap(x,x) # x
  branch flag take(x) skip(x)
block take(a:u8)
  jump finish(a)
block skip(b:u8)
  jump finish(b)
block finish(z:u8)
  ret(z)
end""".replace("\n", "\r\n")
LONG = ("hia-asm.v2 hepta.hia.program.v9 many\n"
        "fn f(x:u8) -> (u8) effects() entry(start)\nblock start(*)\n" +
        "".join(f"  v{i}:u8 = int.add.wrap(x,x) # " + ("雪" * 100) + "\n" for i in range(70)) +
        "  ret(v69)\nend\n")


async def session(opts, mode, earlier, base_args):
    counts, roles = Counter(), Counter()
    trace, selections = [], []
    async with connect(opts, mode) as (transport, starter, metadata):
        async def ask(tool, arguments):
            body = await transport(tool, arguments)
            need(u.OUTPUT.is_valid(body) and body["authority"] == u.server.AUTHORITY and
                 body["identity"]["usage_server_sha256"] == SERVER and
                 body["identity"]["defuse_sha256"] == u.NATIVE and
                 body["identity"]["defuse_checker_sha256"] == u.CHECKER and
                 body["identity"]["server_sha256"] == u.BASE and
                 body["ok"] == (body["status"] != "rejected"), "reply")
            counts[body["status"]] += 1
            trace.append([tool, digest(wire(arguments)), digest(wire(body))])
            return body

        async def request(tool, args, status):
            data = await ask(tool, args)
            need(data["status"] == status, (tool, status, data["status"], data["result"].get("reason")))
            return data["result"]

        sample = await walk(ask, starter)
        guide = await request(u.USES, {}, "guide")
        need(sample["definition"]["site"] == "result" and sample["uses"] == 1,
             "empty-context walkthrough")
        old_view = await request(u.USES, base_args, "def_use")
        need(old_view["definition"]["site"] == "formal" and old_view["uses"] == 1, "base selection")

        async def check(source, fn, name, expected, limit=2):
            raw = source.encode()
            page = await request(u.NAMES, dict(source=source, function=fn), "bindings")
            selected, = (item for item in page["items"] if item["name"] == name)
            query = dict(source=source, **selected["selection"])
            if earlier is not None:
                saved = earlier[len(selections)]
                need(saved == query, "selection identity")
                query = saved
            selections.append(query)
            args = dict(query, limit=limit)
            first, rows = None, []
            while True:
                result = await request(u.USES, args, "def_use")
                if first is None:
                    first = result
                need(result["offset"] == len(rows) and result["definition"] == first["definition"]
                     and result["def_use_sha256"] == first["def_use_sha256"] and
                     len(result["items"]) <= limit, "page context")
                rows.extend(result["items"])
                if not result["next"]:
                    break
                need(result["items"] and len(rows) < result["total"], "page progress")
                args = dict(source=source, **result["next"])
            need(len(rows) == first["total"] == len(expected) and
                 [row["site"] for row in rows] == expected and
                 sum(r["kind"] == "def" for r in rows) == 1 and
                 first["uses"] == selected["uses"] and
                 first["loan_origins"] == selected["loan_origins"] and
                 first["entry_repeats"] + 1 == len(selected["declarations"]),
                 "role counts")
            for row in rows:
                a, b, lo, hi = (row[k] for k in ("start", "end", "line_start", "line_end"))
                prefix, suffix = raw[lo:a].decode(), raw[b:hi].decode()
                need(raw[a:b].decode() == row["spelling"] and row["name"] == name and
                     row["column"] == len(prefix) + 1 and row["line"] == raw.count(b"\n", 0, a) + 1 and
                     row["before"] == prefix[-96:] and row["after"] == suffix[:96] and
                     row["clipped_left"] == (len(prefix) > 96) and
                     row["clipped_right"] == (len(suffix) > 96), "original source context")
                roles[row["site"]] += 1
            edit = await request(u.RENAME, dict(query, new="chosen"), "preview")
            need(edit["def_use_sha256"] == first["def_use_sha256"] and edit["alpha_checked"] and
                 [(r["start"], r["end"], r["spelling"]) for r in rows] ==
                 [(e["start"], e["end"], e["before"]) for e in edit["edits"]], "edit identity")
            return rows

        v1 = guide["examples"][1]["source"]
        await check(v1, "blend", "x", ["formal", "block", "arg"], 1)
        await check(ALIAS, "run", "helper", ["formal", "arg"])
        await check(ALIAS, "run", "first", ["result"])
        second = await check(ALIAS, "run", "last", ["result", "return"])
        need(second[0]["item"] == 1 and second[0]["opcode"] == "call", "multiple results")
        named = await check(LOAN, "view", "x", ["formal", "origin", "return"], 1)
        need(named[1]["spelling"] == r"\u0078", "escaped origin")
        await check(FLOW, "choose", "x", ["formal", "arg", "arg", "then", "else"])
        await check(FLOW, "choose", "flag", ["formal", "cond"])
        await check(FLOW, "choose", "a", ["block", "jump"])
        large = await check(LONG, "f", "x", ["formal"] + ["arg"]*140, 64)
        need(large[-1]["op"] == 69 and large[-1]["item"] == 1 and large[-1]["clipped_right"],
             "long paged result")
        valid = selections[0]
        for patch, reason in [
            (dict(source=valid["source"] + "\n"), "stale_source"),
            (dict(old="y"), "binding_selection"),
            (dict(offset=3), "offset_range"),
            (dict(limit=65), "arguments"),
            (dict(new="chosen"), "arguments"),
            (dict(binding_sha256="0"*64), "binding_selection"),
        ]:
            refusal = await request(u.USES, {**valid, **patch}, "rejected")
            need(refusal["reason"] == reason, "rejection identity")
        need(await request(u.USES, base_args, "def_use") == old_view, "replay after refusal")
    return dict(requests=len(trace), transcript=digest(wire(trace)), status=counts,
                explicitly_reviewed_sites=roles), selections, metadata


async def main(opts):
    u.server.verify(HERE / "usage_server.py", SERVER)
    # Make a selection with the previous server before launching this extension.
    base = u.server.Engine(opts)
    src = base.guide()["examples"][0]
    _, listing = base.dispatch(u.NAMES, src)
    args = dict(**src, **listing["items"][0]["selection"])
    baseline, selections = None, None
    modes = ["json", "mcp"] if opts.transport == "both" else [opts.transport]
    protocols = {}
    for mode in modes:
        for _ in range(2):
            result, saved, metadata = await session(opts, mode, selections, args)
            if baseline is None:
                baseline, selections = result, saved
            need(result == baseline and saved == selections, "cold replay")
            need(protocols.setdefault(mode, metadata) == metadata, "protocol identity")
    n = len(modes) * 2
    return dict(schema="hepta.runtime.hia-defuse-checks.v1", revision=u.server.HEPTA,
                drivers={name: digest((HERE / name).read_bytes()) for name in
                         ("usage_server.py", "usage_example.py", "usage_trial.py", "server.py", "trial.py")},
                package=u.server.PACKAGE, listing=u.server.BINDINGS, editor=u.server.EDITOR,
                defuse=u.NATIVE, checker=u.CHECKER, sessions=n, protocols=protocols,
                total_requests=n*baseline["requests"], per_session=baseline, base_selection_reused=True,
                submitted_programs_executed=False, source_written=False, production_changed=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(u.options(trial=True))), sort_keys=True, indent=2))
