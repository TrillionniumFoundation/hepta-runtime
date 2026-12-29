# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover two equivalent source spellings and preview a change to only the second one."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from workspace_trial import connect, need, w


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            response = await send(tool, arguments)
            need(response["ok"], response["result"].get("reason"))
            return response["result"]

        guide = await ask(starter, {})
        call = guide["search"]
        request = call["arguments"]
        result = await ask(call["tool"], request)
        selected = result["matches"][1]
        doc = request["documents"][selected["document"]]
        need(doc["id"] == selected["id"], "document identity")
        args = dict(source=doc["source"], **selected["selection"])
        sites = await ask(w.usage.USES, args)
        preview = await ask(w.usage.RENAME, dict(args, new="left"))
        need(sites["def_use_sha256"] == preview["def_use_sha256"] == selected["def_use_sha256"],
             "selection drift")
        return dict(matches=[dict(id=x["id"], occurrences=x["count"]) for x in result["matches"]],
                    selected=doc["id"], edits=preview["edits"], source=preview["source"],
                    alpha_checked=preview["alpha_checked"], requires_review=preview["requires_review"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(w.options())), indent=2, sort_keys=True))
