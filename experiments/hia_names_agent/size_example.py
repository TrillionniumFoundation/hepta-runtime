# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare agent-selected groups under a byte goal, then verify the winning exact swap."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from size_trial import connect, need, s


async def example(opts):
    async with connect(opts,opts.transport) as (send,starter,_):
        async def ask(tool,arguments):
            response = await send(tool,arguments)
            need(response["ok"],response["result"].get("reason"))
            return response["result"]

        guide = await ask(starter,{})
        call = guide["size"]
        result = await ask(**call)
        rows = [dict(group=r["key"],bytes=r["result"]["product_bytes"],delta=r["delta"],
                     verdict=r["verdict"]) for r in result["trials"]]
        selected = result["selected"]
        if selected != "original":
            trial, = (r for r in result["trials"] if r["key"] == selected)
            args = call["arguments"]
            check = dict(source=args["source"],source_sha256=args["source_sha256"],sites=trial["sites"],
                         candidate=result["source"],candidate_sha256=result["source_sha256"])
            checked = await ask(guide["swaps"]["tool"],check)
            need(checked["supplied_candidate_checked"] and checked["proof"] == trial["proof"],"exact check")
        return dict(goal=result["goal"],original_bytes=result["original"]["product_bytes"],trials=rows,
                    selected=selected,selected_bytes=result["selected_product_bytes"],saved_bytes=result["saved_bytes"],
                    request_cost=result["cost"],source=result["source"],speedup_claimed=result["speedup_claimed"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())),ensure_ascii=False,sort_keys=True,indent=2))
