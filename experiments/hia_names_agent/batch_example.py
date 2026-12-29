# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Review the grouped candidate against a sequence of short native swaps."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from batch_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            body = await send(tool,arguments)
            need(body["ok"],body["result"].get("reason"))
            return body["result"]

        guide = await ask(starter,{})
        request = guide["batch"]
        goal = await ask(**request)
        args = request["arguments"]
        sites = goal["sites"]
        step = dict(source=args["source"],source_sha256=args["source_sha256"])
        for start in range(0,len(sites),16):
            changed = await ask(guide["swaps"]["tool"],dict(step,sites=sites[start:start+16]))
            step = dict(source=changed["source"],source_sha256=changed["source_sha256"])
        need(step["source_sha256"]==goal["proof"]["candidate_sha256"] and
             changed["proof"]["candidate_core_sha256"]==goal["proof"]["candidate_core_sha256"],
             "sequential identity")
        return dict(checked_sites=len(sites),windows=goal["proof"]["batches"],sequential_match=True,
                    selected=goal["selected"],original_bytes=goal["original_bytes"],
                    candidate_bytes=goal["candidate_bytes"],saved_bytes=goal["saved_bytes"],
                    source=goal["source"],request_cost=goal["cost"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())),sort_keys=True,indent=2,ensure_ascii=False))
