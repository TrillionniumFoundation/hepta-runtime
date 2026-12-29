# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Confirm a supplied candidate after changing operands in a context-bound local edit."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from commute_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            body = await send(tool, arguments)
            need(body["ok"], body["result"].get("reason"))
            return body["result"]

        guide = await ask(starter, {})
        request = guide["swaps"]
        context = await ask(**guide["swap_context"])
        template = dict(context["template"], source=request["arguments"]["source"])
        for item in template["edits"]:
            item["changes"]["args"].reverse()
        preview = await ask(context["preview_tool"], template)
        proposed = dict(request["arguments"], candidate=preview["source"],
                        candidate_sha256=preview["source_sha256"])
        checked = await ask(request["tool"], proposed)
        need(checked["supplied_candidate_checked"] and
             checked["proof"]["candidate_core_sha256"] == preview["core_sha256"], "different Core")
        return checked


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), ensure_ascii=False, sort_keys=True, indent=2))
