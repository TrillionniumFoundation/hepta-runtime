# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inspect a complete loop, request an operand exchange and independently check the exact change."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from whole_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            body = await send(tool, arguments)
            need(body["ok"], body["result"].get("reason"))
            return body["result"]

        guide = await ask(starter, {})
        request = guide["whole"]
        view = await ask(**request)
        site = view["sites"][0]
        need(view["scope"] == "whole_module" and site["cfg_cycle"] and
             site["operation"]["op"] == "int.add.wrap", "loop example")
        payload = dict(view["template"],source=view["source"])
        payload["edits"][0]["changes"]["args"].reverse()
        preview = await ask(view["preview_tool"],payload)
        swap = dict(request["arguments"],sites=[site["selection"]],candidate=preview["source"],
                    candidate_sha256=preview["source_sha256"])
        checked = await ask(guide["swaps"]["tool"],swap)
        need(checked["supplied_candidate_checked"] and
             checked["proof"]["candidate_core_sha256"] == preview["core_sha256"], "swap check")
        return dict(original=view["source"], cycle=site["cfg_cycle"], selected=site["selection"],
                    preview=preview["source"], proof=checked["proof"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), ensure_ascii=False, sort_keys=True, indent=2))
