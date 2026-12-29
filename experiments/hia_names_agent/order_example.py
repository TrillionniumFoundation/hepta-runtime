# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover alternatives and compare code size without embedding any HIA source."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from order_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            reply = await send(tool, arguments)
            need(reply["ok"], reply["result"].get("reason"))
            return reply["result"]

        intro = await ask(starter, {})
        call = intro["compare"]
        args = call["arguments"]
        query = intro["options"]["tool"]
        request = dict(source=args["source"], moving=args["moving"], limit=1)
        original, choices = None, []
        while True:
            page = await ask(query, request)
            for target in page["items"]:
                result = await ask(call["tool"], dict(args, before=target["before"]))
                if original is None:
                    original = result["original"]
                need(result["original"] == original, "shared baseline")
                choices.append(dict(before=target["before"]["old"],
                                    candidate=result["candidate"], delta=result["candidate_minus_original"],
                                    comparison_sha256=result["comparison_sha256"]))
            if page["next"] is None:
                break
            request = dict(page["next"], source=args["source"])
        return dict(moving=args["moving"]["old"], source=args["source"], original=original,
                    choices=choices, speedup_claimed=False, objects_loaded=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), sort_keys=True, indent=2))
