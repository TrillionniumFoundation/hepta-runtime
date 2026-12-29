# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover and review a mixed-return example without embedding any HIA source."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from slice_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            reply = await send(tool, arguments)
            need(reply["ok"], reply["result"].get("reason"))
            return reply["result"]

        intro = await ask(starter, {})
        call = intro["slice"]
        data = await ask(**call)
        review = {}
        for view in ("edges", "other_observations", "branch_conditions", "effect_or_resource_barriers"):
            args = dict(call["arguments"], view=view)
            review[view] = []
            while True:
                result = await ask(call["tool"], args)
                need(result["shape_sha256"] == data["shape_sha256"], "query changed")
                review[view].extend(result["items"])
                if result["next"] is None:
                    break
                args = dict(source=call["arguments"]["source"], **result["next"])
        return dict(source=call["arguments"]["source"], selection=data["selection"],
                    root_inputs=data["root_inputs"], shape_sha256=data["shape_sha256"],
                    totals=data["totals"], rewrite_authorized=data["rewrite_authorized"], **review)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), indent=2, sort_keys=True))
