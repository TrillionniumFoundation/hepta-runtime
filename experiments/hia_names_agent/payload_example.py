# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover a direct-output example and check the two supported input modes."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from payload_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            reply = await send(tool, arguments)
            need(reply["ok"], reply["result"].get("reason"))
            return reply["result"]

        intro = await ask(starter, {})
        request = intro["payload"]
        first = await ask(**request)
        pair = await ask(request["tool"], dict(request["arguments"], inputs="assembly_pair"))
        need(first["assembly_candidate_sha256"] == pair["assembly_candidate_sha256"] and
             all(first[side]["product_sha256"] == pair[side]["product_sha256"]
                 for side in ("original", "candidate")), "comparison disagreement")
        return dict(source=request["arguments"]["source"], candidate=first["candidate_source"],
                    format=first["format"], original=first["original"], updated=first["candidate"],
                    delta=first["candidate_minus_original"], payload_changed=first["payload_changed"],
                    all_inputs=first["comparison_sha256"], assembly_pair=pair["comparison_sha256"],
                    pair_sent_core=pair["backend_core_submitted"],
                    products_loaded=first["products_loaded"], speedup_claimed=first["speedup_claimed"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), sort_keys=True, indent=2))
