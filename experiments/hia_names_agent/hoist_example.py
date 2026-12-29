# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover a source move and inspect its checked result without prior HIA syntax."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from hoist_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            answer = await send(tool, arguments)
            need(answer["ok"], answer["result"].get("reason"))
            return answer["result"]

        guide = await ask(starter, {})
        request = guide["move"]
        preview = await ask(**request)
        moved = preview["updated"]["moving"]
        follow_up = dict(source=preview["source"], **moved)
        usage = await ask(s.sl.ws.usage.USES, follow_up)
        dependencies = await ask(s.sl.SLICE, follow_up)
        need(usage["definition"]["op"] == preview["evidence"]["to_op"], "changed position")
        need(preview["core_sha256"] == dependencies["core_sha256"], "reassembled core")
        return dict(original_source=request["arguments"]["source"], source=preview["source"],
                    evidence=preview["evidence"], core_sha256=preview["core_sha256"],
                    definition=usage["definition"], root_inputs=dependencies["root_inputs"],
                    requires_review=preview["requires_review"], source_written=preview["source_written"],
                    speedup_claimed=preview["speedup_claimed"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), sort_keys=True, indent=2))
