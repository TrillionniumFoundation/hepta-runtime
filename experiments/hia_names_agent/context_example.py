# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Review three instructions, fill a template and check its query identity after the preview."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from context_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            body = await send(tool, arguments)
            need(body["ok"], body["result"].get("reason"))
            return body["result"]

        guide = await ask(starter, {})
        context = await ask(**guide["edit_context"])
        payload = context["template"]
        payload["source"] = guide["edit_context"]["arguments"]["source"]
        for item, proposal in zip(payload["edits"], guide["edit_fields"]["arguments"]["edits"], strict=True):
            item["changes"] = proposal["changes"]
        preview = await ask(context["preview_tool"], payload)
        need(preview["context_checked"] and preview["batch"]["query_sha256"] == context["query_sha256"],
             "different edit context")
        return dict(original_lines=[s["source_line"] for s in context["sites"]], view=context["view"],
                    query_sha256=context["query_sha256"], context_checked=preview["context_checked"],
                    source=preview["source"], equivalent_behavior_proved=preview["equivalence_proved"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), ensure_ascii=False, sort_keys=True, indent=2))
