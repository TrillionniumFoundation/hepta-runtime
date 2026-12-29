# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover local moves from an empty request and review each available destination."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from moves_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            reply = await send(tool, arguments)
            need(reply["ok"], reply["result"].get("reason"))
            return reply["result"]

        intro = await ask(starter, {})
        query = intro["options"]
        catalog = await ask(**query)
        source = query["arguments"]["source"]
        item, = catalog["items"]
        selected = item["selection"]
        request = dict(source=source, moving=selected, limit=1)
        orders = []
        while True:
            options = await ask(query["tool"], request)
            for target in options["items"]:
                move = dict(source=source, moving=selected, before=target["before"])
                candidate = await ask(options["preview_tool"], move)
                need(candidate["evidence"]["crossed"] == target["distance"], "distance")
                orders.append(dict(before=target["before"]["old"], source=candidate["source"],
                                   crossed=target["distance"], core_sha256=candidate["core_sha256"]))
            if options["next"] is None:
                break
            request = dict(source=source, **options["next"])
        need(len(orders) == item["count"], "destination count")
        return dict(original_source=source, moving=selected["old"], previews=orders,
                    index_sha256=catalog["summary"]["index_sha256"], ranked=catalog["ranked"],
                    move_applied=catalog["move_applied"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), sort_keys=True, indent=2))
