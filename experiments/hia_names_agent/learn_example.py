# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Turn subtraction into addition in both lessons. Compare Core and complete direct product digests."""
import argparse
import asyncio
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from learn_trial import connect, need


async def example(tools, transport):
    async with connect(tools, transport) as (send, _):
        async def ask(request):
            reply = await send(request)
            need(reply["ok"], reply["result"].get("reason"))
            return reply["result"]

        async def call(name, **arguments):
            return await ask(dict(tool=name, arguments=arguments))

        welcome = await ask({})
        syntax = await ask(welcome["syntax"])
        proposals = []
        for example in syntax["calls"]:
            source = example["arguments"]["source"]
            bindings = example["tool"]
            table = await call(bindings, source=source)
            row, = (r for r in table["items"] if r["kind"] == "instruction_result")
            site = dict(function=row["function"], output=row["name"], fields=["op"])
            context = await call("hia_edit_context", source=source, source_sha256=table["source_sha256"],
                                 sites=[site])
            template = context["template"]
            change = template["edits"][0]["changes"]
            need(change == {"op": "int.sub.wrap"}, "initial lesson")
            # The task intentionally requests a different calculation.
            change["op"] = "int.add.wrap"
            edit = await call(context["preview_tool"], source=source, **template)
            need(edit["exact_inverse"] and edit["untouched_bytes_preserved"] and edit["context_checked"]
                 and not edit["equivalence_proved"] and edit["core_sha256"] != table["core_sha256"],
                 "checked operator change")
            table = await call(bindings, source=edit["source"])
            chosen, = (r["selection"] for r in table["items"] if r["kind"] == "instruction_result")
            preview = await call("hia_rename", source=edit["source"], new="sum", **chosen)
            need(preview["alpha_checked"] and preview["requires_review"], "rename evidence")
            latest = dict(source=preview["source"], source_sha256=preview["source_sha256"])
            discovery = await call("hia_recent_swaps", **latest)
            check = discovery["native_size"]
            report = await call(check["tool"], source=preview["source"], **check["arguments"])
            need(report["core_sha256"] == preview["core_sha256"] and report["selected"] == "original"
                 and not report["inputs_executed"] and not report["products_loaded"], "measure only")
            product, = report["original_products"]
            proposals.append(dict(source=preview["source"], core_sha256=preview["core_sha256"],
                                  product=product, compiler_calls=report["cost"]["compiler_calls"]))
        left, right = proposals
        need(left["source"] != right["source"] and left["core_sha256"] == right["core_sha256"] and
             left["product"] == right["product"], "surface comparison")
        return dict(sources=proposals, intentional_behavior_change=True, requires_review=True,
                    products_loaded=False, submitted_programs_executed=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--transport", choices=("json", "mcp"), default="json")
    args = parser.parse_args()
    print(json.dumps(asyncio.run(example(args.tools.resolve(strict=True), args.transport)), sort_keys=True, indent=2))
