# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover native proposals, choose an alternating subset, then compare with a full proposal."""
import asyncio
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from native_size_trial import connect,need,s


async def example(opts):
    async with connect(opts,opts.transport) as (send,starter,_):
        async def ask(tool,arguments):
            result=await send(tool,arguments)
            need(result["ok"],result["result"].get("reason"))
            return result["result"]

        guide=await ask(starter,{})
        call=guide["native_size_start"]
        page=await ask(**call)
        source=call["arguments"]["source"]
        template=page["native_size"]
        base=dict(template["arguments"],source=source)
        reports=[]
        for args in (dict(base,indexes=guide["native_size_indexes"]),base):
            result=await ask(template["tool"],args)
            comparison=dict(page["measure"]["arguments"],source=source,sites=result["sites"])
            check=await ask(page["measure"]["tool"],comparison)
            need(result["source"]==check["source"] and result["proof"]==check["proof"] and
                 result["candidate_products"][0]["sha256"]==check["selected_product_sha256"],"comparison")
            reports.append(dict(sites=len(result["sites"]),selected=result["selected"],
                                decision=result["decision"],native_request_cost=result["cost"],
                                independent_request_cost=check["cost"],selected_source_sha256=result["source_sha256"]))
        return dict(total=page["count"],reports=reports)


if __name__=="__main__":
    print(json.dumps(asyncio.run(example(s.options())),sort_keys=True,indent=2,ensure_ascii=False))
