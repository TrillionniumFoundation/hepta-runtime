# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover native HIA suggestions in pages and compare the complete proposal with a selected prefix."""
import asyncio
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from recent_trial import connect,need,s


async def example(opts):
    async with connect(opts,opts.transport) as (send,starter,_):
        async def ask(tool,arguments):
            response=await send(tool,arguments)
            need(response["ok"],response["result"].get("reason"))
            return response["result"]

        guide=await ask(starter,{})
        request=guide["recent"]
        source=request["arguments"]["source"]
        sites,pages=[],[]
        template=None
        while request:
            page=await ask(**request)
            need(page["source_positions_checked"] and page["offset"]==len(sites),"source positions")
            sites.extend(page["sites"])
            pages.append(page["returned"])
            template=page["measure"]
            request=page["next"]
            if request:
                request["arguments"]["source"]=source
        need(template is not None and 16<len(sites)<=1024,"native example")
        answers=[]
        for subset in (sites[:16],sites):
            proposal=dict(template["arguments"],source=source,sites=subset)
            result=await ask(template["tool"],proposal)
            answers.append(dict(sites=len(subset),original_bytes=result["original_bytes"],
                                selected_bytes=result["selected_product_bytes"],saved_bytes=result["saved_bytes"],
                                source_sha256=result["source_sha256"],cost=result["cost"]))
        return dict(pages=pages,native_proposals=len(sites),first_site=sites[0],measurements=answers)


if __name__=="__main__":
    print(json.dumps(asyncio.run(example(s.options())),sort_keys=True,indent=2,ensure_ascii=False))
