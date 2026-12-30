# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Operator-side example for a trusted private installation. No remote connection."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify_host import session, SELECT, INVOKE


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("installation",type=Path)
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("describe")
    mix=sub.add_parser("mix",allow_abbrev=False)
    mix.add_argument("--allow-host-mix",action="store_true",required=True)
    mix.add_argument("--target",required=True)
    mix.add_argument("--fallback-target")
    for field in ("input-hex","output-hex"):
        mix.add_argument("--"+field,required=True)
    for field in ("mask","seed"):
        mix.add_argument("--"+field,required=True,type=lambda value:int(value,0))
    args=parser.parse_args()
    with session(args.installation.resolve(strict=True),args.command=="mix") as client:
        if args.command=="describe":
            return client.info
        if args.target not in client.profiles:
            parser.error("select a target listed by describe")
        if args.fallback_target is not None and (args.fallback_target!=client.local or args.target==client.local):
            parser.error("fallback must explicitly name this host after an unavailable target")
        limits=dict(input_bytes=256,output_bytes=256,calls=1,ttl_seconds=10)
        req=client.offer(args.target,limits=limits)
        if args.target!=client.local:
            miss=client.call(SELECT,req,"target_unavailable")
            if args.fallback_target is None:
                return miss
            req=client.offer(args.fallback_target,limits=limits,fallback_of=miss["refusal"])
        selected=client.call(SELECT,req)
        data=client.request(selected["selection"],input_hex=args.input_hex,output_hex=args.output_hex,
                            mask=args.mask,seed=args.seed)
        reply=client.rpc("tools/call",dict(name=INVOKE,arguments=data))
        result=reply["structuredContent"]
        if json.loads(reply["content"][0]["text"])!=result or reply["isError"]!=(result["status"]!="ok"):
            raise ValueError("reply disagreement")
        return result


if __name__=="__main__":
    response=main()
    print(json.dumps(response,sort_keys=True))
    raise SystemExit(0 if response.get("status","ok")=="ok" else 2)
