# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Single-request example. Check the live artifact identity before returning the response."""
import argparse
from base64 import b64decode
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import stage


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def confirm(job, result, env):
    from baseline import ARM, ordinary
    from flow_core import Flow
    from plan import compile_source, sha
    f = Flow(job["source"])
    arm = job["target"] == ARM
    obj = b64decode(result["object_base64"],validate=True)
    require(result["target"]==job["target"] and result["machine"]==(183 if arm else 62),"target")
    require(obj[:4]==b"\x7fELF" and int.from_bytes(obj[18:20],"little")==result["machine"],"ELF")
    require(result["source_sha256"]==sha(job["source"].encode()) and
            result["core_sha256"]==f.verified.sha256 and result["active_sha256"]==sha(obj),"binding")
    require(result["executed"] is False and result["installed"] is False,"effects")
    original = ordinary(f.verified.canonical_bytes) if arm else compile_source(env.hia,job["source"])
    base = result["baseline"]
    require(sha(original)==base["object_sha256"] and base["core"]["different"]=="unsat","incumbent")
    seal = result["native_validation"]["active_receipt_sha256"]
    if result["action"]=="KeepBaseline":
        require(obj==original and seal is None and not result["changed"],"preserved")
        return
    require(result["action"]=="Replace" and result["changed"] and not job.get("rollback",False),"action")
    selected, = [c for c in result["candidates"] if c["name"]==result["selected"] and c["status"]=="eligible"]
    keys = ("core","machine","target_baseline") if arm else ("core","machine")
    require(all(selected[key]["different"]=="unsat" for key in keys),"proof status")
    objective = job["objective"]
    require(selected["cost"][objective]<base["cost"][objective] and
            selected["cost"]["text_bytes"]<=job.get("max_text",65536),"objective")
    want = env.arm.assemble(selected["plan"]) if arm else compile_source(env.reg,selected["plan"])
    require(want==obj and sha(obj)==selected["object_sha256"]==result["selected_sha256"],"selected object")
    receipt = (env.arm if arm else env.gate).inspect(f.arity,f.symbol,obj)
    require(receipt==selected["native_check"] and
            receipt["receipt_sha256"]==seal==result["native_validation"]["confirmed_receipt_sha256"],"receipt")


def main():
    p = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--home",type=Path,required=True)
    p.add_argument("--paired-source",type=Path,required=True)
    p.add_argument("--sample",choices=["aarch64-linux-gnu","x86_64-linux-gnu"])
    opt,args = p.parse_known_args()
    home = opt.home.resolve(strict=True)
    stage.verify(home,opt.paired_source)
    sys.argv[1:] = args
    sys.path.insert(0,str(home))
    import baseline
    env = baseline.paths()
    require(not env.replay,"replay")
    from hepta.hia_program_tools import decode_json
    from tools.hia_agent_native_transport import MCPStdio
    client = MCPStdio([sys.executable,"-IB",str(home/"baseline_server.py"),*args])

    def call(tool,params):
        msg = client.rpc("tools/call",dict(name=tool,arguments=params))
        value = msg["structuredContent"]
        require(json.loads(msg["content"][0]["text"])==value,"MCP response")
        return msg["isError"],value

    try:
        tools = client.rpc("tools/list",{})["tools"]
        require([t["name"] for t in tools]==["hia_register_describe","hia_register_plan"],"discovery")
        failed, manifest = call("hia_register_describe",{})
        require(not failed and manifest["targets"]==baseline.targets(env),"tool manifest")
        if opt.sample:
            job = dict(manifest["sample"],target=opt.sample)
        else:
            raw = sys.stdin.buffer.read(131073)
            require(len(raw)<=131072,"input size")
            job = decode_json(raw)
            require(type(job) is dict and job.get("target") in baseline.TARGETS,"explicit target")
        failed, result = call("hia_register_plan",job)
        if failed:
            require(result["status"] in ("unknown","rejected") and "object_base64" not in result,"error")
        else:
            require(result["status"]=="ok","status")
            confirm(job,result,env)
    finally:
        client.close()
        require(client.process.returncode==0,"server exit")
    print(json.dumps(result,sort_keys=True,indent=2,allow_nan=False))
    return 2 if failed else 0


if __name__=="__main__":
    raise SystemExit(main())
