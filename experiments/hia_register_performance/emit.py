# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Ask the isolated policy for a register plan and the matching original for each fixed fixture."""
import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from programs import BODIES, source


def need(ok, why):
    if not ok:
        raise ValueError(why)


def main():
    p = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for flag in ("home","baseline-source","paired-source","work"):
        p.add_argument("--"+flag,required=True,type=Path)
    p.add_argument("--calibrate",action="store_true")
    opt,args = p.parse_known_args()
    home = opt.home.resolve(strict=True)
    work = opt.work.resolve(strict=True)
    sys.path.insert(0,str(opt.baseline_source.resolve(strict=True)))
    import stage
    stage.verify(home,opt.paired_source)
    from invoke import confirm
    sys.argv[1:] = args
    sys.path.insert(0,str(home))
    import baseline
    env = baseline.paths()
    from tools.hia_agent_native_transport import MCPStdio
    need(not env.replay,"mode")
    client = MCPStdio([sys.executable,"-IB",str(home/"baseline_server.py"),*args])

    def call(tool,data):
        msg = client.rpc("tools/call",dict(name=tool,arguments=data))
        item = msg["structuredContent"]
        need(not msg["isError"] and item["status"]=="ok" and json.loads(msg["content"][0]["text"])==item,
             "MCP refusal or mismatch")
        return item

    identity, decisions = [], {}
    try:
        tools = client.rpc("tools/list",{})["tools"]
        need([x["name"] for x in tools]==["hia_register_describe","hia_register_plan"],"discovery")
        need(call("hia_register_describe",{})["targets"]==baseline.targets(env),"manifest")
        if opt.calibrate:
            from calibrate import choose
            trained = choose(work,call,confirm,env,baseline.X64)
            (work/"trained.json").write_text(json.dumps(dict(rpc=client.counter,items=trained),indent=2,
                                                       sort_keys=True)+"\n")
            return
        for arch,target in (("x",baseline.X64),("a",baseline.ARM)):
            for name in BODIES:
                job = dict(target=target,source=source(name),profile=[[1,0,1,2],[1,0xffffffff,1,2]],
                           objective="text_bytes")
                pair = {}
                for kind in ("reg","base"):
                    job["rollback"] = kind=="base"
                    item = call("hia_register_plan",job)
                    confirm(job,item,env)
                    need(item["changed"]==(kind=="reg"),"expected register plan or incumbent")
                    need(item["baseline"]["core"]["different"]=="unsat","baseline proof")
                    row, = [r for r in item["candidates"] if r["name"]==item["selected"]]
                    need(row["status"]=="eligible" and row["name"] in ("forward","carry","reverse"),"internal plan")
                    for key in ("core","machine") + (("target_baseline",) if arch=="a" else ()):
                        need(row[key]["different"]=="unsat","candidate proof")
                    pair[kind]=(item["source_sha256"],item["core_sha256"],item["selected_sha256"],
                                item["baseline"]["object_sha256"],row["native_check"]["receipt_sha256"])
                    raw = b64decode(item["object_base64"],validate=True)
                    file = f"{arch}_{kind}_{name}.o"
                    identity.append(f"{sha256(raw).hexdigest()}  {file}\n")
                    with open(work/file,"xb") as stream:
                        stream.write(raw)
                need(pair["reg"]==pair["base"],"rollback binding")
                decisions[arch+"_"+name]=dict(name=item["selected"],plan=row["plan"],sha256=pair["reg"],
                                              base=item["baseline"]["cost"]["text_bytes"],
                                              reg=row["cost"]["text_bytes"])
    finally:
        client.close()
        need(client.process.returncode==0,"server exit")
    (work/"objects.sha256").write_text("".join(identity))
    (work/"policy.json").write_text(json.dumps(dict(rpc=client.counter,items=decisions),indent=2,sort_keys=True)+"\n")


if __name__=="__main__":
    main()
