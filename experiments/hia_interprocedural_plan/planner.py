# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline producer/checker for an existing Hepta package. No generated code execution."""
import argparse
from base64 import b64decode,b64encode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
GRAPH = "35b7a42093ea22ab67ec27c5109646cf90de21ac83209920286c4a191a549452"
IMAGE = "b0c888d84dacf24ca391ec6dc36fcdf2e21005476fa3f570aa8c8edce62150b8"
WHITESPACE = "e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9"
ORDER = ("original","local","flat","context","flatreg","contextreg")


def require(ok,detail):
    if not ok:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def start():
    p = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ("home","baseline-source","paired-source"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--package",type=Path)
    p.add_argument("--check",action="store_true",help="check an explicit proposal from stdin")
    p.add_argument("--max-text",type=int,default=65536)
    p.add_argument("--rollback",action="store_true")
    opt,args = p.parse_known_args()
    home = opt.home.resolve(strict=True)
    sys.path[:0]=[str(HERE),str(opt.baseline_source.resolve(strict=True))]
    import stage
    stage.verify(home,opt.paired_source)
    sys.argv[1:] = args
    sys.path.insert(0,str(home))
    import baseline
    env = baseline.paths()
    require(not env.replay and digest(env.hia.read_bytes())==WHITESPACE,"assembler")
    from hepta.hia_core_module_graph_native import NativeCoreModuleGraph,SOURCE
    raw = SOURCE.read_bytes()
    require(digest(raw)==GRAPH,"graph source")
    proc = subprocess.run([env.hia],input=raw,env={"PATH":"","LC_ALL":"C"},capture_output=True,timeout=15)
    require(not proc.returncode and not proc.stderr and digest(proc.stdout)==IMAGE,"graph binary")
    env.native = NativeCoreModuleGraph(proc.stdout,IMAGE)
    env.server_args = [sys.executable,"-IB",str(home/"baseline_server.py"),*args]
    return opt,env


def resolve(package,env):
    from hepta.hia_module_interface import TARGET
    from hepta.hia_module_package import create_module_package_lock,link_locked_module_package
    path = package.absolute()
    params = dict(native=env.native,target=TARGET)
    lock,_ = create_module_package_lock(path,"hia.package.json",**params)
    core,report = link_locked_module_package(path,lock,**params)
    require(report["linked_core_sha256"]==core.sha256 and len(report["sources"])<=8,"module budget")
    return core,dict(lock_sha256=report["lock_sha256"],core_sha256=core.sha256,
                     workspace_sha256=report["workspace_sha256"],image_sha256=env.native.image_sha256,
                     modules=len(report["sources"]))


class Policy:
    def __init__(self,env):
        import baseline
        from tools.hia_agent_native_transport import MCPStdio
        self.env = env
        self.client = MCPStdio(env.server_args)
        tools = self.client.rpc("tools/list",{})["tools"]
        require([t["name"] for t in tools]==["hia_register_describe","hia_register_plan"],"tools")
        require(self.call("hia_register_describe",{})["targets"]==baseline.targets(env),"identities")

    def call(self,tool,request):
        msg = self.client.rpc("tools/call",dict(name=tool,arguments=request))
        result = msg["structuredContent"]
        require(not msg["isError"] and result["status"]=="ok" and
                result==json.loads(msg["content"][0]["text"]),"MCP admission")
        return result

    def close(self):
        self.client.close()
        require(self.client.process.returncode==0,"MCP exit")
        return self.client.counter


def lower(env,source,proposal,policy):
    import plan
    import rules
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from invoke import confirm
    from read_calls import decode
    from register_check import decode as registers

    core,identity = source
    programs,words,goal,proof = rules.check(core,identity["lock_sha256"],proposal)
    details,artifacts = {},{}
    values = {}
    for name,program in programs.items():
        raw = render_assembly(program)
        require(assemble_program(raw).canonical_bytes==program.canonical_bytes,"render round trip")
        obj = plan.compile_source(env.hia,raw)
        result,stats = decode(obj,proof["symbol"],words)
        require(stats["functions"]==len(program.as_dict()["functions"]) and
                stats["internal_calls"]==(proof["calls"] if name in ("original","local") else 0),
                "decoded call topology")
        values[name] = result
        details[name] = dict(source_sha256=digest(raw.encode()),core_sha256=program.sha256,
                             object_sha256=digest(obj),cost=stats,goal=rules.equivalent(words,goal,result))
        artifacts[name] = obj

    for name in ("flat","context"):
        key = name+"reg"
        job = dict(target="x86_64-linux-gnu",source=render_assembly(programs[name]),
                   objective="text_bytes",profile=[[1,*range(len(words))]])
        reply = policy.call("hia_register_plan",job)
        require(reply["baseline"]["object_sha256"]==digest(artifacts[name]),"different backend baseline")
        confirm(job,reply,env)
        require(reply["action"]=="Replace","register plan unavailable")
        row, = [r for r in reply["candidates"] if r["name"]==reply["selected"]]
        obj = b64decode(reply["object_base64"],validate=True)
        result,stats = registers(obj,proof["symbol"],words)
        require(stats["text_bytes"]==row["native_check"]["text_bytes"] and
                stats["instructions"]==row["native_check"]["instructions"],"target cost")
        details[key] = dict(plan=row["plan"],object_sha256=digest(obj),cost=stats,
                            native_receipt_sha256=row["native_check"]["receipt_sha256"],
                            goal=rules.equivalent(words,goal,result),
                            original_machine=rules.equivalent(words,values["original"],result))
        artifacts[key] = obj
    return dict(source=identity,proof=proof,versions=details),artifacts


def select(report,artifacts,max_text=65536,rollback=False):
    require(type(max_text) is int and 1<=max_text<=65536 and type(rollback) is bool,"policy")
    winner = "original"
    costs = {k:report["versions"][k]["cost"]["text_bytes"] for k in ORDER}
    for key in ORDER:
        if costs[key]<=max_text and costs[key]<costs[winner]:
            winner = key
    active = "original" if rollback else winner
    obj = artifacts[active]
    require(digest(obj)==report["versions"][active]["object_sha256"],"object binding")
    return dict(selected=winner,active=active,rollback=rollback,changed=active!="original",
                active_sha256=digest(obj),object_base64=b64encode(obj).decode("ascii"),executed=False)


def main():
    opt,env = start()
    from hepta.hia_program_tools import decode_json
    import rules
    require(opt.package is not None,"--package")
    source = resolve(opt.package,env)
    if not opt.check:
        plan = rules.propose(source[0],source[1]["lock_sha256"])
        raw = json.dumps(plan,sort_keys=True,separators=(",",":"))
        require(len(raw)<=524288,"proposal size")
        print(raw)
        return
    raw = sys.stdin.buffer.read(524289)
    require(len(raw)<=524288,"proposal size")
    offer = decode_json(raw)
    client = Policy(env)
    try:
        report,objects = lower(env,source,offer,client)
        decision = select(report,objects,opt.max_text,opt.rollback)
    finally:
        client.close()
    print(json.dumps(dict(report=report,decision=decision),sort_keys=True,indent=2))


if __name__=="__main__":
    try:
        main()
    except (ValueError,OSError,TimeoutError,subprocess.TimeoutExpired,KeyError,TypeError,IndexError,
            OverflowError,RecursionError) as exc:
        print(json.dumps(dict(status="rejected",reason=str(exc)[:180],example=getattr(exc,"example",None),
                              executed=False),sort_keys=True),file=sys.stderr)
        raise SystemExit(2)
