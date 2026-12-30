# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Live stdio replay with LLVM mnemonic and static link controls on trusted fixtures."""
import argparse
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import z3 as z

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import stage

X64, ARM = "x86_64-linux-gnu", "aarch64-linux-gnu"
DESCRIBE, PLAN = "hia_register_describe", "hia_register_plan"


def need(ok, reason):
    if not ok:
        raise AssertionError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def run(command, payload=b""):
    p = subprocess.run(command,input=payload,check=True,capture_output=True,timeout=15)
    need(not p.stderr,"unexpected diagnostic")
    return p.stdout


def branch(n):
    lines = ["hia-asm.v2 hepta.hia.program.v8 mixed","exports(context)",
             "fn context(a:u32,b:u32) -> (u32) effects() entry(first)","block first(*)",
             "  small:bool = compare.lt(a,b)","  branch small early(a) slow(a,b)",
             "block early(v:u32)","  ret(v)","block slow(t0:u32,z:u32)"]
    lines += [f"  t{i+1}:u32 = int.add.wrap(t{i},z)" for i in range(n)]
    return "\n".join(lines+[f"  ret(t{n})","end",""])


def chain(n):
    lines = ["hia-asm.v2 hepta.hia.program.v8 crowded","exports(big)",
             "fn big(x0:u32,y0:u32,z0:u32) -> (u32) effects() entry(bb0)","block bb0(*)"]
    for i in range(n):
        lines += [f"  jump bb{i+1}(x{i},y{i},z{i})",f"block bb{i+1}(x{i+1}:u32,y{i+1}:u32,z{i+1}:u32)"]
    return "\n".join(lines+[f"  ret(x{n})","end",""])


class Audit:
    def __init__(self, home, hepta, manifest):
        self.home = home
        self.portable = hepta/"experiments/hia_portable_flow"
        path = self.portable/"oracle.py"
        namespace = {}
        code = stage.checked(path,"f03901af2e939f641e46ddb41a194e4649ef15566cbe262830324df1ac989eda")
        exec(compile(code,str(path),"exec"),namespace)
        self.mnemonics = namespace["assembly"]
        self.objects = set()
        self.statuses = Counter()
        self.actions = Counter()
        self.stream = sha256()
        targets = manifest["targets"]
        need(set(targets)=={X64,ARM} and all(t["baseline"] for t in targets.values()),"targets")
        need(targets[ARM]["machine"]==183 and targets[ARM]["abi"]=="AAPCS64","ARM")
        for name, key in (("hia-flow","baseline_assembler"),("hia-reg-arm64","assembler"),
                          ("hia-reg-arm64-check","checker")):
            need(digest((home/name).read_bytes())==targets[ARM][key],"tool identity")

    def cross(self, f, data):
        """Two independent checks. No generated image is run."""
        from baseline_read import inspect
        body = inspect(data,f.symbol)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            oracle, obj, image = root/"oracle.o", root/"ordinary.o", root/"linked"
            run(["clang","--target=aarch64-linux-gnu","-x","assembler","-c","-","-o",oracle],
                self.mnemonics(f.fn,True))
            obj.write_bytes(data)
            run(["ld.lld","-m","aarch64elf","-e",f.symbol,"--no-undefined","--fatal-warnings",obj,"-o",image])
            for path in (oracle,image):
                text = root/"body"
                run(["llvm-objcopy-21","-O","binary","--only-section=.text",path,text])
                need(text.read_bytes()==body,"LLVM text")
        self.objects.add(digest(data))

    def record(self, job, result):
        import arm_read
        import baseline_read
        from flow_core import Flow
        from plan import prove
        need(result["target"]==ARM and result["machine"]==183,"target")
        need(not result["installed"] and not result["executed"],"effects")
        f = Flow(job["source"])
        frame = b"linux64\n"+f.verified.canonical_bytes
        original = run([self.home/"hia-flow"],frame)
        need(result["core_sha256"]==digest(frame[8:]) and result["source_sha256"]==digest(job["source"].encode()),
             "binding")
        words = [z.BitVec("check"+str(i),64) for i in range(f.arity)]
        cost_key = job["objective"]
        value, cost = baseline_read.decode(original,f.symbol,words,job["profile"])
        need(prove(words,f.evaluate(words),value)["different"]=="unsat","original")
        base = result["baseline"]
        need(base["cost"]==cost and base["target"]==ARM and base["machine"]==183 and
             base["core"]["different"]=="unsat" and base["object_sha256"]==digest(original) and
             base["input_sha256"]==digest(frame),"ARM baseline")
        if digest(original) not in self.objects:
            self.cross(f,original)

        leader, best, active, seal = "baseline", cost[cost_key], original, None
        count = 0
        for row in result["candidates"]:
            status = row["status"]
            self.statuses[status] += 1
            if status in ("invalid_plan","wrong_interface"):
                need("native_check" not in row and "object_sha256" not in row,"syntax")
                continue
            count += 1
            obj = run([self.home/"hia-reg-arm64"],row["plan"].encode())
            receipt = run([self.home/"hia-reg-arm64-check"],f"HIAREG01 {f.arity} {f.symbol}\n".encode()+obj)
            need(receipt[:8]==b"HIAOKR01" and receipt[64:]==obj and digest(obj)==row["object_sha256"] and
                 digest(receipt)==row["native_check"]["receipt_sha256"],"object and receipt")
            actual, price = arm_read.decode(obj,f.symbol,words)
            price["weighted_instructions"] = price["instructions"]*sum(p[0] for p in job["profile"])
            need(price==row["cost"] and row["machine"]["different"]=="unsat","register price and x64")
            verdict = prove(words,value,actual)["different"]
            need(row["target_baseline"]["different"]==row["core"]["different"]==verdict,"comparison")
            if verdict=="sat":
                need(status=="different" and row["restored"]==digest(original),"semantic rejection")
            elif price["text_bytes"]>job.get("max_text",65536):
                need(status=="too_large","budget")
            elif price[cost_key]>=cost[cost_key]:
                need(status=="no_improvement","incumbent")
            else:
                need(status=="eligible","eligible")
                if price[cost_key]<best:
                    leader,best,active,seal = row["name"],price[cost_key],obj,digest(receipt)

        gate = result["native_validation"]
        need(result["selected"]==leader and result["selected_sha256"]==digest(active),"selected")
        need(gate["checked_candidates"]==count and gate["confirmed_receipt_sha256"]==seal,"confirmation")
        rollback = job.get("rollback",False)
        need(result["rollback"]==rollback,"rollback")
        if rollback:
            active,seal = original,None
        changed = active!=original
        action = "Replace" if changed else "KeepBaseline"
        need(gate["active_receipt_sha256"]==seal and result["action"]==action and result["changed"]==changed,
             "active receipt")
        need(digest(active)==result["active_sha256"] and b64decode(result["object_base64"],validate=True)==active,
             "returned bytes")
        self.actions[action] += 1
        self.stream.update(json.dumps([digest(frame),digest(original),job["profile"],cost,leader,best,
                                       digest(active),action],sort_keys=True,separators=(",",":")).encode()+b"\n")


def main():
    p = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--home",type=Path,required=True)
    p.add_argument("--paired-source",type=Path,required=True)
    opt, args = p.parse_known_args()
    home = opt.home.resolve(strict=True)
    stage.verify(home,opt.paired_source)
    sys.argv[1:] = args
    sys.path.insert(0,str(home))
    import baseline
    env = baseline.paths()
    from replay import tests
    from tools.hia_agent_native_transport import MCPStdio
    client = MCPStdio([sys.executable,"-IB",str(home/"baseline_server.py"),*args])
    rejections = Counter()

    def call(tool,params):
        msg = client.rpc("tools/call",dict(name=tool,arguments=params))
        result = msg["structuredContent"]
        need(json.loads(msg["content"][0]["text"])==result,"representations")
        if msg["isError"]:
            need(result==dict(status="rejected",installed=False,reason=result["reason"]),"error with artifact")
            rejections[result["reason"]] += 1
        else:
            need(result["status"]=="ok","status")
        return result

    def both(job,_=None):
        x = call(PLAN,dict(job,target=X64))
        a = call(PLAN,dict(job,target=ARM))
        if x["status"]=="rejected":
            need(a==x and x["reason"]=="outside_contract_or_unverified","admission")
            raise ValueError("invalid")
        need(a["status"]=="ok" and a["reference"]["baseline_sha256"]==x["baseline"]["object_sha256"],
             "pass-through reference")
        try:
            audit.record(job,a)
        except ValueError as exc:
            raise AssertionError("ARM control") from exc
        return x,a

    try:
        tools = client.rpc("tools/list",{})["tools"]
        need([t["name"] for t in tools]==[DESCRIBE,PLAN],"discovery")
        need("target" in tools[1]["inputSchema"]["required"],"explicit target")
        manifest = call(DESCRIBE,{})
        audit = Audit(home,env.hepta_root,manifest)
        replay = tests(env,lambda job,_:both(job)[0])
        need(replay==json.loads((home/"observed.json").read_text()),"original x86 decisions")
        corpus = dict(jobs=replay["jobs"],invalid_per_target=replay["invalid"],arm_actions=dict(audit.actions),
                      arm_statuses=dict(audit.statuses),unique_arm_baselines=len(audit.objects))
        sample = json.loads((home/"job.json").read_text())
        corrected = dict(sample,proposals=[sample["proposals"][0].replace("clt","cge")])
        _, good = both(corrected)
        need(good["selected"]=="external0" and good["action"]=="Replace","external")
        _, restored = both(dict(corrected,rollback=True))
        need(restored["action"]=="KeepBaseline" and restored["selected"]=="external0","rollback")
        budgets = {}
        for cap in (10,11,19,20):
            budgets[cap] = [r["action"] for r in both(dict(corrected,max_text=cap))]
        need(budgets[11]==["Replace","KeepBaseline"] and budgets[19]==budgets[11],"target-specific budget")
        contexts = []
        for n,row in ((15,[1,1,2]),(15,[1,2,1]),(13,[1,1,2])):
            _, item = both(dict(source=branch(n),objective="weighted_instructions",profile=[row]))
            contexts.append(dict(action=item["action"],source_sha256=item["source_sha256"],profile=[row],
                                 baseline=item["baseline"]["cost"]["weighted_instructions"],
                                 cheapest=min(c["cost"]["weighted_instructions"] for c in item["candidates"])))
        need([c["action"] for c in contexts]==["KeepBaseline","Replace","KeepBaseline"] and
             contexts[2]["baseline"]==contexts[2]["cheapest"],"context and ties")
        logic = stage.checked(audit.portable/"logic.hepta",
                              "b88b0f88202f9d6f75a5a476e98e50c5c2a63b5e62bc8430c8ab9ff71f747625").decode()
        _, full = both(dict(source=logic,profile=[[1,1,2,3,4,5,6]],objective="text_bytes"))
        need(not full["candidates"] and full["action"]=="KeepBaseline","no proposals")
        job = dict(source=chain(13),profile=[[1,1,2,3]],objective="text_bytes")
        both(job)
        job["source"] = chain(14)
        need(call(PLAN,dict(job,target=X64))["status"]=="ok","reference valid")
        need(call(PLAN,dict(job,target=ARM))["reason"]=="baseline_unverified","no incumbent")
        for extra in ({},{"target":"armv7"},{"target":ARM,"baseline":""},{"target":ARM,"machine":62}):
            need(call(PLAN,dict(sample,**extra))["status"]=="rejected","target contract")
    finally:
        client.close()
        need(client.process.returncode==0,"server exit")

    sample_cost = dict(baseline=good["baseline"]["cost"],external=good["candidates"][0]["cost"])
    report = dict(original=corpus,rpc=client.counter,arm_actions=dict(audit.actions),arm_statuses=dict(audit.statuses),
                  rejected=dict(rejections),llvm_mnemonics_and_links=len(audit.objects),
                  arm_replay_sha256=audit.stream.hexdigest(),sample=sample_cost,contexts=contexts,
                  budgets_x64_then_arm=budgets,executed=False)
    print(json.dumps(report,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
