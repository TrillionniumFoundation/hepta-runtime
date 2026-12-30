# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add an explicit, checked ARM64 leaf proposal to the standard six-tool backend."""
import json
import subprocess
import sys

import backend as base
from backend import (BIND,COMPARE,DESCRIBE,ENV,MIB,OBJECTIVES,PAGE,READ,ROOT,
                     Refusal,digest,limits,need)
import five
import leaf

LEAF = "hia_arm64_compare_leaf"
EXAMPLE = "HIAREG02 2 pair\nadd w0 w0 w1\nadd.lsl w0 w0 w0 1\nadd.i w0 w0 10\nret\n"


def catalog():
    tools = base.catalog()
    spec = dict(next(t for t in tools if t["name"]==COMPARE)["inputSchema"]["properties"])
    del spec["candidate"]
    spec["plan"] = dict(type="string",minLength=1,maxLength=4096)
    tools.append(dict(name=LEAF,description="Propose a HIAREG02 register schedule for one pure function. "
                      "Compare actual machine returns to Core before selecting. No execution.",
                      inputSchema=dict(type="object",properties=spec,required=list(spec),additionalProperties=False)))
    return tools


class Backend(base.Backend):
    def describe(self):
        info = super().describe()
        example = dict(info["proposals"]["example"])
        del example["candidate"]
        example.update(plan=EXAMPLE)
        info["leaf"] = dict(name=LEAF,assembler_sha256=leaf.IMAGE,example=example,
            syntax="HIAREG02 N symbol then up to 128 operations then ret. Single spaces, LF after every line. "
                   "Target is separate. One exported u32 return with N=1..6 u32 arguments in w0 onward. "
                   "Return w0. Define registers before reading, use only w0..w9. All arithmetic wraps at 32 bits. "
                   "Use unsigned decimal without leading zeros. At most 4096 ASCII bytes.",
            operations=["lit d u32","mov|not|neg d x","add|sub|mul|and|orr|eor d x y","madd d x y z",
                        "add.i|sub.i d x 0..4095","add.lsl|sub.lsl d x y 0..31","lsl d x 0..31",
                        "tst.1 x","cmp x y","sel.eq|sel.ne|sel.hs|sel.lo|sel.hi|sel.ls d x y"],
            flags="cmp compares unsigned x to y. tst.1 sets eq for low bit zero and ne otherwise. "
                  "Use sel.cc for true x, false y. Only cmp and tst.1 change flags.",
            limits="Pure acyclic baseline only. No memory, effects, recursion, ABI adapters or timing claims. "
                   "Caller and link environment must meet both ABIs. No solver or no proof keeps the baseline.")
        return info

    def emit_leaf(self,plan,target):
        need(five.TARGETS==leaf.TARGETS,"target_order")
        idx = leaf.TARGETS.index(target)
        src = plan.encode("ascii")
        wire = target.encode()+b"\n"+src
        tool = ROOT/"hia-leaf"
        need(not tool.is_symlink() and digest(tool.read_bytes())==self.pins[tool.name]==leaf.IMAGE,"leaf_image")
        child = subprocess.run(["/usr/bin/qemu-aarch64",tool],input=wire,capture_output=True,timeout=20,
                               preexec_fn=limits,env=ENV,cwd=ROOT)
        need(not child.returncode and not child.stderr,"leaf_assembly")
        obj = child.stdout
        name,arity,off,text,_ = leaf.inspect(obj,idx,plan)
        key = digest(obj)
        areas = dict(artifact=dict(offset=0,bytes=len(obj),sha256=key),
                     text=dict(offset=off,bytes=len(text),sha256=digest(text)))
        return obj,dict(status="ok",sha256=key,source_sha256=digest(src),wire_sha256=digest(wire),
                        assembler_sha256=leaf.IMAGE,target=target,format=five.FORMATS[idx],dialect="HIAREG02",
                        functions=1,exports=1,public=[name],public_list_complete=True,areas=areas,arity=arity,
                        artifact_execution=False,program_proved=False,page_bytes=PAGE,recorded_bytes=False,ledgers={})

    def propose(self,args):
        target = args["target"]
        src = args["source"].encode()
        need(len(src)<=65536 and src.startswith((b"hia-asm.v1 ",b"hia-asm.v2 ")),"text")
        obj,base = self.emit(args["source"],target)
        decision = dict(action="KeepBaseline",reason="candidate_rejected",proof="none",speed_measured=False,
                        baseline_sha256=base["sha256"],baseline_source=digest(src),
                        baseline_assembler=base["assembler_sha256"],candidate_assembler=leaf.IMAGE,
                        candidate_source=digest(args["plan"].encode()),objective=args["objective"],
                        minimum_saving=args["minimum_saving"],frontend_sha256=self.pins["hia-front"])
        base["decision"] = decision
        try:
            alt,other = self.emit_leaf(args["plan"],target)
            decision.update(candidate_sha256=other["sha256"],reason="unsupported_interface")
            if base["exports"]!=1 or base["public"]!=other["public"]:
                return obj,base
            decision["reason"] = "unproved"
            core = self.guest(ROOT/"hia-front",src)
            need(0<len(core)<=262144,"core")
            decision["core_sha256"] = digest(core)
            packet = json.dumps(dict(core=json.loads(core),original=obj.hex(),candidate=alt.hex(),plan=args["plan"],
                                     target=five.TARGETS.index(target),input=digest(src)),separators=(",",":")).encode()
            need(len(packet) <= 2*MIB,"wire")
            decision.update(request_id=digest(packet),reason="proof_unavailable")
            child = subprocess.run([sys.executable,"-IB",ROOT/"leaf_worker.py"],cwd=ROOT,input=packet,
                                   capture_output=True,timeout=19,env=ENV)
            need(not child.stderr and not child.returncode and len(child.stdout)<=4096,"worker")
            check = json.loads(child.stdout)
            need(check["request_id"] == digest(packet),"response")
        except (ValueError,TypeError,KeyError,IndexError,RecursionError,OSError,subprocess.TimeoutExpired):
            return obj,base
        decision.update(verification=check,reason="unproved")
        if check["status"] == "different":
            decision.update(proof="counterexample",reason="counterexample")
        if check["status"] != "proved":
            return obj,base
        values = {}
        for name,rec in (("baseline",base),("candidate",other)):
            values[name] = dict(text_bytes=rec["areas"]["text"]["bytes"],
                                artifact_bytes=rec["areas"]["artifact"]["bytes"],
                                stack_bytes=check[name]["machine"]["peak_stack"])
        gains = {k:values["baseline"][k]-values["candidate"][k] for k in values["baseline"]}
        decision.update(proof="pure_u32_return",reason="explicit_baseline",bytes=values,savings=gains)
        objective = args["objective"]
        if objective == "baseline":
            return obj,base
        if gains[objective] < args["minimum_saving"]:
            decision["reason"] = "below_threshold"
            return obj,base
        if gains["stack_bytes"] < 0:
            decision["reason"] = "stack_growth"
            return obj,base
        decision.update(action="SelectCandidate",reason="proved_saving")
        other["decision"] = decision
        return alt,other
