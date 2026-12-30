# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""No object execution. On missing proof or unmet budget keep the original assembly."""
from hashlib import sha256
import json
from pathlib import Path
import re
import resource
import subprocess
import sys

import binding
import five

ROOT = Path(__file__).resolve().parent
ENV = {"PATH":"/usr/bin:/bin","LC_ALL":"C"}
REGISTRY = {"hepta":"e002d4b9803731a735f962b4e4e77e247708eddf9c9c24bb056de64c0319c85e",
            "runtime":"9f6032ea5a4a2f01d22feaae050e218c36cb0d1418fcf1add5b9e622300daa1a"}
MIB = 1 << 20
PAGE = 4096
DESCRIBE = "hia_cross_describe"
OBJECT = "hia_arm64_target_object"
LINUX = "hia_arm64_object"
COMPARE = "hia_arm64_compare_sources"
BIND = "hia_arm64_bind_entry"
READ = "hia_cross_read"
OBJECTIVES = ("baseline","text_bytes","artifact_bytes","stack_bytes")


def digest(raw):
    return sha256(raw).hexdigest()


def limits():
    for key,amount in ((resource.RLIMIT_CORE,0),(resource.RLIMIT_CPU,20),(resource.RLIMIT_AS,2<<30),
                       (resource.RLIMIT_FSIZE,8<<20),(resource.RLIMIT_STACK,8<<20)):
        resource.setrlimit(key,(amount,amount))


class Refusal(ValueError):
    pass


def need(ok,code):
    if not ok:
        raise Refusal(code)


def catalog():
    sha = dict(type="string",pattern="^[0-9a-f]{64}$")
    linux = dict(type="string",enum=[five.TARGETS[0]])
    target = dict(type="string",enum=list(five.TARGETS))
    src = dict(type="string",minLength=1,maxLength=MIB)
    text = dict(src,maxLength=65536)
    def tool(name,description,**args):
        return dict(name=name,description=description,inputSchema=dict(type="object",properties=args,
                    required=list(args),additionalProperties=False))
    return [
        tool(DESCRIBE,"Discover the exact HIA dialect, targets, ABI, source examples and proof limits."),
        tool(OBJECT,"Assemble one HIA unit for one ARM64 platform. Read object and text with hia_cross_read.",
             source=src,target=target),
        tool(LINUX,"Linux AArch64 ELF spelling of hia_arm64_target_object.",source=src,target=linux),
        tool(COMPARE,"Submit an explicit HIA rewrite. Check both final objects against both Core returns. "
             "Select only with proof and the requested savings. No execution or deployment.",
             source=text,candidate=text,target=target,objective=dict(type="string",enum=list(OBJECTIVES)),
             minimum_saving=dict(type="integer",minimum=1,maximum=MIB)),
        tool(BIND,"Give a registered private f0 one public name in a new Linux object after ABI review.",
             source=src,target=linux,original_sha256=sha,entry=dict(type="string",enum=["f0"]),
             alias=dict(type="string",pattern="^hia_[a-z0-9_]{1,59}$"),
             available_stack=dict(type="integer",minimum=binding.STACK,maximum=(1<<53)-1)),
        tool(READ,"Read an aligned page from the current generation only.",
             generation=dict(type="integer",minimum=1),area=dict(type="string",enum=["artifact","text"]),
             sha256=sha,offset=dict(type="integer",minimum=0,multipleOf=PAGE))]


class Backend:
    def __init__(self,pins):
        self.pins = pins
        self.index = json.loads((ROOT/"platforms.json").read_bytes())
        self.approved = {(src,row[0][0]) for src,row in self.index.items()}
        self.approved.add((binding.PROBE,binding.TEST_OBJECT))

    def guest(self,tool,wire):
        need(tool.parent == ROOT and tool.name in ("hia-target","hia-bind","hia-front"),"unknown_tool")
        need(not tool.is_symlink() and digest(tool.read_bytes()) == self.pins[tool.name],"tool_identity")
        child = subprocess.run(["/usr/bin/qemu-aarch64",tool],input=wire,capture_output=True,timeout=30,
                               preexec_fn=limits,env=ENV,cwd=ROOT)
        need(not child.returncode and not child.stderr,"rejected_by_"+tool.name)
        return child.stdout

    def describe(self):
        sample = json.loads((ROOT/"example.json").read_bytes())
        targets = list(five.TARGETS)
        need(self.guest(ROOT/"hia-target",b"targets\n").decode().splitlines() == targets,"platforms")
        return dict(
            name=DESCRIBE,status="ok",assembler_sha256=self.pins["hia-target"],frontend_sha256=self.pins["hia-front"],
            page_bytes=PAGE,artifact_execution=False,automatic_optimization=False,installation=False,
            arm64_platforms=dict(name=OBJECT,image=self.pins["hia-target"],targets=targets,
                formats=list(five.FORMATS),example=sample["source"],ledgers=REGISTRY,
                source_bytes={t:MIB-1-len(t.encode()) for t in targets},
                grammar="Use hia-asm.v2 with explicit signatures, typed SSA, block arguments, effects "
                        "and exports. Choose checked or wrapping operators deliberately. Selected v1 and "
                        "Core JSON profiles also assemble. Combine missing helpers first.",
                delivery="Read artifact and text via hia_cross_read before the next build. "
                         "Link and test separately for the selected platform."),
            arm64_entry=dict(name=BIND,binder=binding.TOOL,example=dict(
                source=(ROOT/"probe.txt").read_text(),target=targets[0],entry="f0",alias="hia_probe",
                available_stack=binding.STACK,original_sha256=binding.TEST_OBJECT),
                abi="AAPCS64 LP64, three disjoint live spans (read,write,write) in x0:x1 x2:x3 x4:x5. "
                    "Return w0. Confirm at least 8 MiB remaining stack and preserve x16 call accounting. "
                    "Only one explicit alias on a registered Linux object. No stack measurement."),
            proposals=dict(name=COMPARE,example=sample,objectives=list(OBJECTIVES),
                limits="One exported u32 function, 1-6 u32 inputs. Pure, acyclic, supported instructions only. "
                       "Both inputs are HIA text, up to 65536 bytes each. Compare the actual assembled text "
                       "of both objects to their respective Core returns, then the Core returns to each other. "
                       "Supply a byte threshold. Unknown proof keeps the original. No runtime speed claim.",
                assumptions="Trust frontend, decoder, solver and loader. Require an aligned, sufficiently large "
                            "private stack and preservation of directly addressed code and entry offsets. "
                            "No proof of linker, unwind, library, resource availability or device behavior."))

    def emit(self,source,target):
        raw = source.encode()
        index = five.TARGETS.index(target)
        wire = target.encode()+b"\n"+raw
        need(len(wire) <= MIB and raw.lstrip().startswith((b"hia-asm.v1 ",b"hia-asm.v2 ",b"{")),"source")
        obj = self.guest(ROOT/"hia-target",wire)
        off,n,symbols = five.inspect(obj,index)
        need(symbols and len({s for s,_ in symbols if s}) == len(symbols),"symbols")
        exports = sorted(k for k,p in symbols if p)
        sid,key = digest(raw),digest(obj)
        row = self.index.get(sid)
        need(row is None or row[0][index] == key,"object_ledger")
        areas = dict(artifact=dict(offset=0,bytes=len(obj),sha256=key),
                     text=dict(offset=off,bytes=n,sha256=digest(obj[off:off+n])))
        return obj,dict(status="ok",sha256=key,source_sha256=sid,wire_sha256=digest(wire),
                        assembler_sha256=self.pins["hia-target"],target=target,format=five.FORMATS[index],
                        functions=len(symbols),exports=len(exports),public=exports[:16],
                        public_list_complete=len(exports)<=16,areas=areas,artifact_execution=False,
                        program_proved=False,page_bytes=PAGE,recorded_bytes=row is not None,
                        ledgers=row[1] if row else {},decision=dict(action="Assemble",speed_measured=False))

    def bind(self,args):
        src = args["source"].encode()
        sid,key = digest(src),args["original_sha256"]
        need((sid,key) in self.approved,"unregistered_pair")
        kind = binding.profile(src)
        need(kind in ("direct","owned"),"entry_profile")
        obj,meta = self.emit(args["source"],args["target"])
        need(meta["exports"] == 0 and meta["sha256"] == key,"entry_object")
        out,stack = binding.bind(self,ROOT/"hia-bind",self.approved,src,obj,args["alias"].encode("ascii"),
                                 args["entry"],args["available_stack"])
        text = meta["areas"]["text"]
        need(text["offset"] == 64 and digest(out[64:64+text["bytes"]]) == text["sha256"],"entry_body")
        stamp = digest(out)
        meta.update(original_sha256=key,binder_sha256=binding.TOOL,sha256=stamp,entry="f0",
                    exports=1,public=[args["alias"]],profile=kind,stack_measured=False,stack_bound=stack,
                    available_stack=args["available_stack"],cumulative_arena_bytes=4194288 if kind=="owned" else None,
                    recorded_bytes=False,ledgers={},original_ledgers=meta["ledgers"],
                    areas=dict(artifact=dict(offset=0,bytes=len(out),sha256=stamp),text=text),
                    decision=dict(action="Bind",body_unchanged=True,speed_measured=False))
        return out,meta

    def compare(self,args):
        target = args["target"]
        raw = [args[k].encode() for k in ("source","candidate")]
        need(all(len(one) <= 65536 and one.startswith((b"hia-asm.v1 ",b"hia-asm.v2 ")) for one in raw),"text")
        obj,base = self.emit(args["source"],target)
        decision = dict(action="KeepBaseline",reason="candidate_rejected",proof="none",speed_measured=False,
                        baseline_sha256=base["sha256"],baseline_source=digest(raw[0]),candidate_source=digest(raw[1]),
                        objective=args["objective"],minimum_saving=args["minimum_saving"],
                        frontend_sha256=self.pins["hia-front"])
        base["decision"] = decision
        try:
            alt,other = self.emit(args["candidate"],target)
            decision.update(candidate_sha256=other["sha256"],reason="unsupported_interface")
            if base["exports"] != 1 or other["exports"] != 1 or base["public"] != other["public"]:
                return obj,base
            decision["reason"] = "unproved"
            cores = [self.guest(ROOT/"hia-front",one) for one in raw]
            need(all(0 < len(core) <= 262144 for core in cores),"core")
            decision["core_sha256"] = [digest(core) for core in cores]
            packet = json.dumps(dict(cores=[json.loads(core) for core in cores],
                                     objects=[obj.hex(),alt.hex()],target=five.TARGETS.index(target),
                                     inputs=[digest(one) for one in raw]),separators=(",",":")).encode()
            need(len(packet) <= 2*MIB,"wire")
            decision.update(request_id=digest(packet),reason="proof_unavailable")
            child = subprocess.run([sys.executable,"-IB",ROOT/"worker.py"],cwd=ROOT,input=packet,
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
