# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private local stdio adapter. No device discovery, remote transport, code input or authentication."""
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
from time import monotonic_ns

ROOT=Path(__file__).resolve().parent
INSTALLED="APPROVED_INSTALLATION_DIGEST"
BRIDGE="fb340b9740e70dd454f0431f7b3fc4ec64597104ec595f11719b5c33a24b5ac1"
HOSTS={("Linux","x86_64"):"x86_64-unknown-linux-gnu",("Darwin","arm64"):"arm64-apple-macos13"}
VERSION="hia.local.mix.v1"
DESCRIBE,SELECT,INVOKE="hia_device_describe","hia_device_select","hia_device_invoke"
WORKER=ROOT/"mix-worker"
LINE=16384
LIMITS=dict(input_bytes=256,output_bytes=256,ttl_seconds=30,calls=4)


class Reject(ValueError):
    pass


def need(ok,reason):
    if not ok:
        raise Reject(reason)


def integer(n,low,high):
    return type(n) is int and low<=n<=high


def uint(limit,low=1):
    return {"type":"integer","minimum":low,"maximum":limit}


def load_bridge():
    need(sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site,"python3 -IBS required")
    st=ROOT.stat()
    need(st.st_uid==os.getuid() and not st.st_mode&0o077,"private directory required")
    file=ROOT/"transport.py"
    need(not file.is_symlink() and sha256(file.read_bytes()).hexdigest()==BRIDGE,"bridge_identity")
    sys.path.insert(0,str(ROOT))
    import transport as bridge
    bridge.verify(file,BRIDGE)
    bridge.verify(ROOT/"installed.json",INSTALLED)
    info=json.loads((ROOT/"installed.json").read_text())
    need(info["target"]==HOSTS.get((platform.system(),platform.machine())),"local_target")
    bridge.verify(WORKER,info["worker_sha256"])
    bridge.DESCRIBE,bridge.ASSEMBLE,bridge.READ=DESCRIBE,SELECT,INVOKE
    schema=bridge.schema
    descriptor=schema({k:{"type":"string"} for k in info["profiles"][info["target"]]})
    values={"type":"string","pattern":"^(?:[0-9a-f]{2}){0,256}$"}
    bridge.TOOLS=[
        {"name":DESCRIBE,"description":"List package objects and the only local host. Mobile targets are offline.",
         "inputSchema":schema({})},
        {"name":SELECT,"description":"Select an explicit target and bounded session, or cancel, revoke or disconnect. "
         "Only a new explicit selection can opt into local fallback after a target refusal.",
         "inputSchema":{"type":"object","oneOf":[schema({
            "action":{"const":"select"},"version":{"const":VERSION},"profile":descriptor,
            "limits":schema({key:uint(cap) for key,cap in LIMITS.items()}),
            "fallback_of":uint(2**31-1)},["action","version","profile","limits"]),
            schema({"action":{"enum":["cancel","revoke","disconnect"]}})]}},
        {"name":INVOKE,"description":"Run the selected fixed mix_bytes function on this host. Supply only data.",
         "inputSchema":schema({"selection":uint(2**31-1),"target":{"type":"string"},
             "ordinal":uint(4),"input_hex":values,"output_hex":values,"mask":uint(2**32-1,0),
             "seed":uint(2**32-1,0)})}]
    return bridge,info


def execute(bridge,info,src,dst,mask,seed):
    bridge.verify(WORKER,info["worker_sha256"])
    frame=struct.pack("<HHII",len(src),len(dst),mask,seed)+src+dst
    p=subprocess.run([WORKER],input=frame,capture_output=True,timeout=3,
                     cwd=ROOT,env={"LC_ALL":"C","PATH":""})
    need(p.returncode==0 and not p.stderr and len(p.stdout)==8+len(dst),"native_result")
    value=struct.unpack_from("<Q",p.stdout)[0]
    output=p.stdout[8:]
    expected=bytearray(dst)
    for i in range(min(len(src),len(dst))):
        expected[i]=(expected[i]+(src[i]^(mask&255)))&255
    need(value==(seed+sum(expected[:len(src)]))&0xffffffff and output==expected,"reference_mismatch")
    return dict(output_hex=output.hex(),value=value,status_word=value>>32,
                frame_sha256=bridge.digest(frame),result_sha256=bridge.digest(p.stdout))


class Session:
    def __init__(self,bridge,info,allowed):
        self.b=bridge
        self.info=info
        self.local=info["target"]
        self.allowed=allowed
        self.state=0
        self.serial=0
        self.closed=False
        self.active=None
        self.retry=None

    def process(self,msg):
        # Reuse the original handshake, JSON-RPC envelope, request-ID and tools/list handling.
        result=self.b.Session.process(self,msg)
        if result and "result" in result and "serverInfo" in result["result"]:
            result["result"]["serverInfo"]={"name":"hia-local-device-contract","version":"1.0.0"}
        return result

    def describe(self,args):
        need(args=={},"arguments")
        return dict(version=VERSION,current_host=self.local,limits=LIMITS,line_bytes=LINE,
                    operator_enabled=self.allowed,disconnected=self.closed,network=False,
                    mobile_execution=False,profiles=self.info["profiles"],
                    callable_targets=[self.local] if self.allowed and not self.closed else [],
                    scope="One private process. Counters correlate requests, never grant authority. "
                          "Only explicit host selection executes. No automatic fallback or replay.")

    def ready(self):
        need(not self.closed,"disconnected")
        need(self.allowed,"operator_disabled")

    def select(self,args):
        action=args.get("action")
        if action in ("cancel","revoke","disconnect"):
            need(set(args)=={"action"},"arguments")
            self.active=self.retry=None
            if action=="revoke":
                self.allowed=False
            if action=="disconnect":
                self.closed=True
                self.allowed=False
            return dict(action=action,selection_valid=False,disconnected=self.closed,
                        operator_enabled=self.allowed)
        need(action=="select","action")
        prior=self.retry
        self.active=self.retry=None
        self.ready()
        need(set(args) in ({"action","version","profile","limits"},
                            {"action","version","profile","limits","fallback_of"}),"arguments")
        need(args["version"]==VERSION,"version")
        p=args["profile"]
        need(type(p) is dict and type(p.get("target")) is str,"profile")
        target=p["target"]
        need(target in self.info["profiles"],"unknown_target")
        need(p==self.info["profiles"][target],"identity")
        limits=args["limits"]
        need(type(limits) is dict and set(limits)==set(LIMITS)
             and all(integer(limits[k],1,v) for k,v in LIMITS.items()),"limits")
        self.serial+=1
        need(self.serial<2**31,"counter_limit")
        now=monotonic_ns()
        if prior and target==self.local and now<prior["deadline"]:
            need("fallback_of" in args,"explicit_fallback_required")
        if "fallback_of" in args:
            need(prior is not None and integer(args["fallback_of"],1,2**31-1)
                 and args["fallback_of"]==prior["refusal"] and target==self.local
                 and now<prior["deadline"],"fallback_reference")
        if target!=self.local:
            self.retry=dict(refusal=self.serial,target=target,
                            deadline=now+limits["ttl_seconds"]*10**9)
            return dict(status="rejected",reason="target_unavailable",requested_target=target,
                        refusal=self.serial,host_alternative=self.local,execution=False)
        origin=prior["target"] if "fallback_of" in args else None
        self.active=dict(selection=self.serial,profile=p,limits=limits,ordinal=1,
                         deadline=now+limits["ttl_seconds"]*10**9,fallback_from=origin)
        return dict(selection=self.serial,profile=p,limits=limits,first_ordinal=1,
                    fallback_from=origin,execution=False)

    def invoke(self,args):
        self.ready()
        current=self.active
        need(current is not None,"no_selection")
        if monotonic_ns()>=current["deadline"]:
            self.active=None
            raise Reject("expired")
        need(set(args)=={"selection","target","ordinal","input_hex","output_hex","mask","seed"},
             "arguments")
        need(integer(args["selection"],1,2**31-1) and args["selection"]==current["selection"],"stale")
        need(args["target"]==self.local,"target")
        lim=current["limits"]
        need(current["ordinal"]<=lim["calls"],"quota")
        need(integer(args["ordinal"],1,4) and args["ordinal"]==current["ordinal"],"ordinal")
        for name in ("input","output"):
            value=args[name+"_hex"]
            need(type(value) is str and len(value)<=2*lim[name+"_bytes"]
                 and re.fullmatch(r"(?:[0-9a-f]{2})*",value),"buffer")
        need(all(integer(args[k],0,2**32-1) for k in ("mask","seed")),"u32")
        current["ordinal"]+=1
        # Any native failure consumes the attempt and closes the selection.
        self.active=None
        result=execute(self.b,self.info,bytes.fromhex(args["input_hex"]),bytes.fromhex(args["output_hex"]),
                       args["mask"],args["seed"])
        need(monotonic_ns()<current["deadline"],"expired_after_call")
        self.active=current
        return dict(origin="local_host_native",execution_target=self.local,mobile_execution=False,
                    network=False,profile=current["profile"],selection=current["selection"],
                    ordinal=args["ordinal"],remaining=lim["calls"]-args["ordinal"],
                    fallback_from=current["fallback_from"],**result)

    def call(self,name,args):
        try:
            need(type(args) is dict,"arguments")
            result={DESCRIBE:self.describe,SELECT:self.select,INVOKE:self.invoke}[name](args)
            result.setdefault("status","ok")
        except Reject as ex:
            result=dict(status="rejected",reason=str(ex))
        except (OSError,RuntimeError,subprocess.SubprocessError,ValueError):
            result=dict(status="rejected",reason="local_unavailable")
        return {"structuredContent":result,"content":[{"type":"text","text":self.b.dumps(result)}],
                "isError":result["status"]!="ok"}


def main():
    if sys.argv[1:] not in ([],["--allow-host-mix"]):
        raise SystemExit("unsupported local option")
    bridge,info=load_bridge()
    session=Session(bridge,info,len(sys.argv)==2)
    try:
        while True:
            line=sys.stdin.buffer.readline(LINE+1)
            if not line:
                break
            if len(line)>LINE:
                while line and not line.endswith(b"\n"):
                    line=sys.stdin.buffer.readline(LINE+1)
                reply=bridge.failure(None,-32600,"Input limit")
            else:
                try:
                    msg=json.loads(line.decode("utf-8"),object_pairs_hook=bridge.unique,
                                   parse_constant=bridge.reject_number)
                except (ValueError,RecursionError):
                    reply=bridge.failure(None,-32700,"Parse error")
                else:
                    reply=session.process(msg)
            if reply is not None:
                print(bridge.dumps(reply),flush=True)
    finally:
        session.active=session.retry=None
        session.closed=True


if __name__=="__main__":
    main()
