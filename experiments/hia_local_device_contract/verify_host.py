# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh host executions over private MCP stdio. No input receipts or remote interfaces."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import json
import os
import platform
import select
import struct
import subprocess
import sys
import time

DESCRIBE,SELECT,INVOKE="hia_device_describe","hia_device_select","hia_device_invoke"
ANDROID="aarch64-linux-android"
IOS="arm64-apple-ios16.0"
ARM="aarch64-unknown-linux-gnu"
BOUNDS=dict(ttl_seconds=15,calls=4,input_bytes=256,output_bytes=256)
PROTOCOL="hia.local.mix.v1"
PACKAGE="35665aedd33d4961abfcf05136bf1aca48d21693869b02f1692fba70e1c90dac"


def need(ok,what):
    if not ok:
        raise ValueError(what)


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()


class Client:
    def __init__(self,proc):
        self.p=proc
        self.counter=0
        result=self.rpc("initialize",dict(protocolVersion="2025-06-18",capabilities={},
                          clientInfo={"name":"offline-check","version":"1"}))
        need(result["serverInfo"]["name"]=="hia-local-device-contract","wrong service")
        self.send(dict(jsonrpc="2.0",method="notifications/initialized",params={}))
        names=[x["name"] for x in self.rpc("tools/list",{})["tools"]]
        need(names==[DESCRIBE,SELECT,INVOKE],"tool inventory")
        self.info=self.call(DESCRIBE,{})
        self.local=self.info["current_host"]
        self.profiles=self.info["profiles"]
        self.host=self.profiles[self.local]
        need(self.info["version"]==PROTOCOL and self.host["package_sha256"]==PACKAGE,"contract")
        need(self.info["network"] is False and self.info["mobile_execution"] is False,"scope")
        need(self.profiles[ANDROID]["object_sha256"]==self.profiles[ARM]["object_sha256"],
             "shared ARM ELF")

    def send(self,msg):
        self.p.stdin.write(canonical(msg)+b"\n")
        self.p.stdin.flush()

    def receive(self):
        need(select.select([self.p.stdout],[],[],10)[0],"timeout")
        line=self.p.stdout.readline(16385)
        need(0<len(line)<=16384,"reply size")
        return json.loads(line)

    def rpc(self,method,params):
        self.counter+=1
        self.send(dict(jsonrpc="2.0",id=self.counter,method=method,params=params))
        msg=self.receive()
        need(msg.get("id")==self.counter and msg.get("jsonrpc")=="2.0" and "result" in msg,"RPC")
        return msg["result"]

    def call(self,name,args,denial=None):
        reply=self.rpc("tools/call",dict(name=name,arguments=args))
        out=reply["structuredContent"]
        need(json.loads(reply["content"][0]["text"])==out and
             reply["isError"] is (denial is not None),"tool envelope "+str(out.get("reason")))
        if denial:
            need(out["status"]=="rejected" and out["reason"]==denial and
                 not set(out)&{"value","output_hex","result_sha256"},"unexpected refusal "+denial)
        else:
            need(out["status"]=="ok","success")
        return out

    def offer(self,target=None,**extra):
        req=dict(action="select",version=PROTOCOL,profile=self.profiles[target or self.local],limits=BOUNDS)
        req.update(extra)
        return req

    def request(self,selection,i=1,**kwargs):
        req=dict(selection=selection,target=self.local,ordinal=i,input_hex="0a",output_hex="80",
                 mask=0x123410fe,seed=0xfffffffd)
        req.update(kwargs)
        return req


@contextmanager
def session(live,enable=False):
    argv=[sys.executable,"-IBS",live/"server.py"]
    if enable:
        argv.append("--allow-host-mix")
    with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          env={"LC_ALL":"C","PATH":""},cwd=live) as p:
        try:
            yield Client(p)
        finally:
            p.stdin.close()
            need(p.wait(timeout=10)==0 and not p.stderr.read(),"service exit")


def run(live):
    denials={}
    samples=[]
    def reject(label,name,args,reason):
        denials[label]=reason
        return c.call(name,args,reason)

    def invoke(s,i,a,b,mask,seed,origin=None):
        selected=s["selection"]
        req=c.request(selected,i,input_hex=a.hex(),output_hex=b.hex(),mask=mask,seed=seed)
        out=c.call(INVOKE,req)
        need(out["origin"]=="local_host_native" and out["execution_target"]==c.local and
             out["profile"]==c.host and out["fallback_from"]==origin and
             out["mobile_execution"] is False and out["network"] is False,"provenance")
        need(out["selection"]==selected and out["ordinal"]==i and
             out["remaining"]==s["limits"]["calls"]-i,"selection binding")
        n=min(len(a),len(b))
        prefix=bytes((y+(x^(mask&255)))&255 for x,y in zip(a,b))
        value=(seed+sum(prefix))&0xffffffff
        output=prefix+b[n:]
        frame=struct.pack("<HHII",len(a),len(b),mask,seed)+a+b
        result=struct.pack("<Q",value)+output
        need(out["output_hex"]==output.hex() and out["value"]==value and out["status_word"]==0
             and out["frame_sha256"]==digest(frame) and out["result_sha256"]==digest(result),
             "actual HIA return or output differs")
        samples.append([digest(frame),digest(result)])
        return out

    with session(live) as c:
        need(c.info["callable_targets"]==[],"default deny")
        reject("default",SELECT,c.offer(),"operator_disabled")
        reject("enable_through_rpc",SELECT,{"action":"allow"},"action")
    fallbacks=[]
    with session(live,True) as c:
        need(c.info["callable_targets"]==[c.local],"one enabled target")
        c.p.stdin.write(b"x"*16385+b"\n")
        c.p.stdin.flush()
        need(c.receive()["error"]["code"]==-32600,"line limit")
        denials["oversized_line"]="input_limit"
        reject("no_selection",INVOKE,c.request(1),"no_selection")
        reject("version",SELECT,c.offer(version="hia.local.mix.v2"),"version")
        reject("path",SELECT,c.offer(path="unused"),"arguments")
        reject("automatic_target",SELECT,c.offer(profile=dict(c.host,target="auto")),"unknown_target")
        for k in ("package_sha256","object_sha256","source_sha256","function_sha256","function","core","abi"):
            reject(k,SELECT,c.offer(profile=dict(c.host,**{k:"different"})),"identity")
        for k,v in (("calls",5),("ttl_seconds",31),("input_bytes",257),("output_bytes",True)):
            reject(k,SELECT,c.offer(limits=dict(BOUNDS,**{k:v})),"limits")
        miss=reject("arm_elf",SELECT,c.offer(ARM),"target_unavailable")
        reject("no_silent_substitution",SELECT,c.offer(),"explicit_fallback_required")
        reject("stale_fallback",SELECT,c.offer(fallback_of=miss["refusal"]),"fallback_reference")
        for mobile in (ANDROID,IOS):
            miss=reject(mobile,SELECT,c.offer(mobile),"target_unavailable")
            need(miss["execution"] is False and miss["host_alternative"]==c.local,"offline result")
            reject("cannot_invoke_"+mobile,INVOKE,c.request(miss["refusal"]),"no_selection")
            approved=c.call(SELECT,c.offer(fallback_of=miss["refusal"]))
            sample=invoke(approved,1,b"\x00\x80\xff",b"\xf1\x0c\x4d\xa8",255,0xfffffff0,mobile)
            fallbacks.append(dict(requested=mobile,executed=sample["execution_target"],
                                  origin=sample["origin"],result=sample["result_sha256"],
                                  value=sample["value"],output_hex=sample["output_hex"]))
        first=c.call(SELECT,c.offer())
        second=c.call(SELECT,c.offer(limits=dict(BOUNDS,calls=2,input_bytes=2,output_bytes=3)))
        n=second["selection"]
        reject("selection_replaced",INVOKE,c.request(first["selection"]),"stale")
        for key,value,reason in (("ordinal",2,"ordinal"),("target",IOS,"target"),
                  ("input_hex","000000","buffer"),("output_hex","01020304","buffer"),
                  ("mask",True,"u32"),("seed",2**32,"u32"),("source","unused","arguments")):
            reject(key,INVOKE,c.request(n,**{key:value}),reason)
        example=invoke(second,1,b"\x01\x80",b"\x7f\xfe\xc0",0x123400ff,0xffffffff)
        reject("duplicate",INVOKE,c.request(n),"ordinal")
        invoke(second,2,b"",b"",0,0)
        reject("budget",INVOKE,c.request(n,3),"quota")
        for group in range(12):
            selected=c.call(SELECT,c.offer())
            for idx in range(4):
                j=group*4+idx
                a_len=(0,1,4,127,255,256)[j%6]
                b_len=(0,1,3,4,127,128,255,256)[j//6]
                a=bytes((73*k+17*j)&255 for k in range(a_len))
                b=bytes((131*k+5*j)&255 for k in range(b_len))
                invoke(selected,idx+1,a,b,(0xdeadbeef+j*631)&0xffffffff,(0xffffffff-j)&0xffffffff)
        c.call(SELECT,dict(action="cancel"))
        reject("cancel",INVOKE,c.request(selected["selection"]),"no_selection")
        exp=c.call(SELECT,c.offer(limits=dict(BOUNDS,ttl_seconds=1)))
        time.sleep(1.05)
        reject("deadline",INVOKE,c.request(exp["selection"]),"expired")
        open_slot=c.call(SELECT,c.offer())
        c.call(SELECT,dict(action="revoke"))
        reject("revoke_call",INVOKE,c.request(open_slot["selection"]),"operator_disabled")
        reject("revoke_open",SELECT,c.offer(),"operator_disabled")
        need(c.call(DESCRIBE,{})["callable_targets"]==[],"revoked inventory")
    with session(live,True) as c:
        active=c.call(SELECT,c.offer())
        c.call(SELECT,dict(action="disconnect"))
        reject("connection_ended",INVOKE,c.request(active["selection"]),"disconnected")
        reject("cannot_reconnect",SELECT,c.offer(),"disconnected")
    with session(live) as c:
        reject("fresh_process",INVOKE,c.request(1),"operator_disabled")
    return dict(schema="hia.local.device-check.v1",scope="fresh native host only",host=c.local,
                host_profile=c.host,connected_phones=0,network=False,native_calls=len(samples),
                ordered_io_sha256=digest(canonical(samples)),example=example,fallbacks=fallbacks,
                rejections=denials)


if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("verify_host.py INSTALLATION")
    print(json.dumps(run(Path(sys.argv[1]).resolve()),sort_keys=True,indent=2))
