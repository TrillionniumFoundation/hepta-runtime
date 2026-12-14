# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private HSIX and owned-coordinator controls over actual native producer data."""
import struct
NONE=(1<<64)-1
U=lambda b,a:struct.unpack_from("<Q",b,a)[0]
def controls(original):
    seeds={x["label"]:x for x in original};out=[]
    def add(label,seed="minimal",changes=(),byte_changes=(),cut=None,phase=14,error=3,capacity=4096,workspace=256,retain=False,vm=True):
        base=seeds[seed];data=bytearray(base["input"])
        for at,value in changes:struct.pack_into("<Q",data,at,value)
        for at,value in byte_changes:data[at:at+len(value)]=value
        if cut is not None:data=data[:cut]
        code=0 if phase==0 else (phase<<16)|(error&65535)
        out.append({"label":"private-"+label,"input":bytes(data),"reference":base["reference"] if retain else b"",
            "code":code,"work_code":error,"capacity":capacity,"workspace":workspace,"vm":vm,"original_reference":False})
    for n in (0,7,8,63,127,255,448,703):add("truncated-"+str(n),cut=n,error=2)
    for at,value in [(0,0),(8,2),(16,0),(24,0),(24,2)]:
        add("header-%d-%d"%(at,value),changes=[(at,value)])
    for at,value in [(32,2),(40,1),(48,1),(32,1),(40,4294967296),(48,4294967296)]:
        add("position-%d-%d"%(at,value),changes=[(at,value)],error=4)
    for at,value in [(56,1),(64,257),(72,191),(80,449),(88,255)]:
        add("layout-"+str(at),changes=[(at,value)],error=5)
    for at in range(96,256,8):add("reserved-"+str(at),changes=[(at,1)],error=5)
    for at,value in [(0,0),(8,2),(16,0),(24,8388609),(32,4),(40,1),(48,0),(48,257),(56,1),(64,0),(128,NONE)]:
        add("request-"+str(at)+"-"+str(value),changes=[(256+at,value)],error=6)
    for at,value in [(0,0),(8,1),(16,1),(24,1),(32,1),(40,1)]:
        add("smix-contract-"+str(at),changes=[(448+at,value)],error=7)
    for at in range(168,256,8):add("smix-reserved-"+str(at),changes=[(448+at,1)],error=7)
    for at,value in [(48,16385),(56,16385),(64,200001),(72,257),(80,258),(88,1000001),(160,2)]:
        add("smix-budget-"+str(at),changes=[(448+at,value)],error=8)
    for at,value in [(96,255),(104,257),(112,257),(120,257),(128,257),(136,1)]:
        add("smix-tables-"+str(at),changes=[(448+at,value)],error=9)
    raw=seeds["utf16-boundaries"]["input"];base=448;s=base+256
    pool=base+U(raw,base+128)
    add("pool-utf8","utf16-boundaries",byte_changes=[(pool,b"\xff")],error=10)
    for at,value in [(16,NONE),(16,0),(16,U(raw,88)+1),(24,NONE),(32,0),(32,1000001),(40,NONE)]:
        add("content-bounds-"+str(at)+"-"+str(value),"utf16-boundaries",[(s+at,value)],error=11)
    add("line-total","utf16-boundaries",[(base+88,0)],error=11)
    # More declared lines leave room for native indexing but disagree afterward.
    lines=U(raw,s+32)
    add("native-content-lines","utf16-boundaries",[(s+32,lines+1),(base+88,lines+1)],error=15)
    add("native-content-units","utf16-boundaries",[(s+40,0)],error=16)
    add("short-native-content-index","utf16-boundaries",[(s+32,lines-1),(base+88,lines-1)],phase=7,error=224)
    mapping=base+U(raw,base+112)
    add("native-query-invalid-row","utf16-boundaries",[(mapping,4294967295)],error=12)
    for at,value in [(48,2),(56,1),(64,0),(104,1)]:
        add("report-source-"+str(at),"utf16-boundaries",[(s+at,value)],phase=9,error=225)
    raw=seeds["complex-source-page"]["input"];mapping=448+U(raw,448+112)
    add("report-invalid-map-no-query","complex-source-page",[(mapping+16,U(raw,448+48))],phase=9,error=225)
    for capacity in (0,31,32+len(seeds["minimal"]["reference"])-1):
        add("output-capacity-"+str(capacity),phase=9,error=224,capacity=capacity)
    for workspace in (0,255):add("workspace-"+str(workspace),error=1,workspace=workspace)
    add("exact-output-capacity",phase=0,error=0,retain=True,capacity=32+len(seeds["minimal"]["reference"]))
    large=bytes((32<<20)+1)
    out.append({"label":"private-over-32mib-hsix","input":large,"reference":b"","code":(14<<16)|2,
        "work_code":2,"capacity":4096,"workspace":256,"vm":False,"original_reference":False})
    assert len({x["label"] for x in out})==len(out)
    return out
