# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private-carrier controls derived only from actual native input packets."""
import struct
NONE=(1<<64)-1
U=lambda b,a:struct.unpack_from("<Q",b,a)[0]
def controls(original):
    seeds={c["label"]:c for c in original};result=[]
    def add(label,seed="minimal",changes=(),bytes_changes=(),cut=None,code=225,capacity=None,workspace=8192,retain=False):
        base=seeds[seed];data=bytearray(base["input"])
        for at,value in changes:struct.pack_into("<Q",data,at,value)
        for at,value in bytes_changes:data[at:at+len(value)]=value
        if cut is not None:
            data=data[:cut]
            if len(data)>=24:struct.pack_into("<Q",data,16,len(data))
        result.append({"label":"private-"+label,"input":bytes(data),"reference":base["reference"] if retain else b"",
            "code":code,"capacity":capacity if capacity is not None else 4096,"workspace":workspace,
            "vm":True,"original_reference":False})
    for n in (0,1,7,8,15,23,63,127,255,256,511):
        add("truncated-"+str(n),cut=n)
    for at,value in [(0,0),(8,2),(16,0),(24,0),(24,2),(32,2),(40,1),(48,1),
        (56,1),(64,0),(64,257),(64,NONE),(72,191),(80,0),(88,255),(96,0),(104,31),
        (112,256),(120,64),(128,256),(136,1)]:
        add("header-%d-%d"%(at,value),changes=[(at,value)])
    for at in range(144,256,8):add("reserved-"+str(at),changes=[(at,1)])
    raw=seeds["minimal"]["input"];r,a,m=U(raw,64),U(raw,80),U(raw,96)
    for at,value in [(0,0),(8,2),(16,0),(24,8388609),(32,4),(40,1),(48,0),(48,257),(56,1),(64,0),(128,NONE)]:
        add("request-%d-%d"%(at,value),changes=[(r+at,value)])
    for at,value in [(0,0),(8,1),(16,1),(24,1),(32,1),(40,1),(48,16385),(56,16385),
        (64,200001),(72,257),(80,258),(88,1000001),(96,255),(104,257),(112,257),(120,257),
        (128,257),(136,1),(144,0),(152,1),(160,2)]:
        add("smix-%d-%d"%(at,value),changes=[(a+at,value)])
    for at in range(168,256,8):add("smix-reserved-"+str(at),changes=[(a+at,1)])
    for at,value in [(0,0),(8,1),(16,200001),(16,1),(24,1)]:
        add("map-header-%d-%d"%(at,value),changes=[(m+at,value)])
    raw=seeds["utf16-boundaries"]["input"]
    a,m,q,d=U(raw,80),U(raw,96),U(raw,112),U(raw,128);s=a+256
    for at,value in [(0,0),(8,16385),(16,NONE),(24,NONE),(32,0),(40,NONE),(48,2),
        (56,1),(64,0),(72,16385),(80,1),(88,0),(96,137),(104,1)]:
        add("source-%d-%d"%(at,value),"utf16-boundaries",[(s+at,value)])
    for at,value in [(0,0),(8,63),(16,0),(24,191)]:
        add("descriptor-"+str(at),"utf16-boundaries",[(d+at,value)])
    index,identity=U(raw,d),U(raw,d+16)
    for at,value in [(0,0),(8,2),(16,0),(16,1000001),(24,NONE),(32,0),(40,1),(48,1),(56,0),(64,1),(72,NONE),(80,6)]:
        add("content-index-%d-%d"%(at,value),"utf16-boundaries",[(index+at,value)])
    for at,value in [(16,0),(24,U(raw,identity+24)+1),(32,1),(40,1),(56,1),(64,0)]:
        add("content-hash-"+str(at),"utf16-boundaries",[(identity+at,value)])
    for at,value in [(0,0),(8,1),(16,3),(24,1),(32,0),(40,0),(48,2),(56,1),(64,1)]:
        add("query-"+str(at),"utf16-boundaries",[(q+at,value)])
    for at,value in [(40,0),(40,4294967296),(48,4294967296)]:
        add("query-input-%d-%d"%(at,value),"utf16-boundaries",[(at,value)])
    sm=a+U(raw,a+112)
    for at,value in [(0,4294967295),(8,4294967296),(16,1),(24,4294967295),(32,4294967295),(40,0)]:
        add("map-coordinate-%d-%d"%(at,value),"utf16-boundaries",[(m+32+at,value),(sm+at,value)])
    add("map-unmapped-inconsistent","utf16-boundaries",[(m+48,NONE),(sm+16,NONE)])
    add("smix-smap-row-mismatch","utf16-boundaries",[(sm+8,U(raw,sm+8)+1)])
    parallel=a+U(raw,a+120)
    add("mapping-section-pointer","utf16-boundaries",[(parallel,0)])
    add("mapping-section-length","utf16-boundaries",[(parallel+8,137)])
    path=a+U(raw,parallel)
    for label,at,replacement in [("prefix",path,b"?"),("negative",path+10,b"-"),
        ("out-of-range",path+10,b"999"),("suffix",path+12,b"z")]:
        add("section-"+label,"utf16-boundaries",bytes_changes=[(at,replacement)])
    add("pool-invalid-utf8","utf16-boundaries",bytes_changes=[(a+U(raw,s),b"\xff")])
    raw=seeds["complex-names"]["input"];a=U(raw,80);name=a+U(raw,a+104)
    for at,value in [(0,0),(8,16385),(16,1),(24,1),(32,0),(40,137)]:
        add("name-%d-%d"%(at,value),"complex-names",[(name+at,value)])
    # The first complex source has no embedded content.
    d=U(raw,128);s=a+256
    add("absent-content-metadata","complex-names",[(s+32,1)])
    add("absent-content-descriptor","complex-names",[(d,256)])
    raw=seeds["root-regular"]["input"];a=U(raw,80)
    add("regular-with-sections","root-regular",[(a+72,1)])
    add("regular-leaf-count","root-regular",[(a+80,0)])
    for capacity in (0,31,32+len(seeds["minimal"]["reference"])-1):
        add("output-capacity-"+str(capacity),code=224,capacity=capacity)
    for workspace in (0,8191):
        add("workspace-"+str(workspace),code=224,workspace=workspace)
    add("exact-output-capacity",code=0,retain=True,capacity=32+len(seeds["minimal"]["reference"]))
    padded=bytearray(seeds["minimal"]["input"]);padded.extend(bytes((64<<20)-len(padded)))
    struct.pack_into("<Q",padded,16,len(padded))
    result.append({"label":"private-exact-64mib-transport","input":bytes(padded),
        "reference":seeds["minimal"]["reference"],"code":0,"capacity":4096,"workspace":8192,
        "vm":False,"original_reference":False})
    assert len({c["label"] for c in result})==len(result)
    return result
