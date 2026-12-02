# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Frozen-byte input transport. No hidden network, score evaluation or sampling."""
import ast, copy, gzip, hashlib, io, json, math, os, stat, struct, zipfile
from pathlib import Path

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError("duplicate JSON key")
        d[k]=v
    return d
def strict(raw):
    def bad(x): raise ValueError("nonfinite JSON constant")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=bad)
def exact_fields(x, keys):
    if type(x) is not dict or set(x)!=set(keys): raise ValueError("exact object fields")
def read_file(path, maximum, pin=None):
    path=Path(path)
    if not path.is_absolute(): raise ValueError("absolute externally frozen path")
    for p in (path,*path.parents):
        if p.is_symlink(): raise ValueError("symlink component")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno())
        if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<a.st_size<=maximum:
            raise ValueError("bounded regular single-link source")
        raw=f.read(maximum+1); b=os.fstat(f.fileno())
    if any(getattr(a,k)!=getattr(b,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")):
        raise ValueError("source changed during read")
    if len(raw)!=a.st_size: raise ValueError("complete file read")
    if pin is not None and (type(pin["bytes"]) is not int or len(raw)!=pin["bytes"] or sha(raw)!=pin["sha256"]):
        raise ValueError("external source pin mismatch")
    return raw
def read_pin(pin, maximum): return read_file(pin["path"],maximum,pin)
def put(path, raw):
    path=Path(path)
    with path.open("xb") as f: f.write(raw); f.flush(); os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
def npy(raw,key,shape,dtype):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if len(names)!=len(set(names)): raise ValueError("duplicate ZIP member")
        info=z.getinfo(key+".npy")
        if info.file_size>4*1024*1024: raise ValueError("NPY size")
        data=z.read(info)
    if data[:6]!=b"\x93NUMPY": raise ValueError("NPY magic")
    if data[6:8]==b"\x01\x00": size=struct.unpack_from("<H",data,8)[0];start=10
    elif data[6:8] in (b"\x02\x00",b"\x03\x00"): size=struct.unpack_from("<I",data,8)[0];start=12
    else: raise ValueError("NPY version")
    if size>16384: raise ValueError("NPY header cap")
    h=ast.literal_eval(data[start:start+size].decode())
    exact_fields(h,("descr","fortran_order","shape"))
    if h!={"descr":dtype,"fortran_order":False,"shape":tuple(shape)}: raise ValueError("NPY exact schema")
    payload=data[start+size:]
    if len(payload)!=math.prod(shape)*8: raise ValueError("NPY payload length")
    return payload
def word(x):
    if type(x) not in (int,float) or not math.isfinite(float(x)): raise ValueError("finite F64 number")
    return struct.unpack("<Q",struct.pack("<d",float(x)))[0]
def words(raw): return list(struct.unpack("<"+str(len(raw)//8)+"Q",raw))
def rows(raw,width):
    ws=words(raw)
    if len(ws)%width: raise ValueError("row extent")
    return [ws[i:i+width] for i in range(0,len(ws),width)]
def load_case(case,contract):
    n=case["graph"]["states"]
    if type(n) is not int or not 1<=n<=1317: raise ValueError("frozen source state bound")
    sources=case["source_files"]
    rawg=read_pin(sources["GRAPH.json.gz"],4*1024*1024)
    with gzip.GzipFile(fileobj=io.BytesIO(rawg)) as f: gd=f.read(8*1024*1024+1)
    if len(gd)>8*1024*1024: raise ValueError("graph inflated cap")
    g=strict(gd)
    if len(g["states"])!=n or g["initial"]!=case["graph"]["initial"] or g["state_order_sha256"]!=case["graph"]["state_order_sha256"]:
        raise ValueError("complete state identity")
    rawh=read_pin(sources["X_AND_BOTH_H.npz"],4*1024*1024)
    rawr=read_pin(sources["ORIGINAL__KEEP.npz"],4*1024*1024)
    arr={}
    for key,shape,dtype,raw in (
        ("original_H49",[n,49],"<f8",rawh),("logits4",[n,4],"<f8",rawr),
        ("scores6",[n,6],"<f8",rawr),("actions",[n],"<i8",rawr),
        ("values",[n],"<f8",rawr),("occupancy",[n],"<f8",rawr)):
        payload=npy(raw,key,shape,dtype)
        ap=case["arrays"][key]
        if ap["shape"]!=shape or ap["dtype"]!=dtype or len(payload)!=ap["raw_bytes"] or sha(payload)!=ap["raw_sha256"]:
            raise ValueError("saved original array pin")
        arr[key]=payload
    mr=read_pin(case["full_original_model"],4*1024*1024); model=strict(mr)
    identity,head=contract.model_identity(model,case["fit"])
    if sha(head)!=case["full_original_model"]["head_f64_le_sha256"]: raise ValueError("actual complete head196")
    if "original_corpus_model" in case:
        raw=read_pin(case["original_corpus_model"],4*1024*1024)
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f: oldraw=f.read(4*1024*1024+1)
        if len(oldraw)>4*1024*1024: raise ValueError("original model inflated cap")
        old=strict(oldraw); oldidentity,oldhead=contract.model_identity(old,case["fit"])
        if oldidentity!=identity or oldhead!=head: raise ValueError("current frozen model not original corpus KEEP")
    H=rows(arr["original_H49"],49)
    for row in H:
        if row[48]!=0x3ff0000000000000 or any((v>>52)&2047==2047 or abs(struct.unpack("<d",struct.pack("<Q",v))[0])>1 for v in row):
            raise ValueError("complete bounded H with exact unit bias")
    actions=list(struct.unpack("<"+str(n)+"q",arr["actions"]))
    if any(type(a) is not int or not 0<=a<6 for a in actions): raise ValueError("reference actions")
    return {"graph":g,"head":words(head),"H":H,"logits":rows(arr["logits4"],4),
            "scores":rows(arr["scores6"],6),"actions":actions,"model":model,
            "identity":identity,"arrays":arr,"headraw":head}
def make_wire(d):
    g=d["graph"];n=len(d["H"])
    graph=bytearray(b"HNDAG001"+struct.pack("<IIB3x",n,g["initial"],1))
    if sorted(g["order"])!=list(range(n)): raise ValueError("complete graph order")
    graph.extend(struct.pack("<"+str(n)+"I",*g["order"]))
    for i,s in enumerate(g["states"]):
        mask=g["masks"][i]
        if type(s["tick"]) is not int or not 0<=s["tick"]<=6 or len(mask)!=6 or any(type(x) is not bool for x in mask):
            raise ValueError("graph tick or mask")
        graph.extend(struct.pack("<BB2x",s["tick"],sum((1<<j) for j,b in enumerate(mask) if b)))
        if len(g["terminal"][i])!=6 or len(g["edges"][i])!=3: raise ValueError("complete terminal and edge rows")
        graph.extend(struct.pack("<6Q",*[word(x) for x in g["terminal"][i]]))
        for es in g["edges"][i]:
            if len(es)>3: raise ValueError("branch cap")
            graph.extend(struct.pack("<B3x",len(es)))
            for p,j,c in es:
                if type(j) is not int or not 0<=j<n: raise ValueError("edge destination")
                graph.extend(struct.pack("<QIQ",word(p),j,word(c)))
    graph.extend(bytes(d["actions"]))
    wire=(b"HSBIA001"+struct.pack("<II",n,len(graph))+d["headraw"]
          +d["arrays"]["original_H49"]+d["arrays"]["logits4"]+d["arrays"]["scores6"]+graph)
    if len(wire)>8*1024*1024: raise ValueError("native input cap")
    return wire
