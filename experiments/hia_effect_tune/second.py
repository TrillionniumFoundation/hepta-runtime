# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the whole text_result_constructor, including observable workspace."""
from pathlib import Path
import ctypes as ct
import struct
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from frozen import TEXT,frames,ALIGN
from support import require,pin,digest,dump,cpu
from private import FLAT

ORDINARY = "bdfb7d1e00f40f8cab0ad4bbab7fee4bd703daf23f74d8b5ed97f9a32157d47a"
PRIVATE = "a07d2caadfe2c53b1844f5bd2fd53a63229f838894f7f1f9af6926a2394196f9"
TOOL = "be808871927d2560aec2a7e79223189149ad30ee9e01cfff9afb0dc760e3b280"


def verify(work):
    old = pin(work/"ordinary.o",ORDINARY)
    new = pin(work/"private.o",PRIVATE)
    pin(work/"private",TOOL)
    flat = pin(work/"ordinary.flat",FLAT)
    require(old[64:64+len(flat)]==flat,"ordinary image")
    a,b = 0x54ee,0x6bf1
    body = (work/"private.ref.bin").read_bytes()
    require(len(body)==2266 and new==old[:64+a]+body.ljust(b-a,b"\x90")+old[64+b:],"private image")
    dis = subprocess.check_output(["objdump","-d","-Mintel","--no-show-raw-insn",work/"ordinary.o"],text=True)
    edges = []
    for line in dis.splitlines():
        parts = line.split()
        if len(parts)<3 or not parts[0].endswith(":") or not (parts[1].startswith("j") or parts[1]=="call"):
            continue
        target,source = int(parts[2],16),int(parts[0][:-1],16)
        if a<=target<b and not a<=source<b:
            edges.append((source,parts[1],target))
    require(edges==[(0x2133,"call",a),(0x2e4f,"call",a)],"two callers only")
    for i in (0,1,a-1,a,a+5,b-1,b,len(flat)-1,None):
        data = bytearray(flat)
        if i is None:
            data.pop()
        else:
            data[i]^=1
        p = subprocess.run([work/"private"],input=data,capture_output=True,timeout=5)
        require(p.returncode!=0 and not p.stdout,"reject alternate ordinary body")
    return dict(old=ORDINARY,new=PRIVATE,tool=TOOL,start=a,stop=b,callers=edges,changed_rejected=9,
                instructions_bytes=len(body)-2048,table_bytes=2048,oracle=digest(body))


def load(work,name):
    obj = work/(name+".o")
    lib = work/(name+".so")
    subprocess.run(["gcc","-shared","-Wl,-z,noexecstack",obj,"-o",lib],timeout=20,check=True)
    call = ct.CDLL(str(lib)).f0
    call.restype = ct.c_uint64
    call.argtypes = [ct.c_void_p,ct.c_size_t]*3
    return call


def invoke(fn,inputs,alignment):
    areas,args = [],[]
    for raw,start in zip(inputs,(*alignment,(alignment[1]+15)%64)):
        area = ct.create_string_buffer(len(raw)+128)
        offset = 32+(start-32-ct.addressof(area))%64
        pre = b"\xcd"*offset+raw+b"\xcd"*(128-offset)
        area.raw = pre
        areas.append((area,offset,pre))
        args += [ct.addressof(area)+offset,len(raw)]
    status = fn(*args)
    buffers = []
    for (area,offset,pre),raw in zip(areas,inputs):
        post = area.raw
        end = offset+len(raw)
        require(pre[:offset]==post[:offset] and pre[end:]==post[end:],"guard")
        buffers.append(digest(post[offset:end]))
    return status,buffers


def cases(rt):
    def make(text,cap=None,space=None,a=0,b=0,magic=3544422320499348040):
        n = len(text)
        if cap is None:
            cap = n*6+192
        if space is None:
            space = 16384+n
        return [struct.pack("<8Q",magic,1,a,b,n,0,0,0)+text,b"\xa5"*cap,b"\x7c"*space]
    for n in range(65):
        body = (b'\tX"\\\x00\x01\x0b\x1fZ0123'*6)[:n]
        yield f"tail_{n}",make(body,a=n&1,b=n%3)
    for i,data in enumerate((b'hello',bytes(range(128)),b"\xff",b"\xc3",b"\xed\xa0\x80",
                             "你好，世界🙂💾\n😀".encode(),b" "*129,b"\x01"*257)):
        yield f"kind_{i}",make(data)
    txt = b'ab\t"\\c'
    for n in (0,17,31,32,64,92,100,151,152,153,154,155,156):
        yield f"cap_{n}",make(txt,n)
    for n in (0,16384,16389,16390):
        yield f"space_{n}",make(txt,space=n)
    yield "invalid",make(txt,magic=3)
    yield "flag",make(txt,a=2)
    for key,data,meta in frames(rt):
        if key.startswith("train_") and key.endswith("_909_2"):
            yield key,make(data)
        if key in ("K_source_5553_2","L_source_6144_0"):
            yield key,make(data)


if __name__=="__main__":
    he,rt,work = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    sys.path.insert(0,str(he))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    doc = assemble_program(pin(rt/"hia/native/text_result_constructor.hepta",TEXT))
    result = verify(work)
    result["cpu"] = cpu()
    calls = [load(work,name) for name in ("ordinary","private")]
    rows = {}
    for key,inputs in cases(rt):
        request = dict(function="f0",arguments=[dict(bytes_hex=data.hex()) for data in inputs])
        state = reference_observation(doc,request,(("f0",1048576),),steps=10_000_000,heap=0)
        require(state["status"]=="returned",key)
        expected = state["values"][0],[b["sha256"] for b in state["buffers"]]
        for alignment in ALIGN:
            for fn in calls:
                require(invoke(fn,inputs,alignment)==expected,key+" "+str(alignment))
        rows[key] = dict(inputs=list(map(digest,inputs)),status=expected[0],post=expected[1],steps=state["ledger"]["steps"])
    result["rows"] = rows
    dump(work/"second.json",result)
    print("text_result_constructor",len(rows),"VM",len(rows)*2*len(ALIGN),"native",flush=True)
