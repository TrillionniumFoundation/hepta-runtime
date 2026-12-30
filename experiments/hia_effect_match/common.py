# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Closed object inventory, frozen workload and ABI checks."""
import json
from pathlib import Path
import os
import sys
import struct
from hashlib import sha256

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from frozen import manifest,SPLITS,gen

INPUTS = "eea958d5a517e1c64b0ac153e98b5d130268035dcb75f9d8e1fc4cbfaf4faab7"
RAW = "0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a"
FILE = "hia/native/process_list_page_wire_v1.hepta"
SOURCE = {
    "peer.cpp":"643de7f27fe518e97a896407a7c5e653435b102ab42bfe5662a6f7d65a542732",
    "peer.rs":"faebf5747b4686e02f7a2304d18ef52f51af0bea06ed85abfeee3f4965114b28",
}
TOOLS = {
    "tile":"16d537be14e0c392b213729dbac6d458ea9623cf801c220598a0e6158f6fcb14",
    "keyed":"4bd97a8ccfaff877604e8fbc201631141e2a6d4c535788b9496e32fe208830dd",
}
ELF = {
    "move":"720a125be00e54932369e4b61d0c21886829544eee4d7ed6ed9880b888af868b",
    "wide":"730eb72bed5d9fd7d40b0516da0b470fe0982c80c9c1950283f507efb5835f7c",
    "tile":"ef2e78b4ec8736ea83d1b7020db14d578d20d57099e20b1def8e96cd6f364660",
    "keyed":"1749e80ff459307495a6abfb299d444e156dcdef4b0e5d2b7c597d5cae169a87",
}
RUST = ("rvec","rmem","rbranch","rtile","rtable")
CPP = ("cvec","cmem","cbranch","ctile","ctable")
KINDS = tuple(ELF)+RUST+CPP
SAME = {"move":("rbranch","cbranch"),"wide":("rbranch","cbranch"),
        "tile":("rtile","ctile"),"keyed":("rtable","ctable")}
FEATURES = set("avx avx2 avx512f avx512bw avx512dq avx512vl avx512cd avx512_vbmi2 bmi1 bmi2 popcnt xsave".split())
LAYOUT = ("fwd","rev")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def pin(path,sha):
    data = path.read_bytes()
    require(digest(data)==sha,"unexpected "+path.name)
    return data


def dump(path,obj):
    path.write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n")


def context(ew):
    pin(ew/"shared.py","6457db620503dd29e885e96453b7360645b2245290b2530579a2ae4e81ce6d67")
    sys.path.insert(1,str(ew))
    require(json.loads(pin(HERE/"samples.json",INPUTS))==manifest(),"input identity")


def cpu():
    require(sys.platform=="linux" and os.uname().machine=="x86_64","Linux x86_64")
    affinity = os.sched_getaffinity(0)
    rows = []
    for entry in Path("/proc/cpuinfo").read_text().strip().split("\n\n"):
        data = {k.strip():v.strip() for line in entry.splitlines()
                for k,sep,v in [line.partition(":")] if sep}
        if int(data["processor"]) in affinity:
            require(FEATURES<=set(data["flags"].split()),"host needs x86-64-v4 and AVX512VBMI2")
            rows.append(data["model name"])
    require(len(rows)==len(affinity) and len(set(rows))==1,"host alignment")
    return dict(model=rows[0],features=sorted(FEATURES))


def frame(data,cap):
    from shared import expected
    value,payload = expected(data,cap)
    out = (bytes((i*53+0xa5)&255 for i in range(256))*((cap+255)//256))[:cap]
    after = payload+out[len(payload):]
    require(len(after)==cap,"preflight")
    header = struct.pack("<6Q",0,len(data),cap,8,value,0)
    return header+data+out+b"x"*8+after+b"x"*8


def corpus():
    for tag in SPLITS:
        for shape,n,j,raw,esc in gen(tag):
            yield f"{tag}_{shape}_{n}_{j}",frame(raw,6*n+90)
