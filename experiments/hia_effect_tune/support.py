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
from frozen import OLD as RAW,frames,snapshot,WAVE

INPUTS = '1a01f6c6813568a7cfa22e9ad342d71b81d128116b37784f696f997a522b5122'
if WAVE==2:
    INPUTS = 'dafe98899218cb3e68d3ed12b597cda7e405c65f4b28c9abcbb94d823c2168a8'
FILE = 'hia/native/process_list_page_wire_v1.hepta'
FEATURES = set("avx avx2 avx512f avx512bw avx512dq avx512vl avx512cd avx512_vbmi2 bmi1 bmi2 popcnt xsave".split())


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


def context(ew,rt):
    pin(ew/"shared.py","6457db620503dd29e885e96453b7360645b2245290b2530579a2ae4e81ce6d67")
    sys.path.insert(1,str(ew))
    require(json.loads(pin(HERE/("samples.json" if WAVE==1 else "fresh.json"),INPUTS))==snapshot(rt),"input identity")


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



TOOLS = {
    "gather":"7235cc61ccb33d04754979621294779b5147727c1e67efe0b1d34c1969806df9",
    "duet":"5098e65c59e07f7895195a787a98885fd22c6074c7af69e13070ef9ac3c311f8",
    "lane":"1fe22843b6143bac5b211ea6869035c60f8cc5e5fdc03d35a72f41dd6f5c50e3",
}
ELF = {
    "tile":"ef2e78b4ec8736ea83d1b7020db14d578d20d57099e20b1def8e96cd6f364660",
    "keyed":"1749e80ff459307495a6abfb299d444e156dcdef4b0e5d2b7c597d5cae169a87",
    "lane":"2dd2b74cda381e6b4090d228993007c1c02be4372160905eeb2c9a1646ab92da",
    "gather":"89f63aa6d0dfa11f70e1b2f95edf68ca57a06a4df97f1dbdc26f7cd0717bf8e2",
    "duet":"a85a7a74bb706224a41844270f739f6c9c03a1ab262ddf188c27ff751528f992",
}
SOURCE = {
    "peer.cpp":"06c73316796f315aaf467cbcb0b748f7696f113d293addd54a0fa1adf95ebf26",
    "peer.rs":"8f6be2f52416eb9c9e885937aab8e2777530588b7d9ea4191bc25e3e50a6a72b",
}
PEERS = ("branch","table","tile","lane","gather","duet")
if WAVE==2:
    PEERS += ("short",)
    TOOLS["short"] = "9aa065fd1a887fe6b1ce03ba42e9b10608848594423be61c76d6d11e8a5e35a6"
    ELF["short"] = "a3a7421c01960f200eab2daecefbd6795ca115744e1e8cf3c294b826a32c2616"
    SOURCE = {
        "peer.cpp":"74a8da0117734b33ea9abd5345b99538e84ae8f7331257128558c760315edaf6",
        "peer.rs":"ac4a8591c1f92999645a6d64c360208a837ceb06eec94e90c6f3dce0d1b030b9",
    }
RUST = tuple("r"+k for k in PEERS)
CPP = tuple("c"+k for k in PEERS)
KINDS = tuple(ELF)+RUST+CPP
SAME = {k:("r"+s,"c"+s) for k,s in zip(ELF,("tile","table","lane","gather","duet","short"))}
