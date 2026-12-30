# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Trusted fixed image inventory and complete f0 frame encoding."""
from pathlib import Path
import os
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from cases import digest,require,pin,expected,dump

TOOLS = (
    "7528dd12c23c45c85721c7f28eee971471508c383e6e4453044d64905646e84c",
    "28253cc7466321990a10d5b7d28be4794eab3fda94383396546db8cf9e7b2c89",
    "c2fe74002405bb5a39e75e001f13b8fa5c8db01885468fd2d20c0c6f52e08b8e",
)
IMAGES = {
    "ordinary":"bdfb7d1e00f40f8cab0ad4bbab7fee4bd703daf23f74d8b5ed97f9a32157d47a",
    "existing":"a07d2caadfe2c53b1844f5bd2fd53a63229f838894f7f1f9af6926a2394196f9",
    "groups":"b596b46459b2d07475cb1e57b028533b44c518ee1624570ae032d626a8cff857",
    "block":"ddc55eb2f442d793217ed84ea5c4043eaa210c8b527dd94fb80ea5a306a28e2d",
    "split":"f71d06a4d0f9a413f2851f3a846303fa9f6f8cfe0dcea2bb3ff19e53ba6d997a",
}
HIA = tuple(IMAGES)
RUST = tuple("r"+n for n in ("groups","block","split","duet","lane"))
CPP = tuple("c"+n[1:] for n in RUST)
KINDS = HIA+RUST+CPP
FLAT = "340f351f29a5c1608189e56d85bdaf069bec50a0120f3b737105ef1e4cc310e0"
SELECT = "5d732047c75b76962c70833ab9df433304a787cebdc187435ec3a7b341f5f815"
LAYOUT = ("forward","reverse")

FEATURES = set("avx avx2 avx512f avx512bw avx512dq avx512vl avx512cd avx512_vbmi2 bmi1 bmi2 popcnt xsave".split())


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


def frame(v):
    name,raw,cap,space = v
    status,out,work = expected(raw,cap,space)
    h = struct.pack("<4Q",len(raw),cap,space,status)
    row = [digest(raw),status,digest(out),digest(work)]
    return h+raw+out+work,row
