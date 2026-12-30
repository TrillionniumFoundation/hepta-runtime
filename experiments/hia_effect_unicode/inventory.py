# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Closed inventory. Names are the exact order of the timing records."""
from pathlib import Path
import struct
import os
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from inputs import digest,dump,require,pin,LAYOUT
TOOLS = (
    "71a176422d498643df48867787a3b4f07eefeebe7fd2d6a6502c2288199312e2",
    "24f614922ea5d36e81394a8913d5e6be52e793166860c16a9a98f7d72cea31de",
    "708f00c36b52acffe779594b2b241e6647cbc519c215e70f52b9a6ab7bbc4fd7",
)
IMAGES = {
    "ordinary":"bdfb7d1e00f40f8cab0ad4bbab7fee4bd703daf23f74d8b5ed97f9a32157d47a",
    "existing":"a07d2caadfe2c53b1844f5bd2fd53a63229f838894f7f1f9af6926a2394196f9",
    "groups":"b596b46459b2d07475cb1e57b028533b44c518ee1624570ae032d626a8cff857",
    "block":"ddc55eb2f442d793217ed84ea5c4043eaa210c8b527dd94fb80ea5a306a28e2d",
    "split":"f71d06a4d0f9a413f2851f3a846303fa9f6f8cfe0dcea2bb3ff19e53ba6d997a",
}
IMAGES.update(
    vgroups="8a890366d49571d820c30b5aebb376f94a33b39381696390631fd31abf199d4a",
    vblock="2d5435d0ea3b7f760aecef48378adcb51c39f9885dd96d3ed086deb4313351b9",
    vsplit="f7d775c50bd5faec51410496bcef1fe466c9be39f682481f1663760a0e0f7620",
)
SECOND = os.environ.get("HIA_UNICODE_FOLLOW","0")=="1"
if SECOND:
    IMAGES["twin"] = "6158fdaa8f955aadf0c8c47bcb63de875cdbac0443d0feb0393609c635d6a8dc"
    TOOLS += ("e5e13f0893599b47cd41752058303c5a8a6d48e3297195951e915f2cf9fcf7a2",)
HIA = tuple(IMAGES)
RUST = tuple(p+n for p in ("r","rv") for n in ("groups","block","split","duet","lane"))
if SECOND:
    RUST += ("rtwin",)
CPP = tuple("c"+n[1:] for n in RUST)
KINDS = HIA+RUST+CPP
FLAT = "340f351f29a5c1608189e56d85bdaf069bec50a0120f3b737105ef1e4cc310e0"
SELECT = "77c808b6354921eff84373c695a6c1d625993163fbb77f590e386f79183fdf43"
VM = "9dd8fec7451d8ef5167553d40061f0629546f0b604b5344c98ecb908f32b8622"

if SECOND:
    VM = "44db6264e5ffecb43513f72639becd9b3811b66b741eaf84fb0dc223fefec438"
    SELECT = "8b2779a8e1330bbcbebebb76023cc9893baf3a1814bacd831b6136ea2b5d717c"
FROZEN = HERE/("held.json" if SECOND else "frozen.json")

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
    from cases import expected
    name,raw,cap,space = v
    status,out,work = expected(raw,cap,space)
    h = struct.pack("<4Q",len(raw),cap,space,status)
    row = [digest(raw),status,digest(out),digest(work)]
    return h+raw+out+work,row
