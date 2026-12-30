# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Closed corpus and predeclared schedules."""
from hashlib import sha256
from pathlib import Path
import json
import os

HERE = Path(__file__).resolve().parent
FIXED = json.loads((HERE/"fixed.json").read_bytes())
PARTS = ("fit","A","B")
SEEDS = (0xa51f87,0x569cbf,0xa86de4)
LAYOUTS = ("forward","reverse")
N = 8192
ROUNDS = 21
TARGET = "x86_64-unknown-linux-gnu"
FOLLOW = os.environ.get("HIA_PAIR_FOLLOW","0")=="1"
if FOLLOW:
    PARTS = ("shape","C","D")
    SEEDS = (0x71234f,0xc324d7,0xd80815)
    FIXED["pair"]["balanced"] = "f783cd6c45f34dcd2f83b8304e89bf251667c0ebca87dddb23e1a802be893e1f"
ACTIVE = ("pair",) if FOLLOW else tuple(FIXED)
CHOICE = "balanced" if FOLLOW else "chosen"
HIA = ("original","flat","flow","chosen")
LANG = ("rust","gcc","clang")
MODES = ("batch","chain")


def size(key):
    if key.startswith("static"):
        return 0
    if key in ("branch","pair"):
        return 2
    return 1


def variants(key):
    extra = ("product",) if key=="pair" else ()
    operations = ("source","leaf","shift") if key=="branch" else ("source","leaf")
    if FOLLOW and key=="pair":
        extra += ("balanced",)
        operations += ("balanced",)
    return HIA+extra+tuple(n+"_"+p for n in LANG for p in operations)


def matrix():
    for name in ACTIVE:
        rates = (5,50,95) if name=="branch" else (0,)
        for rate in rates:
            for mode in MODES if size(name) else MODES[:1]:
                yield name,rate,mode


def digest(data):
    return sha256(data).hexdigest()


def need(ok,message):
    if not ok:
        raise ValueError(message)


def pin(path,sha):
    raw = path.read_bytes()
    need(digest(raw)==sha,path.name)
    return raw


def dump(path,data):
    path.write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")
