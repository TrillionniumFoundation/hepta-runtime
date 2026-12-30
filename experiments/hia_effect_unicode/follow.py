# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh distributions after observing the Q/R hot-loop gap and historical ASCII controls."""
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from inputs import context,digest,dump,require

PHASE = ("fit","S","T")
NAMES = ("small","east","stream")


def revised():
    from cases import req,view
    for j,stage in enumerate(PHASE):
        rng = random.Random((0x7F9A82,0x8C8A13,0x5FC088)[j])
        for profile in NAMES:
            count = 12 if profile=="small" else 4
            for i in range(count):
                if profile=="small":
                    width = (3,6,7,10,12,15,19,22,26,31,38,47)[i]+j
                    body = bytearray(rng.choices(b"01234abcdEFGH xyzW",k=width))
                    if i%4==3:
                        body = bytearray(rng.choices(range(32),k=width))
                    elif i&1:
                        body[rng.randrange(width)] = rng.choice(b'\t\n"\\')
                    text = bytes(body)
                elif profile=="east":
                    width = (224,347,523)[j]+i*3
                    text = "".join(rng.choices("山川地名俳句日本語春夏秋冬한글테스트🗻🚴🌍😄",k=width)).encode()
                else:
                    width = (199,317,485)[j]+i*11
                    text = "".join(rng.choices("left right آकλημέραहैب漢한글é¿~¡语",k=width)).encode()
                yield stage,profile,view(f"{stage}_{profile}_{i}",req(text,i%2,(i+j)%3))


if __name__=="__main__":
    context(Path(sys.argv[1]))
    from inputs import profiles
    used = {digest(s[64:]) for t,p,(k,s,c,w) in profiles()}
    rows = {}
    for stage,p,(k,s,c,w) in revised():
        h = digest(s[64:])
        require(h not in used,"disjoint payloads")
        used.add(h)
        rows[k] = [digest(s),len(s)-64,c,w]
    doc = dict(samples=rows,choices="fit only, same 15-round and 8-configuration rules as Q/R",
               diagnostics="native_ascii compares the selected small plan on the original 14 policy zero frames")
    path = Path(sys.argv[2])
    import json
    if not path.exists():
        dump(path,doc)
    require(json.loads(path.read_bytes())==doc,"fresh data identity")
    print(len(rows),digest(path.read_bytes()))
