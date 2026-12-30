# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Predeclare 3 disjoint sets of payload bytes and one historical suite diagnostic."""
from pathlib import Path
import sys
import random
import json
from hashlib import sha256

HERE = Path(__file__).resolve().parent
SPLITS = ("train","Q","R")
PROFILES = ("tiny","brief","han","symbols","mixed","long")
MODES = ("rotating","full")
LAYOUT = ("forward","reverse")
ALIGN = ((0,0),(1,3),(31,59),(63,5))
ROUNDS = 15
CASES = "830ce04e0fc1f5f7a2d52758afe49bc3cf04ec4f051e8e07c5475fb06874a398"


def digest(data):
    return sha256(data).hexdigest()


def require(ok,message):
    if not ok:
        raise ValueError(message)


def pin(path,sha):
    raw = path.read_bytes()
    require(digest(raw)==sha,"identity "+path.name)
    return raw


def dump(path,obj):
    path.write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n")


def context(block):
    pin(block/"cases.py",CASES)
    sys.path.insert(1,str(block))


def profiles():
    from cases import req,view
    rngs = (0x1379DB,0x81F983,0x102DAB)
    for index,tag in enumerate(SPLITS):
        rng = random.Random(rngs[index])
        for p in PROFILES:
            for i in range(6):
                if p=="tiny":
                    n = (2,5,7,14,27,45)[i]+index
                    text = "".join(rng.choices("ABCDEFGH abcdefghijklmnop0987654321",k=n))
                    if i%2:
                        text = text[:-1]+rng.choice('\n\t"\\')
                elif p=="brief":
                    n = (1,2,3,5,8,13)[i]+index
                    text = rng.choice("你𐀀Ω🙂눈")+''.join(rng.choices("אبश👋😊αΩø読み空白A\n",k=n))
                else:
                    n = (152,278,399)[index]+i*7
                    if p=="han":
                        text = "".join(rng.choices("星河地球風景声音文字上下行人作品山水自然月光",k=n))
                    elif p=="symbols":
                        text = "".join(rng.choices("👩🙂🚀👍🦋𐀀😀🧑\U0010ffff",k=n))
                    elif p=="mixed":
                        text = "".join(rng.choices('ASCII abcdef\t\n"\\💻β中βבعक한',k=n))
                    else:
                        text = "".join(rng.choices('abcde ""\\\n\x00\x0b\x1fহёО你🦋',k=n))
                raw = text.encode()
                yield tag,p,view(f"{tag}_{p}_{i}",req(raw,i%2,(index+i)%3))


def controls():
    from cases import req,view
    words = (b"\xc2\x80",b"\xdf\xbf",b"\xe0\xa0\x80",b"\xed\x9f\xbf",b"\xee\x80\x80",
             b"\xf0\x90\x80\x80",b"\xf4\x8f\xbf\xbf",b"\xc0\x80",b"\xc1\xbf",b"\x80",
             b"\xe0\x9f\xbf",b"\xed\xa0\x80",b"\xf0\x8f\xbf\xbf",b"\xf4\x90\x80\x80",
             b"\xf5\x80\x80\x80",b"\xe2\x82",b"\xf0\x90\x80",b"\xc2")
    for n in (0,1,29,30,31,32,59,60,61,62,63,64,65,124,125,126,127,128):
        for k,data in enumerate(words):
            for suffix in (b"",b"ABC"):
                text = b"x"*n+data+suffix
                yield view(f"cross_{n}_{k}_{len(suffix)}",req(text,n&1,k%3))
    for i in range(66):
        text = ("汉"*i+"\n🙂").encode()
        for cap in (0,31,32,len(text)+143,len(text)+144):
            yield view(f"cap_{i}_{cap}",req(text),cap)
        yield view(f"space_{i}",req(text),32,16383+len(text))


def manifest():
    rows = {}
    unique = set()
    for tag,p,(name,s,cap,space) in profiles():
        h = digest(s[64:])
        require(h not in unique,"reused payload")
        unique.add(h)
        rows[name] = (digest(s),len(s)-64,cap,space)
    return dict(samples=rows,rounds=ROUNDS,align=ALIGN,layout=LAYOUT,
                choose="Geometric mean of per-configuration medians. Train only.",
                gate="Minimum per-configuration median >1.04, at least 12 out of 15 wins in every configuration.",
                suite="Original constructor_cases.py is reported separately; never select from it.")


if __name__=="__main__":
    context(Path(sys.argv[1]))
    path = Path(sys.argv[2])
    payload = (json.dumps(manifest(),sort_keys=True,separators=(",",":"))+"\n").encode()
    if not path.exists():
        path.write_bytes(payload)
    require(path.read_bytes()==payload,"data drift")
    print(digest(payload),len(list(profiles())),len(list(controls())))
