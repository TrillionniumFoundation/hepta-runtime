# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen HRTCRQ01 frames, effects oracle, and named timing partitions."""
from hashlib import sha256
import json
from pathlib import Path
import random
import struct

SOURCE = "785315acd60821313e4683df67e0b83c59c572d798ad3849efaa3108a9e36d58"
RT = "27536d056f1e61517b6e3a02358461c034c149f6"
FILE = "hia/native/text_result_constructor.hepta"
SUITE = "hia/tests/constructor_cases.py"
SUITE_BLOB = "e81e97ba58ad793d2710f10890f2bcfbbe48d1ac"
U = struct.Struct("<8s7Q")
MODES = ("rotating","full")
SPLITS = ("train","O","P")
ROUNDS = 15
ALIGN = ((0,0),(1,3),(31,59),(63,5))
PROFILE = ("native_ascii","native_utf8","wire_budget","sparse","mixed","dense","grow")
ALPH = ("empty","ascii","unicode","lines","quotes","controls","unicode-separators","json-looking","whitespace","repeated")
TEXT = ("","ordinary result","中文 café 😀","first\nsecond\r\nthird\tcolumn",
        'quoted "text"; backslash \\ and slash /',"".join(chr(i) for i in range(32)),
        "e\u0301 \u2028 \u2029",'{"answer":42,"text":"raw text"}'," \n\t\r ","hello 世界\n"*127)


def digest(data):
    return sha256(data).hexdigest()


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def pin(path,sha):
    raw = path.read_bytes()
    require(digest(raw)==sha,str(path))
    return raw


def dump(path,obj):
    path.write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n")


def req(text,a=0,b=0):
    return U.pack(b"HRTCRQ01",1,a,b,len(text),0,0,0)+text


def suites():
    # Transcribed from the revision above; compare_suite.py checks exact request bytes.
    for name,text in zip(ALPH,TEXT):
        for a in (0,1):
            for b in (0,1,2):
                yield f"{name}-error{a}-policy{b}",req(text.encode(),a,b)
    for n in (65459,65460,65461):
        yield f"wire-budget-text-{n}",req(b"x"*n)
    yield "above-eight-mib",req(b"x"*((8<<20)+123))
    yield "escaped-wire-above-sixty-four-mib",req(b"\n"*((32<<20)+16))


def expected(s,cap,space):
    d,w = bytearray(b"\xA5"*cap),bytearray(b"\x6F"*space)
    def ret(v):
        return v,d,w
    def grow(kind,n):
        struct.pack_into("<8s3Q",d,0,b"HGRWS002",kind,n,0)
        return ret(0xffffffd0)
    if len(s)<64:
        return ret(0xffffffff)
    magic,op,a,b,n,x,y,z = U.unpack_from(s)
    if magic!=b"HRTCRQ01" or op!=1 or a>1 or b>2 or x or y or z or n!=len(s)-64:
        return ret(0xffffffff)
    if n>3074457345618258580:
        return ret(0xfffffffc)
    if cap<32:
        return ret(0xfffffffe)
    if space<16384+n:
        return grow(1,16384+n)
    try:
        value = memoryview(s)[64:].tobytes().decode()
    except UnicodeDecodeError:
        return ret(0xffffffff)
    w[16384:16384+n] = memoryview(s)[64:]
    root = {} if b==1 else {"resultType":"complete"}
    root["content"] = [{"type":"text","text":value}]
    root["isError"] = bool(a)
    body = json.dumps(root,ensure_ascii=False,separators=(",",":")).encode()
    size = 64+len(body)
    struct.pack_into("<Q",w,8248,size-(18 if a else 19))
    struct.pack_into("<Q",w,8232,int(size<=cap))
    if size>cap:
        return grow(2,size)
    U.pack_into(d,0,b"HRTCRS01",0,a,b,64,len(body),0,0)
    d[64:size] = body
    return ret(64)


def view(name,s,cap=None,space=None):
    n = max(len(s)-64,0)
    if cap is None:
        cap = 6*n+192 if n<65500 else n*(2 if s[-1:]==b"\n" else 1)+192
    return name,s,cap,space if space is not None else n+16384


def split():
    for i,tag in enumerate(SPLITS):
        for name,text in zip(ALPH,TEXT):
            p = "native_ascii" if text.isascii() else "native_utf8"
            for error in (0,1):
                yield tag,p,view(f"{name}-error{error}-policy{i}",req(text.encode(),error,i))
        n = 65459+i
        yield tag,"wire_budget",view(f"wire-budget-text-{n}",req(b"x"*n))
        rng = random.Random((0x83aa401,0x3015f49,0x834aeb3)[i])
        for p in ("sparse","mixed","dense"):
            for j in range(4):
                n = (1051,1491,2073)[i]+j*13
                raw = bytearray(rng.choices(b"ABC def ghi0123456789",k=n))
                for k in rng.sample(range(n),n//{"sparse":128,"mixed":16,"dense":4}[p]):
                    raw[k] = rng.choice(b'\x00\x0b\t\n\r"\\' if p!="mixed" else b'\t\n\r"\\')
                if p=="mixed":
                    raw[19] = 3
                yield tag,p,view(f"{tag}-{p}-{j}",req(raw,j%2,i))
        for j in range(2):
            yield tag,"grow",view(f"{tag}-grow-{j}",req(b"a"*(100+i*64),j,i),32,8)


def controls():
    for i in range(130):
        text = bytes((8,9,10,12,13,34,92,65,66)[j%9] for j in range(i))
        s = req(text,i&1,i%3)
        _,d,_ = expected(s,6*i+192,16384+i)
        cap = U.unpack_from(d)[5]+64
        for k in (-1,0):
            yield view(f"cap_{i}_{k}",s,cap+k)
        yield view(f"long_{i}",req(text+b"\0"+text,i&1,i%3))
    for i,text in enumerate((b"\xff",b"\xc3",b"\xc0\x80",b"\xed\xa0\x80",b"\xf4\x90\x80\x80",
                             b"abc\x80",b"\xe0\x9f\xbf",b"\xf0\x80\x80\x80",b"\xf4\x8f\xbf\xbf")):
        yield view(f"utf{i}",req(text))
        yield view(f"utf-space{i}",req(text),32,3)
    for i in range(8):
        s = bytearray(req(b"abc"))
        s[8*i]^=8
        yield view(f"bad{i}",bytes(s))
    for i in (0,1,31,32,63):
        yield view(f"input{i}",bytes(i))
        yield view(f"output{i}",req(b"x"*8),i)


def split_manifest():
    samples = {}
    for tag,p,(name,s,cap,space) in split():
        samples[name] = [tag,p,digest(s),cap,space]
    return dict(suite=SUITE_BLOB,source=SOURCE,samples=samples,rounds=ROUNDS,
                align=ALIGN,train="For each mode and profile, compare five HIA plans including the original. Keep original unless >1.04 geometric speedup and faster on all training layouts and alignments. Ties prefer original.",
                gate="Ratios >1.04 with at least 12 wins out of 15 for every layout and alignment.")
