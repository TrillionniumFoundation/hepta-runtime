# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Post-build ABI inventory for the three fixed f0 objects. No execution or arbitrary files."""
from pathlib import Path
import re
from struct import unpack_from
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from support import ELF as OBJECTS,TOOLS,FEATURES,require,pin,digest,dump

BRANCH = set("jmp je jne ja jae jb".split())
OPS = BRANCH | set("""
cmovb blsi blsr vpcompressb vmovq vmovd kmovb cmp mov movzx lea add sub inc xor test shr and ret cld rep bzhi popcnt
vpbroadcastb vmovdqu8 vmovdqa64 vmovdqu64 vmovdqu vzeroupper vpandd
vpbroadcastw vmovdqu16 vporq vpsllw vpmovzxbw vextracti64x4 kshiftrq vpshufb
or vpmovzxbq kxnorw vpxord vpgatherqq vptestmb kmovw vpbroadcastq
vpcmpeqb vpcmpltub korq kandnq kmovq kortestq
""".split())
RESERVED = re.compile(r"\b([re]?(bx|bp|sp)|b[hl]|spl|bpl|r1[2-5][dbw]?)\b")


def examine(path,kind):
    obj = pin(path/(kind+".o"),OBJECTS[kind])
    require(obj[:7]==b"\x7fELF\x02\x01\x01" and unpack_from("<HH",obj,16)==(1,62),"ET_REL x86_64")
    off, = unpack_from("<Q",obj,40)
    require(unpack_from("<HHH",obj,58)==(64,6,4) and off+6*64==len(obj),"section table")
    sections = [unpack_from("<IIQQQQIIQQ",obj,off+64*i) for i in range(6)]
    require([s[1] for s in sections]==[0,1,2,3,3,1],"section types, no relocations")
    require(sections[5][2]==0 and sections[5][5]==0,"non-executable stack note")
    require(sections[1][2:5]==(6,0,64),"non-writable .text")
    span = sections[1][5]
    text = obj[64:64+span]
    require(text==(path/(kind+".flat")).read_bytes(),"ELF/flat agreement")
    base = {"short":808,"lane":744}.get(kind,2048)
    code = span-base-135
    require(sections[2][5]==72,"one global symbol")
    require(unpack_from("<IBBHQQ",obj,sections[2][4]+48)==(1,18,0,1,0,code),"entry and literal split")
    require(obj[sections[3][4]:][:4]==b"\0f0\0","public f0")
    listing = subprocess.check_output(["objdump","-D","-z","-b","binary","-m","i386:x86-64",
        "--stop-address="+str(code),"--insn-width=16","-M","intel",path/(kind+".flat")],text=True)
    cursor = 0
    ops,edges,points = {},[],[]
    for line in listing.splitlines():
        if not re.match(r"^\s*[0-9a-f]+:\s",line):
            continue
        pos,words,asm = line.split("\t")
        pc = int(pos[:-1].strip(),16)
        encoded = bytes.fromhex(words)
        require(pc==cursor and encoded and text[pc:pc+len(encoded)]==encoded,"instruction extent")
        cursor += len(encoded)
        asm = asm.partition("#")[0].strip()
        name,*args = asm.split(None,1)
        require(name in OPS and not RESERVED.search(asm),"ABI or instruction")
        ops[pc] = name
        if name in BRANCH or "rip+" in asm:
            target = cursor+int.from_bytes(encoded[-4:],"little",signed=True)
            if name in BRANCH:
                require(target==int(args[0],16),"branch displacement")
                edges.append(target)
            else:
                require(name in ("lea","vmovdqu8","kmovq","vmovdqu","mov") and ","
                        in args[0] and "rip+" in args[0].split(",")[1],"read-only literal references")
                points.append(target-code)
        if name not in ("jmp","ret"):
            edges.append(cursor)
    require(cursor==code and set(edges)<=set(ops),"boundary or branch")
    extra = [744] if kind=='short' else []
    require(sorted(points)==sorted([0,base,base+48,base+56,base+115,base+131]+extra),"literal anchors")
    returns = [pc for pc,x in ops.items() if x=="ret"]
    require(len(returns)==3 and all(text[p-3:p]==bytes.fromhex("c5f877") for p in returns),
            "vzeroupper before each return")
    return dict(elf=digest(obj),text=digest(text),text_bytes=span,function_bytes=code,
                instructions=len(ops),edge_count=len(edges),literal_offsets=points,returns=returns,
                features=sorted(FEATURES),mnemonics=sorted(set(ops.values())))
