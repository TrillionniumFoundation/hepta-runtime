# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A single HIA image with explicit cross-platform selection. No object execution."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import subprocess

NAME = "hia_arm64_target_object"
IMAGE = "40dd4391884e37d09d44bce0b0c804d95b06c3ec7e81fa0e4fd154a99da6becf"
LEDGER = "06e6243f04d90c57a214a480450266ca708f79fd634cb483d79b5baf206d5130"
ROOT = Path(__file__).resolve().parent
TARGETS = ("aarch64-unknown-linux-gnu", "aarch64-linux-android", "arm64-apple-macos13",
           "arm64-apple-ios16.0", "aarch64-pc-windows-msvc")
FORMATS = ("elf64-rel", "elf64-rel", "mach-o64", "mach-o64", "coff")
ENV = {"PATH":"/usr/bin:/bin","LC_ALL":"C"}


def digest(data):
    return sha256(data).hexdigest()


def need(check):
    if not check:
        raise ValueError("arm64 object")


def catalog(api):
    return {"name":NAME, "description":"Cross-assemble UTF-8 HIA on the five ARM64 profiles. "
            "Read the selected object with hia_cross_read. No execution or remote installation.",
            "inputSchema":api.schema({"target":{"type":"string","enum":list(TARGETS)},
                                      "source":{"type":"string","minLength":1,"maxLength":1048576}})}


def invoke(api,raw):
    import typed
    api.verify(ROOT/"hia-target", IMAGE)
    out = subprocess.run(["/usr/bin/qemu-aarch64", ROOT/"hia-target"], input=raw, env=ENV,
                         timeout=40, cwd=ROOT, capture_output=True, preexec_fn=typed.limits)
    api.need(out.returncode == 0 and not out.stderr, "target_assembler_rejected")
    return out.stdout


def describe(api):
    raw = invoke(api,b"targets\n")
    need(raw == "".join(t+"\n" for t in TARGETS).encode())
    return dict(name=NAME, image=IMAGE, ledger=LEDGER, targets=list(TARGETS), formats=list(FORMATS),
                selector="Choose exactly one target. Send the same original HIA source to each.",
                wire_bytes=1048576, source_bytes={t:1048576-len(t.encode())-1 for t in TARGETS},
                example=json.loads((ROOT/"calls.json").read_bytes())["source"],
                limits="Restricted assembly and JSON profiles. The separate Linux tool handles wider "
                       "interfaces, ownership and research FP64. A unit with no exports stays private.",
                delivery="Relocatable object via hia_cross_read. Match ABI and operating system. "
                         "Link and test on the requested platform separately.",
                remote_execution=False, automatic_optimization=False)


def apple(obj,index):
    need(unpack_from("<8I",obj) == (0xfeedfacf,0x100000c,0,1,4,280,0,0))
    length,offset = unpack_from("<QI",obj,144)
    need(length and not length%4 and offset == 320 and obj[104:110] == b"__text")
    version = (1,13) if index == 2 else (2,16)
    need(unpack_from("<6I",obj,184) == (50,24,version[0],version[1]<<16,0,0))
    tag,size,table,n,strings,cnt = unpack_from("<6I",obj,208)
    need(tag == 2 and size == 24 and table == ((320+length+7) & -8)
         and strings == table+16*n and strings+cnt == len(obj))
    symbols = []
    cursor = strings + 1
    for i in range(n):
        p,flags,section,desc,value = unpack_from("<IBBHQ",obj,table+i*16)
        need(flags in (14,15) and section == 1 and not desc and value < length and not value%4)
        need(cursor == strings+p and obj[cursor:cursor+1] == b"_")
        end = obj.index(0,cursor)
        symbols.append((obj[cursor+1:end].decode("ascii"), flags == 15))
        cursor = end+1
    need(len(obj)-cursor < 8 and not any(obj[cursor:]))
    return offset,length,symbols


def windows(obj):
    arch,count,stamp,table,n,opt,flag = unpack_from("<HHIIIHH",obj)
    need((arch,count,stamp,opt,flag) == (0xaa64,3,0,0,0))
    offset = 140
    sizes = []
    for i,key in enumerate((b".text", b".xdata", b".pdata")):
        label,vsize,addr,size,area,reloc,line,links,lines,_ = unpack_from("<8sIIIIIIHHI",obj,20+i*40)
        need(label.rstrip(b"\0") == key and vsize == addr == line == lines == 0
             and size and not size%4 and area == offset)
        offset += size
        if not i == 2:
            need(reloc == links == 0)
        else:
            need(not size%8 and reloc == offset and links == size//4 and table == offset+10*links)
        sizes.append(size)
    strings = table+18*n
    need(n >= 3 and strings+4 <= len(obj) and strings+unpack_from("<I",obj,strings)[0] == len(obj))
    cursor = strings+4
    symbols = []
    for i in range(n):
        p = table+i*18
        name,value,sec,t,binding,aux = unpack_from("<8sIhHBB",obj,p)
        need(not aux)
        if i < 2:
            need(name.rstrip(b"\0") == (b".text",b".xdata")[i] and sec == i+1 and not value
                 and not t and binding == 3)
            continue
        need(sec == 1 and t == 32 and binding in (2,3) and value < sizes[0] and not value%4)
        if name[:4] == bytes(4):
            need(strings+unpack_from("<I",name,4)[0] == cursor)
            end = obj.index(0,cursor)
            name = obj[cursor:end]
            cursor = end+1
        symbols.append((name.rstrip(b"\0").decode("ascii"),binding == 2))
    need(cursor == len(obj))
    return 140,sizes[0],symbols


def inspect(obj,index):
    need(140 < len(obj) <= 4194304)
    if index == 4:
        return windows(obj)
    if index in (2,3):
        return apple(obj,index)
    from objects import inspect as elf
    text,funcs = elf(obj)
    return 64,len(text),[(s,info[2]) for s,info in funcs.items()]


def produce(api,session,args):
    api.need(type(args) is dict and set(args) == {"source","target"} and type(args["source"]) is str
             and args["target"] in TARGETS, "target_arguments")
    raw = args["source"].encode()
    target = args["target"]
    index = TARGETS.index(target)
    api.need(0 < len(raw) <= 1048576 and raw.lstrip().startswith((b"hia-asm.v1 ",b"hia-asm.v2 ",b"{")),
             "source")
    wire = target.encode()+b"\n"+raw
    api.need(len(wire) <= 1048576, "target_envelope_size")
    obj = invoke(api,wire)
    start,size,symbols = inspect(obj,index)
    need(symbols and len({n for n,_ in symbols if n}) == len(symbols))
    public = sorted(n for n,b in symbols if b)
    row = json.loads((ROOT/"targets.json").read_bytes()).get(digest(raw))
    need(row is None or row[index] == digest(obj))
    areas = dict(artifact=dict(offset=0,bytes=len(obj),sha256=digest(obj)),
                 text=dict(offset=start,bytes=size,sha256=digest(obj[start:start+size])))
    session.current = areas,obj
    return dict(status="ok", generation=session.generation, sha256=digest(obj), source_sha256=digest(raw),
                page_bytes=api.PAGE, assembler_sha256=IMAGE, artifact_execution=False, target=target,
                wire_sha256=digest(wire), format=FORMATS[index], functions=len(symbols), exports=len(public),
                public=public[:16], public_list_complete=len(public)<=16, recorded_bytes=row is not None,
                ledger=LEDGER if row else None, areas=areas, program_proved=False,
                decision=dict(action="Assemble",proof="none",speed_measured=False))
