# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check native images, link closed peers, verify original Runtime fixtures."""
from pathlib import Path
import json
import os
import subprocess
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import HERE,FLAT,HIA,IMAGES,KINDS,LAYOUT,TOOLS,frame,cpu,SELECT
from cases import digest,require,pin,dump,split,controls,suites,split_manifest

RFLAGS = ["-Ctarget-cpu=x86-64-v4","-Ctarget-feature=+avx512vbmi2,+bmi1,+bmi2,+popcnt"]
CFLAGS = ["-march=x86-64-v4","-mavx512vbmi2","-mbmi2","-mbmi","-mpopcnt"]


def link(eb,work):
    sys.path.insert(0,str(eb))
    from build import linked
    def run(*args):
        subprocess.run(args,cwd=work,check=True,timeout=40)
    pin(HERE/"peer.rs","efc3b430d7dde9696859ea3afe87ee0debc0e54e4ebf75c41291712d0d8bd925")
    pin(HERE/"peer.cpp","9bdbf58cadc6dc2287765e942db934784473f5cffdbf5df6e7c02c8a09f65112")
    run(os.environ["RUSTC"],"--edition=2021","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
        "-Ccodegen-units=1","--emit=obj",*RFLAGS,HERE/"peer.rs","-o","peerrs.o")
    for name in ("peer","driver"):
        run("g++","-std=c++17","-O3","-fno-exceptions","-fno-rtti",*CFLAGS,"-ffunction-sections",
            "-Wall","-Wextra","-Werror","-c",HERE/(name+".cpp"),"-o",name+".o")
    raw = pin(work/"ordinary.flat",FLAT)
    texts,objects,records = {},[],{}
    for i,kind in enumerate(HIA):
        stem = kind if i<2 else str(i-2)
        obj = work/(stem+".o")
        original = pin(obj,IMAGES[kind])
        code = work/(kind+".text")
        run("objcopy","-O","binary","-j",".text",obj,code)
        texts[kind] = code.read_bytes()
        require(original[64:64+len(texts[kind])]==texts[kind],"ELF extent")
        if i>=2:
            require(texts[kind].endswith(raw),"complete ordinary fallback")
            pin(work/(stem+".tool"),TOOLS[i-2])
            run("gcc","-c","-DMODE="+stem,HERE/"oracle.S","-o",stem+".oracle.o")
            run("objcopy","-O","binary","-j",".text",stem+".oracle.o",stem+".expected")
            require(texts[kind]==(work/(stem+".expected")).read_bytes(),"GNU comparison")
        target = "linked_"+kind+".o"
        run("objcopy","--redefine-sym","f0="+kind,obj,target)
        objects.append(target)
    objects += ["peerrs.o","peer.o"]
    for layout in LAYOUT:
        if layout=="reverse":
            objects.reverse()
        run("g++","-no-pie","-Wl,-z,noexecstack","driver.o",*objects,"-o",layout)
        symbols = linked(work/layout)
        data = {}
        for name in KINDS:
            addr,blob,size = symbols[name]
            if name in HIA:
                require(blob.startswith(texts[name]),"linked text")
            data[name] = dict(address_mod_64=addr%64,func_bytes=size,
                              body=digest(texts[name] if name in HIA else blob[:size]))
        records[layout] = dict(sha=digest((work/layout).read_bytes()),symbols=data)
    return records


def verify(work):
    atlas = json.loads((HERE/"originals.json").read_bytes())
    require(len(atlas)==65,"suite size")
    records = {}
    controls_all = list(controls())
    controls_all.extend(v for _,_,v in split())
    data = bytearray(struct.pack("<Q",len(controls_all)))
    for v in controls_all:
        name = v[0]
        raw,meta = frame(v)
        data+=raw
        if name in atlas:
            require(atlas[name]["frame"]==meta[0],name)
        records[name] = meta
    for layout in LAYOUT:
        subprocess.run([work/layout,"control"],input=data,check=True,timeout=120)
    require(len(records)==len(controls_all),"fixture identity")
    print("checked",len(records),"controls and timed frames",flush=True)
    extra = {}
    for name,raw in suites():
        require(atlas[name]==dict(frame=digest(raw),bytes=len(raw)),name)
        if name in records:
            continue
        result = subprocess.check_output([work/"forward","large"],input=struct.pack("<Q",len(raw)-64)+raw,timeout=420)
        require(list(map(int,result.split()))==list(range(len(KINDS))),name)
        extra[name] = digest(raw)
        print(name,"15/15",flush=True)
    require(len(extra)==2,"wide cases")
    return dict(controls=len(records),control_sha=digest(data),wide=extra,verified_suite=len(atlas),frames=records)


if __name__=="__main__":
    eb,work = (Path(v).resolve(strict=True) for v in sys.argv[1:])
    require(json.loads(pin(HERE/"samples.json",SELECT))==json.loads(json.dumps(split_manifest())),"frozen cases")
    versions = [subprocess.check_output([c,"--version"],text=True).splitlines()[0]
                for c in ("g++",os.environ["RUSTC"])]
    meta = dict(cpu=cpu(),versions=versions,rust=RFLAGS,cpp=CFLAGS,links=link(eb,work))
    print("fixed images",flush=True)
    report = verify(work)
    dump(work/"build.json",meta)
    dump(work/"frames.json",report)
