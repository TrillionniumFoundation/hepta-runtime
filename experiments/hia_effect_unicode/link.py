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
from inventory import HERE,FLAT,HIA,IMAGES,KINDS,LAYOUT,TOOLS,frame,cpu,SELECT,SECOND,FROZEN
from inputs import digest,require,pin,dump,profiles,controls,context

RFLAGS = ["-Ctarget-cpu=x86-64-v4","-Ctarget-feature=+avx512vbmi2,+bmi1,+bmi2,+popcnt"]
CFLAGS = ["-march=x86-64-v4","-mavx512vbmi2","-mbmi2","-mbmi","-mpopcnt"]


def link(eb,block,work):
    sys.path.insert(0,str(eb))
    from build import linked
    def run(*args):
        subprocess.run(args,cwd=work,check=True,timeout=40)
    old = pin(block/"driver.cpp","7279b10dbb804db6a41136b6e148a8ea189aa7ad21e0e6f937ae1a710e88e607").decode()
    symbols = ",".join(KINDS)
    driver = old[:old.index('extern "C" Kernel')]+f'extern "C" Kernel {symbols};\n'
    driver += "static constexpr Kernel *list[]={"+symbols+"};\n"
    driver += old[old.index("static constexpr U count="):]
    (work/"driver.cpp").write_text(driver.replace("15 preselected",f"{len(KINDS)} preselected"))
    for ext in ("rs","cpp"):
        run("patch","--batch","--quiet","--fuzz=0","-o",work/("peer."+ext),block/("peer."+ext),HERE/(ext+".patch"))
    pin(work/"peer.rs","0ba4d9b9c07b1a74f181f7487c61cdc1ad4018b8423a1b5fcf30d28138b5896c")
    pin(work/"peer.cpp","3183cac3a02b12ae4550788d5bffe2a2ecae1c61da8b0b4f01d41cb3e044130a")
    if SECOND:
        for ext in ("rs","cpp"):
            target = work/("peer."+ext)
            aux = work/("v."+ext)
            run("patch","--batch","--quiet","--fuzz=0","-o",aux,target,HERE/(ext+"-twin.patch"))
            aux.replace(target)
        pin(work/"peer.rs","bebe46c6579aa5612bf4fe82a829efea6f761ab633c4d427d23a63d671dcc0bf")
        pin(work/"peer.cpp","1540245d8c5b3458919fe804813049e83e1ca2b873f4039a4af93c8b6b2bd3af")
    run(os.environ["RUSTC"],"--edition=2021","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
        "-Ccodegen-units=1","--emit=obj",*RFLAGS,work/"peer.rs","-o","peerrs.o")
    for name in ("peer","driver"):
        run("g++","-std=c++17","-O3","-fno-exceptions","-fno-rtti",*CFLAGS,"-ffunction-sections",
            "-Wall","-Wextra","-Werror","-c",work/(name+".cpp"),"-o",name+".o")
    raw = pin(work/"ordinary.flat",FLAT)
    texts,objects,records = {},[],{}
    for i,kind in enumerate(HIA):
        stem = kind if i<5 else str(i-5)
        obj = work/(stem+".o")
        original = pin(obj,IMAGES[kind])
        code = work/(kind+".text")
        run("objcopy","-O","binary","-j",".text",obj,code)
        texts[kind] = code.read_bytes()
        require(original[64:64+len(texts[kind])]==texts[kind],"ELF extent")
        if i>=5:
            require(texts[kind].endswith(raw),"complete ordinary fallback")
            pin(work/(stem+".tool"),TOOLS[i-5])
            run("gcc","-c",*(["-DMODE=1","-DTWIN"] if stem=="3" else ["-DMODE="+stem]),HERE/"oracle.S","-o",stem+".oracle.o")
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


def verify(block,work):
    from cases import split,suites,controls as original
    atlas = json.loads((block/"originals.json").read_bytes())
    require(len(atlas)==65,"suite size")
    records = {}
    controls_all = list(controls())+[("prior_"+name,s,c,w) for name,s,c,w in original()]
    controls_all.extend(v for _,_,v in profiles())
    controls_all.extend(v for _,_,v in split())
    if SECOND:
        from follow import revised
        from cases import req,view
        controls_all.extend(v for _,_,v in revised())
        for n in (64,65,127,128,129,256,257,1024):
            body = "汉".encode()*(n//3)+b"x"*(n%3)
            for cap in (0,31,32,n+142,n+143,n+144):
                controls_all.append(view(f"twin_{n}_{cap}",req(body),cap))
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
        print(name,f"{len(KINDS)}/{len(KINDS)}",flush=True)
    require(len(extra)==2,"wide cases")
    return dict(controls=len(records),control_sha=digest(data),wide=extra,verified_suite=len(atlas),frames=records)


if __name__=="__main__":
    eb,block,work = (Path(v).resolve(strict=True) for v in sys.argv[1:])
    context(block)
    pin(FROZEN,SELECT)
    versions = [subprocess.check_output([c,"--version"],text=True).splitlines()[0]
                for c in ("g++",os.environ["RUSTC"])]
    meta = dict(cpu=cpu(),versions=versions,rust=RFLAGS,cpp=CFLAGS,links=link(eb,block,work))
    print("fixed images",flush=True)
    report = verify(block,work)
    dump(work/"build.json",meta)
    dump(work/"frames.json",report)
