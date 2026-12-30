# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import json
import os
from pathlib import Path
import re
from struct import unpack_from
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from corpus import HERE,FIXED,ACTIVE,FOLLOW,LAYOUTS,MODES,size,variants,need,pin,digest,dump

CHECK = "332f21f3dbd235d376b884d91b454b93bb44930f0409d5dbf7ea8d1d8bd5dd73"


class Image:
    def __init__(self,path,kind):
        raw = self.bytes = path.read_bytes()
        need(raw[:7]==b"\x7fELF\2\1\1" and unpack_from("<HH",raw,16)==(kind,62),"ELF x86-64")
        table, = unpack_from("<Q",raw,40)
        width,count = unpack_from("<HH",raw,58)
        need(width==64 and count>0,"ELF sections")
        sections = [unpack_from("<IIQQQQIIQQ",raw,table+i*width) for i in range(count)]
        sym, = [s for s in sections if s[1]==2]
        start = sections[sym[6]][4]
        self.names = {}
        for base in range(sym[4],sym[4]+sym[5],24):
            key,flag,_,i,addr,length = unpack_from("<IBBHQQ",raw,base)
            if flag!=18 or not i or not length:
                continue
            name = raw[start+key:raw.index(0,start+key)].decode("ascii")
            section = sections[i]
            offset = section[4]+addr-section[3]
            need(addr>=section[3] and addr+length<=section[3]+section[5],"public symbol")
            self.names[name] = (addr,offset,length)

    def body(self,name,prefix=0):
        addr,pos,n = self.names[name]
        need(pos>=prefix and addr>=prefix and n>0,"body")
        return self.bytes[pos-prefix:pos+n]


def symbol(key,variant):
    if "_" in variant:
        lang,part = variant.split("_",1)
        return f"{lang}_{key}_{part}"
    return f"{variant}_{key}"


def generate(root):
    decl,rows = [],[]
    for key in ACTIVE:
        i = list(FIXED).index(key)
        args = size(key)
        entries = []
        for variant in variants(key):
            label = symbol(key,variant)
            decl.append(("ZERO","SINGLE","DOUBLE")[args]+f"({label})")
            last = "chain_"+label if args else "nullptr"
            entries.append("{"+f"{label},batch_{label},{last}"+"}")
        ty = ("Zero","One","Two")[args]
        rows.append(f"static const Item<{ty}> list{i}[]={{"+",".join(entries)+"};")
        for rate in (5,50,95) if key=="branch" else (0,):
            rows.append(f"group({i},list{i},{rate},g(),rounds);")
    for name,sequence in (("functions",decl),("groups",rows)):
        (root/(name+".inc")).write_text("\n".join(sequence)+"\n")


def run(*cmd):
    subprocess.run(cmd,check=True,timeout=45)


def linked(root,layout):
    out = Image(root/layout,2)
    report = {}
    groups = {}
    lines = subprocess.check_output(["objdump","-d","--insn-width=16",root/layout],text=True)
    direct = {int(m[1],16):int(m[2],16) for m in re.finditer(
        r"^\s*([0-9a-f]+):\s+e8\s+(?:[a-f0-9]{2}\s+){4}call\s+([a-f0-9]+)\s",lines,re.M)}
    for key in ACTIVE:
        row = FIXED[key]
        for v in variants(key):
            target = symbol(key,v)
            prefix = 0
            if v in row:
                obj = Image(root/f"{key}_{v}.o",1)
                export, = obj.names
                prefix = obj.names[export][0]
            else:
                obj = Image(root/(v.split("_")[0]+".o"),1)
                export = target
            code = obj.body(export,prefix)
            need(code==out.body(target,prefix),"linked body")
            addr = out.names[target][0]
            data = dict(bytes=len(code),sha=digest(code),entry=addr%64)
            for mode in MODES if size(key) else MODES[:1]:
                name = mode+"_"+target
                stub = bytearray(out.body(name))
                start = out.names[name][0]
                at, = [a for a in direct if start<=a<start+len(stub)]
                need(direct[at]==addr,"direct call address")
                stub[at-start+1:at-start+5] = bytes(4)
                g = mode+str(size(key))
                need(groups.setdefault(g,digest(stub))==digest(stub),"nonidentical caller "+name)
                data[mode] = start%64
            report[target] = data
    for g in groups:
        groups[g] = dict(direct=groups[g],indirect=digest(out.body("indirect_"+g)))
    return dict(binary=digest(out.bytes),callers=groups,functions=report)


def build(root):
    os.chdir(root)
    generate(root)
    evidence = json.loads(pin(root/"checks.json",CHECK))
    objects = []
    for key in sorted(ACTIVE):
        record = evidence["items"][key]
        if FOLLOW:
            record["exports"]["balanced"] = "pair"
        for v,label in record["exports"].items():
            path = root/f"{key}_{v}.o"
            pin(path,FIXED[key][v])
            dest = f"named_{key}_{v}.o"
            run("objcopy","--redefine-sym",label+"="+symbol(key,v),path,dest)
            objects.append(dest)
    common = ["-std=c++17","-O3","-march=x86-64-v3","-ffunction-sections","-fno-exceptions",
              "-fno-rtti","-fcf-protection=none","-Wall","-Wextra","-Werror"]
    peers = {"rust":os.environ["RUSTC"],"gcc":"g++","clang":"clang++-21"}
    rust = ["--edition=2021","--crate-type=lib","--emit=obj","-Copt-level=3","-Cpanic=abort",
            "-Ccodegen-units=1","-Ctarget-cpu=x86-64-v3"]
    if FOLLOW:
        common.append("-DPAIR_FOLLOW")
        rust.extend(["--cfg","pair_follow"])
    for name,compiler in peers.items():
        out = name+".o"
        if name=="rust":
            run(compiler,*rust,HERE/"peers.rs","-o",out)
        else:
            run(compiler,*common,"-DPREFIX="+name,"-c",HERE/"peers.cpp","-o",out)
        objects.append(out)
    for name in ("loops","driver"):
        run("g++",*common,"-falign-functions=64","-falign-loops=32","-I",root,
            "-c",HERE/(name+".cpp"),"-o",name+".o")
    report = {}
    for layout in LAYOUTS:
        if layout=="reverse":
            objects.reverse()
            ordered = ["loops.o",*objects,"driver.o"]
        else:
            ordered = ["driver.o",*objects,"loops.o"]
        run("g++","-no-pie","-Wl,-z,noexecstack",*ordered,"-o",layout)
        report[layout] = linked(root,layout)
        print(layout,report[layout]["binary"],flush=True)
    versions = {k:subprocess.check_output([c,"--version"],text=True).splitlines()[0]
                for k,c in peers.items()}
    dump(root/"linked.json",dict(versions=versions,layouts=report,rust=rust,cpp=common))


if __name__=="__main__":
    build(Path(sys.argv[1]).resolve(strict=True))
