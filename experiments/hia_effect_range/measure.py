# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Benchmark only the five pinned HIA objects and rebuilt fixed Rust and C++ references."""
from pathlib import Path
import csv
import json
import os
import random
import struct
import subprocess
import sys
from time import perf_counter_ns

sys.path.insert(0,str(Path(__file__).resolve().parent))
from pins import KINDS,ELFS,PRIOR,BENCH,digest,pinned,require
from results import SHAPES,SPLITS,LAYOUTS,FIELDS,select,dump,save


def compile_all(root,bench):
    # Reuse the same checked driver and protocol, changing only the function table.
    for path,pin in BENCH.items():
        pinned(bench/path,pin)
    sys.path.insert(0,str(bench))
    from build import linked
    base = (bench/"driver.cpp").read_text()
    names = {key:",".join(kind+"_"+key for kind in KINDS) for key in ELFS}
    table = ",".join("{"+names[key]+"}" for key in ("multi","multi","wire"))
    declarations = ('extern "C" Kernel '+names["multi"]+","+names["wire"]+";\n"
                    +"static Kernel *const table[3][7]={"+table+"};\n")
    driver = base[:base.index("#define DECLARE")]+declarations+base[base.index("static constexpr U guard"):]
    driver = driver.replace("f.index<3","f.index>=1 && f.index<3").replace("chosen<4","chosen<7")
    driver = driver.replace("array<U,4> order{0,1,2,3}","array<U,7> order{0,1,2,3,4,5,6}")
    require("array<U,7>" in driver,"benchmark driver inventory")
    (root/"driver.cpp").write_text(driver)
    def run(*cmd):
        subprocess.run(list(cmd),check=True,cwd=root,timeout=60)
    rc = os.environ["RUSTC"]
    run(rc,"--edition=2021","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
        "-Ccodegen-units=1","--emit=obj","-Ctarget-cpu=native",bench/"native.rs","-o","rust.o")
    for src in (root/"driver.cpp",bench/"native.cpp"):
        run("g++","-std=c++17","-O3","-fno-exceptions","-fno-rtti","-march=native","-ffunction-sections",
            "-Wall","-Wextra","-Werror","-c",src,"-o",src.stem+".o")
    items = []
    images = json.loads((root/"checked.json").read_text())["programs"]
    for key in ELFS:
        for kind,pin in {**PRIOR[key],**ELFS[key]}.items():
            target = root/key/(kind+".o")
            pinned(target,pin)
            require(images[key]["artifacts"][kind]["elf"]==pin,"verification drift")
            name = kind+"_"+key
            run("objcopy","--redefine-sym","f0="+name,target,name+".o")
            items.append(name+".o")
    items.extend(["native.o","rust.o"])
    links = {}
    for layout in LAYOUTS:
        if layout=="second":
            items.reverse()
        run("g++","-no-pie","-Wl,-z,noexecstack","driver.o",*items,"-o",layout)
        symbols = linked(root/layout)
        offsets = {}
        for key in ELFS:
            for kind in KINDS:
                name = kind+"_"+key
                addr,body,size = symbols[name]
                if kind not in ("rust","cpp"):
                    meta = images[key]["artifacts"][kind]
                    require(digest(body[:meta["text_bytes"]])==meta["flat"],"linked bytes")
                offsets[name] = dict(offset_mod64=addr%64,symbol_bytes=size)
        links[layout] = dict(symbols=offsets,sha256=digest((root/layout).read_bytes()))
    return links


def make_frame(path,key,data,cap,space):
    from cases import expected
    KEYS = ("bytesum","multi","wire")
    out = bytes((i*53+0xa5)&255 for i in range(cap))
    workspace = b"x"*space
    value,(readonly,after,finish) = expected(key,[data,out,workspace])
    require(readonly==data and len(after)==cap and len(finish)==space,"reference")
    trap = int(value=="bounds")
    header = struct.pack("<6Q",KEYS.index(key),len(data),cap,space,0 if trap else value,trap)
    raw = header+data+out+workspace+after+finish
    path.write_bytes(raw)
    return dict(kernel=key,input_bytes=len(data),capacity=cap,workspace=space,
                value=value,frame_sha256=digest(raw))


def controls(root):
    from workloads import extra,boundaries
    total = 0
    for key in ELFS:
        rows = list(extra(key))
        if key=="wire":
            rows += list(boundaries())
        for name,data,cap,space in rows:
            target = root/("check_"+key+"_"+name)
            make_frame(target,key,data,cap,space)
            for layout in LAYOUTS:
                subprocess.run([root/layout,"check",target,"0"],check=True,timeout=8)
                total += len(KINDS)
    return total


def measure(root,split,freeze):
    seed,lengths = SPLITS[split]
    rng = random.Random(seed)
    schedule = [(name,n) for n in lengths for name in SHAPES]
    rng.shuffle(schedule)
    layouts = list(LAYOUTS)
    order = list(range(len(KINDS)))
    frames = {}
    start = perf_counter_ns()
    with (root/(split+".csv")).open("x") as stream:
        writer = csv.writer(stream,lineterminator="\n")
        writer.writerow(["shape","bytes","layout","mode","round","kind","calls","ns"])
        for shape,n in schedule:
            key = SHAPES[shape]
            path = root/(split+"_"+shape+"_"+str(n))
            if key=="multi":
                data = b"HMRFQ001"+struct.pack("<QQ",int(shape=="refusal"),n)+rng.randbytes(n)
                cap = n+72
            else:
                chars = b"abcdefghijklmnopqrstuvwxyz01234."
                if shape=="escape":
                    chars += b'"\\\x00\x01\x03\x0b\t\n\r\f\b\x1f'
                data = bytes(rng.choices(chars,k=n))
                cap = n*6+90
            row = make_frame(path,key,data,cap,8)
            require(row["value"]<0xfffffffd,"cannot time an invalid request")
            frames[path.name] = row
            rng.shuffle(layouts)
            for layout in layouts:
                exe = root/layout
                raw = subprocess.check_output([exe,"run",path,str(rng.getrandbits(32))],text=True,timeout=30)
                for line in raw.splitlines():
                    mode,index,k,calls,elapsed = map(int,line.split(","))
                    writer.writerow([shape,n,layout,FIELDS[mode],index,KINDS[k],calls,elapsed])
                for r in range(9):
                    rng.shuffle(order)
                    for index in order:
                        cmd = [exe,"once",path,str(index)]
                        before = perf_counter_ns()
                        subprocess.run(cmd,check=True)
                        elapsed = perf_counter_ns()-before
                        writer.writerow([shape,n,layout,"cold",r,KINDS[index],1,elapsed])
    return dict(freeze=freeze,frames=frames,elapsed_ns=perf_counter_ns()-start)


def main():
    hepta,prior,bench,root = (Path(a).resolve(strict=True) for a in sys.argv[1:])
    sys.path.extend([str(hepta),str(prior)])
    require(len(os.sched_getaffinity(0))==1,"single CPU affinity")
    cpu = next(line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    versions = {k:subprocess.check_output([cmd,"--version"],text=True).splitlines()[0]
                for k,cmd in (("rustc",os.environ["RUSTC"]),("g++","g++"))}
    report = dict(cpu=cpu,versions=versions,links=compile_all(root,bench),preflight=controls(root))
    print("checked",report["preflight"],flush=True)
    report["train"] = measure(root,"train",None)
    policy = select(root,cpu)
    dump(root/"selection.json",policy)
    print({k:[v[m]["choice"] for m in FIELDS] for k,v in policy["choices"].items()},flush=True)
    for split in ("E","F"):
        report[split] = measure(root,split,digest((root/"selection.json").read_bytes()))
    dump(root/"measurements.json",report)
    save(root)


if __name__=="__main__":
    main()
