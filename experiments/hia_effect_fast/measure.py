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
from pins import KINDS,ELFS,BENCH,digest,pinned,require
from results import SPLITS,LAYOUTS,FIELDS,select,dump,save


def compile_all(root,bench):
    # Reuse the same checked driver and protocol, changing only the function table.
    for path,pin in BENCH.items():
        pinned(bench/path,pin)
    sys.path.insert(0,str(bench))
    from build import linked
    base = (bench/"driver.cpp").read_text()
    names = ",".join(k+"_bytesum" for k in KINDS)
    declarations = ('extern "C" Kernel '+names+";\n"
                    +"static Kernel *const table[1][7]={{"+names+"}};\n")
    driver = base[:base.index("#define DECLARE")]+declarations+base[base.index("static constexpr U guard"):]
    driver = driver.replace("f.index<3","f.index==0").replace("chosen<4","chosen<7")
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
    images = json.loads((root/"verification.json").read_text())["images"]
    for key,pin in ELFS.items():
        obj = pinned(root/(key+".o"),pin)
        require(images[key]["object_sha256"]==pin,"verification drift")
        run("objcopy","--redefine-sym","f0="+key+"_bytesum",key+".o",key+"_bytesum.o")
        items.append(key+"_bytesum.o")
    items.extend(["native.o","rust.o"])
    links = {}
    for layout in LAYOUTS:
        if layout=="second":
            items.reverse()
        run("g++","-no-pie","-Wl,-z,noexecstack","driver.o",*items,"-o",layout)
        symbols = linked(root/layout)
        offsets = {}
        for key in KINDS:
            addr,body,size = symbols[key+"_bytesum"]
            if key in ELFS:
                meta = images[key]
                require(digest(body[:meta["text_bytes"]])==meta["text_sha256"],"linked bytes")
            offsets[key] = dict(offset_mod64=addr%64,symbol_bytes=size)
        links[layout] = dict(symbols=offsets,sha256=digest((root/layout).read_bytes()))
    return links


def frame(path,data,capacity=9,extent=8):
    output,work = b"L"*capacity,b"Y"*extent
    h = 5381
    for x in data:
        h = (h*33 ^ x)&0xffffffff
    trap = not capacity or not extent
    first = bytes([h&255])
    out = first+output[1:] if capacity else output
    final = work if trap else first+work[1:]
    raw = struct.pack("<6Q",0,len(data),capacity,extent,h,trap)+data+output+work+out+final
    path.write_bytes(raw)
    return digest(raw)


def controls(root):
    cases = [(bytes(range(i)),1,1) for i in range(33)]+[(bytes(range(256)),9,8)]
    for n in (0,7,8,9,16,17):
        for cap,space in ((0,0),(0,8),(9,0)):
            cases.append((bytes(range(n)),cap,space))
    for index,(data,cap,space) in enumerate(cases):
        target = root/("check"+str(index))
        frame(target,data,cap,space)
        for layout in LAYOUTS:
            subprocess.run([root/layout,"check",target,"0"],check=True,timeout=8)
    return dict(invocations=2*len(KINDS)*len(cases),signal_checks=2*len(KINDS)*18)


def measure(root,split,freeze):
    seed,lengths = SPLITS[split]
    rng = random.Random(seed)
    ns = list(lengths)
    rng.shuffle(ns)
    layouts = list(LAYOUTS)
    order = list(range(len(KINDS)))
    frames = {}
    start = perf_counter_ns()
    with (root/(split+".csv")).open("x") as stream:
        writer = csv.writer(stream,lineterminator="\n")
        writer.writerow(["bytes","layout","mode","round","kind","calls","ns"])
        for n in ns:
            path = root/(split+str(n))
            frames[n] = frame(path,rng.randbytes(n))
            rng.shuffle(layouts)
            for layout in layouts:
                exe = root/layout
                raw = subprocess.check_output([exe,"run",path,str(rng.getrandbits(32))],text=True,timeout=20)
                for row in raw.splitlines():
                    mode,index,k,calls,elapsed = map(int,row.split(","))
                    writer.writerow([n,layout,FIELDS[mode],index,KINDS[k],calls,elapsed])
                for r in range(9):
                    rng.shuffle(order)
                    for index in order:
                        cmd = [exe,"once",path,str(index)]
                        before = perf_counter_ns()
                        subprocess.run(cmd,check=True)
                        elapsed = perf_counter_ns()-before
                        writer.writerow([n,layout,"cold",r,KINDS[index],1,elapsed])
    return dict(freeze=freeze,frames=frames,elapsed_ns=perf_counter_ns()-start)


def main():
    bench,root = (Path(a).resolve(strict=True) for a in sys.argv[1:])
    require(len(os.sched_getaffinity(0))==1,"single CPU affinity")
    cpu = next(line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    versions = {k:subprocess.check_output([cmd,"--version"],text=True).splitlines()[0]
                for k,cmd in (("rustc",os.environ["RUSTC"]),("g++","g++"))}
    report = dict(cpu=cpu,versions=versions,links=compile_all(root,bench),preflight=controls(root))
    report["train"] = measure(root,"train",None)
    policy = select(root,cpu)
    dump(root/"selection.json",policy)
    print(policy,flush=True)
    for split in ("C","D"):
        report[split] = measure(root,split,digest((root/"selection.json").read_bytes()))
    dump(root/"measurements.json",report)
    save(root)


if __name__=="__main__":
    main()
