# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Paired benchmark after checking fixed objects, immutable samples and full snapshots."""
from pathlib import Path
import csv
import json
import os
import random
import subprocess
import sys
from time import perf_counter_ns

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import HERE,KINDS,ELF,TOOLS,SOURCE,INPUTS,LAYOUT,cpu,digest,pin,require,dump,context,corpus,frame
from frozen import SHAPES,MODES,ROUNDS,SPLITS,COUNT
from stats import select,save

RFLAGS = ["-Ctarget-cpu=x86-64-v4","-Ctarget-feature=+avx512vbmi2,+bmi1,+bmi2,+popcnt"]
CFLAGS = ["-march=x86-64-v4","-mavx512vbmi2","-mbmi2","-mbmi","-mpopcnt"]


def build(bench,ew,old,work):
    from shared import PEERS,BENCH
    for path,pinset in ((bench,BENCH),(ew,PEERS),(HERE,SOURCE)):
        for name,sha in pinset.items():
            pin(path/name,sha)
    sys.path.insert(0,str(bench))
    from build import linked
    original = (bench/"driver.cpp").read_text()
    def symbol(kind):
        return "hia_"+kind if kind in ELF else kind
    names = ",".join(map(symbol,KINDS))
    table = ('extern "C" Kernel '+names+";\nstatic Kernel *const table[1]["+str(len(KINDS))+"]={{"+names+"}};\n")
    driver = original[:original.index("#define DECLARE")]+table
    driver += original[original.index("static constexpr U guard"):original.index("static U batch(")]
    driver = driver.replace("f.index<3","f.index==0")
    driver += (HERE/"session.cpp").read_text().replace("COUNT",str(len(KINDS))).replace("ROUNDS",str(ROUNDS))
    (work/"driver.cpp").write_text(driver)
    def run(*args):
        subprocess.run(list(args),cwd=work,timeout=60,check=True)
    for folder,name in ((ew,"old"),(HERE,"peer")):
        run(os.environ["RUSTC"],"--edition=2021","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
            "-Ccodegen-units=1","--emit=obj",*RFLAGS,folder/"peer.rs","-o",name+"rs.o")
    for folder,source,name in ((ew,"peer","old"),(HERE,"peer","peer"),(work,"driver","driver")):
        run("g++","-std=c++17","-O3","-fno-exceptions","-fno-rtti",*CFLAGS,"-ffunction-sections",
            "-Wall","-Wextra","-Werror","-c",folder/(source+".cpp"),"-o",name+".o")
    items,images = [],{}
    for kind,sha in ELF.items():
        folder = work if kind in TOOLS else old
        name = symbol(kind)
        path = folder/(kind+".o")
        obj = pin(path,sha)
        data = (folder/(kind+".flat")).read_bytes()
        require(obj[64:64+len(data)]==data and len(data)>0,"flat and ELF")
        images[name] = data
        run("objcopy","--redefine-sym","f0="+name,path,name+".o")
        items.append(name+".o")
    items.extend(["old.o","oldrs.o","peer.o","peerrs.o"])
    links = {}
    for layout in LAYOUT:
        if layout=="rev":
            items.reverse()
        run("g++","-no-pie","-Wl,-z,noexecstack","driver.o",*items,"-o",layout)
        syms = linked(work/layout)
        meta = {}
        for kind in KINDS:
            name = symbol(kind)
            addr,body,n = syms[name]
            if name in images:
                require(body.startswith(images[name]),"linked HIA changed")
            meta[name] = dict(offset=addr%64,symbol_bytes=n)
        links[layout] = dict(sha=digest((work/layout).read_bytes()),symbols=meta)
    return links


def additional():
    # Two adjacent or separated special lanes, including bit 63 and 64-1 tail.
    for i in range(64):
        for j in (i,(i+1)&63,(i+37)&63,63):
            data = bytearray(b"x"*64)
            data[i]=11
            data[j]=10
            yield f"pair_{i}_{j}_{data.count(11)}",bytes(data),160
    for n in (1,15,16,32,63,64,65,128,129,255,256,769):
        for c in (0,11,34,92):
            data = bytes([c])*n
            yield f"all_{n}_{c}",data,79+n*(2 if c in (34,92) else 6)


def controls(work):
    from shared import cases
    rows = []
    path = work/"control.frame"
    for name,data,cap in (*cases(),*additional()):
        path.write_bytes(frame(data,cap))
        rows.append((name,digest(path.read_bytes())))
        for layout in LAYOUT:
            subprocess.run([work/layout,"check",path],check=True,timeout=10)
    dump(work/"controls.json",rows)
    return dict(frames=len(rows),distinct=len(set(k for _,k in rows)),
                invocations=len(rows)*len(LAYOUT)*len(KINDS),sha=digest((work/"controls.json").read_bytes()))


def measure(work,tag,policy):
    seed,sizes = SPLITS[tag]
    rng = random.Random(seed+13)
    keys = [(shape,n) for shape in SHAPES for n in sizes]
    rng.shuffle(keys)
    layouts = list(LAYOUT)
    start = perf_counter_ns()
    with (work/(tag+".csv")).open("x") as stream:
        writer = csv.writer(stream,lineterminator="\n")
        writer.writerow(["shape","bytes","layout","mode","round","kind","calls","ns"])
        for shape,n in keys:
            files = [work/f"{tag}_{shape}_{n}_{j}" for j in range(COUNT)]
            rng.shuffle(layouts)
            for layout in layouts:
                cmd = [work/layout,str(rng.getrandbits(32)),*files]
                data = subprocess.check_output(cmd,text=True,timeout=40)
                for line in data.splitlines():
                    mode,r,k,calls,ns = map(int,line.split(","))
                    writer.writerow([shape,n,layout,MODES[mode],r,KINDS[k],calls,ns])
    return dict(freeze=policy,ns=perf_counter_ns()-start,sha=digest((work/(tag+".csv")).read_bytes()))


def main():
    hepta,bench,ew,old,work = [Path(p).resolve(strict=True) for p in sys.argv[1:]]
    context(ew)
    sys.path.append(str(hepta))
    require(len(os.sched_getaffinity(0))==1,"pinned CPU")
    model = cpu()
    checked = json.loads((work/"object.json").read_bytes())
    require(all(checked["new"][k]["isa"]["elf"]==ELF[k] for k in TOOLS),"object review missing")
    vms = json.loads((work/"vm.json").read_bytes())
    for name,data in corpus():
        require(digest(data)==vms[name]["frame"],"VM frame mismatch")
        (work/name).write_bytes(data)
    version = {k:subprocess.check_output([cmd,"--version"],text=True).splitlines()[0]
               for k,cmd in (("rust",os.environ["RUSTC"]),("g++","g++"))}
    report = dict(cpu=model,versions=version,inputs=INPUTS,cpp_flags=CFLAGS,rust_flags=RFLAGS,
                  links=build(bench,ew,old,work),controls=controls(work))
    print("preflight",report["controls"],flush=True)
    report["train"] = measure(work,"train",None)
    rule = select(work,model)
    dump(work/"policy.json",rule)
    print("frozen",rule["choices"],flush=True)
    for tag in ("I","J"):
        report[tag] = measure(work,tag,digest((work/"policy.json").read_bytes()))
    dump(work/"runs.json",report)
    save(work)


if __name__=="__main__":
    main()
