# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Paired benchmark after checking fixed objects, immutable samples and full snapshots."""
from pathlib import Path
import csv
import gzip
import json
import os
import random
import subprocess
import sys
from time import perf_counter_ns

sys.path.insert(0,str(Path(__file__).resolve().parent))
from support import HERE,KINDS,ELF,TOOLS,SOURCE,INPUTS,cpu,digest,pin,require,dump,context,frame
from frozen import WAVE,PROFILES as SHAPES,MODES,ROUNDS,SPLITS,ALIGN,LAYOUT,frames
from stats import select,save

RFLAGS = ["-Ctarget-cpu=x86-64-v4","-Ctarget-feature=+avx512vbmi2,+bmi1,+bmi2,+popcnt"]
CFLAGS = ["-march=x86-64-v4","-mavx512vbmi2","-mbmi2","-mbmi","-mpopcnt"]


def build(bench,ew,old,work):
    from shared import PEERS,BENCH
    source = HERE
    if WAVE==2:
        source = work
        for ext in ("rs","cpp"):
            subprocess.run(["patch","--batch","--quiet","--fuzz=0","-o",work/("peer."+ext),
                            HERE/("peer."+ext),HERE/("short-"+ext+".patch")],check=True)
    for path,pinset in ((bench,BENCH),(ew,PEERS),(source,SOURCE)):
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
    driver = driver[:driver.index("struct Buffers")]+(HERE/"aligned.cpp").read_text()
    driver += original[original.index("// Full call includes"):original.index("static U batch(")]
    driver = driver.replace("f.index<3","f.index==0")
    driver += (HERE/"session.cpp").read_text().replace("COUNT",str(len(KINDS))).replace("ROUNDS",str(ROUNDS))
    (work/"driver.cpp").write_text(driver)
    def run(*args):
        subprocess.run(list(args),cwd=work,timeout=60,check=True)
    for folder,name in ((source,"peer"),):
        run(os.environ["RUSTC"],"--edition=2021","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
            "-Ccodegen-units=1","--emit=obj",*RFLAGS,folder/"peer.rs","-o",name+"rs.o")
    for folder,file,name in ((source,"peer","peer"),(work,"driver","driver")):
        run("g++","-std=c++17","-O3","-fno-exceptions","-fno-rtti",*CFLAGS,"-ffunction-sections",
            "-Wall","-Wextra","-Werror","-c",folder/(file+".cpp"),"-o",name+".o")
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
    items.extend(["peer.o","peerrs.o"])
    links = {}
    for layout in LAYOUT:
        if layout=="reverse":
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
    if WAVE==2:
        for n in range(1,131):
            data = (b'\x08\n\t\r\f"\\a\xc3\x80X'*12)[:n]
            used = 79+n+sum(x<32 or x in (34,92) for x in data)
            for cap in (used-1,used):
                yield f"units_{n}_{cap}",data,cap
            yield f"fallback_{n}",data+b"\x01"+data,2*used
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
                invocations=len(rows)*len(LAYOUT)*len(KINDS)*len(ALIGN),sha=digest((work/"controls.json").read_bytes()))


def measure(work,tag,policy,requests):
    seed,sizes = SPLITS[tag]
    rng = random.Random(seed+13)
    keys = [(shape,n) for shape in SHAPES for n in sizes]
    rng.shuffle(keys)
    layouts = [(a,l) for a in range(len(ALIGN)) for l in LAYOUT]
    start = perf_counter_ns()
    archive = work/(tag+".csv.gz")
    with gzip.open(archive,"xt",compresslevel=5) as stream:
        writer = csv.writer(stream,lineterminator="\n")
        writer.writerow(["shape","bytes","alignment","layout","mode","round","kind","calls","ns"])
        for shape,n in keys:
            files = [work/f"{tag}_{shape}_{n}_{j}" for j in range(8)]
            for file in files:
                file.write_bytes(requests[file.name])
            rng.shuffle(layouts)
            for a,layout in layouts:
                cmd = [work/layout,str(rng.getrandbits(32)),*files,str(a)]
                data = subprocess.check_output(cmd,text=True,timeout=40)
                for line in data.splitlines():
                    mode,r,k,calls,ns = map(int,line.split(","))
                    writer.writerow([shape,n,a,layout,MODES[mode-1],r,KINDS[k],calls,ns])
            for file in files:
                file.unlink()
    return dict(freeze=policy,ns=perf_counter_ns()-start,sha=digest(archive.read_bytes()))


def main():
    hepta,rt,bench,ew,old,work = [Path(p).resolve(strict=True) for p in sys.argv[1:]]
    context(ew,rt)
    sys.path.append(str(hepta))
    require(len(os.sched_getaffinity(0))==1,"pinned CPU")
    model = cpu()
    vm_pin = ("ec201d48e44a3a3fa8b305c9dded2074ecf3b090f15e07d9f59cfa1b5ddf0e0b" if WAVE==1
              else "7b5531ec3deb17c80c1af5cf482f440138cb6c98d8ed0f60eb9d81a6f67a80c8")
    vms = json.loads(pin(work/"vm.json",vm_pin))
    requests = {}
    for name,src,_ in frames(rt):
        data = frame(src,6*len(src)+90)
        require(digest(data)==vms[name]["frame"],"VM frame mismatch")
        requests[name] = data
    version = {k:subprocess.check_output([cmd,"--version"],text=True).splitlines()[0]
               for k,cmd in (("rust",os.environ["RUSTC"]),("g++","g++"))}
    report = dict(cpu=model,versions=version,inputs=INPUTS,cpp_flags=CFLAGS,rust_flags=RFLAGS,
                  links=build(bench,ew,old,work),controls=controls(work))
    print("preflight",report["controls"],flush=True)
    report["train"] = measure(work,"train",None,requests)
    rule = select(work,model)
    dump(work/"policy.json",rule)
    print("frozen",rule["choices"],flush=True)
    for tag in list(SPLITS)[1:]:
        report[tag] = measure(work,tag,digest((work/"policy.json").read_bytes()),requests)
    dump(work/"runs.json",report)
    save(work)


if __name__=="__main__":
    main()
