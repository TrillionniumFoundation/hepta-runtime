# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build and time the reviewed Linux x86-64 fixture on one logical CPU."""
import csv
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
from time import perf_counter_ns

sys.path.insert(0,str(Path(__file__).resolve().parent))
from shared import HERE,KINDS,OBJECTS,BENCH,PEERS,expected,cpu,digest,pin,require,dump,cases
from results import SHAPES,MODES,LAYOUT,ROUNDS,SPLITS,policy,save


def build(work,prior,bench):
    for base,files in ((bench,BENCH),(HERE,PEERS)):
        for path,pinned in files.items():
            pin(base/path,pinned)
    sys.path.insert(0,str(bench))
    from build import linked
    driver = (bench/"driver.cpp").read_text()
    def symbol(kind):
        return "hia_"+kind if kind in OBJECTS else kind
    names = ",".join(map(symbol,KINDS))
    size = len(KINDS)
    table = ('extern "C" Kernel '+names+";\nstatic Kernel *const table[1]["+str(size)+"]={{"+names+"}};\n")
    driver = driver[:driver.index("#define DECLARE")]+table+driver[driver.index("static constexpr U guard"):]
    driver = driver.replace("f.index<3","f.index==0").replace("chosen<4",f"chosen<{size}")
    order = "array<U,"+str(size)+"> order{"+",".join(str(i) for i in range(size))+"}"
    driver = driver.replace("array<U,4> order{0,1,2,3}",order)
    driver = driver.replace("round<17",f"round<{ROUNDS}").replace("elapsed>=350000","elapsed>=1000000")
    require(order in driver and f"round<{ROUNDS}" in driver,"driver revision")
    (work/"driver.cpp").write_text(driver)
    def run(*cmd):
        subprocess.run(list(cmd),cwd=work,timeout=60,check=True)
    for base,name in ((bench,"native"),(HERE,"peer")):
        run(os.environ["RUSTC"],"--edition=2021","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
            "-Ccodegen-units=1","--emit=obj","-Ctarget-cpu=native",base/(name+".rs"),"-o",name+"rs.o")
    for src in (bench/"native.cpp",HERE/"peer.cpp",work/"driver.cpp"):
        run("g++","-std=c++17","-O3","-fno-exceptions","-fno-rtti","-march=native",
            "-ffunction-sections","-Wall","-Wextra","-Werror","-c",src,"-o",src.stem+".o")
    items,images = [],{}
    for kind,sha in OBJECTS.items():
        folder = work if kind in ("move","wide") else prior/"wire"
        name = symbol(kind)
        path = folder/(kind+".o")
        obj = pin(path,sha)
        code = (folder/(kind+".flat")).read_bytes()
        require(obj[64:64+len(code)]==code and len(code)>0,".text")
        images[name] = code
        run("objcopy","--redefine-sym","f0="+name,path,name+".o")
        items.append(name+".o")
    items.extend(["native.o","nativers.o","peer.o","peerrs.o"])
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
        links[layout] = dict(sha=digest((work/layout).read_bytes()),functions=meta)
    return links


def frame(path,data,cap):
    out = bytes((i*53+0xa5)&255 for i in range(256))*((cap+255)//256)
    out = out[:cap]
    workspace = b"x"*8
    value,produced = expected(data,cap)
    after = produced+out[len(produced):]
    require(len(after)==cap,"output extent")
    header = struct.pack("<6Q",0,len(data),cap,len(workspace),value,0)
    raw = header+data+out+workspace+after+workspace
    path.write_bytes(raw)
    return dict(frame=digest(raw),data=digest(data),bytes=len(data),capacity=cap,value=value)


def controls(root):
    rows = {}
    path = root/"test.frame"
    for name,data,cap in cases():
        rows[name] = frame(path,data,cap)
        for layout in LAYOUT:
            subprocess.run([root/layout,"check",path,"0"],check=True,timeout=10)
    dump(root/"cases.json",rows)
    return dict(frames=len(rows),calls=len(rows)*len(LAYOUT)*len(KINDS),
                cases_sha=digest((root/"cases.json").read_bytes()))


def measure(root,tag,frozen):
    seed,sizes = SPLITS[tag]
    rng = random.Random(seed)
    keys = [(shape,n) for n in sizes for shape in SHAPES]
    rng.shuffle(keys)
    layouts = list(LAYOUT)
    frames = {}
    start = perf_counter_ns()
    with (root/(tag+".csv")).open("x") as stream:
        writer = csv.writer(stream,lineterminator="\n")
        writer.writerow(["shape","bytes","layout","mode","round","kind","calls","ns"])
        clean = bytes(i for i in range(32,127) if i not in (34,92))
        special = b'"\\\x00\x01\x03\x0b\t\n\r\f\b\x1f'
        for shape,n in keys:
            path = root/(tag+"_"+shape+"_"+str(n))
            data = bytearray(rng.choices(clean,k=n))
            if shape!="clean":
                for pos in rng.sample(range(n),max(1,n//(128 if shape=="sparse" else 4))):
                    data[pos] = rng.choice(special)
            frames[path.name] = frame(path,bytes(data),n*6+90)
            require(frames[path.name]["value"]<=65536,"invalid timing case")
            rng.shuffle(layouts)
            for layout in layouts:
                cmd = [root/layout,"run",path,str(rng.getrandbits(32))]
                reply = subprocess.check_output(cmd,text=True,timeout=25)
                for line in reply.splitlines():
                    mode,index,k,count,ns = map(int,line.split(","))
                    writer.writerow([shape,n,layout,MODES[mode],index,KINDS[k],count,ns])
    return dict(policy=frozen,frames=frames,elapsed_ns=perf_counter_ns()-start)


def main():
    hepta,bench,prior,work = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    sys.path.insert(0,str(hepta))
    require(len(os.sched_getaffinity(0))==1,"pin to one CPU")
    name = cpu()
    checks = json.loads((work/"checked.json").read_text())
    require(all(checks["plans"][k]["elf"]==OBJECTS[k] for k in ("wide","move")),"run check.py first")
    versions = {k:subprocess.check_output([cmd,"--version"],text=True).splitlines()[0]
                for k,cmd in (("rust",os.environ["RUSTC"]),("g++","g++"))}
    report = dict(cpu=name,versions=versions,links=build(work,prior,bench),preflight=controls(work))
    print("verified",report["preflight"],flush=True)
    report["train"] = measure(work,"train",None)
    decisions = policy(work,name)
    dump(work/"policy.json",decisions)
    print({s:[decisions["rules"][s][m]["choice"] for m in MODES] for s in SHAPES},flush=True)
    for tag in ("G","H"):
        report[tag] = measure(work,tag,digest((work/"policy.json").read_bytes()))
    dump(work/"runs.json",report)
    save(work)


if __name__=="__main__":
    main()
