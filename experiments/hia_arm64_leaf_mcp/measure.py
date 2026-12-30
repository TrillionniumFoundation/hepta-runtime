# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild 48 verified HIA objects and time a common direct-call loop on Apple Silicon."""
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import subprocess
import sys

BASE = Path(__file__).resolve().parent
ORIG = BASE.parent/"hia_arm64_standalone"
sys.path.insert(0,str(ORIG))
import scenarios

TOOL = "366cd663e6ae64879cd505123af5c2605f70958452e7217942e3af87dc606700"
ARITH = [(3,5),(0,11),(255,32),(1,1),(17,32),(2**32-1,2**31),(7,2**31+7),(9,100),(19,6),(4,0)]
BINS = ("before","after","leaf","rust","cpp")
RUST = ["rustc","+1.99.0"]
SEEDS = (6110917,3910817)
COUNT = 262144


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def stamp(p):
    return sha256(Path(p).read_bytes()).hexdigest()


def measure(tool,assembler,work):
    os.umask(0o077)
    need(stamp(tool) == TOOL,"bootstrap")
    subprocess.run(["codesign","--verify","--strict",tool],check=True)
    need(stamp(assembler)=="917bdac80c6d475a3f702752896d5e32a3f824ccd4d2916db95711b76694b8b0","leaf tool")
    subprocess.run(["codesign","--verify","--strict",assembler],check=True)
    work.mkdir(mode=0o700)
    os.chdir(work)
    os.environ.update(MACOSX_DEPLOYMENT_TARGET="13.0",CARGO_NET_OFFLINE="true",
                      RUSTUP_AUTO_INSTALL="0",TMPDIR=str(work))
    pins = json.loads((BASE/"mac_objects.json").read_bytes())
    plans = json.loads((BASE/"mac_plans.json").read_bytes())
    example = json.loads((ORIG/"example.json").read_bytes())
    rows = list(scenarios.cases(example))
    files = {k:[] for k in BINS}
    cpp = ["#include <stdint.h>","using U=uint32_t;"]
    rust = ["#![no_std]"]
    header = []
    need(len(rows) == len(pins) == 16,"matrix")
    for i,(name,before,after,_) in enumerate(rows):
        for j,key in enumerate(BINS[:2]):
            packet = b"arm64-apple-macos13\n"+(before,after)[j].encode()
            path = Path(f"{key}{i}.o")
            path.write_bytes(subprocess.check_output([tool],input=packet,timeout=30))
            need(stamp(path) == pins[name][j],("MCP object",name,j))
            files[key].append(str(path))
        path = Path(f"leaf{i}.o")
        request = b"arm64-apple-macos13\n"+plans[name].encode()
        path.write_bytes(subprocess.check_output([assembler],input=request,timeout=30))
        need(stamp(path)==pins[name][2],("leaf MCP object",name))
        files["leaf"].append(str(path))
        rate,bias,step = 0,0,0
        if i < 10:
            rate,bias = ARITH[i]
            lit = (bias*2) & 0xffffffff
            c = f"return (x+y)*{rate}u+{lit}u;"
            r = f"x.wrapping_add(y).wrapping_mul({rate}).wrapping_add({lit})"
        else:
            step = int(name.split("_")[-1])
            c = f"U a=x+{step}u; return (y&1u)?a:a+a;"
            r = f"let a=x.wrapping_add({step}); if y&1!=0 {{ a }} else {{ a.wrapping_add(a) }}"
        header.append(f"CASE({name},{rate}u,{bias}u,{step}u)")
        cpp.append(f'extern "C" U {name}(U x,U y) {{ {c} }}')
        rust.append(f'#[unsafe(no_mangle)] pub extern "C" fn {name}(x:u32,y:u32)->u32 {{ {r} }}')
    for file,lines in [("cases.h",header),("other.cpp",cpp),("other.rs",rust)]:
        Path(file).write_text("\n".join(lines)+"\n")
    common = ["-O3","-mcpu=apple-m5","-mmacosx-version-min=13.0","-fno-lto","-c"]
    subprocess.run(["clang",*common,"-I.",ORIG/"bench.c","-o","bench.o"],check=True)
    subprocess.run(["clang++",*common,"-std=c++20","other.cpp","-o","cpp.o"],check=True)
    subprocess.run(RUST+["--edition=2024","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
                         "-Ctarget-cpu=apple-m5","--emit=obj","other.rs","-o","rust.o"],check=True)
    files["rust"].append("rust.o")
    files["cpp"].append("cpp.o")
    check = {}
    for key,objects in files.items():
        subprocess.run(["clang","-mmacosx-version-min=13.0","bench.o",*objects,"-o",key],check=True)
        check[key] = dict(exe=stamp(key),objects=[stamp(p) for p in objects])
    meta = dict(cpu=subprocess.check_output(["sysctl","-n","machdep.cpu.brand_string"]).decode().strip(),
                os=subprocess.check_output(["sw_vers","-productVersion"]).decode().strip(),
                clang=subprocess.check_output(["clang++","--version"]).decode().splitlines()[0],
                rust=subprocess.check_output(RUST+["-Vv"]).decode(),files=check,
                harness=stamp("bench.o"),names=[r[0] for r in rows],count=COUNT,
                abi="arm64-apple-macos13",assembler=stamp(tool),leaf_assembler=stamp(assembler),seeds=SEEDS)
    Path("build.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
    with Path("timing.jsonl").open("x") as out:
        for seed in SEEDS:
            rng = random.Random(seed)
            for run in range(24):
                start = rng.randrange(1,2**32)
                order = list(BINS)
                rng.shuffle(order)
                ref = None
                times = {}
                for key in order:
                    raw = subprocess.check_output(["./"+key,str(start)],timeout=30).decode()
                    values = {n:(int(t),int(x)) for n,t,x in (s.split() for s in raw.splitlines())}
                    need(set(values)==set(pins),"case count")
                    finals = [values[n][1] for n in meta["names"]]
                    if ref is None:
                        ref = finals
                    need(ref==finals,"same inputs")
                    times[key] = [values[n][0] for n in meta["names"]]
                record = dict(seed=seed,run=run,order=order,initial=start,final=ref,ns=times)
                print(json.dumps(record,sort_keys=True,separators=(",",":")),file=out)
    print(meta["cpu"],meta["os"],stamp("timing.jsonl"))


if __name__ == "__main__":
    measure(*(Path(p).resolve() for p in sys.argv[1:]))
