# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Time four compiler paths side by side in a single process, rotating link order."""
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import subprocess
from struct import pack_into,unpack_from
import sys

BASE = Path(__file__).resolve().parent
ORIG = BASE.parent/"hia_arm64_standalone"
sys.path.insert(0,str(ORIG))
import scenarios

ARITH = [(3,5),(0,11),(255,32),(1,1),(17,32),(2**32-1,2**31),(7,2**31+7),(9,100),(19,6),(4,0)]
BINS = ("leaf","cpp","rust","old")
RUST = ["rustc","+1.99.0"]
SEEDS = (67103327,61030869)
COUNT = 262144


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def stamp(p):
    return sha256(Path(p).read_bytes()).hexdigest()


def measure(assembler,work):
    os.umask(0o077)
    need(stamp(assembler)=="842070ee94a88929a8618d8fdec16b25b8996fcd686ac46dfdd1baaadbdf0602","leaf tool")
    subprocess.run(["codesign","--verify","--strict",assembler],check=True)
    work.mkdir(mode=0o700)
    os.chdir(work)
    os.environ.update(MACOSX_DEPLOYMENT_TARGET="13.0",CARGO_NET_OFFLINE="true",
                      RUSTUP_AUTO_INSTALL="0",TMPDIR=str(work))
    pins = json.loads((BASE/"mac_objects.json").read_bytes())
    plans = json.loads((BASE/"mac_plans.json").read_bytes())
    prior = BASE.parent/"hia_arm64_leaf_mcp"
    oldpins = json.loads((prior/"mac_objects.json").read_bytes())
    oldplans = json.loads((prior/"mac_plans.json").read_bytes())
    example = json.loads((ORIG/"example.json").read_bytes())
    rows = list(scenarios.cases(example))
    files = {k:[] for k in BINS}
    cpp = ["#include <stdint.h>","using U=uint32_t;"]
    rust = ["#![no_std]"]
    header = []
    need(len(rows) == len(pins) == 16,"matrix")
    for i,(name,before,after,_) in enumerate(rows):
        path = Path(f"leaf{i}.o")
        request = b"arm64-apple-macos13\n"+plans[name].encode()
        path.write_bytes(subprocess.check_output([assembler],input=request,timeout=30))
        need(stamp(path)==pins[name][2],("leaf MCP object",name))
        files["leaf"].append(str(path))
        # Check the original plan with the extended assembler. Rename only its exported
        # symbol to allow simultaneous linking. Verify the exact object delta first.
        wire = b"arm64-apple-macos13\n"+oldplans[name].encode()
        old = subprocess.check_output([assembler],input=wire,timeout=30)
        need(sha256(old).hexdigest()==oldpins[name][2],("prior object",name))
        new_wire = wire.replace(f" 2 {name}\n".encode(),f" 2 old_{name}\n".encode())
        renamed = subprocess.check_output([assembler],input=new_wire,timeout=30)
        before = b"\0_"+name.encode()+b"\0"
        need(old.endswith(before) and unpack_from("<I",old,228)[0]==len(before),"Mach string table")
        expected = bytearray(old[:-len(before)]+b"\0_old_"+name.encode()+b"\0")
        pack_into("<I",expected,228,len(before)+4)
        need(renamed==expected,"unexpected code change")
        path = Path(f"old{i}.o")
        path.write_bytes(renamed)
        files["old"].append(str(path))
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
        cpp.append(f'extern "C" U cpp_{name}(U x,U y) {{ {c} }}')
        rust.append(f'#[unsafe(no_mangle)] pub extern "C" fn rs_{name}(x:u32,y:u32)->u32 {{ {r} }}')
    for file,lines in [("cases.h",header),("other.cpp",cpp),("other.rs",rust)]:
        Path(file).write_text("\n".join(lines)+"\n")
    common = ["-O3","-mcpu=apple-m5","-mmacosx-version-min=13.0","-fno-lto","-c"]
    subprocess.run(["clang",*common,"-I.",BASE/"quad.c","-o","bench.o"],check=True)
    subprocess.run(["clang++",*common,"-std=c++20","other.cpp","-o","cpp.o"],check=True)
    subprocess.run(RUST+["--edition=2024","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
                         "-Ctarget-cpu=apple-m5","--emit=obj","other.rs","-o","rust.o"],check=True)
    files["rust"].append("rust.o")
    files["cpp"].append("cpp.o")
    exes = []
    with Path("assembly.txt").open("x") as asm:
        for shift in range(4):
            name = f"quad{shift}"
            items = [v for k in BINS[shift:]+BINS[:shift] for v in files[k]]
            subprocess.run(["clang","-mmacosx-version-min=13.0","bench.o",*items,"-o",name],check=True)
            exes.append(stamp(name))
            listing = subprocess.check_output(["otool","-tvV",name]).decode()
            need(all(f"_loop_{k}_{prefix}{key}:" in listing for key in pins
                     for k,prefix in [("h",""),("c","cpp_"),("r","rs_"),("p","old_")]),"loop symbols")
            asm.write(listing)
    names = [row[0] for row in rows]
    meta = dict(cpu=subprocess.check_output(["sysctl","-n","machdep.cpu.brand_string"]).decode().strip(),
                os=subprocess.check_output(["sw_vers","-productVersion"]).decode().strip(),
                clang=subprocess.check_output(["clang++","--version"]).decode().splitlines()[0],
                rust=subprocess.check_output(RUST+["-Vv"]).decode(),images=exes,assembler=stamp(assembler),
                files={k:[stamp(p) for p in files[k]] for k in BINS},count=COUNT,assembly=stamp("assembly.txt"),
                harness=stamp("bench.o"),names=names,seeds=SEEDS)
    Path("quad.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
    with Path("paired.jsonl").open("x") as out:
        for seed in SEEDS:
            rng = random.Random(seed)
            # Every permutation once per link order.
            order = [(shift,k) for shift in range(4) for k in range(24)]
            rng.shuffle(order)
            for run,(shift,k) in enumerate(order):
                initial = rng.randrange(1,2**32)
                output = subprocess.check_output([f"./quad{shift}",str(initial),str(k)],timeout=15).decode()
                values = {s.split()[0]:list(map(int,s.split()[1:])) for s in output.splitlines()}
                need(set(values)==set(names) and len(output.splitlines())==16,"cases")
                need(all(values[n][0]==(i+k)%24 for i,n in enumerate(names)),"permutation")
                report = [seed,run,shift,k,initial,[values[n][1:] for n in names]]
                print(json.dumps(report,separators=(",",":")),file=out)
    print(meta["cpu"],meta["os"],stamp("paired.jsonl"))


if __name__ == "__main__":
    measure(*(Path(p).resolve() for p in sys.argv[1:]))
