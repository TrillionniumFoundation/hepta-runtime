# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use a fixed inventory only. No command, source or object selected by a remote caller."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PINS = "e8ba5f528fa8bc4dd10e5169048711929ef61ef6aa54b5ecde93e2c4370b4d84"
REPORT = "85100703d572ec82d4a77b6a8e2a3253d7948928ba3baf99b452c2a84690d844"


def need(ok):
    if not ok:
        raise ValueError("fixed test set or link differs")


def sha(file):
    return sha256(Path(file).read_bytes()).hexdigest()


def run(*args):
    p = subprocess.run(args,check=True,capture_output=True,timeout=60)
    need(not p.stderr)
    return p.stdout


def main():
    inter,work,cpu = sys.argv[1:]
    need(cpu.isdigit() and int(cpu) in os.sched_getaffinity(0))
    inter = Path(inter).resolve(strict=True)
    need(sha(inter/"links.py")=="79f24f9d27efe21265b16ce8a819c5d5d485f198af0f336710d4f0081152b188")
    sys.path.insert(0,str(inter))
    from links import Image
    os.chdir(work)
    need(sha("proof.json")==REPORT and sha("objects.sha256")==PINS)
    pins = {name:h for h,name in (line.split() for line in Path("objects.sha256").read_text().splitlines())}
    need(len(pins)==56 and all(sha(file)==pin for file,pin in pins.items()))
    records = json.loads(Path("proof.json").read_text())["cases"]
    flags = ["-std=c++17","-O3","-fno-exceptions","-fno-rtti","-c",HERE/"driver.cpp"]
    target = "--target=aarch64-unknown-linux-gnu"
    run("clang",target,"-c",HERE/"start.S","-o","start.o")
    tested = []
    for n,row in enumerate(records):
        values = ["-DBITS="+str(row["width"]),"-DARITY="+str(row["arity"]),"-DDELTA="+str(row["value"] or 0)+"u"]
        name = row["symbol"]
        arm = []
        for machine,key in ((62,"x64"),(183,"arm")):
            tags = (["original","flat"] if machine==62 else [])+["folded"]+(["reg"] if row["arity"] else [])
            chunks = {}
            objects = []
            for tag in tags:
                file = f"case{n}_"+("" if machine==62 else "arm_")+tag+".o"
                need(sha(file)==pins[file]==row[key][tag]["object"])
                obj = Image(file,machine,1)
                prefix = obj.names[name][1]
                code = obj.code(name,prefix)
                need(len(code)==row[key][tag]["text_bytes"])
                chunks[tag] = prefix,code
                alias = f"named_{n}_{machine}_{tag}.o"
                run("llvm-objcopy-21","--redefine-sym",name+"="+tag,file,alias)
                objects.append(alias)
            if machine==183:
                run("clang++",target,"-DARM_STATIC","-ffreestanding",*flags,*values,"-o","test_arm.o")
                run("ld.lld","-m","aarch64elf","-z","noexecstack","-e","_start","--no-undefined",
                    "--fatal-warnings","start.o","test_arm.o",*objects,"-o","arm")
                image = Image("arm",183,2)
                need(all(image.code(t,p)==b for t,(p,b) in chunks.items()))
                need(not run("qemu-aarch64","./arm"))
                arm = tags
            else:
                run("g++","-march=native","-Wall","-Wextra","-Werror",*flags,*values,"-o","test_x.o")
                for mode,files in enumerate((objects,objects[::-1])):
                    run("g++","-Wl,-z,noexecstack","-no-pie","test_x.o",*files,"-o","native")
                    image = Image("native",62,2)
                    need(all(image.code(t,p)==b for t,(p,b) in chunks.items()))
                    raw = run("taskset","-c",cpu,"./native")
                    for line in raw.decode().splitlines():
                        print(n,mode,line,sep=",")
        tested.append(len(arm))
    need(sum(tested)==18)


if __name__=="__main__":
    main()
