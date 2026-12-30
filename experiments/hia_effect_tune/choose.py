# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Materialize a reviewed HIA candidate for a declared profile; never execute the result."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from frozen import WAVE,PROFILES,MODES
from support import HERE,cpu,digest,require,pin,TOOLS,ELF,FILE,RAW

FRESH_POLICY = "3fc897e6927c75488f2cc50f8bf01ecaa64d0421239dec5aded3859df79e04c7"


def choose(program,profile,mode,host):
    require(WAVE==2,"select from fresh wave")
    policy = json.loads(pin(HERE/"fresh"/"policy.json",FRESH_POLICY))
    if digest(program)!=RAW or host!=policy["cpu"]:
        return None
    if profile not in PROFILES or mode not in MODES:
        return None
    name = policy["choices"][profile][mode]
    if name not in TOOLS:
        return None
    return name


def produce(work,program,name):
    # The working directory and checked tools are local, trusted and immutable
    # during use. No candidate paths or user commands enter this interface.
    tool = work/name
    pin(tool,TOOLS[name])
    request = program.replace(b"runtime_process_list_page_wire_v1",b"selfhost_elf",1)
    obj = subprocess.check_output([tool],input=request,timeout=10)
    require(digest(obj)==ELF[name],"unknown object")
    return obj


def check(work,program):
    host = cpu()
    # Unsupported CPU and stale bytes must not yield any candidate.
    require(choose(program,"dense","full",{}) is None,"target")
    require(choose(program+b"\n","dense","full",host) is None,"stale program")
    require(choose(program,"other","full",host) is None,"unknown profile")
    for profile in PROFILES:
        for mode in MODES:
            name = choose(program,profile,mode,host)
            if name:
                print(profile,mode,name,digest(produce(work,program,name)))
            else:
                print(profile,mode,"keep original")


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("runtime",type=Path)
    ap.add_argument("tools",type=Path)
    ap.add_argument("--check",action="store_true")
    ap.add_argument("--profile")
    ap.add_argument("--mode")
    args = ap.parse_args()
    program = (args.runtime/FILE).read_bytes()
    if args.check:
        check(args.tools,program)
    else:
        try:
            name = choose(program,args.profile,args.mode,cpu())
            if name is None:
                raise ValueError("unknown source, target or profile")
            raw = produce(args.tools.resolve(strict=True),program,name)
        except (OSError,ValueError,subprocess.SubprocessError) as error:
            print("keep original",error,file=sys.stderr)
            sys.exit(2)
        print(name,digest(raw),file=sys.stderr)
        sys.stdout.buffer.write(raw)
