# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed-corpus measurement only. Never execute an unrecognized object or link."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from corpus import PARTS,FOLLOW,LAYOUTS,SEEDS,ROUNDS,need,pin,digest,dump,HERE
from compact import decode,encode
from score import propose,report
from build import CHECK

INPUTS = {
    "checks.json":CHECK,
    "peers.json":"af8132b5fc6de5b4da527f40066c214c858b046e9ca8b49f9fd5f7f413cb10d9",
    "linked.json":"6e4ab68105819f65b1d9135fde8dba6ca1ce7a7be3b1837b3a325cc734dea94a",
}


if FOLLOW:
    INPUTS.update({
        "peers.json":"402fa1f9f8eb835957c51601a6b3a8e0c7027dcfb275a81f4a94a0092962b6b6",
        "linked.json":"206f4fbf4693429a14ef1422efb485c061c4434cf4721975818fcc43f8215eb9",
        "choices.json":"db8ce9ae4acd4b4d538226f323e5e8feb4901df9edf2256ec0ba5defd67d4160",
    })


def host():
    need(sys.platform=="linux" and platform.machine()=="x86_64","x64")
    cpu, = os.sched_getaffinity(0)
    entries = [{k.strip():v.strip() for line in e.splitlines() for k,sep,v in [line.partition(":")] if sep}
               for e in Path("/proc/cpuinfo").read_text().strip().split("\n\n")]
    field, = [x for x in entries if int(x["processor"])==cpu]
    required = set("bmi1 bmi2 avx avx2 fma f16c abm sse4_2 popcnt movbe xsave".split())
    need(required<=set(field["flags"].split()),"x86-64-v3")
    return dict(model=field["model name"],flags=sorted(required),one_cpu=True)


def run(root):
    info = host()
    for name,key in INPUTS.items():
        pin(root/name,key)
    pin(HERE/"fixed.json","c31622ee59d8e1084858903c71adcc673783b2d02b51f94413e46ef62d15c51f")
    links = json.loads((root/"linked.json").read_text())["layouts"]
    lock = None
    records = dict(inputs=INPUTS,cpu=info)
    for i,(phase,seed) in enumerate(zip(PARTS,SEEDS,strict=True)):
        for layout in LAYOUTS if i%2==0 else reversed(LAYOUTS):
            path = root/layout
            pin(path,links[layout]["binary"])
            now = time.perf_counter_ns()
            raw = subprocess.check_output([path],input=f"{seed} {ROUNDS}\n".encode(),timeout=120)
            elapsed = time.perf_counter_ns()-now
            text = encode(raw.decode("ascii"))
            need(decode(text).encode()==raw,"preserved measurements")
            dest = root/f"{phase}.{layout}.rows"
            with dest.open("x") as f:
                f.write(text)
            records[dest.name] = dict(rows=digest(dest.read_bytes()),raw=digest(raw),ns=elapsed,
                                      fit=lock,seed=seed)
            print(dest.name,len(text),elapsed,flush=True)
        if not i:
            dump(root/"fit.json",propose(root))
            lock = digest((root/"fit.json").read_bytes())
    dump(root/"runs.json",records)
    report(root,True)


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
