# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Audit syntactic coverage in the available local snapshot. Never run emitted kernels."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import FILE,RAW,TOOLS,pin,require,dump,digest,context


def main():
    ew,rt,work = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    context(ew)
    pin(ew/"author.py","a279d7cec67e9e2e76ef4c8f197bd528bd97d9371d0b2b435b3a298b48f6b9fc")
    from author import constants
    for name,sha in TOOLS.items():
        pin(work/name,sha)
    def emit(raw):
        objects = {}
        for kind in TOOLS:
            p = subprocess.run([work/kind],input=raw,capture_output=True,timeout=5)
            require((p.returncode==0 and p.stdout) or (p.returncode==2 and not p.stdout),"assembly result")
            if p.returncode==0:
                objects[kind]=p.stdout
        require(not objects or set(objects)==set(TOOLS),"profile mismatch")
        return objects
    files = sorted(rt.rglob("*.hepta"))
    accepted,examined = [],0
    for path in files:
        if not path.is_file() or path.is_symlink() or not 19000<=path.stat().st_size<=21000:
            continue
        examined += 1
        source = path.read_bytes()
        if emit(source):
            accepted.append(dict(path=path.relative_to(rt).as_posix(),sha256=digest(source)))
    raw = pin(rt/FILE,RAW)
    require(FILE in [x["path"] for x in accepted],"canonical source")
    fields,slots = constants(raw)
    original = emit(raw)
    variants = []
    for seed in (0,1,71,255):
        values = [(seed+i*29)&255 for i in range(len(fields))]
        alt = raw
        for (lo,hi),value in reversed(list(zip(fields,values))):
            alt = alt[:lo]+str(value).encode()+alt[hi:]
        payload = bytes(values[k] if k>=0 else -1-k for k in slots)
        images = emit(alt)
        for kind in TOOLS:
            require(images[kind]==original[kind][:-79]+payload,"only the payload may change")
        variants.append(digest(alt))
    checks = json.loads((ew/"evidence"/"checked.json").read_bytes())
    require(variants==checks["recognition"]["source_variants"],"source families")
    evidence = dict(local_sources=len(files),examined=examined,accepted=accepted,variants=variants)
    dump(work/"coverage.json",evidence)
    print(len(files),"local sources",examined,"length matches",len(accepted),"accepted")


if __name__=="__main__":
    main()
