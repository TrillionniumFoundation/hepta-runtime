# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One live process. Bind every page to the source and compare complete historical objects."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import Client, IMAGE, SERVER, check, digest, pinned

LEDGER = "271a1cdb2d21929b7ec883e59285c04a31fcaa6445ad9e3e4e2ac4227a848681"
EXTRA = "f0829d5cbc20382ce5e8597b04e1d25438cfc44092940a5ce4fd6210713f38f1"
SPELLING = "832cd105498bd285a41fb80a5606ab6d0f49468fae4396649cd9bb960f39fe98"
BASE = "78520d9704f084eb363f37f79dd734189f7f8125dfc7c1102e98b0ea785f2542"
CHANGED = "d42152bdb68d9fd48b2ced95268e90af30941df41e55b81c9bb52fe303c9bb65"


def feed(counter, row):
    counter.update(json.dumps(row, separators=(",",":")).encode()+b"\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("root","home","whitespace"):
        p.add_argument("--"+name, type=lambda x: Path(x).resolve(strict=True), required=True)
    args = p.parse_args()
    pinned(args.whitespace/"replay.py", SPELLING)
    sys.path.insert(0, str(args.whitespace))
    from replay import variant
    d = args.root/"experiments"
    rows = [json.loads(line) for line in pinned(d/"hia_complete_nominal/native-pairs.jsonl", LEDGER).splitlines()]
    rows.extend(json.loads(pinned(d/"hia_x64_additional/products.json", EXTRA))["products"])
    check(len(rows) == len({r["path"] for r in rows}) == 502, "inventory")
    baseline, changes = sha256(), sha256()
    counts, volumes = Counter(), Counter()
    text_total = 0
    high = {"pages":0}
    with Client(args.root, args.home) as c:
        def fetch(mode, body, frame, target, options):
            nonlocal high,text_total
            n = c.pages
            params = dict(mode=mode, source=body.decode(), **options)
            meta,obj,code = c.fetch(params)
            check(meta["wire_sha256"] == digest(frame+body) and meta["wire_bytes"] == len(frame+body), "wire")
            check(meta["sha256"] == target and meta["generation"] == 1+sum(counts.values()), "result identity")
            check((code is None) == (mode in ("nominal-core","exec-wide")), "machine pages")
            text_total += len(code or b"")
            counts[mode] += 1
            if c.pages-n > high["pages"]:
                high = dict(pages=c.pages-n, bytes=len(obj), path=row["path"], mode=mode, sha256=target)
            return obj

        for i,row in enumerate(rows,1):
            if i%50 == 1:
                print("index",i,"calls",c.conn.counter,"pages",c.pages,file=sys.stderr,flush=True)
            try:
                command = row["command"]
                path = row["path"]
                frame, options = b"", {}
                if "v1_sha256" in row:
                    raw = pinned(args.root/path,row["v1_sha256"])
                    group = "v1"
                else:
                    raw = pinned(args.root/path,row["source_sha256"])
                    owner, *command = command
                    group = ("v2" if owner=="hia-x64" else "composite"
                             if row["profile"].startswith("hepta.hia.composite.") else "primitive")
                check(b"\r" not in raw,"unexpected CR")
                body = raw.replace(b"\n",b"\r\n")
                method = command[0]
                mode = method
                if group in ("primitive","composite"):
                    body = b"\r\n"+body+b"\r\n"
                    if group == "composite":
                        core = fetch("nominal-core",body,b"HBC0",row["payload_sha256"],{})
                        volumes["core"] += len(core)
                        mode,frame = "nominal-elf",b"HBC1"
                    else:
                        frame,mode = b"HBJ1","core-"+method
                if method == "exports":
                    bound,names = int(command[1]),command[2]
                    frame += b"HBE1"+struct.pack("<I",bound)+b"exports("+names.encode()+b")\n"
                    options = dict(exports=names.split(","),max_bytes_per_buffer=bound)
                elif method == "v6-elf":
                    frame += b"HBV1"
                elif method == "bounded-flat":
                    frame += b"HBR1"
                obj = fetch(mode,body,frame,row["sha256"],options)
                check(len(obj)==row["bytes"],"length")
                volumes["crlf"] += len(obj)
                feed(baseline,[group,method,path,digest(body),digest(obj),len(obj)])
                if group=="v1" and mode!="v6-elf":
                    changed = variant(raw)
                    other = fetch(mode,changed,frame,row["sha256"],options)
                    check(obj == other, "whitespace result")
                    volumes["whitespace"] += len(other)
                    feed(changes,[path,digest(frame+changed),digest(other),len(other)])
            except Exception as exc:
                raise ValueError((i,row["path"],row["command"])) from exc
        check(not c.conn.stderr() and set(counts)==set(c.description["modes"]),"server")
        check(baseline.hexdigest()==BASE and changes.hexdigest()==CHANGED,"independent native replay receipts")
        check(sum(counts.values())==944, "calls")
        print(json.dumps(dict(identity=IMAGE,server=SERVER,protocol=c.conn.initialized["protocolVersion"],
                              catalog=sorted(c.catalog),assemblies=sum(counts.values()),modes=counts,
                              pages=c.pages,rpc_requests=c.conn.counter,crlf_assemblies=502,whitespace_assemblies=437,
                              composite_core=5,artifact_bytes=volumes,text_bytes=text_total,max_pages=high,
                              native_crlf_receipts=BASE,native_whitespace_receipts=CHANGED,processes=1,
                              application_outputs_executed=False),sort_keys=True,indent=2))


if __name__ == "__main__":
    main()
