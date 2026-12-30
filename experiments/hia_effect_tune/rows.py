# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A plain-text reversible representation of the original grouped measurements."""
import csv
import gzip
import io
from itertools import groupby
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from support import KINDS,require

HEAD = ["shape","bytes","alignment","layout","mode","round","kind","calls","ns"]


def compact(root,tag,destination):
    path = root/(tag+".csv.gz")
    raw = path.read_bytes()
    rows = csv.reader(io.StringIO(gzip.decompress(raw).decode("ascii")))
    require(next(rows)==HEAD,"columns")
    with destination.open("w") as f:
        print(struct.unpack_from("<I",raw,4)[0],*KINDS,file=f)
        for key,group in groupby(rows,lambda row:row[:6]):
            values = [f"{KINDS.index(k)}:{n}:{ns}" for *_,k,n,ns in group]
            require(len(values)==len(KINDS),"pair count")
            print(",".join(key),*values,file=f)
    require(restore(destination,tag)==raw,"measurement round-trip")


def restore(path,tag):
    with path.open() as f:
        stamp,*kinds = next(f).split()
        require(tuple(kinds)==KINDS,"column interpretation")
        buffer = io.BytesIO()
        with gzip.GzipFile(filename=tag+".csv",mode="wb",fileobj=buffer,
                           compresslevel=5,mtime=int(stamp)) as gz:
            with io.TextIOWrapper(gz,encoding="ascii") as text:
                out = csv.writer(text,lineterminator="\n")
                out.writerow(HEAD)
                for line in f:
                    key,*trials = line.split()
                    for trial in trials:
                        k,count,elapsed = trial.split(":")
                        out.writerow([*key.split(","),kinds[int(k)],count,elapsed])
    return buffer.getvalue()


def archive(root,tag):
    human = root/(tag+".rows")
    if human.exists():
        return restore(human,tag)
    return (root/(tag+".csv.gz")).read_bytes()


if __name__=="__main__":
    from frozen import SPLITS
    root,dest = (Path(p) for p in sys.argv[1:])
    for tag in SPLITS:
        compact(root,tag,dest/(tag+".rows"))
