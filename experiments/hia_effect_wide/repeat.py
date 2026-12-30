# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the same held-out frames in both independent builds."""
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from results import summarize
from shared import require

def main():
    roots = [Path(x).resolve() for x in sys.argv[1:]]
    require(len(roots)==2,"expected two evidence folders")
    reports = [json.loads((r/"runs.json").read_bytes()) for r in roots]
    for part in ("G","H"):
        require(reports[0][part]["frames"]==reports[1][part]["frames"],"different workloads")
    index = {}
    for folder in roots:
        for row in summarize(folder):
            if row["tag"]!="train":
                key = row["tag"],row["shape"],row["n"],row["mode"]
                index.setdefault(key,[]).append(row)
    for (split,shape,n,mode),pair in sorted(index.items()):
        require(len(pair)==2,"point pairing")
        floor = min(x["fastest_min"] for x in pair)
        wins = min(x["fastest_wins"] for x in pair)
        if floor>1.04 and wins>=16:
            print(split,shape,n,mode,floor,wins)

if __name__=="__main__":
    main()
