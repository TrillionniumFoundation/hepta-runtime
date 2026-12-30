# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build, verify and compare only fixed local images. Native checks require --native."""
import argparse
import json
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("hepta",type=Path)
    parser.add_argument("runtime",type=Path)
    parser.add_argument("hia",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--native",action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Hepta checks require Python assertions")
    sys.path[:0] = [str(Path(__file__).resolve().parent),str(args.hepta.resolve(strict=True))]
    from plans import CASES,TOOL,prepare,require
    from replay import decode
    from cases import PINS,compare,native
    roots = {"Hepta":args.hepta,"hepta-runtime":args.runtime}
    tool = args.hia.resolve(strict=True)
    args.output.mkdir(mode=0o700,exist_ok=False)
    report = dict(schema="hia-effect-call-plans.v1",assembler=TOOL,native=args.native,cases={})
    runs = []
    for key in CASES:
        folder = args.output.resolve()/key
        folder.mkdir(mode=0o700)
        receipt,base,chosen = prepare(key,roots,folder,tool)
        selected = receipt["selected"]
        images = {}
        for label,core in (("base",base),(selected,chosen)):
            record = receipt["artifacts"][label]
            require(PINS[key][label]==record["flat"],"unreviewed machine digest")
            graph,summary = decode(folder/(label+".flat"))
            record["static"] = summary
            images[label] = (core,graph)
        require(receipt["artifacts"][selected]["static"]["calls"]+len(receipt["sites"])==
                receipt["artifacts"]["base"]["static"]["calls"],"unexpected direct call count")
        rows = []
        for row,arguments,prediction in compare(key,images):
            rows.append(row)
            for label in images:
                runs.append((folder,key,label,row,arguments,prediction))
        receipt["tests"] = rows
        report["cases"][key] = receipt
        print(key,selected,receipt["saved_bytes"],len(rows),"cases",flush=True)
    if args.native:
        for run in runs:
            folder,key,label,row,*_ = run
            observed = native(*run)
            row["measurements"][label]["native"] = observed
        print("isolated child executions",len(runs))
    (args.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")


if __name__=="__main__":
    main()
