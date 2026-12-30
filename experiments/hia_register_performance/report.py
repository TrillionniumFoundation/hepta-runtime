# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Summarize and bind published aggregate results to calibration decisions and fixed artifacts."""
from hashlib import sha256
import json
from pathlib import Path


def read(file):
    return json.loads(Path(file).read_text())


def digest(file):
    return sha256(Path(file).read_bytes()).hexdigest()


def main():
    stats = read("stats.json")
    links = read("links.json")
    policy,trained = read("policy.json"),read("trained.json")
    checked = {}
    for name,row in stats["holdout"].items():
        label = name.replace("blend-","route-")
        item = trained["items"][label]
        task = label.split("-")[0]
        if not name.startswith("blend-"):
            expected = "KeepBaseline" if row["choice"]=="base" else "Replace"
            if item["choice"]!=row["choice"] or item["action"]!=expected:
                raise ValueError("selection mismatch")
            pins = policy["items"]["x_"+task]["sha256"]
            if item["sha256"]!=pins[3 if row["choice"]=="base" else 2]:
                raise ValueError("digest mismatch")
        checked[name]=[row[key]["cpu_ratio"] for key in ("reg_vs_base","reg_vs_rust","reg_vs_gcc","reg_vs_clang")]
    out=dict(summary=stats["summary"],sensitivity=stats["sensitivity"],
             rpc=policy["rpc"]+trained["rpc"],cpu_ratios_reg_over_base_rust_gcc_clang=checked,
             static={k:{t:c["bytes"] for t,c in record.items()} for k,record in links.items()},
             files={f:digest(f) for f in ("first.csv","second.csv","links.json","policy.json","stats.json",
                                           "trained.json","versions.txt")})
    print(json.dumps(out,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
