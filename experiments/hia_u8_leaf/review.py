# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline checks of the published five-way run. Does not run any target code."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def read(name, key):
    path = HERE/name
    data = path.read_bytes()
    if path.is_symlink() or sha256(data).hexdigest() != key:
        raise ValueError(name)
    return data


def review():
    plan = json.loads(read("plan.json", "fc77f0161a7dde4af56798f568cda44b5d7cf53e40e02b9c85fd1dcc68c04fa3"))
    for name, key in plan["files"].items():
        read(name, key)
    csv = read("raw.csv", "75fd9e9d55a8018c5bee53624d16b3d566e65e7159a1e8f7f9714ed937f26c2c")
    expected = read("results.json", "33c1f16842ca6fc55f250853bed6ee49804bd497c75b93421c524b5896b7f2ec")
    sys.path.insert(0, str(HERE))
    from derive import verify, need, wrappers, builder, equal_code, analyze, reviewer
    need(verify() == json.loads((HERE/"tests.json").read_bytes()), "object review")
    link = json.loads((HERE/"links.json").read_bytes())
    equal_code(link["image"])
    need(sha256(wrappers()).hexdigest() == link["wrappers"], "counted loop source")
    aliases, bodies = builder()["fixtures"]()
    for name, raw in aliases.items():
        need(sha256(raw).hexdigest() == link["objects"][name], "link inputs")
    for name, body in bodies.items():
        need(body.hex() == link["image"]["bodies"][name], "linked HIA bytes")
    # The counter bounds and the load/BL/store in both loops are independently pinned.
    for shape, pattern in (
        ("map", "38756a80 BL 38356a60 910006b5 f14202bf 54ffff61"),
        ("dep", "38756a88 12001c09 4a090100 BL 38356a60 910006b5 f14202bf 54ffff21"),
    ):
        row = link["image"]["loops"][shape + "_reg0"]
        ops = row["words"].split()
        ops[row["call"]] = "BL"
        a, b = row["loop"]
        need(" ".join(ops[a:b+1]) == pattern, shape)
    header, first, rest = csv.split(b"\n", 2)
    bad = [csv[:-500]]
    for i, field in ((1, b"1"), (4, b"0"), (5, b"0"), (6, b"9:10"), (6, b"1:0")):
        row = first.split(b",")
        row[i] = field
        bad.append(header + b"\n" + b",".join(row) + b"\n" + rest)
    parse = reviewer()["parse"]
    for mutation in bad:
        try:
            parse(mutation)
        except ValueError:
            continue
        raise ValueError("accepted altered timing row")
    result = analyze(csv)
    need((json.dumps(result, sort_keys=True, indent=2) + "\n").encode() == expected, "results")
    print(json.dumps(dict(blocks=result["timedBlocks"], calls=result["measuredCalls"],
                          prior=sum(row["passesPrior"] for row in result["results"].values()),
                          strict=sum(row["strictBothHia"] == "SelectCandidate"
                                     for row in result["results"].values()),
                          beatsBoth=sum(row["beatsBothControls"] for row in result["results"].values()),
                          malformedLogs=len(bad)), sort_keys=True))


if __name__ == "__main__":
    review()
