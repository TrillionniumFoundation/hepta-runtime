# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline review of the published run. This command never executes a target object."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def signed_file(key, expected):
    path = HERE / key
    data = path.read_bytes()
    if path.is_symlink() or sha256(data).hexdigest() != expected:
        raise ValueError(key)
    return data


def verify():
    plan = json.loads(signed_file("plan.json", "dc029b6985d137c603a7d765528ab92d3aad9511ef6f7c66e18566540e356f7b"))
    for key, entry in plan["files"].items():
        signed_file(key, entry["sha256"])
    raw = signed_file("raw.csv", "c63e844c472ae706b3027b003cb91076f2b009f3ca797e24436963f9c775adad")
    answer = signed_file("results.json", "31e472f785d21437c5ffbc481111e58f06efe21e22b21bb8ed01eac7dd3df796")
    from build import fixtures, need
    from review import analyze, compare, parse
    _, expected = fixtures()
    record = json.loads((HERE/"links.json").read_bytes())["image"]
    bodies = record["bodies"]
    for name, body in expected.items():
        need(bodies[name] == body.hex(), "HIA linked code")
    for i, text in enumerate(("0804000b001d0012c0035fd6", "087c001b001d0012c0035fd6", "c0035fd6")):
        need(bodies["cpp" + str(i)] == bodies["rst" + str(i)] == text, "optimized peer")
    # All call sites in each mode have the same counted loop except for the BL displacement.
    for prefix, template in (
        ("map_", "38756a80 BL 38356a60 910006b5 f14202bf 54ffff61"),
        ("dep_", "38756a88 12001c09 4a090100 BL 38356a60 910006b5 f14202bf 54ffff21"),
    ):
        shapes = set()
        for name in bodies:
            row = record["loops"][prefix + name]
            words = row["words"].split()
            need(int(words[row["call"]], 16) >> 26 == 0x25, "direct call")
            words[row["call"]] = "BL"
            a, b = row["loop"]
            need(" ".join(words[a:b+1]) == template, "loop body and count")
            shapes.add(tuple(words))
        need(len(shapes) == 1 and len(bodies) == 12, "matching wrappers")
    # Negative controls are intentionally compact. The second seed, row position, answer
    # stamp and method order must be independently checked even without the file hashes.
    head, first, rest = raw.decode("ascii").split("\n", 2)
    fields = head.split(",")
    bad_seed = ",".join(fields[:3] + [fields[2], fields[4]])
    mutations = [raw[:-256], (bad_seed + "\n" + first + "\n" + rest).encode()]
    for column, bad in ((1, "1"), (4, "wrong"), (5, "wrong"), (6, "9:20000"), (6, "1:0")):
        parts = first.split(",")
        parts[column] = bad
        mutations.append((head + "\n" + ",".join(parts) + "\n" + rest).encode())
    for mutation in mutations:
        try:
            parse(mutation)
        except ValueError:
            continue
        raise ValueError("accepted bad row")
    faster, tie = (100000, 90000), (100000, 100000)
    need(compare([faster]*7 + [tie], 41)["passed"], "decision positive control")
    for sample in ([faster]*6 + [tie]*2, [(100000, 97000)]*8, [(1000, 800)]*8):
        need(not compare(sample, 41)["passed"], "decision negative control")
    report = analyze(raw)
    need((json.dumps(report, sort_keys=True, indent=2) + "\n").encode() == answer, "results")
    print(json.dumps(dict(decisions={k: v["hiaOnly"] for k, v in report["results"].items()},
                          againstBoth=sum(v["beatsBothControls"] for v in report["results"].values()),
                          negativeControls=len(mutations)+3, positiveControls=1, links=len(bodies),
                          blocks=report["timedBlocks"], calls=report["measuredCalls"]), sort_keys=True))


if __name__ == "__main__":
    verify()
