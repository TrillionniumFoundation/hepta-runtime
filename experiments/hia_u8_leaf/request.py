# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Emit a fixed example request or replay the single-request CLI against a trusted tool."""
from base64 import b64decode
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_timing.cases import cases
from experiments.hia_u8_leaf.verify import fixtures
from experiments.hia_u8_leaf.check import TARGETS, need


def request(name, target):
    old, new = fixtures()
    need(target in TARGETS[:2], "original pair available for Linux and macOS only")
    need(name in old, "fixture")
    source, = [src for key, src, _ in cases() if key == name]
    task, _ = name.split("_")
    row = old[name]
    return dict(target=target, source=source, linux=row["linux"],
                apple=None if target == TARGETS[0] else row["apple"],
                proposal=new[task]["proposal"], minimumSaving=1)


def replay(tool):
    old, new = fixtures()
    counts = dict(selected=0, threshold=0, inequivalent=0)
    for target in TARGETS[:2]:
        for name in old:
            task = name.split("_")[0]
            req = request(name, target)
            def submit(fields):
                p = subprocess.run([sys.executable, "-ISB", str(HERE/"agent.py"), str(tool)],
                                   input=json.dumps(fields).encode(), capture_output=True,
                                   timeout=25, check=True, env={})
                need(not p.stderr, "stderr")
                return json.loads(p.stdout)
            row = submit(req)
            need(row["action"] == "SelectCandidate" and not row["executed"]
                 and row["selected"] == new[task]["objects"][target], "selection")
            counts["selected"] += 1
            for key, fields in (
                ("threshold", dict(req, minimumSaving=row["saving"]+1)),
                ("inequivalent", dict(req, proposal=dict(req["proposal"], offset=1))),
            ):
                bad = submit(fields)
                need(bad["action"] == "KeepBaseline" and bad["equivalent"] == (key == "threshold")
                     and b64decode(bad["selected"]) == b64decode(req["apple"] or req["linux"]), key)
                counts[key] += 1
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) == 2:
        replay(Path(sys.argv[1]).resolve(strict=True))
    elif len(sys.argv) == 3:
        print(json.dumps(request(*sys.argv[1:]), sort_keys=True))
    else:
        raise SystemExit("request.py NAME TARGET | PINNED_EMITTER")
