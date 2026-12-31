# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the offline timing review to exact HIA sources, Core and AArch64 objects."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

TIMING = Path(__file__).resolve().parent.parent / "hia_u8_timing"


def timing():
    subprocess.run([sys.executable, "-ISB", str(TIMING/"verify.py")], check=True,
                   stdout=subprocess.PIPE, timeout=180)
    sys.path.insert(0, str(TIMING))
    from cases import cases, TASKS
    sources = {name: item for name, _, item in cases()}
    def data(name):
        return json.loads((TIMING/name).read_bytes())
    objects = data("objects.json")
    pairs = []
    for key in TASKS:
        result = data("results.json")["results"][key]
        entries = []
        for role in ("original", "result"):
            name = key + "_" + role
            ref = sources[name]
            entries.append(dict(source=ref["source"], core=ref["core"], normalized=ref["normalized"],
                                linuxSha256=ref["sha256"], sha256=sha256(
                                    b64decode(objects[name]["apple"], validate=True)).hexdigest()))
        samples = {label: entry["versus"]["original"] for label, entry in result["contexts"].items()}
        pairs.append(dict(name=key, objects=entries, hiaOnly=result["hiaOnly"],
                          beatsBothControls=result["beatsBothControls"], samples=samples))
    raw = (TIMING/"raw.csv").read_bytes()
    plan = (TIMING/"plan.json").read_bytes()
    evidence = dict(device=json.loads(plan)["platform"], pairs=pairs, raw=sha256(raw).hexdigest(),
                    plan=sha256(plan).hexdigest())
    return (json.dumps(evidence, sort_keys=True, indent=2) + "\n").encode()


if __name__ == "__main__":
    sys.stdout.buffer.write(timing())
