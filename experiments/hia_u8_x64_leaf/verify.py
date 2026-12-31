# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""No object execution. Only an optional pinned, locally built HIA writer can run."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check import TARGETS, frame, inspect_leaf, need

FIXTURES = "674e9d4a6ce1daa6b10be7670896cf5cd092630348c80050cbb9818cdba1e7b6"
IMAGE = "4fb89dfac5932fd84c755146b7d88525152dd8ff03dc097b794eb9b50e386491"


def frozen():
    src = (HERE / "leaf.hepta").read_bytes()
    data = (HERE / "objects.json").read_bytes()
    need(sha256(src).hexdigest() == "5c1eccc2c860547149f4a4969bb8e4c4a23da3c6c19390726cc64e2bff6c74ca", "source")
    need(sha256(data).hexdigest() == FIXTURES, "samples")
    for abi, shape, m, b, encoded in json.loads(data):
        plan = dict(shape=("affine", "square")[shape], multiplier=m, offset=b)
        yield TARGETS[abi], b64decode(encoded, validate=True), plan


def emit(image, cases):
    need(sys.platform == "linux", "Linux writer")
    data = Path(image).read_bytes()
    need(sha256(data).hexdigest() == IMAGE, "writer")
    cmd = ["/usr/bin/prlimit", "--cpu=45", "--stack=16777216", "--core=0"]
    if platform.machine() == "aarch64":
        cmd += ["--fsize=0", "--as=2147483648", "--"]
    else:
        need(platform.machine() == "x86_64", "host")
        cmd += ["--fsize=268435456", "--", "/usr/bin/qemu-aarch64"]
    with TemporaryDirectory() as scratch:
        tool = Path(scratch) / "writer"
        tool.write_bytes(data)
        tool.chmod(0o500)
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TMPDIR=scratch)
        for target, obj, plan in cases:
            packet = frame(target, plan)
            out = subprocess.run([*cmd, tool], input=packet, cwd=scratch, env=env,
                                 timeout=60, check=True, capture_output=True)
            need(not out.stderr and out.stdout == obj, "generated object")


def verify(image=None):
    seen, tables, forms = set(), {}, set()
    cases = list(frozen())
    controls = 0
    for target, obj, plan in cases:
        arg = frame(target, plan)
        need(arg not in seen, "unique")
        seen.add(arg)
        r = inspect_leaf(target, obj, plan)
        forms.add(r["recipe"][0])
        need(tables.setdefault(arg[9:], r["values"]) == r["values"], "cross ABI")
        for wrong in [(TARGETS[1-TARGETS.index(target)], obj, plan),
                      (target, obj, dict(plan, offset=plan["offset"] ^ 1)),
                      (target, obj[:-1], plan),
                      (target, obj, dict(plan, multiplier=True))]:
            try:
                inspect_leaf(*wrong)
            except ValueError:
                controls += 1
            else:
                raise RuntimeError("accepted mismatched arithmetic fixture")
    need(len(tables) == 26 and len(seen) == 52 and controls == 208, "coverage")
    if image:
        emit(image, cases)
    return dict(samples=len(seen), formulas=len(tables), controls=controls, recipes=sorted(forms),
                calls=0, regenerated=len(seen) if image else 0, fixtures=FIXTURES)


if __name__ == "__main__":
    print(json.dumps(verify(*sys.argv[1:]), sort_keys=True))
