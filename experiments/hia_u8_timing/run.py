# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run only the exact checked benchmark. No user code, flags or source parameters."""
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
for name, key in (("build.py", "092fbfe64b3d8abd17f4d65dae8e0c5e5a954a663a312698a78c4b712a98bd9f"),
                  ("cases.py", "a04a915938744de57750178dd5ab4cc2e5b4b4a55c71db2a1d46c827e9dadcd2"),
                  ("links.json", "2aeee6211f1ee191ce03f1a0356201294b3c41570b7a8504cb84282635779208")):
    if sha256((HERE/name).read_bytes()).hexdigest() != key:
        raise ValueError(name)
from build import audit, invoke, checked, need, SOURCES


def limits():
    for k, n in ((resource.RLIMIT_CPU, 20), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(k, (n, n))


def run(root):
    pins = json.loads((HERE/"links.json").read_bytes())
    need(sys.platform == "darwin" and os.uname().machine == pins["arch"] == "arm64", "architecture")
    need(invoke(root, "/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string").strip() == pins["cpu"]
         and os.uname().release == pins["darwin"], "reference CPU and OS only")
    need(pins["sources"] == SOURCES, "inputs")
    for filename, key in pins["objects"].items():
        checked(root/filename, key)
    exe = root/"trial"
    key = pins["image"]["sha256"]
    checked(exe, key)
    need(json.loads(json.dumps(audit(root))) == pins["image"], "linked instructions")
    seeds = os.urandom(16)
    a, b = struct.unpack("<QQ", seeds)
    need(a and b and a != b, "independent seeds")
    checked(exe, key)
    out = subprocess.run([str(exe)], cwd=root, env={}, input=seeds, capture_output=True,
                         check=True, preexec_fn=limits, timeout=40)
    checked(exe, key)
    need(not out.stderr and out.stdout.startswith(f"u8.1,524288,{a:016x},{b:016x},".encode())
         and len(out.stdout.splitlines()) == 97, "complete run")
    sys.stdout.buffer.write(out.stdout)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("run.py PINNED_BUILD")
    run(Path(sys.argv[1]).resolve(strict=True))
