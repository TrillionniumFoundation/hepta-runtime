# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One separate M5 exploratory measurement with previously unused input starts."""
from base64 import b64encode, b64decode
from hashlib import sha256
from pathlib import Path
import json
import os
import resource
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def need(ok):
    if not ok:
        raise ValueError("MLA binding")


def digest(b):
    return sha256(b).hexdigest()


def limit():
    for item, value in ((resource.RLIMIT_CPU, 60), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(item, (value, value))


def main():
    os.umask(0o077)
    raw = (HERE/"protocol.json").read_bytes()
    need(digest(raw) == "13d9303e5271ad9fb48473778fe74e69b9d1792f67161942554296b6bb7ffc9d")
    linked = json.loads(raw)["linked"]
    for k, stamp in linked.items():
        need(digest(Path(k).read_bytes()) == stamp)
    code = Path("variant").resolve(strict=True)
    need(os.uname().machine == "arm64" and os.uname()[2] == "25.6.0")
    need(subprocess.check_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"]).strip() == b"Apple M5")
    seen = {0, 0xd27a8b45}
    for f in range(5):
        for mode in range(2):
            for g in range(-1, 14):
                seen.add((0x8b5ad4cf ^ (0x9e3779b9*(f+1)) ^ (0x614f19b3*(g+2)) ^ (mode*0xa9e7cf43)) & 0xffffffff)
    for key in ("train0", "train1", "hold0", "hold1"):
        prior = (HERE.parent/"hia_simd_forward"/(key+".b64")).read_bytes()
        seen.update(struct.unpack_from("<71I", b64decode(prior)))
    seeds = []
    while len(seeds) != 29:
        n = int.from_bytes(os.urandom(4), "little")
        if n not in seen:
            seeds.append(n)
            seen.add(n)
    buf = struct.pack("<29I", *seeds)
    with open("starts.bin", "xb") as f:
        f.write(buf)
    p = subprocess.run([str(code)], input=buf, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=75, preexec_fn=limit, env={})
    need(p.returncode == 0 and digest(code.read_bytes()) == linked["variant"])
    need(p.stderr.endswith(b"boundary_cases=1404 boundary_calls=9828\n"))
    split = p.stdout.decode("ascii").splitlines()
    need(len(split) == 5489)
    body = buf+b"".join(struct.pack("<I", int(line.rsplit(",",1)[1])) for line in split[1:])
    need(len(body) == 22068)
    saved = dict(seeds=digest(buf), raw=digest(body), csv=digest(p.stdout), length=len(p.stdout),
                 log=p.stderr.decode("ascii"), binding=digest(raw))
    with open("raw.csv", "xb") as f:
        f.write(p.stdout)
    text = b64encode(body)
    with open("elapsed.b64", "xb") as f:
        f.write(b"\n".join(text[k:k+100] for k in range(0, len(text), 100))+b"\n")
    with open("capture.json", "x") as f:
        print(json.dumps(saved, indent=2, sort_keys=True), file=f)
    print(json.dumps(saved, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
