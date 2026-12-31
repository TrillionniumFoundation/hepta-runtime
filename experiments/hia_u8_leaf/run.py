# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Time only the exact reviewed five-way image on the recorded machine."""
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


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def limits():
    for k, n in ((resource.RLIMIT_CPU, 30), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(k, (n, n))


def verify(root):
    for key, stamp in (("derive.py", "c820e0dcef9fa2f80d92db2b3dfe5afcc3a250d716129fd7b0d3e35b3cae1cd1"),
                       ("links.json", "40ddd787724694123a5e1fe29a3c09d3d35a0a7744ded991178eafd26726a582")):
        require(sha256((HERE/key).read_bytes()).hexdigest() == stamp, key)
    from derive import builder, equal_code
    refs = json.loads((HERE/"links.json").read_bytes())
    suite = builder()
    require(sys.platform == "darwin" and os.uname().machine == refs["arch"] == "arm64", "native")
    require(os.uname().release == refs["darwin"], "Darwin")
    require(suite["invoke"](root, "/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string").strip() ==
            refs["cpu"], "CPU")
    for key, stamp in refs["objects"].items():
        suite["checked"](root/key, stamp)
    suite["checked"](root/"time.cpp", refs["wrappers"])
    key = refs["image"]["sha256"]
    suite["checked"](root/"trial", key)
    image = suite["audit"](root)
    equal_code(image)
    require(json.loads(json.dumps(image)) == refs["image"], "every linked function")
    return key


def run(root):
    key = verify(root)
    exe = root/"trial"
    seeds = os.urandom(16)
    a, b = struct.unpack("<QQ", seeds)
    require(a and b and a != b, "fresh seeds")
    require(sha256(exe.read_bytes()).hexdigest() == key, "image")
    result = subprocess.run([str(exe)], cwd=root, env={}, input=seeds, capture_output=True,
                            check=True, preexec_fn=limits, timeout=50)
    require(sha256(exe.read_bytes()).hexdigest() == key, "image after")
    require(not result.stderr and result.stdout.startswith(f"u8.2,524288,{a:016x},{b:016x},".encode())
            and len(result.stdout.splitlines()) == 97, "complete run")
    sys.stdout.buffer.write(result.stdout)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("run.py PINNED_BUILD")
    run(Path(sys.argv[1]).resolve(strict=True))
