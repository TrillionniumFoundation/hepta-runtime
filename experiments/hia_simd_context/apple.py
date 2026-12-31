# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind just f0 in the fixed three-buffer HIA selector for macOS."""
from hashlib import sha256
from pathlib import Path
import os
import struct
import subprocess
import sys


def require(ok):
    if not ok:
        raise ValueError("selector identity")


def execute(args):
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": str(Path.cwd()),
           "CLANG_MODULE_CACHE_PATH": str(Path.cwd()/"modules")}
    return subprocess.run(args, check=True, env=env, stdout=subprocess.PIPE, timeout=30).stdout


def main():
    os.umask(0o077)
    require(sys.platform == "darwin" and os.uname().machine == "arm64")
    obj = Path("gate.o").read_bytes()
    require(sha256(obj).hexdigest() == "c3d1ec8fbc6ba567deb979e9415fb42d6bb2d822cc8d482b041495379f0abb28")
    caller = Path(__file__).with_name("caller.c").resolve()
    require(sha256(caller.read_bytes()).hexdigest() == "338774ef2b935ee4a29cc46347b5811e275d989aaa6c87a426c9b15c47c8712c")
    code = obj[320:320+69920]
    require(sha256(code).hexdigest() == "74308c7ff2ed14a0fba0c1b4fde1405f5b4860b96179031ca9afe8ac3d88d277")
    with open("entry.s", "x") as f:
        f.write('.text\n.p2align 2\n.globl _hia_gate\n_hia_gate:\n.incbin "gate.o",320,69920\n')
    execute(["/usr/bin/clang", "-std=c11", "-O2", str(caller), "entry.s", "-o", "gate"])
    names = execute(["/usr/bin/nm", "-n", "gate"]).decode().splitlines()
    (address,) = [int(row.split()[0], 16) for row in names if row.endswith(" T _hia_gate")]
    b = Path("gate").read_bytes()
    require(struct.unpack_from("<II", b) == (0xfeedfacf, 0x100000c))
    at, spans = 32, []
    for _ in range(struct.unpack_from("<I", b, 16)[0]):
        cmd, size = struct.unpack_from("<II", b, at)
        if cmd == 25 and b[at+8:at+24].rstrip(b"\0") == b"__TEXT":
            vm, _, start, n = struct.unpack_from("<QQQQ", b, at+24)
            begin = start + address - vm
            require(start <= begin <= start + n - len(code))
            spans.append(b[begin:begin+len(code)])
        at += size
    require(spans == [code])
    print(sha256(b).hexdigest())


if __name__ == "__main__":
    main()
