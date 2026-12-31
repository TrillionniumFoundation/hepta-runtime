# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind just f0 in the fixed three-buffer HIA leaf emitter for macOS."""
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
    obj = Path("leaf.o").read_bytes()
    require(sha256(obj).hexdigest() == "c11c5cdbe4fe3c3f12792f78a8b1333bbfdff89008590897a0067b03c785b057")
    caller = Path(__file__).with_name("caller.c").resolve()
    require(sha256(caller.read_bytes()).hexdigest() == "94dbfaf23eb39d07682be43a9065172dc5753abdb090187d299d4ccefb79b41d")
    code = obj[320:320+12000]
    require(sha256(code).hexdigest() == "cdb6f840e54283eef5349da74c836ca777123057d0b33b6f171e0ea2db891b5b")
    with open("entry.s", "x") as f:
        f.write('.text\n.p2align 2\n.globl _hia_gate\n_hia_gate:\n.incbin "leaf.o",320,12000\n')
    execute(["/usr/bin/clang", "-std=c11", "-O2", str(caller), "entry.s", "-o", "leaf-mac"])
    names = execute(["/usr/bin/nm", "-n", "leaf-mac"]).decode().splitlines()
    (address,) = [int(row.split()[0], 16) for row in names if row.endswith(" T _hia_gate")]
    b = Path("leaf-mac").read_bytes()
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
