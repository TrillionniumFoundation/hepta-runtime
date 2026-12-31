# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind just f0 in the fixed HIA x86-64 object generator for macOS."""
from hashlib import sha256
from pathlib import Path
import os
import struct
import subprocess
import sys


def require(ok):
    if not ok:
        raise ValueError("emitter identity")


def execute(args):
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": str(Path.cwd()),
           "CLANG_MODULE_CACHE_PATH": str(Path.cwd()/"modules")}
    return subprocess.run(args, check=True, env=env, stdout=subprocess.PIPE, timeout=30).stdout


def main():
    os.umask(0o077)
    require(sys.platform == "darwin" and os.uname().machine == "arm64")
    obj = Path("leaf.o").read_bytes()
    require(sha256(obj).hexdigest() == "424918b09586e350bd3a88790eeebd202761a636fc91bdea41a89cf115f871d5")
    caller = Path(__file__).with_name("caller.c").resolve()
    require(sha256(caller.read_bytes()).hexdigest() == "37204ba3275ad938060dbe2d7eed9e2d0353de9300b1745ecf245171a11516bc")
    code = obj[320:320+10040]
    require(sha256(code).hexdigest() == "19958b8a23e93020817a0df78f3537771d34038c64b7a34541bbbe4e34803516")
    with open("entry.s", "x") as f:
        f.write('.text\n.p2align 2\n.globl _emit_x64\n_emit_x64:\n.incbin "leaf.o",320,10040\n')
    execute(["/usr/bin/clang", "-std=c11", "-O2", str(caller), "entry.s", "-o", "leaf-mac"])
    names = execute(["/usr/bin/nm", "-n", "leaf-mac"]).decode().splitlines()
    (address,) = [int(row.split()[0], 16) for row in names if row.endswith(" T _emit_x64")]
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
