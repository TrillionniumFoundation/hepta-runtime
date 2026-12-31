# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build and verify the fixed 41 macOS programs, then run only pinned executables."""
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/"hia_u8_machine"
sys.path.insert(0, str(HERE.parents[1]))


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def h(data):
    return sha256(data).hexdigest()


def checked(file, key):
    data = file.read_bytes()
    need(not file.is_symlink() and h(data) == key, file.name)
    return data


def fixtures():
    # Import only after validating both checker sources and the generator.
    checked(HERE/"check.py", "9d0a4e794cc3cf0555e6434c79d188db5bc0350bea64420da327029e5c195414")
    checked(BASE/"check.py", "c579eb6c083ab71ddf9935f5753a9d4be0893479e460bec9a2d37d863e837abe")
    checked(BASE/"examples.py", "5676cd7592ae2f68495ff9ea8dd960c2b7a27e54c65119a66bec3188b80da3a2")
    from experiments.hia_u8_apple.check import compare_apple
    from experiments.hia_u8_machine.examples import cases, program, scalar
    linux = json.loads(checked(BASE/"fixtures.json", "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b"))
    mac = json.loads(checked(HERE/"macos.json", "bf4353b48458ec8c46791e7ef61c3895efc903c83a039114e6510f8b5cc1b276"))
    result = {}
    for key, ops, slot in cases():
        src = program(ops, slot)
        need(h(src) == linux[key]["source"], key)
        apple = b64decode(mac[key], validate=True)
        info = compare_apple("arm64-apple-macos13", apple, b64decode(linux[key]["object"], validate=True))
        want = bytes(scalar(ops, slot, x) for x in range(256))
        need((info["decoded"], info["result_slot"], info["values"]) == (ops, slot, want), key)
        result[key] = (apple, apple[320:320+info["apple_text_bytes"]], want)
    need(len(result) == 41, "fixed suite")
    return result


def invoke(root, *args):
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": str(root), "CLANG_MODULE_CACHE_PATH": str(root/"modules")}
    return subprocess.run(args, cwd=root, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, check=True, timeout=25).stdout


def verify(root, exe, expected, platform=1, minimum=13):
    names = invoke(root, "/usr/bin/nm", "-n", str(exe)).decode().splitlines()
    def address(key):
        loc, = [int(row.split()[0], 16) for row in names if row.endswith(" T "+key)]
        return loc
    main, calc = address("_main"), address("_calc")
    need(0 < main < calc and calc-main <= 4096, "distinct caller and calc")
    data = exe.read_bytes()
    need(not exe.is_symlink() and struct.unpack_from("<4I", data) ==
         (0xFEEDFACF, 0x0100000C, 0, 2), "arm64 Mach-O executable")
    pos, spans, versions = 32, [], []
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, size = struct.unpack_from("<II", data, pos)
        if cmd == 50:
            versions.append(struct.unpack_from("<II", data, pos+8))
        if cmd == 25 and data[pos+8:pos+24].rstrip(b"\0") == b"__TEXT":
            va, _, fileoff, length = struct.unpack_from("<4Q", data, pos+24)
            start, at = (fileoff+p-va for p in (main, calc))
            need(fileoff <= start < at <= fileoff+length-len(expected), "text range")
            spans.append(data[at:at+len(expected)])
            need(any(((w >> 26) == 0x25 and ((w & 0x3ffffff)*4)+pc == at)
                     for pc, (w,) in zip(range(start, at, 4), struct.iter_unpack("<I", data[start:at]))),
                 "direct BL to calc")
        pos += size
    need(spans == [expected] and versions == [(platform, minimum << 16)], "linked calc body and version")
    return h(data)


def build(out):
    cases = fixtures()
    caller = HERE/"caller.c"
    checked(caller, "1d72509d30dad8b843f2177c76d59065b88b452ce6e7da720338bdbfda236824")
    out.mkdir(mode=0o700)
    cc = ["/usr/bin/clang", "-arch", "arm64", "-mmacosx-version-min=13.0"]
    invoke(out, *cc, "-Os", "-std=c11", "-c", str(caller), "-o", "caller.o")
    report = {"cc": invoke(out, cc[0], "--version").decode().splitlines()[0],
              "caller": h((out/"caller.o").read_bytes()), "cases": {}}
    for name, (obj, body, answer) in cases.items():
        directory = out/name
        directory.mkdir(mode=0o700)
        path = directory/"calc.o"
        with path.open("xb") as f:
            f.write(obj)
        exe = directory/"trial"
        invoke(out, *cc, "caller.o", str(path), "-o", str(exe))
        report["cases"][name] = verify(out, exe, body)
    print(json.dumps(report, indent=2, sort_keys=True))


def limits():
    for k, value in ((resource.RLIMIT_CPU, 3), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(k, (value, value))


def run(out):
    cases = fixtures()
    manifest = json.loads(checked(HERE/"links.json", "e2b90ebc089eed5721da555b780446f10fcae375694bbb3baa37024ba127a0e7"))
    need(set(cases) == set(manifest["cases"]), "pinned links")
    checked(out/"caller.o", manifest["caller"])
    for name, (obj, body, _) in cases.items():
        exe = out/name/"trial"
        checked(exe, manifest["cases"][name])
        need((exe.parent/"calc.o").read_bytes() == obj and verify(out, exe, body) == manifest["cases"][name], name)
    digest = sha256()
    for name, (_, _, want) in cases.items():
        exe = out/name/"trial"
        checked(exe, manifest["cases"][name])
        p = subprocess.run([str(exe)], cwd=out, env={}, stdin=subprocess.DEVNULL, check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=6, preexec_fn=limits)
        need(not p.stderr and p.stdout == want, name)
        checked(exe, manifest["cases"][name])
        digest.update(name.encode("ascii")+b"\0"+p.stdout)
    print(json.dumps(dict(programs=len(cases), calls=len(cases)*256, results=digest.hexdigest(),
                          arch=os.uname().machine, darwin=os.uname()[2],
                          cpu=invoke(out, "/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string").decode().strip()),
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 3 or sys.argv[1] not in ("build", "run"):
        raise SystemExit("native.py build NEW_DIR | run CHECKED_DIR")
    need(sys.platform == "darwin" and os.uname().machine == "arm64", "Apple Silicon only")
    (build if sys.argv[1] == "build" else run)(Path(sys.argv[2]).resolve())
