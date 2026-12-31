# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Assemble one AOT comparison and inspect linked code, without executing it."""
from base64 import b64decode
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cases import checked, digest, inspect, need, TASKS

SOURCES = {
    "baseline.cpp": "f713c811288b13ad426e409a9944cb5f34eb10a5a1004d321c2f1959d2c2bb47",
    "baseline.rs": "a1300d01d5e1158a1ba9e8bee91602b3dfa4c4cfd3dd67c3f16cacbd16105e21",
    "time.cpp": "8d9d70c91b10c99028b897ea54e6c3411c4d9587e81a4670e1caec998b5a7c20",
    "objects.json": "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db",
    "cases.py": "a04a915938744de57750178dd5ab4cc2e5b4b4a55c71db2a1d46c827e9dadcd2",
}
CC = ["/usr/bin/clang++", "-std=c++17", "-arch", "arm64", "-mmacosx-version-min=13.0",
      "-O3", "-mcpu=native", "-fno-lto", "-Wall", "-Wextra", "-Werror"]
RUST = ["/opt/homebrew/opt/rustup/bin/rustc", "--edition=2021", "--crate-type=lib",
        "-Copt-level=3", "-Ctarget-cpu=native", "-Cpanic=abort", "-Ccodegen-units=1",
        "-Cdebug-assertions=no", "--emit=obj"]


def fixtures():
    data = {k: checked(HERE / k, v) for k, v in SOURCES.items()}
    objs = json.loads(data["objects.json"])
    expected = inspect(objs)
    bodies, aliases = {}, {}
    for i, task in enumerate(TASKS):
        for role, suffix in (("org", "original"), ("alt", "result")):
            name = task + "_" + suffix
            sym = role + str(i)
            raw = b64decode(objs[name]["apple"], validate=True)
            need(raw.endswith(b"\0_calc\0\0"), "expected final symbol")
            aliases[sym + ".o"] = raw[:-6] + sym.encode() + b"\0\0"
            bodies[sym] = expected[name]
    return aliases, bodies


def invoke(root, *args):
    env = dict(PATH="/usr/bin:/bin", TMPDIR=str(root), CLANG_MODULE_CACHE_PATH=str(root/"modules"))
    if args[0] == RUST[0]:
        env.update({k: os.environ[k] for k in ("HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN") if k in os.environ})
    return subprocess.run(args, cwd=root, env=env, check=True, timeout=45,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE).stdout.decode()


def signed(n, width):
    return (n ^ (1 << (width - 1))) - (1 << (width - 1))


def audit(root):
    aliases, expected = fixtures()
    for name, raw in aliases.items():
        need((root/name).read_bytes() == raw, name)
    data = (root/"trial").read_bytes()
    need(struct.unpack_from("<4I", data) == (0xFEEDFACF, 0x0100000C, 0, 2), "arm64 executable")
    pos, spans, builds = 32, [], []
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, n = struct.unpack_from("<II", data, pos)
        if cmd == 50:
            builds.append(struct.unpack_from("<II", data, pos + 8))
        if cmd == 25 and data[pos+8:pos+24].rstrip(b"\0") == b"__TEXT":
            va, _, fileoff, size = struct.unpack_from("<4Q", data, pos+24)
            spans.append((va, data[fileoff:fileoff+size]))
        pos += n
    need(builds == [(1, 13 << 16)] and len(spans) == 1, "macOS 13 executable")
    va, segment = spans[0]
    symbols = {}
    for row in invoke(root, "/usr/bin/nm", "-n", "trial").splitlines():
        if " T _" in row:
            addr, key = row.split(" T _")
            symbols[key] = int(addr, 16) - va

    def body(name):
        start = symbols[name]
        stop = min([start+256, len(segment)] + [p for p in symbols.values() if p > start])
        code = []
        for off in range(start, stop, 4):
            w, = struct.unpack_from("<I", segment, off)
            code.append(w)
            if w == 0xD65F03C0:
                return code
        raise ValueError("missing RET: " + name)

    leaves, loops = {}, {}
    for i in range(3):
        for prefix in ("org", "alt", "cpp", "rst"):
            key = prefix + str(i)
            words = body(key)
            raw = struct.pack("<" + "I"*len(words), *words)
            if key in expected:
                need(raw == expected[key], "linked HIA text differs")
            leaves[key] = raw.hex()
            for kind in ("map_", "dep_"):
                site = kind + key
                code = body(site)
                calls = [k for k, w in enumerate(code) if w >> 26 == 0x25]
                need(len(calls) == 1, site + " needs one direct BL")
                call, = calls
                target = symbols[site] + 4*(call + signed(code[call] & 0x3ffffff, 26))
                need(target == symbols[key], "direct BL target " + key)
                branches = []
                for j, w in enumerate(code):
                    if w & 0xff000010 == 0x54000000 or w & 0x7e000000 == 0x34000000:
                        back = j + signed(w >> 5 & 0x7ffff, 19)
                        if 0 <= back < call < j:
                            branches.append((back, j))
                need(len(branches) == 1, site + " needs loop around BL")
                loops[site] = dict(call=call, loop=branches[0], offset=symbols[site],
                                   words=" ".join(f"{w:08x}" for w in code))
    return dict(sha256=digest(data), bodies=leaves, loops=loops)


def build(root):
    need(sys.platform == "darwin" and os.uname().machine == "arm64", "native Apple Silicon")
    aliases, _ = fixtures()
    os.umask(0o077)
    root.mkdir(mode=0o700)
    for k, raw in aliases.items():
        (root/k).write_bytes(raw)
    for k in ("time", "baseline"):
        invoke(root, *CC, "-c", str(HERE/(k + ".cpp")), "-o", k + ".o")
    invoke(root, *RUST, str(HERE/"baseline.rs"), "-o", "rust.o")
    objects = ["time.o", "baseline.o", "rust.o", *aliases]
    invoke(root, *CC, *objects, "-o", "trial")
    return dict(cpu=invoke(root, "/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string").strip(),
                darwin=os.uname().release, arch=os.uname().machine,
                clang=invoke(root, CC[0], "--version").splitlines()[0],
                rust=invoke(root, RUST[0], "-vV").strip().splitlines(),
                flags=[CC, RUST], sources=SOURCES, image=audit(root),
                objects={k: digest((root/k).read_bytes()) for k in objects})


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("build.py NEW_DIRECTORY")
    print(json.dumps(build(Path(sys.argv[1]).resolve()), sort_keys=True, indent=2))
