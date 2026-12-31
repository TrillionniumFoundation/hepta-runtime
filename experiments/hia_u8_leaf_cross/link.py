# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freestanding cross links only. No target executable or library is run."""
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_leaf_cross.check import ANDROID, WINDOWS, EXTRA, inspect_cross, need
from experiments.hia_u8_leaf_cross.verify import fixtures


def invoke(root, *args):
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": str(root), "LC_ALL": "C",
           "CLANG_MODULE_CACHE_PATH": str(root/"modules")}
    return subprocess.run(args, cwd=root, env=env, check=True, timeout=15,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE).stdout.decode()


def link(root):
    os.umask(0o077)
    root.mkdir(mode=0o700)
    probe = HERE/"probe.c"
    need(sha256(probe.read_bytes()).hexdigest() == "55c47bcf88a06bcafbc1d36c9a740379bd3e6855bc5cd26d345256a88f37e4df", "caller")
    cc = "/usr/bin/clang"
    ld = {ANDROID: "/usr/bin/ld.lld", WINDOWS: "/usr/bin/lld-link"}
    versions = {Path(p).name: invoke(root, p, "--version").splitlines()[0] for p in (cc, *ld.values())}
    rows = {}
    old, new = fixtures()
    for target in EXTRA:
        android = target == ANDROID
        platform = "aarch64-linux-android24" if android else "aarch64-pc-windows-msvc"
        folder = root/target
        folder.mkdir(mode=0o700)
        invoke(folder, cc, "--target="+platform, "-O3", "-ffreestanding", "-fno-builtin",
               "-fno-stack-protector", "-fno-optimize-sibling-calls",
               *([] if android else ["-funwind-tables"]), "-c", str(probe), "-o", "probe.o")
        cases = {}
        for name, row in new.items():
            src = b64decode(row["objects"][target], validate=True)
            linux = b64decode(old[name]["objects"]["aarch64-unknown-linux-gnu"], validate=True)
            info = inspect_cross(target, src, row["proposal"], linux)
            (folder/(name+".o")).write_bytes(src)
            if android:
                out = "lib"+name+".so"
                invoke(folder, ld[target], "-m", "aarch64linux", "-shared", "-Bsymbolic-functions",
                       "-z", "defs", "-z", "noexecstack", "-z", "max-page-size=16384", "--threads=1",
                       "-soname", out, "probe.o", name+".o", "-o", out)
            else:
                out = name+".dll"
                invoke(folder, ld[target], "/dll", "/noentry", "/nodefaultlib", "/machine:arm64",
                       "/timestamp:0", "/threads:1", "/export:calc", "/export:u8_call",
                       "probe.o", name+".o", "/out:"+out)
            image = (folder/out).read_bytes()
            checked = audit(image, src[64:64+info["text_bytes"]], android)
            cases[name] = dict(imageBytes=len(image), sha256=sha256(image).hexdigest(), **checked)
        rows[target] = dict(probe=sha256((folder/"probe.o").read_bytes()).hexdigest(), cases=cases)
    return dict(versions=versions, targets=rows, executed=False)


def android_image(data):
    head = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    need(head[0][:7] == b"\x7fELF\x02\x01\x01" and head[1:5] == (3, 183, 1, 0), "AArch64 shared ELF")
    phoff, shoff = head[5:7]
    need(head[8:10] == (64, 56) and head[11] == 64 and shoff+head[12]*64 == len(data), "ELF tables")
    sections = list(struct.iter_unpack("<IIQQQQIIQQ", data[shoff:]))
    headers = [struct.unpack_from("<II6Q", data, phoff+i*56) for i in range(head[10])]
    loads = [p for p in headers if p[0] == 1]
    need(loads and all(p[7] == 16384 and (p[2]-p[3]) % 16384 == 0 and p[1] in (4, 5, 6)
                       for p in loads), "16 KiB PT_LOAD and W^X")
    need([p[1] for p in headers if p[0] == 0x6474e551] == [6], "non-executable stack")
    need(not any(p[0] == 3 for p in headers), "no interpreter")

    def contents(section):
        return data[section[4]:section[4]+section[5]]
    dynamic, = [s for s in sections if s[1] == 6]
    need(not any(k == 1 for k, _ in struct.iter_unpack("<QQ", contents(dynamic))), "no DT_NEEDED")
    symbols, = [s for s in sections if s[1] == 11]
    names = contents(sections[symbols[6]])
    entries = list(struct.iter_unpack("<IBBHQQ", contents(symbols)))
    need(len(entries) == 3 and not any(entries[0]), "two ELF exports")
    locations, sizes = {}, {}
    for offset, kind, visibility, index, addr, size in entries[1:]:
        name = names[offset:names.index(0, offset)].decode("ascii")
        section = sections[index]
        need((kind, visibility, section[1], section[2]) == (18, 0, 1, 6), "global code")
        need(section[3] <= addr < addr+size <= section[3]+section[5], "ELF extent")
        need(any(p[1] == 5 and p[3] <= addr < addr+size <= p[3]+p[5] for p in loads), "RX mapping")
        locations[name] = (addr, section[4]+addr-section[3])
        sizes[name] = size
    return locations, sizes["u8_call"], sizes["calc"]


def windows_image(data):
    need(data[:2] == b"MZ", "DOS header")
    pe, = struct.unpack_from("<I", data, 60)
    sig, arch, count, ts, sym, n, length, flags = struct.unpack_from("<4sHHIIIHH", data, pe)
    need((sig, arch, count, ts, sym, n, length) == (b"PE\0\0", 0xaa64, 3, 0, 0, 0, 240)
         and flags & 0x2000, "ARM64 DLL")
    opt = pe + 24
    need(struct.unpack_from("<H", data, opt)[0] == 0x20b
         and struct.unpack_from("<I", data, opt+16)[0] == 0, "PE32+ no entry")
    sections = {}
    for i in range(count):
        title, size, va, raw, pos, _, _, _, _, attr = struct.unpack_from("<8sIIIIIIHHI", data, opt+length+40*i)
        name = title.rstrip(b"\0").decode("ascii")
        need(0 < size <= raw and pos+raw <= len(data) and attr == (
            0x60000020 if name == ".text" else 0x40000040), "PE layout")
        sections[name] = (va, size, pos)
    need(set(sections) == {".text", ".rdata", ".pdata"}, "PE sections")

    def locate(name, rva, size):
        va, length, start = sections[name]
        need(va <= rva < rva+size <= va+length, "RVA range")
        return start+rva-va

    directory = [struct.unpack_from("<II", data, opt+112+8*i) for i in range(16)]
    need([i for i, d in enumerate(directory) if any(d)] == [0, 3], "only exports and unwind")
    export = locate(".rdata", *directory[0])
    nf, nn, addresses, names, ords = struct.unpack_from("<5I", data, export+20)
    need(nf == nn == 2, "two PE exports")
    names = struct.unpack_from("<II", data, locate(".rdata", names, 8))
    ords = struct.unpack_from("<HH", data, locate(".rdata", ords, 4))
    functions = struct.unpack_from("<II", data, locate(".rdata", addresses, 8))
    locations = {}
    for i, rva in enumerate(names):
        pos = locate(".rdata", rva, 1)
        name = data[pos:data.index(0, pos)].decode("ascii")
        address = functions[ords[i]]
        locations[name] = (address, locate(".text", address, 4))
    # Packed ARM64 unwind record for the non-leaf probe only.
    need(directory[3][1] == 8, "one RUNTIME_FUNCTION")
    start, packed = struct.unpack_from("<II", data, locate(".pdata", *directory[3]))
    size = 4*((packed >> 2) & 0x7ff)
    need(start == locations["u8_call"][0] and packed & 3 == 1 and
         start+size == locations["calc"][0], "caller-only unwind range")
    va, extent, _ = sections[".text"]
    return locations, size, va+extent-locations["calc"][0]


def audit(image, expected, android):
    locations, length, size = (android_image if android else windows_image)(image)
    need(set(locations) == {"calc", "u8_call"}, "exports")
    function, at = locations["calc"]
    start, offset = locations["u8_call"]
    need(size == len(expected) and image[at:at+size] == expected, "linked leaf bytes")
    wrapper = image[offset:offset+length]
    targets = []
    for i, (word,) in enumerate(struct.iter_unpack("<I", wrapper)):
        if word >> 26 == 0x25:
            immediate = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
            targets.append(start + i*4 + 4*immediate)
    need(targets == [function] and wrapper.endswith(b"\xc0\x03\x5f\xd6"), "direct BL calc and RET")
    return dict(calc=function, caller=start, callerBytes=wrapper.hex(), textBytes=size,
                textSha256=sha256(expected).hexdigest(), direct=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("link.py NEW_DIRECTORY")
    print(json.dumps(link(Path(sys.argv[1]).resolve()), sort_keys=True, indent=2))
