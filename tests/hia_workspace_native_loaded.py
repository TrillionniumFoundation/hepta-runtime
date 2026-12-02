#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read actual executable PT_LOAD bytes and exercise one retained u8 ABI.

This independent observation does not issue a machine-refinement certificate.
The dynamic loader and observer are explicit host responsibilities.
"""
from __future__ import annotations

import argparse
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import stat
import struct
import sys


LIMIT = 16 << 20


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def extent(raw, start, size):
    require(type(start) is int and type(size) is int and 0 <= start <= len(raw)
            and 0 <= size <= len(raw) - start, "ELF extent is outside captured bytes")
    return raw[start:start + size]


def elf_inventory(raw, symbol):
    require(type(raw) is bytes and 64 <= len(raw) <= LIMIT
            and raw[:7] == b"\x7fELF\x02\x01\x01", "bounded ELF64 little-endian image required")
    fields = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    kind, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = fields
    require((kind, machine, version, ehsize, phsize, shsize) == (3, 62, 1, 64, 56, 64)
            and 0 < phnum <= 64 and 0 < shnum <= 4096, "unsupported supplied shared ELF envelope")
    extent(raw, phoff, phsize * phnum)
    extent(raw, shoff, shsize * shnum)
    segments = []
    for index in range(phnum):
        ptype, pflags, offset, vaddr, paddr, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", raw, phoff + index * phsize)
        if ptype != 1:
            continue
        require(filesz <= memsz <= LIMIT and vaddr <= (1 << 63) - memsz
                and pflags & ~7 == 0 and pflags & 3 != 3,
                "invalid or writable-executable PT_LOAD")
        extent(raw, offset, filesz)
        require(align in (0, 1) or align & (align - 1) == 0, "invalid segment alignment")
        require(align in (0, 1) or offset % align == vaddr % align,
                "PT_LOAD file/address alignment differs")
        if pflags & 1:
            require(pflags & 4 and filesz == memsz and filesz > 0,
                    "executable segment has unobserved zero-fill or is unreadable")
            segments.append({"offset": offset, "vaddr": vaddr, "bytes": filesz, "flags": pflags})
    require(segments, "no executable load segment")
    ordered = sorted(segments, key=lambda row: row["vaddr"])
    require(all(a["vaddr"] + a["bytes"] <= b["vaddr"] for a, b in zip(ordered, ordered[1:])),
            "overlapping executable load segments")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * shsize) for i in range(shnum)]
    symbols = []
    for section in sections:
        name, stype, sflags, addr, offset, size, link, info, alignment, entsize = section
        if stype != 11:
            continue
        require(entsize == 24 and size % entsize == 0 and link < len(sections),
                "invalid dynamic symbol table")
        strings = sections[link]
        require(strings[1] == 3, "dynamic symbol names do not use a string table")
        names = extent(raw, strings[4], strings[5])
        table = extent(raw, offset, size)
        for at in range(0, len(table), 24):
            name_at, sinfo, other, section_index, value, size = struct.unpack_from("<IBBHQQ", table, at)
            require(name_at < len(names), "symbol name offset exceeds string table")
            end = names.find(b"\0", name_at)
            require(end >= 0, "unterminated dynamic symbol name")
            if names[name_at:end] != symbol.encode("ascii"):
                continue
            require(sinfo >> 4 in (1, 2) and sinfo & 15 == 2 and 0 < section_index < len(sections)
                    and size > 0, "requested entry is not a defined bounded function")
            require(any(row["vaddr"] <= value and value + size <= row["vaddr"] + row["bytes"]
                        for row in ordered), "entry function escapes executable bytes")
            symbols.append({"value": value, "bytes": size})
    require(len(symbols) == 1, "entry symbol is missing or ambiguous")
    return {"segments": ordered, "symbol": symbols[0]}


def mappings(text):
    result = []
    for line in text.splitlines():
        fields = line.split(None, 5)
        require(len(fields) >= 5, "invalid proc map row")
        start, end = (int(v, 16) for v in fields[0].split("-"))
        major, minor = (int(v, 16) for v in fields[3].split(":"))
        result.append({"start": start, "end": end, "permissions": fields[1],
                       "offset": int(fields[2], 16), "device": (major, minor),
                       "inode": int(fields[4]), "path": fields[5] if len(fields) == 6 else ""})
    return result


def mapped_segments(raw, inventory, base, rows, info, read_memory):
    expected_device = (os.major(info.st_dev), os.minor(info.st_dev))
    observations = []
    for segment in inventory["segments"]:
        start, size = base + segment["vaddr"], segment["bytes"]
        cursor, end = start, start + size
        used = []
        while cursor < end:
            matches = [row for row in rows if row["start"] <= cursor < row["end"]
                       and row["inode"] == info.st_ino and row["device"] == expected_device]
            require(len(matches) == 1, "loaded text lacks one exact file-backed mapping")
            row = matches[0]
            require(row["permissions"][:3] == "r-x"
                    and row["offset"] + cursor - row["start"] == segment["offset"] + cursor - start,
                    "actual executable mapping permissions or file offset differs")
            used.append(row)
            cursor = min(end, row["end"])
        expected = extent(raw, segment["offset"], size)
        observed = read_memory(start, size)
        require(type(observed) is bytes and observed == expected,
                "actual loaded executable bytes differ from the supplied ELF")
        observations.append({**segment, "address": start, "expected": pin(expected),
                             "actual": pin(observed), "mappings": used})
    return observations


def inspect_loaded(path, expected_sha256, symbol, increment):
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "actual Linux x86-64 execution is required")
    path = path.absolute()
    require(path.resolve(strict=True) == path and path.is_file(), "canonical supplied image required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid() and not info.st_mode & 0o022
                and 64 <= info.st_size <= LIMIT, "unsafe supplied image")
        raw = os.pread(fd, info.st_size + 1, 0)
        require(len(raw) == info.st_size and sha256(raw).hexdigest() == expected_sha256,
                "supplied image differs from its issued artifact")
        inventory = elf_inventory(raw, symbol)
        library = ctypes.CDLL(str(path), mode=os.RTLD_LOCAL | os.RTLD_NOW)
        function = getattr(library, symbol)
        function.argtypes = [ctypes.c_uint8]
        function.restype = ctypes.c_uint8
        address = ctypes.cast(function, ctypes.c_void_p).value
        base = address - inventory["symbol"]["value"]
        require(base > 0 and base % os.sysconf("SC_PAGESIZE") == 0, "invalid actual load bias")
        before_maps = Path("/proc/self/maps").read_text()
        memory = os.open("/proc/self/mem", os.O_RDONLY | os.O_CLOEXEC)
        try:
            before = mapped_segments(raw, inventory, base, mappings(before_maps), info,
                                     lambda at, size: os.pread(memory, size, at))
            actual = [int(function(value)) for value in range(256)]
            expected = [(value + increment) & 255 for value in range(256)]
            require(actual == expected, "actual u8 public ABI differs from the independent business oracle")
            after_maps = Path("/proc/self/maps").read_text()
            after = mapped_segments(raw, inventory, base, mappings(after_maps), info,
                                    lambda at, size: os.pread(memory, size, at))
            require(before == after, "loaded executable mappings changed during ABI execution")
        finally:
            os.close(memory)
        final = os.fstat(fd)
        named = path.stat(follow_symlinks=False)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                                  value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        require(identity(info) == identity(final) == identity(named)
                and os.pread(fd, info.st_size + 1, 0) == raw, "supplied image changed during actual execution")
        return {"schema": "hepta.runtime.workspace-loaded-observation.v1", "status": "PASS",
                "image": {"path": str(path), **pin(raw)}, "symbol": symbol, "abi_cases": 256,
                "actual_values": actual, "increment": increment, "loaded_segments": before,
                "maps_before": pin(before_maps.encode()), "maps_after": pin(after_maps.encode()),
                "actual_linux_x86_64": True, "host_dynamic_loader_used": True,
                "independent_machine_semantics_proved": False, "adoption_authorized": False}
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--symbol", default="transform")
    parser.add_argument("--increment", type=int, default=7)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "loaded observer requires -I -B and enabled assertions")
    require(args.symbol == "transform" and args.increment == 7, "this observation binds the declared business ABI")
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    result = inspect_loaded(args.image, args.sha256, args.symbol, args.increment)
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "abi_cases": result["abi_cases"],
                      "loaded_segments": len(result["loaded_segments"])}, sort_keys=True))


if __name__ == "__main__":
    main()
