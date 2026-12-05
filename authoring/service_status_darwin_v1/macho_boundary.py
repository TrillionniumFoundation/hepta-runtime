#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inspect the finite Apple arm64 borrowed-component native boundary.

Definitions follow Apple's xnu EXTERNAL_HEADERS/mach-o/{loader,nlist}.h.
This is a closed artifact-format and link-boundary check, not a machine-code
sandbox. Trusted compiler bytes and source custody are checked separately.
"""
import hashlib
import os
from pathlib import Path
import platform
import stat
import struct
import sys
import ctypes

ABI = 'hepta.runtime.borrowed-bytes.darwin-arm64.experimental.v1'
TARGET = 'arm64-apple-macosx11.0.0'
MAX_ARTIFACT = 64 << 20
SHA = lambda data: hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_regular(path, limit=MAX_ARTIFACT):
    path = Path(path)
    before = path.lstat()
    key = lambda st: (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= limit, 'unbounded or non-regular native member')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(key(os.fstat(stream.fileno())) == key(before), 'native member changed before read')
        data = stream.read(limit + 1)
        require(len(data) == before.st_size and key(os.fstat(stream.fileno())) == key(before),
            'native member changed while reading')
    require(key(path.lstat()) == key(before), 'native pathname changed while reading')
    return data


def host_profile():
    values = [ctypes.sizeof(t) for t in (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_long)]
    require(platform.system() == 'Darwin' and platform.machine() == 'arm64'
        and sys.byteorder == 'little' and values == [8, 8, 8], 'actual Darwin arm64 LP64 host required')
    require(not any(k.startswith('DYLD_') for k in os.environ), 'loader override environment is outside this profile')
    return dict(system=platform.system(), machine=platform.machine(), byteorder=sys.byteorder,
        widths_bits=[x * 8 for x in values], release=platform.release(), macos=platform.mac_ver()[0])


def inspect_dylib(raw):
    require(type(raw) is bytes and 32 <= len(raw) <= MAX_ARTIFACT, 'bounded thin Mach-O required')
    magic, cpu, subtype, kind, count, size, flags, reserved = struct.unpack_from('<8I', raw)
    require((magic, cpu, subtype, kind, reserved) == (0xfeedfacf, 0x100000c, 0, 6, 0),
        'not an Apple arm64-all thin dylib')
    require(flags & 0x85 == 0x85 and 0 < count <= 128 and size <= len(raw) - 32, 'invalid Mach-O header/namespace')
    end, at, commands = 32 + size, 32, []
    segments, sections, dependencies, identifiers = [], [], [], []
    symtab, build, codesign, uuid = None, None, None, None
    # No RPATH, re-export/weak/upward dylib, dynamic linker command, entrypoint,
    # initializer, encrypted payload, or foreign platform command is admitted.
    allowed = {0x19, 0x2, 0xb, 0xc, 0xd, 0x32, 0x1b, 0x1d, 0x26, 0x29, 0x2a,
        0x80000022, 0x80000033, 0x80000034}
    for _ in range(count):
        require(at + 8 <= end, 'truncated load command')
        cmd, length = struct.unpack_from('<2I', raw, at)
        require(cmd in allowed and length >= 8 and length % 8 == 0 and at + length <= end,
            'unadmitted or malformed load command: ' + hex(cmd))
        commands.append(cmd)
        if cmd == 0x19:
            require(length >= 72, 'short segment')
            name = raw[at + 8:at + 24].rstrip(b'\0').decode('ascii')
            address, memory, offset, extent, maximum, initial, nsects, sflags = struct.unpack_from('<4Q4I', raw, at + 24)
            require(length == 72 + 80 * nsects and offset <= len(raw) and extent <= len(raw) - offset,
                'invalid segment extent')
            require(extent <= memory and address + memory < 1 << 64 and initial & ~maximum == 0
                and initial & 6 != 6 and maximum & 6 != 6, 'invalid or writable-executable mapping')
            require(name in {'__TEXT', '__DATA_CONST', '__DATA', '__LINKEDIT'}, 'unadmitted segment')
            segments.append(dict(name=name, address=address, size=memory, offset=offset, bytes=extent,
                maximum=maximum, protection=initial))
            for i in range(nsects):
                p = at + 72 + 80 * i
                section = raw[p:p + 16].rstrip(b'\0').decode('ascii')
                owner = raw[p + 16:p + 32].rstrip(b'\0').decode('ascii')
                addr, sz, off, align, reloc, nreloc, sf, r1, r2, r3 = struct.unpack_from('<2Q8I', raw, p + 32)
                require(owner == name and address <= addr <= address + memory and sz <= address + memory - addr,
                    'section outside segment')
                require((sf & 255) not in {9, 10, 0x11, 0x12, 0x13, 0x14, 0x15}
                    and section not in {'__mod_init_func', '__mod_term_func'}, 'initializer or TLS section refused')
                require(nreloc == 0 and reloc == 0 and align <= 31 and r3 == 0, 'unapplied section relocation')
                if (sf & 255) != 1:  # S_ZEROFILL has no file bytes.
                    require(offset <= off <= offset + extent and sz <= offset + extent - off, 'section outside file segment')
                sections.append(dict(name=section, segment=owner, address=addr, size=sz, flags=sf))
        elif cmd == 2:
            require(symtab is None and length == 24, 'duplicate/malformed symtab')
            symtab = struct.unpack_from('<4I', raw, at + 8)
        elif cmd in (0xc, 0xd):
            require(length >= 24, 'short dylib command')
            pos, timestamp, current, compatibility = struct.unpack_from('<4I', raw, at + 8)
            require(24 <= pos < length, 'invalid dylib string')
            stop = raw.find(b'\0', at + pos, at + length)
            require(stop >= 0, 'unterminated dylib string')
            value = raw[at + pos:stop].decode('ascii')
            (dependencies if cmd == 0xc else identifiers).append(value)
        elif cmd == 0x1b:
            require(uuid is None and length == 24, 'duplicate/malformed image UUID')
            uuid = raw[at + 8:at + 24].hex()
            require(uuid != '0' * 32, 'empty image UUID')
        elif cmd == 0x32:
            require(build is None and length >= 24, 'duplicate/malformed build version')
            plat, minimum, sdk, tools = struct.unpack_from('<4I', raw, at + 8)
            require(plat == 1 and minimum == 0xb0000 and length == 24 + tools * 8,
                'not the declared macOS 11 arm64 platform')
            build = dict(platform=plat, minimum=minimum, sdk=sdk)
        elif cmd in {0x1d, 0x26, 0x29, 0x80000033, 0x80000034}:
            require(length == 16, 'invalid linkedit data command')
            off, n = struct.unpack_from('<2I', raw, at + 8)
            require(off <= len(raw) and n <= len(raw) - off, 'linkedit data outside file')
            if cmd == 0x1d:
                require(codesign is None and n > 0, 'missing/duplicate code signature')
                codesign = dict(offset=off, bytes=n)
        elif cmd == 0x80000022:
            require(length == 48, 'invalid dyld info')
            values = struct.unpack_from('<10I', raw, at + 8)
            for off, n in zip(values[::2], values[1::2]):
                require(off <= len(raw) and n <= len(raw) - off, 'dyld info outside file')
        elif cmd == 0xb:
            require(length == 80, 'invalid dynamic symbols')
        elif cmd == 0x2a:
            require(length == 16, 'invalid source version')
        at += length
    require(at == end and symtab and build and codesign and uuid, 'incomplete native load commands')
    require(dependencies == ['/usr/lib/libSystem.B.dylib'] and len(identifiers) == 1,
        'native imports require exactly libSystem')
    ordered = sorted(segments, key=lambda s: s['address'])
    require(all(a['address'] + a['size'] <= b['address'] for a, b in zip(ordered, ordered[1:])),
        'overlapping segment VM ranges')
    offset, count, strings, extent = symtab
    require(count <= 100000 and offset + count * 16 <= len(raw)
        and strings <= len(raw) and extent <= len(raw) - strings, 'symbol table outside image')
    exports, imports = [], []
    # Apple LLVM lowers counted zero-fill to bzero(ptr, size_t). The observed
    # f0 call zeros the checked 1024-byte workspace, using x0/x1. Apple bzero(3)
    # documents this byte-fill boundary; this is not an application fallback.
    allowed_imports = {'_abort', '_calloc', '_free', '_malloc', '_memset', '_memcpy', '_memmove',
        '_bzero', 'dyld_stub_binder'}
    for i in range(count):
        index, typ, section, desc, address = struct.unpack_from('<IBBHQ', raw, offset + i * 16)
        require(index < extent, 'invalid symbol string offset')
        stop = raw.find(b'\0', strings + index, strings + extent)
        require(stop >= 0, 'unterminated symbol')
        name = raw[strings + index:stop].decode('ascii')
        if typ & 0xe0 or not typ & 1:
            continue
        if typ & 0xe == 0:
            require(name in allowed_imports and (desc >> 8) == 1, 'unadmitted native import ' + name)
            imports.append(name)
        elif typ & 0xe == 0xe:
            require(1 <= section <= len(sections), 'invalid export section')
            where = sections[section - 1]
            require(name == '_f0' and where['name'] == '__text' and where['segment'] == '__TEXT'
                and where['address'] <= address < where['address'] + where['size'], 'unexpected public native export')
            exports.append(name)
        else:
            raise ValueError('unexpected external symbol kind')
    require(exports == ['_f0'] and len(imports) == len(set(imports)), 'native export/import inventory differs')
    return dict(format='Mach-O 64 little endian dylib', cpu='arm64', subtype='arm64-all',
        flags=flags, load_commands=commands, segments=segments, sections=sections,
        dependencies=dependencies, identifiers=identifiers, exports=exports, imports=sorted(imports),
        build_version=build, code_signature=codesign, uuid=uuid, bytes=len(raw), sha256=SHA(raw))
