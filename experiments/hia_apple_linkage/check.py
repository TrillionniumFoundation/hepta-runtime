# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare fixed Apple objects, SDK-linked function bytes and host returns."""
import base64
import hashlib
import json
import os
import platform
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def expect(ok, what):
    if not ok:
        raise ValueError(what)


def sha(x):
    return hashlib.sha256(x).hexdigest()


def read(data, filetype, target):
    def u32(off):
        return struct.unpack_from('<I', data, off)[0]

    def u64(off):
        return struct.unpack_from('<Q', data, off)[0]

    expect((u32(0), u32(4), u32(12)) == (0xfeedfacf, 0x100000c, filetype), 'arm64 Mach-O')
    sections = []
    syms = None
    kind = None
    p = 32
    for _ in range(u32(16)):
        cmd, size = u32(p), u32(p+4)
        expect(size >= 8 and p+size <= len(data), 'load command')
        if cmd == 0x19:
            for j in range(u32(p+64)):
                q = p+72+j*80
                sections.append((data[q:q+16].rstrip(b'\0'), u64(q+32), u64(q+40), u32(q+48)))
        elif cmd == 2:
            syms = struct.unpack_from('<IIII', data, p+8)
        elif cmd == 0x32:
            expect(kind is None, 'unique platform')
            kind = u32(p+8)
        elif cmd == 0x24:
            kind = 1
        elif cmd == 0x25:
            kind = 2
        p += size
    expect(p == 32+u32(20) and kind == target and syms, ('platform or table', kind, target))
    result = {}
    base, count, strings, length = syms
    for j in range(count):
        q = base+16*j
        if data[q+4] & 0x0e != 0x0e or data[q+5] == 0:
            continue
        sect, addr, n, start = sections[data[q+5]-1]
        if sect != b'__text':
            continue
        label = data[strings+u32(q):strings+length].split(b'\0', 1)[0].decode()
        if not label.startswith('_'):
            continue
        pos = u64(q+8)-addr
        if 0 <= pos < n:
            expect(start+n <= len(data), 'text')
            result[label] = data[start+pos:start+n]
    return result


def run(cmd, path):
    p = subprocess.run(cmd, cwd=path, capture_output=True, timeout=90, check=False)
    if p.returncode:
        raise ValueError((cmd[0], p.returncode, p.stderr.decode()[:640]))
    return p.stdout.decode()


def main():
    expect(platform.system() == 'Darwin' and platform.machine() == 'arm64', 'native Apple Silicon')
    raw = sys.stdin.buffer.read()
    expect(sha(raw) == 'b8abdd26a19d67a249cd73728ad1d04bb1e1773067f2302f503a70c5c726539e', 'reviewed inputs')
    records = json.loads(raw)
    os.umask(0o077)
    reports = []
    with tempfile.TemporaryDirectory(dir='.') as tmp:
        home = Path(tmp).resolve()
        for pack in records:
            path = home/pack['label']
            path.mkdir()
            (path/'probe.cpp').write_text(pack['src'])
            for name, text, stamp in pack['pack']:
                expect(Path(name).name == name and name.endswith('.o'), 'file name')
                b = base64.b64decode(text, validate=True)
                expect(sha(b) == stamp, 'object')
                with (path/name).open('xb') as f:
                    f.write(b)
            for prefix, sdk, target, system, count, calls in pack['cases']:
                objects = sorted(path.glob(prefix+'_*.o'))
                expect(len(objects) == count, 'count')
                parts = []
                for item in objects:
                    table = read(item.read_bytes(), 1, system)
                    expect(len(table) == 1, ('object export', list(table)))
                    parts.extend(table.items())
                xr = ['/usr/bin/xcrun', '--sdk', sdk]
                sdkroot = run(xr+['--show-sdk-path'], path).strip()
                app = path/(prefix+'.exe')
                run(xr+['clang++', '-std=c++17', '-O2', '-target', target, '-isysroot', sdkroot,
                        'probe.cpp', *map(str, objects), '-Wl,-export_dynamic', '-o', str(app)], path)
                data = app.read_bytes()
                table = read(data, 2, system)
                for name, body in parts:
                    expect(len(body)>0 and table[name].startswith(body), ('retained body', name))
                reply = None
                if system == 1:
                    reply = run([str(app)], path)
                    expect(reply == pack['expected'], ('return', reply))
                else:
                    expect(calls == 0, 'link only')
                row = dict(prefix=prefix, target=target, sdk=run(xr+['--show-sdk-version'], path).strip(),
                           body_count=len(parts), body_bytes=sum(len(x[1]) for x in parts),
                           image_sha256=sha(data), calls=calls, stdout=reply)
                reports.append(row)
                print(json.dumps(row), flush=True)
    print(json.dumps(dict(input=sha(raw), arch=platform.machine(), os=platform.mac_ver()[0],
                          groups=len(reports), calls=sum(t['calls'] for t in reports))))


if __name__ == '__main__':
    main()
