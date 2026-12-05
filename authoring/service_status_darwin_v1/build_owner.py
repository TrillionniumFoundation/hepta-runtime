#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Link the actual HIA policies with their explicit mechanical POSIX owner."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from macho_boundary import host_profile, read_regular, require, SHA
ENC = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def inspect_executable(raw):
    magic, cpu, sub, kind, count, size, flags, reserved = struct.unpack_from('<8I', raw)
    require((magic, cpu, sub, kind, reserved) == (0xfeedfacf, 0x100000c, 0, 2, 0)
        and flags & 0x200085 == 0x200085 and 0 < count <= 128 and size <= len(raw) - 32,
        'native owner requires thin Apple arm64 PIE executable')
    at, uuid, signature, symbols, entry, build = 32, None, None, None, None, None
    dependencies, loaders, segments, sections, commands = [], [], [], [], []
    allowed = {0x19, 2, 0xb, 0xc, 0xe, 0x1b, 0x1d, 0x26, 0x29, 0x2a, 0x32,
        0x80000022, 0x80000028, 0x80000033, 0x80000034}
    for _ in range(count):
        cmd, n = struct.unpack_from('<2I', raw, at)
        require(cmd in allowed and n >= 8 and n % 8 == 0 and at + n <= 32 + size, 'unadmitted owner load command')
        commands.append(cmd)
        if cmd == 0x19:
            require(n >= 72, 'truncated owner segment')
            name = raw[at + 8:at + 24].rstrip(b'\0').decode()
            va, vm, off, extent, maximum, initial, ns, sf = struct.unpack_from('<4Q4I', raw, at + 24)
            require(n == 72 + 80 * ns and off <= len(raw) and extent <= len(raw) - off and extent <= vm
                and initial & ~maximum == 0 and maximum & 6 != 6 and initial & 6 != 6,
                'invalid or writable-executable owner mapping')
            require(name in {'__PAGEZERO', '__TEXT', '__DATA_CONST', '__DATA', '__LINKEDIT'}, 'unadmitted segment')
            if name == '__PAGEZERO':
                require((va, off, extent, maximum, initial, ns) == (0, 0, 0, 0, 0, 0), 'pagezero differs')
            segments.append(dict(name=name, address=va, size=vm, offset=off, bytes=extent, protection=initial))
            for i in range(ns):
                p = at + 72 + i * 80
                sn = raw[p:p + 16].rstrip(b'\0').decode()
                owner = raw[p + 16:p + 32].rstrip(b'\0').decode()
                addr, sz, fileoff, align, reloc, nr, kindflags, r1, r2, r3 = struct.unpack_from('<2Q8I', raw, p + 32)
                require(owner == name and va <= addr <= va + vm and sz <= va + vm - addr
                    and nr == 0 and reloc == 0 and r3 == 0 and align <= 31, 'section extent/relocations differ')
                require(kindflags & 255 not in {9, 10, 0x11, 0x12, 0x13, 0x14, 0x15}, 'initializers/TLS refused')
                if kindflags & 255 != 1:
                    require(off <= fileoff <= off + extent and sz <= off + extent - fileoff, 'section file extent differs')
                sections.append(dict(name=sn, segment=owner, address=addr, bytes=sz, offset=fileoff))
        elif cmd == 2:
            require(symbols is None and n == 24, 'symbol table differs')
            symbols = struct.unpack_from('<4I', raw, at + 8)
        elif cmd in (0xc, 0xe):
            pos, = struct.unpack_from('<I', raw, at + 8)
            require((24 if cmd == 0xc else 12) <= pos < n, 'invalid imported image name')
            stop = raw.find(b'\0', at + pos, at + n)
            require(stop >= 0, 'unterminated image name')
            (dependencies if cmd == 0xc else loaders).append(raw[at + pos:stop].decode())
        elif cmd == 0x1b:
            require(uuid is None and n == 24, 'UUID command differs')
            uuid = raw[at + 8:at + 24].hex()
        elif cmd == 0x32:
            require(build is None and n >= 24, 'build version differs')
            platform, minimum, sdk, tools = struct.unpack_from('<4I', raw, at + 8)
            require(platform == 1 and minimum == 0xb0000 and n == 24 + tools * 8, 'owner platform differs')
            build = dict(platform=platform, minimum=minimum, sdk=sdk)
        elif cmd == 0x80000028:
            require(entry is None and n == 24, 'entry command differs')
            entry, stack = struct.unpack_from('<2Q', raw, at + 8)
            require(stack == 0, 'custom native stack not admitted')
        elif cmd in {0x1d, 0x26, 0x29, 0x80000033, 0x80000034}:
            require(n == 16, 'linkedit command differs')
            off, extent = struct.unpack_from('<2I', raw, at + 8)
            require(off <= len(raw) and extent <= len(raw) - off, 'linkedit extent differs')
            if cmd == 0x1d:
                require(signature is None and extent > 0, 'code signature differs')
                signature = dict(offset=off, bytes=extent)
        elif cmd == 0x80000022:
            require(n == 48, 'dyld info differs')
            values = struct.unpack_from('<10I', raw, at + 8)
            require(all(o <= len(raw) and e <= len(raw) - o for o, e in zip(values[::2], values[1::2])), 'dyld extent differs')
        elif cmd == 0xb:
            require(n == 80, 'dynamic symbols differ')
        elif cmd == 0x2a:
            require(n == 16, 'source version differs')
        at += n
    require(at == 32 + size and symbols and uuid and signature and entry and build, 'missing native command')
    require(dependencies == ['/usr/lib/libSystem.B.dylib'] and loaders == ['/usr/lib/dyld'], 'owner dependencies differ')
    require(any(s['name'] == '__text' and s['segment'] == '__TEXT' and s['offset'] <= entry < s['offset'] + s['bytes']
        for s in sections), 'entry lies outside code')
    ordered = sorted(segments, key=lambda s: s['address'])
    require(all(a['address'] + a['size'] <= b['address'] for a, b in zip(ordered, ordered[1:])), 'overlapping VM regions')
    off, count, strings, extent = symbols
    require(count <= 100000 and off + count * 16 <= len(raw) and strings <= len(raw)
        and extent <= len(raw) - strings, 'unbounded owner symbols')
    imports, exports = [], []
    os_names = {'abort','bzero','calloc','clock_gettime','close','environ','fcntl','free','fstat','getpid','getppid',
        'kevent','kill','kqueue','memcmp','memcpy','memchr','memmove','memset','nanosleep','pipe','poll',
        'posix_spawnp','posix_spawn_file_actions_init','posix_spawn_file_actions_destroy',
        'posix_spawn_file_actions_adddup2','posix_spawn_file_actions_addclose',
        'posix_spawnattr_init','posix_spawnattr_destroy','posix_spawnattr_setsigmask',
        'posix_spawnattr_setsigdefault','posix_spawnattr_setflags','read','realloc','sigaction',
        'sigemptyset','sigaddset','strcmp','strlen','strtol','waitpid','write'}
    allowed_imports = {'_' + x for x in os_names} | {'___error', '___chkstk_darwin', 'dyld_stub_binder'}
    allowed_exports = {'_main', '_service_hia_command', '_service_hia_controller', '_service_hia_observation', '__mh_execute_header'}
    for i in range(count):
        index, typ, section, desc, address = struct.unpack_from('<IBBHQ', raw, off + i * 16)
        require(index < extent, 'symbol string outside table')
        stop = raw.find(b'\0', strings + index, strings + extent)
        require(stop >= 0, 'unterminated symbol')
        name = raw[strings + index:stop].decode()
        if typ & 0xe0 or not typ & 1:
            continue
        if typ & 0xe == 0:
            require(name in allowed_imports and desc >> 8 == 1, 'unadmitted owner import: ' + name)
            imports.append(name)
        else:
            require(name in allowed_exports and typ & 0xe == 0xe and 1 <= section <= len(sections),
                'unadmitted owner export: ' + name)
            if name == '__mh_execute_header':
                require(address == next(s['address'] for s in segments if s['name'] == '__TEXT'),
                    'linker header symbol does not address the Mach-O header')
            else:
                s = sections[section - 1]
                require(s['segment'] == '__TEXT' and s['name'] == '__text'
                    and s['address'] <= address < s['address'] + s['bytes'], 'owner export outside code')
            exports.append(name)
    require(set(exports) >= {'_main', '_service_hia_command', '_service_hia_controller', '_service_hia_observation'},
        'native HIA owner entrypoints missing')
    return dict(format='thin Mach-O arm64 executable', dependencies=dependencies, loaders=loaders,
        imports=sorted(imports), exports=sorted(exports), commands=commands, segments=segments, sections=sections,
        entry=entry, uuid=uuid, code_signature=signature, build_version=build, bytes=len(raw), sha256=SHA(raw))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('components', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='hepta.runtime.darwin-hia-helper-construction.v1', status='RUNNING', host=host_profile(),
        application_policy='HIA', mechanical_os_owner='explicit C/libSystem adapter', public_route_qualified=False,
        full_selfhost_darwin_qualified=False, components={}, commands=[])
    started = time.monotonic()
    def run(argv):
        at = time.monotonic()
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        report['commands'].append(dict(argv=[str(x) for x in argv], returncode=p.returncode,
            stdout=p.stdout.decode('utf-8','backslashreplace'), stderr=p.stderr.decode('utf-8','backslashreplace'),
            elapsed_seconds=time.monotonic()-at, timeout_seconds=30))
        require(p.returncode == 0, 'native tool failed: ' + repr(report['commands'][-1]))
        return p.stdout
    try:
        clang = Path(run(['/usr/bin/xcrun','--find','clang']).decode().strip()).resolve(strict=True)
        report['clang'] = {'path':str(clang),'sha256':SHA(clang.read_bytes())}
        report['source'] = {p.name: {'bytes':p.stat().st_size,'sha256':SHA(p.read_bytes())}
            for p in (Path(__file__), HERE/'owner.c', HERE/'macho_boundary.py')}
        objects=[]
        for name in ('command','controller','observation'):
            p=args.components/('service_status_darwin_'+name)
            metadata=json.loads(read_regular(p/'manifest.json',65536))
            require(metadata['abi']=='hepta.runtime.borrowed-bytes.darwin-arm64.experimental.v1'
                and metadata['target']=='arm64-apple-macosx11.0.0', 'component profile differs')
            raw=read_regular(p/'source.ll',16<<20)
            require(SHA(raw)==metadata['llvm_sha256'] and SHA(read_regular(p/'source.hepta'))==metadata['source_sha256'],
                'HIA source/emission differs')
            old=b'define i32 @f0('; new=('define i32 @service_hia_'+name+'(').encode()
            require(raw.count(old)==1 and new not in raw,'link alias is not unique')
            linked=raw.replace(old,new)
            require(linked.replace(new,old)==raw,'link alias inverse differs')
            ir=args.output/(name+'.ll');ir.write_bytes(linked)
            obj=args.output/(name+'.o');objects.append(obj)
            run([str(clang),'-target','arm64-apple-macosx11.0.0','-O2','-fno-stack-protector','-fno-builtin',
                '-c',str(ir),'-o',str(obj)])
            report['components'][name]={'source_sha256':metadata['source_sha256'],'original_llvm_sha256':SHA(raw),
                'linked_llvm_sha256':SHA(linked),'symbol_alias_inverse_exact':True,'object_sha256':SHA(obj.read_bytes())}
        owner=args.output/'owner.o'
        run([str(clang),'-target','arm64-apple-macosx11.0.0','-std=c11','-O2','-Wall','-Wextra','-Werror',
            '-fno-stack-protector','-fno-builtin','-c',str(HERE/'owner.c'),'-o',str(owner)])
        executable=args.output/'service-status-darwin'
        run([str(clang),'-target','arm64-apple-macosx11.0.0',str(owner),*[str(p) for p in objects],
            '-Wl,-dead_strip','-o',str(executable)])
        raw=read_regular(executable)
        report['inspection']=inspect_executable(raw)
        run(['/usr/bin/codesign','--verify','--strict',str(executable)])
        require(read_regular(executable)==raw,'executable changed during admission')
        require(SHA(clang.read_bytes())==report['clang']['sha256'],'compiler changed')
        require(all(SHA((HERE/name).read_bytes())==row['sha256'] for name,row in report['source'].items()),'source changed')
        report.update(status='DARWIN_NATIVE_HELPER_BUILD_PASS', executable=str(executable),
            executable_bytes=len(raw),executable_sha256=SHA(raw))
    except BaseException:
        report.update(status='FAIL',failure=traceback.format_exc());raise
    finally:
        report['elapsed_seconds']=time.monotonic()-started
        (args.output/'BUILD.json').write_bytes(ENC(report));print(json.dumps(report,sort_keys=True),flush=True)


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
