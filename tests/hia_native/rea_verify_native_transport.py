"""Actual guarded native transport used only by REA qualification."""
from pathlib import Path
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
import struct
import sys
import time

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
COMPILER = 'd3e2c90173cf733e42b299d0c4274df4b593a12f'
B3 = 'bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'


class Capability:
    def __init__(self, path, expected):
        raw = Path(path).read_bytes()
        assert SHA(raw) == expected
        self.size = len(raw)
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_long]
        self.libc.mmap.restype = ctypes.c_void_p
        self.libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.libc.munmap.restype = ctypes.c_int
        fd = os.memfd_create('rea-actual-native-capability', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            offset = 0
            while offset < len(raw):
                amount = os.write(fd, raw[offset:])
                assert amount > 0
                offset += amount
            seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals == seals
            self.address = self.libc.mmap(None, len(raw), mmap.PROT_READ | mmap.PROT_EXEC,
                                          mmap.MAP_PRIVATE, fd, 0)
            assert self.address not in (None, ctypes.c_void_p(-1).value)
        finally:
            os.close(fd)

    def call(self, entry, argc):
        assert 0 <= entry < self.size
        return ctypes.CFUNCTYPE(ctypes.c_int64, *([ctypes.c_uint64] * argc))(self.address + entry)

    def close(self):
        assert self.libc.munmap(self.address, self.size) == 0
        self.address = None


class Body:
    def __init__(self, source, components):
        source = Path(source)
        sys.path.insert(0, str(source / 'scripts'))
        from hia_native_loader import NativeModule
        self.record = json.loads(Path(components).read_bytes())
        self.modules = {}
        for key, row in self.record.items():
            if key == 'capabilities':
                continue
            manifest = Path(row['manifest'])
            metadata = json.loads(manifest.read_bytes())
            assert metadata['compiler_commit'] == COMPILER and metadata['compiler_sha256'] == B3
            assert metadata['source_sha256'] == row['source_sha256']
            self.modules[key] = NativeModule(manifest, manifest_sha256=row['manifest_sha256'])
        report = self.record['capabilities']['report']
        assert report['compiler_commit'] == COMPILER and report['compiler_sha256'] == B3
        assert (report['runtime_hia_images'], report['runtime_mechanical_images'], report['runtime_total_images']) == (1,3,4)
        self.caps = {}
        for key, path in self.record['capabilities']['images'].items():
            detail = report['emitted_or_lowered'][key]
            assert detail['actual_native_construction']['native_executed'] is True
            assert detail['reference_executed'] is False and detail['construction_assembler_used'] is False
            self.caps[key] = Capability(path, detail['image_sha256'])
        self.exports = report['emitted_or_lowered']['rea_body']['entries']
        self.functions = {name: self.caps['rea_body'].call(offset, argc) for name, offset, argc in
                          [(n,e, {'create':3,'step':1,'result':3,'state':3,'destroy':1,
                                  'start':2,'poll':1,'cancel':1,'edit_begin':3,'edit_commit':3,
                                  'value_destroy':1}[n]) for n,e in self.exports.items()]}
        self.live = set()
        fd = self.caps['rea_fd'].address
        flow = self.caps['rea_flow_cap'].address
        mod = {key: value._address for key, value in self.modules.items()}
        words = [int.from_bytes(b'HRVBT001','little'),1,mod['file'],fd,fd+154,fd+1831,
                 mod['unique'],mod['numeric'],mod['finish'],flow,flow+443,flow+2782,
                 flow+2892,flow+3223,mod['error'],0,mod['flow'],mod['record'],
                 mod['canonical'],self.caps['rea_sha'].address,mod['js'],mod['numeric']]
        self.table = ctypes.create_string_buffer(struct.pack('<22Q', *words),176)
        self.table_before = bytes(self.table)

    def create(self, path, roots):
        rawpath = path if isinstance(path,bytes) else os.fsencode(path)
        rawroots = [value if isinstance(value,bytes) else os.fsencode(value) for value in roots]
        wire = b'HREAFPL1'+struct.pack('<QQQ',1,len(rawpath),len(rawroots))+rawpath
        wire += b''.join(struct.pack('<Q',len(value))+value for value in rawroots)
        buffer = ctypes.create_string_buffer(wire,len(wire))
        ctx = self.functions['create'](ctypes.addressof(buffer),len(wire),ctypes.addressof(self.table))
        assert bytes(buffer) == wire and bytes(self.table) == self.table_before
        if ctx >= 0:
            self.live.add(ctx)
        return ctx

    def state(self, ctx):
        output=ctypes.create_string_buffer(b'\xa5'*80,80)
        result=self.functions['state'](ctx,ctypes.addressof(output),64)
        assert result==64 and output.raw[64:]==b'\xa5'*16
        words=struct.unpack('<8Q',output.raw[:64])
        assert words[0]==int.from_bytes(b'HRVBST01','little')
        return dict(status=words[1],error=ctypes.c_int64(words[2]).value,phase=words[3],
                    steps=words[4],text_bytes=words[5],started=words[6],tid=words[7])

    def run(self, ctx):
        started=time.monotonic()
        while True:
            result=self.functions['step'](ctx)
            if result:
                return result
            if time.monotonic()-started>120:
                raise TimeoutError(self.state(ctx))

    def result(self, ctx):
        state=self.state(ctx)
        extent=32+state['text_bytes']
        output=ctypes.create_string_buffer(b'\xa5'*(extent+16),extent+16)
        assert self.functions['result'](ctx,ctypes.addressof(output),extent-1)==-105
        assert output.raw==b'\xa5'*(extent+16)
        count=self.functions['result'](ctx,ctypes.addressof(output),extent)
        assert count==extent, (count,state)
        assert output.raw[extent:]==b'\xa5'*16
        magic,status,reserved,length=struct.unpack('<4Q',output.raw[:32])
        assert magic==int.from_bytes(b'HRVBR001','little') and status in (0,1) and not reserved and length==extent-32
        return dict(status=status,text_hex=output.raw[32:extent].hex(),text=output.raw[32:extent].decode()),output.raw[:extent]

    def join(self, ctx, timeout=120):
        started=time.monotonic()
        while True:
            result=self.functions['poll'](ctx)
            if result:
                return result
            if time.monotonic()-started>timeout:
                raise TimeoutError(self.state(ctx))
            time.sleep(.001)

    def destroy(self, ctx):
        result=self.functions['destroy'](ctx)
        assert result==0,(result,self.state(ctx))
        self.live.remove(ctx)

    def close(self):
        assert not self.live,self.live
        assert bytes(self.table)==self.table_before
        for cap in self.caps.values():
            cap.close()
        for module in self.modules.values():
            module.close()
