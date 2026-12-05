#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the native HIA result continuation and all native JSON/error children.

The frozen Rust process_rpc tail is the semantic oracle, never Python JSON.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

CALL = 0xFFFFFFF0
GROW = 0xFFFFFFD0
DELIVERY = 0xFFFFFFCD
DROPPED = 0xFFFFFFF7
INVALID = 0xFFFFFFFF
RESOURCE = 0xFFFFFFFC
U64 = (1 << 64) - 1


def word(value):
    return int.from_bytes(value.encode(), "little")


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def message(status, body):
    return words(word("HRCFGM01"), status, 0, len(body)) + body


def change(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into("<Q", result, offset, value)
    return bytes(result)


class Native:
    def __init__(self, image, digest):
        self.raw = image.read_bytes()
        assert sha(self.raw) == digest
        self.lib = ctypes.CDLL(None, use_errno=True)
        self.lib.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                                 ctypes.c_int, ctypes.c_int, ctypes.c_long]
        self.lib.mmap.restype = ctypes.c_void_p
        self.lib.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        fd = os.open(image, os.O_RDONLY)
        try:
            self.address = self.lib.mmap(None, len(self.raw), 5, 2, fd, 0)
        finally:
            os.close(fd)
        assert self.address not in (None, ctypes.c_void_p(-1).value)
        self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64)(self.address)

    def close(self):
        assert self.lib.munmap(self.address, len(self.raw)) == 0


class Session:
    def __init__(self, native, request, out_size=32, work_size=0):
        self.native, self.request = native, request
        self.source = ctypes.create_string_buffer(request)
        self.out_size, self.work_size = out_size, work_size
        self.out = self.buffer(out_size, 0xA5)
        self.work = self.buffer(work_size, 0x5A)
        self.growth = []
        self.effects = []
        self.redeliveries = 0
        self.completed = {}

    @staticmethod
    def buffer(size, marker):
        result = ctypes.create_string_buffer(size + 32)
        ctypes.memset(ctypes.addressof(result) + size, marker, 32)
        return result

    def put(self, offset, value):
        assert offset + 8 <= self.work_size
        ctypes.memmove(ctypes.addressof(self.work) + offset, words(value), 8)

    def get(self, offset):
        assert offset + 8 <= self.work_size
        return struct.unpack("<Q", ctypes.string_at(ctypes.addressof(self.work) + offset, 8))[0]

    def call(self):
        result = self.native.entry(self.source, len(self.request), self.out, self.out_size,
                                   self.work, self.work_size)
        assert self.source.raw == self.request + b"\0"
        assert ctypes.string_at(ctypes.addressof(self.out) + self.out_size, 32) == b"\xA5" * 32
        assert ctypes.string_at(ctypes.addressof(self.work) + self.work_size, 32) == b"\x5A" * 32
        return result

    def run(self, leaves, ack_fault=None):
        for _ in range(500):
            result = self.call()
            if result == GROW:
                magic, kind, needed, reserved = struct.unpack("<4Q", self.out.raw[:32])
                assert magic == word("HGRWS002") and reserved == 0 and kind in (1, 2)
                assert needed <= 512 * 1024 * 1024
                if kind == 1:
                    assert needed > self.work_size
                    target = self.buffer(needed, 0x5A)
                    ctypes.memmove(target, self.work, self.work_size)
                    self.work, self.work_size = target, needed
                else:
                    assert needed > self.out_size
                    target = self.buffer(needed, 0xA5)
                    ctypes.memmove(target, self.out, self.out_size)
                    self.out, self.out_size = target, needed
                self.growth.append((kind, needed))
                continue
            if result == CALL:
                desc = struct.unpack("<14Q", self.work.raw[256:368])
                magic, sequence, child, again, request_at, count, response_at, capacity = desc[:8]
                assert magic == word("HPRGA001") and child in range(4) and again in (0, 1)
                assert request_at + count <= self.work_size and response_at + capacity <= self.work_size
                request = ctypes.string_at(ctypes.addressof(self.work) + request_at, count)
                if again:
                    self.redeliveries += 1
                    expected_request, code, response = self.completed[sequence]
                    assert request == expected_request
                else:
                    assert sequence not in self.completed
                    code, response = leaves(child, request)
                    self.completed[sequence] = (request, code, response)
                    self.effects.append(dict(child=child, sequence=sequence,
                        request_sha256=sha(request), request_bytes=count,
                        child_return=code, response_bytes=len(response)))
                if len(response) > capacity:
                    ack_code = DELIVERY
                else:
                    ack_code = code
                    ctypes.memmove(ctypes.addressof(self.work) + response_at, response, len(response))
                self.put(320, sequence)
                self.put(328, ack_code)
                self.put(352, len(response))
                if ack_fault is not None and ack_fault[0] == child:
                    self.put(256 + ack_fault[1], ack_fault[2])
                continue
            if result < 0xFFFF0000:
                magic, status, reserved, size = struct.unpack("<4Q", self.out.raw[:32])
                assert magic == word("HRCFGM01") and reserved == 0 and size <= self.out_size - 32
                assert result == 32 + size
                return result, status, ctypes.string_at(ctypes.addressof(self.out) + 32, size)
            assert result in (DROPPED, INVALID, RESOURCE, 0xFFFFFFFE), result
            return result, None, b""
        raise AssertionError("orchestration did not settle")

class Leaf:
    def __init__(self,native,work_size,out_size):
        self.native=native
        self.work_size=work_size
        self.work=Session.buffer(work_size,0x5A)
        self.out_size=out_size
        self.out=Session.buffer(out_size,0xA5)
        self.growth=[]

    def run(self,request):
        source=ctypes.create_string_buffer(request)
        for _ in range(10):
            result=self.native.entry(source,len(request),self.out,self.out_size,self.work,self.work_size)
            assert source.raw==request+b"\0"
            assert ctypes.string_at(ctypes.addressof(self.out)+self.out_size,32)==b"\xA5"*32
            assert ctypes.string_at(ctypes.addressof(self.work)+self.work_size,32)==b"\x5A"*32
            if result==GROW:
                magic,kind,size,reserved=struct.unpack('<4Q',ctypes.string_at(self.out,32))
                assert magic==word('HGRWS002') and reserved==0 and kind in (1,2)
                assert size<=512*1024*1024
                if kind==1:
                    assert size>self.work_size
                    self.work=Session.buffer(size,0x5A);self.work_size=size
                else:
                    assert size>self.out_size
                    self.out=Session.buffer(size,0xA5);self.out_size=size
                self.growth.append((kind,size))
                continue
            if result>=0xFFFF0000:return result,b''
            assert result<=self.out_size
            return result,ctypes.string_at(self.out,result)
        raise AssertionError('pure leaf growth failed to settle')


def cases():
    rows=[]
    def add(name,stdout=b'',stderr=b'',raw_status=0):
        rows.append(dict(id=name,stdout_hex=stdout.hex(),stderr_hex=stderr.hex(),raw_status=raw_status))
    ordinary=[b'null',b'true',b'false',b'[]',b'{}',b'[{},[],null,[1,2],{"z":0,"a":1}]',
        b'""',b'"spaces {} [ ] , : \\\" \\\\ \\n \\u0000"', '"汉字🙂\u2028\u2029"'.encode(),
        b'{"z":1,"a":2,"z":3}',b'{"\\u0061":1,"a":2}',
        b'{"z":-0,"a":1e-5,"b":1e15,"c":1e16,"d":5e-324,"e":1.7976931348623157e308}',
        b'[18446744073709551615,18446744073709551616,-9223372036854775809,1.0000000000000002]',
        b' \n\t { " b ": 3.0, "a": [true, false] } \r\n',
        '{"🙂":0,"界":1,"a":2,"é":3,"\\ud83d\\ude00":4}'.encode()]
    for i,raw in enumerate(ordinary):add('ordinary-'+str(i),raw)
    invalid=[b'',b' ',b'{',b'[',b'null false',b'{"a":}',b'[1,]',b'NaN',b'1e9999',b'"\\uD800"',
        b'"\xff"',b'"\xff\\x"',b'"\xff',b'\xff',b'{"a":1,\n"b":\xff}',b'"a\x00"',b'01',b'-',b'1e',
        b'{"a":1e9999,"a":0}',b'['*128+b'0'+b']'*128]
    for i,raw in enumerate(invalid):add('invalid-'+str(i),raw)
    key='$serde_json::private::RawValue'
    raw_values=[
        '{"'+key+'":"[1,{\\"a\\":2}]"}',
        '{"z":1,"'+key+'":"{}"}',
        '{"z":1,"'+key+'":"not JSON","a":2}',
        '{"\\u0024serde_json::private::RawValue":"-0"}',
        '{"'+key+'":1}',
        '{"'+key+'":"[]","extra":1}',
        '{"'+key+'":"{not json}"}',
        '{"'+key+'":"1e9999"}',
    ]
    for i,raw in enumerate(raw_values):add('raw-value-'+str(i),raw.encode())
    inner='['*127+'0'+']'*127
    wrapped=json.dumps({key:inner},separators=(',',':')).encode()
    add('raw-value-253-containers',b'['*126+wrapped+b']'*126)
    nested=json.dumps({key:json.dumps({key:'{"x":1}'},separators=(',',':'))},separators=(',',':')).encode()
    add('raw-value-nested',nested)
    add('depth-127',b'['*127+b'0'+b']'*127)
    for n in (0,1,9,128,256,65280,65535,65536,16777216,2147483648,4294967295):
        add('raw-status-'+str(n),b'null',b' ignored\n',n)
    stderr=[b'',b' \t\nkeep whitespace \r\n',b'\0',b'\xff',b'\xe2\x82',b'\xe2(\xa1',b'\xf0\x90\x80',
        b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xc0\xaf',bytes(range(256)),
        '🙂\u2028中文'.encode()]
    for i,raw in enumerate(stderr):add('lossy-stderr-'+str(i),b'not JSON\xff',raw,1792)
    add('large-unicode-pretty',json.dumps({'rows':[{'id':i,'text':'汉字🙂'*10} for i in range(300)]},ensure_ascii=False,separators=(',',':')).encode())
    add('large-lossy-stderr',b'',b'\xff'*20000+b'\n',256)
    add('capture-stdout-8MiB',b'\"'+b'a'*(8388608-2)+b'\"')
    add('capture-stderr-8MiB',b'not JSON',b'e'*8388608,256)
    return rows


REASONS={
    105:'failed to start ssh for ',205:'failed to start ssh for ',
    101:'direct SSH cancelled or original deadline expired; no automatic retry',
    704:'direct SSH cancelled or original deadline expired; no automatic retry',
    106:'direct SSH admission frozen; no child submitted',
    103:'direct SSH owner unavailable; no child submitted',
    403:'direct SSH original deadline expired; no automatic retry',
    703:'direct SSH original deadline expired; no automatic retry',
    401:'direct SSH caller cancelled; no automatic retry',
    402:'direct SSH stopped; no automatic retry',404:'missing SSH stdin',405:'missing SSH stdout',406:'missing SSH stderr',
    408:'failed to write whole buffer',411:'remote response exceeds 8 MiB capture limit',412:'remote response exceeds 8 MiB capture limit',
    501:'direct SSH original wait is uncertain; reconciliation required',
    502:'direct SSH original wait is uncertain; reconciliation required',
    504:'direct SSH original wait failed; refusing an uncertain signal',
    503:'direct SSH original reap deadline exhausted; reconciliation required',
    505:'direct SSH original reap failed; reconciliation required',
}


def request(row,target='configured-目标🙂'.encode(),kind=0,reason=0,err=0):
    stdout=bytes.fromhex(row.get('stdout_hex',''));stderr=bytes.fromhex(row.get('stderr_hex',''))
    return words(word('HPRRQ001'),kind,reason,err,row.get('raw_status',0),len(stdout),len(stderr),len(target))+stdout+stderr+target


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build','oracle','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();captured_build=a.build.read_bytes();build=json.loads(captured_build)
    oracle_raw=a.oracle.read_bytes();rows=cases()
    inputs=b''.join(json.dumps(row,ensure_ascii=False,separators=(',',':')).encode()+b'\n' for row in rows)
    rust=subprocess.run([str(a.oracle)],input=inputs,capture_output=True,timeout=120)
    assert rust.returncode==0,rust.stderr
    observations=[json.loads(line) for line in rust.stdout.split(b'\n') if line]
    errno_inputs=b''.join(json.dumps(dict(id=str(n),io_errno=n)).encode()+b'\n' for n in (1,2,4,5,9,12,13,22,32,110,133,134,255,4095))
    errno_run=subprocess.run([str(a.oracle)],input=errno_inputs,capture_output=True,timeout=30)
    assert errno_run.returncode==0,errno_run.stderr
    errno_observations=[json.loads(line) for line in errno_run.stdout.split(b'\n') if line]
    assert [r['id'] for r in rows]==[r['id'] for r in observations]
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'inputs.jsonl').write_bytes(inputs)
    (a.output/'observations.jsonl').write_bytes(rust.stdout)
    (a.output/'errno-inputs.jsonl').write_bytes(errno_inputs)
    (a.output/'errno-observations.jsonl').write_bytes(errno_run.stdout)
    modules={name:Native(Path(row['image']),row['image_sha256']) for name,row in build['modules'].items()}
    # One reusable 256 MiB numeric/parser arena; children run serially.
    scratch=Session.buffer(256*1024*1024,0x5A)
    leaves={0:Leaf(modules['serde_error'],0,1024),1:Leaf(modules['serde_json'],0,64*1024*1024),
            2:Leaf(modules['host_processes_result_pretty'],0,32),3:Leaf(modules['host_processes_result_error'],0,32)}
    for n in (0,1):leaves[n].work=scratch;leaves[n].work_size=256*1024*1024
    records=[]
    def run(label,raw,expected,expected_children=None,ack_fault=None,mutate=None):
        session=Session(modules['host_processes_result'],raw)
        seen=[]
        def execute(child,child_request):
            seen.append(child)
            result=leaves[child].run(child_request)
            if mutate is not None and mutate[0]==child:return mutate[1](*result)
            return result
        actual=session.run(execute,ack_fault)
        assert actual==expected,(label,actual,expected)
        if expected_children is not None:assert seen==expected_children,(label,seen,expected_children)
        records.append(dict(id=label,status=actual[1],return_code=actual[0],body_bytes=len(actual[2]),
            body_sha256=sha(actual[2]),children=seen,growth=session.growth,redeliveries=session.redeliveries,
            effects=session.effects,guards_intact=True))
        return session
    try:
        for row,expected in zip(rows,observations,strict=True):
            body=expected['text'].encode()
            child_order=[3] if not expected['success'] else ([0] if expected['status'] else [0,1,2])
            run(row['id'],request(row),(32+len(body),expected['status'],body),child_order)
        for reason,text in REASONS.items():
            target='长目标🙂\n'.encode()*100 if reason in (105,205) else b'target'
            expected=text.encode()+(target if reason in (105,205) else b'')
            run('reason-'+str(reason),request({},target,1,reason,5),(32+len(expected),1,expected),[3])
        for reason in (206,407,409,410,413):
            for row in errno_observations:
                body=row['text'].encode()
                run('errno-'+str(reason)+'-'+row['id'],request({},b'target',1,reason,int(row['id'])),(32+len(body),1,body),[3])
        bad=(INVALID,None,b'')
        for reason in (0,104,999,2**64-1):
            run('unknown-reason-'+str(reason),request({},b'target',1,reason),bad,[3])
        for code in (0,4096,2**64-1):
            run('invalid-errno-'+str(code),request({},b'target',1,407,code),bad,[3])
        base=request(dict(stdout_hex=b'null'.hex()))
        for offset,value in [(0,0),(8,2),(16,1),(24,1),(32,2**32),(40,2**64-1),(48,2**64-1),(56,2**64-1)]:
            run('frame-'+str(offset),change(base,offset,value),bad,[])
        for raw in (base[:63],base[:-1],base+b'x',request(dict(stdout_hex=(b'x'*8388609).hex())),change(request({},b'x',1,403),32,1),
                    request(dict(stdout_hex=b'x'.hex()),b'target',1,403)):
            run('frame-size-'+str(len(records)),raw,bad,[])
        for offset,value in [(0,0),(8,999),(16,999),(32,0),(48,0),(64,999),(80,1),(88,1),(104,1)]:
            run('ack-'+str(offset),base,bad,[0],ack_fault=(0,offset,value))
        for label,fn in [
            ('diag-magic',lambda c,r:(c,change(r,0,0))),
            ('diag-status',lambda c,r:(c,change(r,8,2))),
            ('diag-category',lambda c,r:(c,change(r,16,1))),
            ('diag-size',lambda c,r:(c,change(r,40,1))),
            ('diag-reserved',lambda c,r:(c,change(r,48,1))),
            ('diag-return',lambda c,r:(63,r)),
        ]:run(label,base,bad,[0],mutate=(0,fn))
        run('canonical-empty',base,bad,[0,1],mutate=(1,lambda c,r:(0,b'')))
        run('pretty-empty',base,bad,[0,1,2],mutate=(2,lambda c,r:(0,b'')))
        run('child-resource',base,(RESOURCE,None,b''),[0],mutate=(0,lambda c,r:(RESOURCE,b'')))
        run('child-resource-nonempty',base,bad,[0],mutate=(0,lambda c,r:(RESOURCE,b'x')))
        # Direct pretty refusal: canonical authority is private; this is framing only.
        pure=Leaf(modules['host_processes_result_pretty'],0,32)
        for raw in (b'',words(word('HPRPQ001'),1,0),words(word('HPRPQ001'),2,4)+b'null',
                    words(word('HPRPQ001'),1,5)+b'null'):
            assert pure.run(raw)==(INVALID,b'')
        assert any(r['redeliveries'] for r in records)
        assert a.oracle.read_bytes()==oracle_raw and a.build.read_bytes()==captured_build
        for name,m in modules.items():assert sha(Path(build['modules'][name]['image']).read_bytes())==sha(m.raw)
    finally:
        for m in modules.values():m.close()
    report=dict(schema='hepta.runtime.host-processes-result.native.v1',status='PASS',cases=len(records),
        original_rust_cases=len(rows),transport_literal_cases=len(REASONS),errno_native_cases=5*len(errno_observations),records=records,
        build_sha256=sha(captured_build),oracle_binary_sha256=sha(oracle_raw),
        inputs_sha256=sha(inputs),observations_sha256=sha(rust.stdout),errno_observations_sha256=sha(errno_run.stdout),test_sha256=sha(Path(__file__).read_bytes()),
        actual_native_all_children=True,actual_rust_original_result_tail=True,
        canonical_output_reparsed=False,public_registered=False,actual_ssh_qualified=False)
    (a.output/'qualification.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:report[k] for k in ('status','cases','original_rust_cases','transport_literal_cases')},sort_keys=True))

if __name__=='__main__':main()
