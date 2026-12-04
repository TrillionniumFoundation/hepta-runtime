#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Full original launchd service values and complete native buffer controls."""
from pathlib import Path
from hashlib import sha256
from unittest import mock
import argparse, contextlib, importlib.util, io, itertools, json, random, struct, subprocess, sys, time, types
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
MASK=(1<<64)-1
REQUEST=int.from_bytes(b'HSVMQ001','little')
RESPONSE=int.from_bytes(b'HSVMR001','little')
ORIGINAL='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def frame(name,kind=0,code=0,out=b'',err=b''):
    name=name.encode()
    return struct.pack('<8Q',REQUEST,1,len(name),kind,code&MASK,len(out),len(err),0)+name+out+err
def reference(module,name,kind,code,out,err):
    def run(*args,**kwargs):
        assert args[0]==['launchctl','print','system/'+name]
        assert kwargs['text'] is True and kwargs['timeout']==3.0
        if kind==1:raise subprocess.TimeoutExpired(args[0],1)
        if kind==2:raise OSError('mechanical launchd capture unavailable')
        decode=lambda v:v.decode('utf-8').replace('\r\n','\n').replace('\r','\n')
        return types.SimpleNamespace(returncode=code,stdout=decode(out),stderr=decode(err))
    target=io.StringIO()
    with mock.patch.object(module.sys,'stdin',io.StringIO(json.dumps({'platform':'macos','services':[name]}))), \
         mock.patch.object(module.subprocess,'run',side_effect=run), \
         mock.patch.object(module.time,'monotonic',side_effect=[0,16 if kind==3 else 0]), \
         contextlib.redirect_stdout(target):
        module.main()
    value=json.loads(target.getvalue())['services'][0]
    payload=canonical(value)
    return struct.pack('<8Q',RESPONSE,len(payload),0,0,0,0,0,0)+payload
def cases():
    for kind,code in itertools.product(range(4),[0,1,-1,-9,2147483647,-2147483648]):
        yield ('capture-'+str((kind,code)),'com.example.service',kind,code,b'complete stdout\r\n',b' complete stderr\r ')
    for count in [0,1,2,65532,65533,65534,65535,65536,65537,65538,65539,65540,131072]:
        for c in ['x','界','🙂','\r','\r\n','\x00','\u2028']:
            yield ('stdout-'+str(count)+'-'+str(ord(c[0])),'com.large.service',0,0,('begin'+c*count+'end').encode(),b'')
    for count in [0,1,2,2044,2045,2046,2047,2048,2049,2050,2051,2052,4096]:
        for c in ['x','界','🙂','\r','\r\n','\x00','\u2028']:
            yield ('stderr-'+str(count)+'-'+str(ord(c[0])),'com.stderr.service',0,1,b'',('  '+c*count+' end ').encode())
    whitespace=[9,10,11,12,13,28,29,30,31,32,133,160,5760,*range(8192,8203),8232,8233,8239,8287,12288]
    for p in whitespace:
        c=chr(p)
        yield ('whitespace-'+str(p),'com.unicode.service',0,0,(c+'body'+c).encode(),(c+' body '+c).encode())
    for raw in [b'\xff',b'\x80',b'\xc0\x80',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xe2\x82',b'\xf0\x9f\x99',b'\xc2',b'\xfe',b'\xf5\x80\x80\x80']:
        yield ('invalid-out-'+raw.hex(),'com.bad.service',0,0,raw,b'')
        yield ('invalid-err-'+raw.hex(),'com.bad.service',0,0,b'',raw)
    yield ('maximum-name','a'*128,0,0,b'full',b'error')
    yield ('all-json-escapes','com.escape.service',0,0,bytes(range(32))+b'"\\',bytes(range(32))+b'"\\')
    rng=random.Random(0x4849415F4D4143)
    for i in range(256):
        out=''.join(rng.choice('abc="\\\t\r\n界🙂\u2028') for _ in range(rng.randrange(0,1024))).encode()
        err=''.join(rng.choice(' abc="\\\t\r\n界🙂\u2028') for _ in range(rng.randrange(0,4096))).encode()
        yield ('random-'+str(i),'com.random.service',rng.randrange(0,4),rng.choice([0,0,1,-9]),out,err)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    output=a.output.absolute();output.mkdir(parents=True,exist_ok=False)
    original=ROOT/'src/mcp/runtime/service_inspect.py';source=original.read_bytes()
    assert sha256(source).hexdigest()==ORIGINAL
    spec=importlib.util.spec_from_file_location('complete_original_launchd_service',original)
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    manifest=a.manifest.resolve(strict=True);manifest_raw=manifest.read_bytes()
    rows=[];start=time.monotonic()
    with NativeModule(manifest,manifest_sha256=sha256(manifest_raw).hexdigest()) as module:
        with module.session(output_capacity=1<<20,workspace_capacity=2<<20) as session:
            for i,row in enumerate(cases()):
                label,*args=row;wire=frame(*args);expected=reference(old,*args);actual=session(wire)
                directory=output/str(i).zfill(4);directory.mkdir()
                for name,raw in [('input.bin',wire),('original.bin',expected),('native.bin',actual)]:
                    (directory/name).write_bytes(raw)
                if actual!=expected:
                    (output/'first-difference.json').write_text(json.dumps({'case':i,'label':label,'original':expected[64:].decode(),'native':actual[64:].decode(errors='replace')},indent=2,ensure_ascii=False)+'\n')
                    raise AssertionError('complete original/native value differs: '+label)
                rows.append({'case':i,'label':label,'input_bytes':len(wire),'input_sha256':sha256(wire).hexdigest(),
                             'result_bytes':len(actual),'original_sha256':sha256(expected).hexdigest(),'native_sha256':sha256(actual).hexdigest()})
        args=('com.capacity.service',0,0,b'full output',b' complete error ')
        valid=frame(*args);expected=reference(old,*args);controls=[]
        for cap in [0,1,8,32,63,len(expected)-1,len(expected),len(expected)+64]:
            result,out,work=module.invoke_raw(valid,output_capacity=cap,workspace_capacity=len(valid)+2048,output_fill=0xC7,workspace_fill=0xD1)
            if cap<len(expected):
                assert result==0xFFFFFFFE and out==b'\xC7'*cap
            else:
                assert result==len(expected) and out==expected+b'\xC7'*(cap-len(expected))
            controls.append({'case':'output-capacity','capacity':cap,'code':result,'output_sha256':sha256(out).hexdigest(),'workspace_sha256':sha256(work).hexdigest()})
        for cap in [0,1,1024,len(valid)+2047,len(valid)+2048]:
            result,out,work=module.invoke_raw(valid,output_capacity=len(expected),workspace_capacity=cap,output_fill=0xC7,workspace_fill=0xD1)
            if cap<len(valid)+2048:
                assert result==0xFFFFFFFE and out==b'\xC7'*len(expected) and work==b'\xD1'*cap
            else:
                assert result==len(expected) and out==expected
            controls.append({'case':'workspace-capacity','capacity':cap,'code':result,'output_sha256':sha256(out).hexdigest(),'workspace_sha256':sha256(work).hexdigest()})
        invalid=[valid[:n] for n in range(64)]
        for offset,value in [(0,0),(8,0),(8,2),(16,99999),(24,4),(40,MASK),(48,MASK),(56,1)]:
            changed=bytearray(valid);struct.pack_into('<Q',changed,offset,value);invalid.append(bytes(changed))
        for name in ['', 'a'*129,'../x','with space','中文','nul\x00name']:
            invalid.append(frame(name))
        invalid.extend([valid+b'\0',valid[:-1]])
        for i,wire in enumerate(invalid):
            result,out,work=module.invoke_raw(wire,output_capacity=4096,workspace_capacity=8192,output_fill=0xC7,workspace_fill=0xD1)
            assert result==0xFFFFFFFF and out==b'\xC7'*4096 and work==b'\xD1'*8192
            controls.append({'case':'ABI-rejection','index':i,'code':result,'input_sha256':sha256(wire).hexdigest(),'complete_output_unchanged':True,'complete_workspace_unchanged':True})
    assert original.read_bytes()==source and manifest.read_bytes()==manifest_raw
    report={'schema':'hepta.runtime.host-service-launchd-result.native.v1','passed':True,
            'original_source_sha256':ORIGINAL,'native_manifest_sha256':sha256(manifest_raw).hexdigest(),
            'complete_original_value_cases':len(rows),'controls':controls,'cases':rows,'elapsed_seconds':time.monotonic()-start,
            'manager_invocation_qualified':False,'public_handler_qualified':False}
    (output/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('cases','controls')},sort_keys=True))
if __name__=='__main__':main()
