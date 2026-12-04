#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare complete native service values with the unchanged original functions.

This gate tests the result owner. Manager invocation, configuration custody and
the public async caller remain separate integration requirements.
"""
from pathlib import Path
from hashlib import sha256
from unittest import mock
import argparse, importlib.util, itertools, json, random, struct, subprocess, sys, time, types

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
MASK=(1<<64)-1
REQUEST=int.from_bytes(b'HSVCQ001','little')
RESPONSE=int.from_bytes(b'HSVCR001','little')
ORIGINAL='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()

def capture(kind=0,code=0,out=b'LoadState=loaded\nActiveState=active\n',err=b''):
    return (kind,code,out,err)

def frame(name,first,second):
    raw=name.encode()
    a,b=first,second
    return struct.pack('<14Q',REQUEST,1,len(raw),a[0],a[1]&MASK,len(a[2]),len(a[3]),
                       b[0],b[1]&MASK,len(b[2]),len(b[3]),0,0,0)+raw+a[2]+a[3]+b[2]+b[3]

def reference(module,name,first,second):
    def observe(scope,row):
        kind,code,out,err=row
        def run(*args,**kwargs):
            if kind==1:
                raise subprocess.TimeoutExpired(args[0],1)
            if kind==2:
                raise OSError('mechanical capture unavailable')
            # subprocess text mode performs universal-newline decoding before
            # the original probe sees stdout and stderr.
            decode=lambda x:x.decode('utf-8').replace('\r\n','\n').replace('\r','\n')
            return types.SimpleNamespace(returncode=code,stdout=decode(out),stderr=decode(err))
        with mock.patch.object(module.subprocess,'run',side_effect=run), \
             mock.patch.object(module,'user_environment',return_value={}), \
             mock.patch.object(module.time,'monotonic',return_value=2 if kind==3 else 0):
            return module.probe(name,scope,1)
    observations=[observe('system',first),observe('user',second)]
    with mock.patch.object(module,'probe',side_effect=observations):
        value=module.inspect_linux_service(name,1)
    payload=canonical(value)
    return struct.pack('<8Q',RESPONSE,len(payload),0,0,0,0,0,0)+payload

def cases():
    states=['stub','loaded','not-found','bad-setting','error','merged','masked','unrecognized','']
    for left,right in itertools.product(states,repeat=2):
        yield ('state-'+left+'-'+right,'demo.service',
               capture(out=('LoadState='+left+'\nDescription=complete left\n').encode()),
               capture(out=('LoadState='+right+'\nDescription=complete right\n').encode()))
    for k1,k2,code1,code2 in itertools.product(range(4),range(4),[0,1,-9],[0,1,-9]):
        yield ('capture-'+str((k1,k2,code1,code2)),'demo@x.service',
               capture(k1,code1,err=b'  complete system stderr \r\n'),
               capture(k2,code2,err=b' complete user stderr '))
    for field,limit in [('Description',512),('MainPID',128),('LoadState',128),('InvocationID',128)]:
        for count in [0,1,limit-4,limit-3,limit-2,limit-1,limit,limit+1,limit+2,limit+3,limit+4,limit*2]:
            for value in ['x'*count, 'x'*max(0,count-2)+'界', 'x'*max(0,count-3)+'🙂']:
                out=('LoadState=loaded\n'+field+'='+value+'\n'+field+'=last\n'+field+'='+value+'\nUnknownKey=ignored\n').encode()
                yield ('value-'+field+'-'+str(count)+'-'+str(len(value.encode())),'long.service',
                       capture(out=out),capture(out=b'LoadState=not-found\n'))
    whitespace=[9,10,11,12,13,28,29,30,31,32,133,160,5760,*range(8192,8203),8232,8233,8239,8287,12288]
    for point in whitespace:
        c=chr(point)
        err=(c+' middle '+c).encode()
        out=('LoadState=loaded'+c+'Description=the value'+c+'LoadState=not-found').encode()
        yield ('whitespace-'+str(point),'unicode.service',capture(out=out,err=err),capture())
    for count in [0,1,508,509,510,511,512,513,514,515,516,1024]:
        for tail in ['a','界','🙂']:
            err=(' '*3+'x'*count+tail+' \r\n').encode()
            yield ('stderr-'+str(count)+'-'+tail,'stderr.service',capture(err=err),capture(2))
    for raw in [b'\xff',b'\x80',b'\xc0\x80',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',
                b'\xe2\x82',b'\xf0\x9f\x99',b'\xc2',b'\xfe',b'\xf5\x80\x80\x80']:
        yield ('invalid-out-'+raw.hex(),'bad.service',capture(out=raw),capture())
        yield ('invalid-err-'+raw.hex(),'bad.service',capture(err=raw),capture())
    yield ('empty-output','empty.service',capture(out=b'',err=b''),capture(out=b'',err=b''))
    yield ('complete-properties','full.service',
           capture(out=b'UnitFileState=enabled\nResult=success\nSubState=running\nMainPID=345\nExecMainStatus=0\nInvocationID=aabb\nDescription=full\nActiveState=active\nLoadState=loaded\n'),
           capture(out=b'LoadState=not-found\n'))
    yield ('all-json-escapes','escape.service',capture(out=b'LoadState=loaded\nDescription="\x00\x01\x08\x09\\\n',err=b'"\x00\\\x01'),capture(3))
    yield ('maximum-name','a'*128,capture(),capture(out=b'LoadState=not-found\n'))
    yield ('repeated-truncations','repeat.service',
           capture(out=b'LoadState=loaded\n'+(b'Description='+b'Q'*513+b'\n')*512),
           capture(out=b'LoadState=not-found\n'))
    rng=random.Random(0x4849415F53455256)
    for i in range(128):
        rows=[]
        for scope in range(2):
            lines=[]
            for _ in range(rng.randrange(0,24)):
                key=rng.choice(['LoadState','ActiveState','SubState','UnitFileState','Result','MainPID','ExecMainStatus','Description','InvocationID','UNKNOWN'])
                value=rng.choice(states) if key=='LoadState' else ''.join(rng.choice('abc="\\\t界🙂') for _ in range(rng.randrange(0,40)))
                lines.append(key+'='+value)
            separator=rng.choice(['\n','\r\n','\r','\x85','\u2028','\u2029','\x1c'])
            rows.append(capture(rng.randrange(0,4),rng.choice([0,0,1,-9]),
                                separator.join(lines).encode(),
                                ''.join(rng.choice(' \t\r\nxyz界🙂') for _ in range(rng.randrange(0,600))).encode()))
        yield ('random-'+str(i),'random.service',*rows)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    output=a.output.absolute();output.mkdir(parents=True,exist_ok=False)
    original=ROOT/'src/mcp/runtime/service_inspect.py';source=original.read_bytes()
    assert sha256(source).hexdigest()==ORIGINAL
    spec=importlib.util.spec_from_file_location('complete_original_service_inspect',original)
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    manifest=a.manifest.resolve(strict=True);manifest_raw=manifest.read_bytes()
    rows=[];start=time.monotonic()
    with NativeModule(manifest,manifest_sha256=sha256(manifest_raw).hexdigest()) as module:
        with module.session(output_capacity=1<<20,workspace_capacity=2<<20) as session:
            for i,(label,name,first,second) in enumerate(cases()):
                wire=frame(name,first,second);expected=reference(old,name,first,second)
                actual=session(wire)
                directory=output/str(i).zfill(4);directory.mkdir()
                for filename,raw in [('input.bin',wire),('original.bin',expected),('native.bin',actual)]:
                    (directory/filename).write_bytes(raw)
                if actual!=expected:
                    (output/'first-difference.json').write_text(json.dumps({'case':i,'label':label,'original':expected[64:].decode(),'native':actual[64:].decode(errors='replace')},indent=2,ensure_ascii=False)+'\n')
                    raise AssertionError('complete original/native value differs: '+label)
                rows.append({'case':i,'label':label,'input_bytes':len(wire),'input_sha256':sha256(wire).hexdigest(),
                             'result_bytes':len(actual),'original_sha256':sha256(expected).hexdigest(),'native_sha256':sha256(actual).hexdigest()})
        valid=frame('capacity.service',capture(),capture(out=b'LoadState=not-found\n'))
        expected=reference(old,'capacity.service',capture(),capture(out=b'LoadState=not-found\n'))
        controls=[]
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
        invalid=[valid[:n] for n in range(112)]
        for offset,value in [(0,0),(8,0),(8,2),(16,99999),(24,4),(40,MASK),(48,MASK),(56,4),(72,MASK),(80,MASK),(88,1),(96,1),(104,1)]:
            changed=bytearray(valid);struct.pack_into('<Q',changed,offset,value);invalid.append(bytes(changed))
        for name in ['', 'a'*129,'../x','with space','中文','nul\x00name']:
            invalid.append(frame(name,capture(),capture()))
        invalid.extend([valid+b'\0',valid[:-1]])
        for i,wire in enumerate(invalid):
            result,out,work=module.invoke_raw(wire,output_capacity=4096,workspace_capacity=8192,output_fill=0xC7,workspace_fill=0xD1)
            assert result==0xFFFFFFFF and out==b'\xC7'*4096 and work==b'\xD1'*8192
            controls.append({'case':'ABI-rejection','index':i,'code':result,'input_sha256':sha256(wire).hexdigest(),'complete_output_unchanged':True,'complete_workspace_unchanged':True})
    assert original.read_bytes()==source and manifest.read_bytes()==manifest_raw
    report={'schema':'hepta.runtime.host-service-status-result.native.v1','passed':True,
            'original_source_sha256':ORIGINAL,'native_manifest_sha256':sha256(manifest_raw).hexdigest(),
            'complete_original_value_cases':len(rows),'controls':controls,'cases':rows,'elapsed_seconds':time.monotonic()-start,
            'manager_invocation_qualified':False,'public_handler_qualified':False}
    (output/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('cases','controls')},sort_keys=True))
if __name__=='__main__':main()
