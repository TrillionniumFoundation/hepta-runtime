#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute actual public service HIA policies and their retained continuation."""
from pathlib import Path
import argparse
import ctypes
import hashlib
import json
import struct
import subprocess
import sys

Q=lambda *v:struct.pack('<'+'Q'*len(v),*v)
U=lambda b,n=0:struct.unpack_from('<Q',b,n)[0]
SHA=lambda b:hashlib.sha256(b).hexdigest()
COMPACT=lambda v:json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','build','helper','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(a.runtime/'scripts'))
    from hia_native_loader import NativeModule
    build=json.loads(a.build.read_bytes())
    modules={name:NativeModule(Path(path),manifest_sha256=SHA(Path(path).read_bytes())) for name,path in build['manifests'].items()}
    rows=[]
    def record(label,actual,expected):
        row={'case':label,'actual_hex':actual.hex(),'expected_hex':expected.hex(),'exact':actual==expected}
        rows.append(row);assert row['exact'],row
    def invoke(name,wire):
        code,out,work=modules[name].invoke_raw(wire,output_capacity=2<<20,workspace_capacity=4<<20)
        if code==256:
            extent=256+((U(out,56)+U(out,64)) if U(out,8)==0 else U(out,72))
        elif code==128:
            extent=128+U(out,40)+U(out,48)
        elif code==64 and out[:8]==b'HRTRR001':
            extent=64+U(out,56)
        elif code==64 and out[:8]==b'HRWRR001':
            extent=64+U(out,16)+U(out,24) if U(out,8)==0 else 64
        elif code==32 and out[:8]==b'HJSVR002':
            extent=32+U(out,16)
        elif code==32 and out[:8]==b'HRCFGM01':
            extent=32+U(out,24)
        elif code<0xffff0000:
            extent=code
        else:
            raise AssertionError((name,code,out[:128].hex()))
        assert extent<=len(out)
        return code,out[:extent]
    def params(value):
        raw=COMPACT(value)
        code,out=invoke('params',b'SVCPQ001'+Q(len(raw),1)+raw)
        assert code==256
        return out
    for host in ('rog','x','中文','line\nquote"'):
        for names in ([],['a'],['a','a'],['a']*65,[''],['-'],['a'*129],['invalid/name'],['nul\0unit'],['中文']):
            out=params({'host':host,'services':names})
            expected=bytearray(256)
            expected[:24]=b'SVCPR001'+Q(0,1)
            records=b''.join(Q(len(n.encode()))+n.encode() for n in names)
            struct.pack_into('<3Q',expected,48,len(names),len(host.encode()),len(records))
            record('typed-'+str(len(rows)),out,bytes(expected)+host.encode()+records)
    for value,error in (({},b'missing field `host`'),({'host':'rog'},b'missing field `services`'),
            ({'host':'rog','services':None},b'invalid type: null, expected a sequence'),
            ({'host':'rog','services':[1]},b'invalid type: integer `1`, expected a string'),
            ({'host':'rog','services':[],'unknown':1},b'unknown field `unknown`, expected one of `host`, `services`')):
        out=params(value);assert U(out,8)==1
        record('typed-error-'+str(len(rows)),out[256:],error)
    for value in (None,True,False,0,-1,'\\"{[]}\n中文',[],{},[{},[],1],
                  {'a':[],'b':{},'c':['x',{'a':None,'b':True}],'unicode':'雪'},
                  {'services':[{'unit':'test','fields':{'Description':'line\nvalue'},'returncode':0}]},
                  [[[[['deep']]]]]):
        raw=COMPACT(value)
        code,out=invoke('pretty',b'SVCPJ001'+Q(1,len(raw))+raw)
        record('pretty-'+str(len(rows)),out[32:],json.dumps(value,sort_keys=True,ensure_ascii=False,indent=2).encode())
    helper_size=a.helper.stat().st_size
    _,bootstrap=invoke('bootstrap',b'HSSBQ001'+Q(helper_size)+bytes(48))
    def ssh_packet(typed,target=b'rog-ts',kind=1):
        request=b'HRSSQ001'+Q(kind,len(typed),0,len(target),0,0,0)+typed+target
        environment=[b'PATH=/usr/bin:/bin',b'BYTE=\xff']
        records=b''.join(Q(len(v))+v+b'\0' for v in environment)
        wire=b'HRWRQ001'+Q(kind,len(request),len(bootstrap),len(records),len(environment),helper_size,0)+request+bootstrap+records
        _,out=invoke('wire',wire)
        assert U(out,8)==0
        frame=out[64:64+U(out,16)]
        assert frame[:8]==b'HSDCMD01' and U(frame,16)==12 and U(frame,32)==7
        cursor=65+U(frame,8);values=[]
        for _ in range(U(frame,16)+U(frame,24)):
            size=U(frame,cursor);assert frame[cursor+8+size]==0
            values.append(frame[cursor+8:cursor+8+size]);cursor+=size+9
        assert cursor==len(frame) and values[10]==target and values[11]==bootstrap[64:]
        assert values[12:]==environment
        return request,out[64+U(out,16):]
    for names in (['a'],['a','a'],['a']*64,['a'*128,'-unit@.service']):
        typed=params({'host':'rog','services':names})
        _,packet=ssh_packet(typed)
        record('wire-'+str(len(rows)),packet,b'SVCRQ001'+Q(len(names))+b''.join(Q(len(n))+n.encode() for n in names))

    def gateway(value,configuration_error=None,cancel=False):
        raw=COMPACT(value);wire=b'SVCGQ002'+Q(1,len(raw),0,0,0)+raw
        children=[];cached={}
        with modules['gateway'].session(output_capacity=2<<20,workspace_capacity=4<<20) as session:
            for step in range(80):
                code,out,work=session.invoke_raw(wire)
                if code!=0xfffffff0:
                    if code==0xfffffff7:
                        return None,children
                    assert code<0xffff0000,(code,work[:512].hex())
                    assert out[:8]==b'HRCFGM01'
                    return out[:32+U(out,24)],children
                action=work[256:368]
                assert action[:8]==b'SVCGWA01'
                sequence,child,redelivery,in_at,in_len,out_at,out_cap=struct.unpack_from('<7Q',action,8)
                incoming=work[in_at:in_at+in_len]
                if not redelivery:
                    assert sequence not in cached
                    children.append(child)
                    if child==0:
                        response=invoke('params',incoming)
                    elif child==1:
                        assert incoming[:8]==b'HRCFGQ01' and U(incoming,8)==13
                        if configuration_error is not None:
                            response=(32+len(configuration_error),b'HRCFGM01'+Q(1,0,len(configuration_error))+configuration_error)
                        else:
                            target=b'rog-ts';payload=b'HHCFI001'+Q(0,len(target))+target
                            response=(32+len(payload),b'HRCFGM01'+Q(0,0,len(payload))+payload)
                    elif child==2:
                        if cancel:
                            response=(0xfffffff7,b'')
                        else:
                            typed=incoming[64:64+U(incoming,16)]
                            expected,packet=ssh_packet(typed)
                            assert incoming==expected
                            process=subprocess.run([str(a.helper)],input=packet,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
                            assert process.returncode==0
                            response=(128,b'HRSCAP01'+Q(0,0,0,0,len(process.stdout),len(process.stderr))+bytes(72)+process.stdout+process.stderr)
                    elif child in (3,4,5,6):
                        response=invoke({3:'transport',4:'value',5:'diagnostic',6:'pretty'}[child],incoming)
                    else:
                        raise AssertionError(child)
                    cached[sequence]=(incoming,response)
                else:
                    assert sequence in cached and cached[sequence][0]==incoming
                return_code,payload=cached[sequence][1]
                if len(payload)>out_cap:
                    completion=0xffffffcd
                else:
                    ctypes.memmove(ctypes.addressof(session._workspace)+out_at,payload,len(payload))
                    completion=return_code
                for offset,value in ((64,sequence),(72,completion),(96,len(payload))):
                    ctypes.memmove(ctypes.addressof(session._workspace)+256+offset,Q(value),8)
            raise AssertionError('gateway did not terminate')
    for names,error in (([],b'services must contain 1..64 exact names'),(['a']*65,b'services must contain 1..64 exact names'),
            ([''],b'invalid service name ``'),(['invalid/name'],b'invalid service name `invalid/name`'),
            (['中文'],b'invalid service name `'+ '中文'.encode()+b'`')):
        out,children=gateway({'host':'rog','services':names})
        assert U(out,8)==1 and children==[0,1]
        record('admission-'+str(len(rows)),out[32:],error)
    out,children=gateway({'host':'missing','services':[]},configuration_error=b'unknown host `missing`')
    assert children==[0,1]
    record('host-before-unit-admission',out[32:],b'unknown host `missing`')
    out,children=gateway({'host':'rog','services':['a']},cancel=True)
    assert children==[0,1,2] and out is None
    record('cancel-delivery-retained-domain-return',Q(0xfffffff7),Q(0xfffffff7))
    value={'host':'rog','services':['hia-native-748d-unit-not-present.service']}
    out,children=gateway(value)
    assert children==[0,1,2,3,4,3,6] and U(out,8)==0
    parsed=json.loads(out[32:])
    record('actual-helper-complete-continuation',out[32:],json.dumps(parsed,sort_keys=True,ensure_ascii=False,indent=2).encode())
    (a.output/'observations.json').write_text(json.dumps(rows,sort_keys=True,indent=2)+'\n')
    report={'schema':'hepta.runtime.public-service-status.native-policies.qualification.v1','cases':len(rows),
        'exact':True,'native_images_executed':True,'actual_helper_executed':True,
        'public_route_qualified':False,'native_ssh_route_qualified':False,
        'observations_sha256':SHA((a.output/'observations.json').read_bytes())}
    (a.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
