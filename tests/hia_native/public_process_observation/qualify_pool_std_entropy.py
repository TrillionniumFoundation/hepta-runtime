#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual std RandomState entropy dependencies versus the fixed native owner."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PREFLIGHT='3fd9a1550d6095b291e8961ca3428218f9779dd7c05ada9c6cf147b22e49ea99'
COMPILER='9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576'
MATH_BUILD='84d7f36a40e7cc5511634f00ff7b05cdcd545f7fa963241099fb56a35b939bc9'
MATH_QUALIFICATION='36ce39c1d967dc64679752e3d2b88530e370641ce195548ca0269d7ec7205e34'
MASK=(1<<64)-1
REQUEST=int.from_bytes(b'HPRSEQ01','little')
ACK=int.from_bytes(b'HPRSEA01','little')
RESPONSE=int.from_bytes(b'HPRSER01','little')
MATH_REQUEST=int.from_bytes(b'HPRNGQ01','little')
MATH_RESPONSE=int.from_bytes(b'HPRNGR01','little')


def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def strict(a,b):
    if type(a) is not type(b):return False
    if type(a) is list:return len(a)==len(b) and all(strict(x,y) for x,y in zip(a,b))
    if type(a) is dict:return a.keys()==b.keys() and all(strict(a[k],b[k]) for k in a)
    return a==b
def step(kind,n=0,value=None,errno=0,seed=0,flags=4):
    return [kind,flags if kind==2 else 524288 if kind==6 else 0,n,
        MASK if errno else n if value is None else value,errno,seed]
def gr(n=16,value=None,errno=0,seed=0,flags=4):return step(2,n,value,errno,seed,flags)
def opened(errno=0):return step(6,0,0,errno)
def read(n=16,value=None,errno=0,seed=0):return step(8,n,value,errno,seed)


def corpus():
    rows=[]
    def add(name,steps,calls=1,close=False):
        rows.append(dict(name=name,steps=steps,calls=calls,close_stdin=close))
    for seed in (0,1,127,255):add('full-seed-%d'%seed,[gr(seed=seed)])
    for parts in ([1,15],[7,9],[15,1],[1]*16):
        remaining=16;steps=[]
        for i,n in enumerate(parts):steps.append(gr(remaining,n,seed=17*i));remaining-=n
        add('partial-'+'-'.join(map(str,parts)),steps)
    add('zero-then-success',[gr(value=0),gr(seed=21)])
    add('eight-zero-then-success',[gr(value=0)]*8+[gr(seed=31)])
    add('three-eintr-then-success',[gr(errno=4)]*3+[gr(seed=41)])
    add('partial-eintr-zero-tail',[gr(value=5,seed=11),gr(11,errno=4),gr(11,0),gr(11,seed=71)])
    add('insecure-einval-nonblock',[gr(errno=22),gr(flags=1,seed=81)])
    add('partial-insecure-einval',[gr(value=6,seed=1),gr(10,errno=22),gr(10,flags=1,seed=91)])
    add('nonblock-eintr',[gr(errno=22),gr(errno=4,flags=1),gr(flags=1,seed=101)])
    add('nonblock-einval-panic',[gr(errno=22),gr(errno=22,flags=1)])
    add('insecure-eagain-panic',[gr(errno=11)])
    add('nonblock-eagain-fallback',[gr(errno=22),gr(errno=11,flags=1),opened(),read(seed=111)])
    for error in (38,1):
        add('sticky-unavailable-%d'%error,[gr(errno=error),opened(),read(seed=121)])
        add('partial-unavailable-%d'%error,[gr(value=4,seed=9),gr(12,errno=error),opened(),read(12,seed=131)])
    for error in (2,5,9,13,110,4095):add('ordinary-getrandom-panic-%d'%error,[gr(errno=error)])
    add('partial-getrandom-panic',[gr(value=5,seed=17),gr(11,errno=5)])
    add('open-eintr',[gr(errno=38),opened(4),opened(4),opened(),read(seed=141)])
    for error in (2,5,13,24):add('open-error-%d'%error,[gr(errno=38),opened(error)])
    add('open-poison-retry',[gr(errno=38),opened(13),opened(),read(seed=151)],calls=2)
    add('open-poison-two-failures',[gr(errno=1),opened(2),opened(24),opened(),read(seed=161)],calls=3)
    add('read-eintr',[gr(errno=38),opened(),read(errno=4),read(seed=171)])
    add('read-partial-eintr',[gr(errno=38),opened(),read(value=3,seed=19),read(13,errno=4),read(13,seed=181)])
    add('read-four-parts',[gr(errno=38),opened(),read(value=4,seed=2),read(12,4,seed=22),read(8,4,seed=42),read(4,seed=62)])
    add('read-eof',[gr(errno=38),opened(),read(value=0)])
    add('read-partial-eof',[gr(errno=38),opened(),read(value=6,seed=3),read(10,0)])
    for error in (2,5,9,11,13):add('read-error-%d'%error,[gr(errno=38),opened(),read(errno=error)])
    add('read-partial-error',[gr(errno=38),opened(),read(value=7,seed=7),read(9,errno=5)])
    add('cached-device-three-calls',[gr(errno=38),opened(),read(seed=11),read(seed=22),read(seed=33)],calls=3)
    add('cached-device-after-eof',[gr(errno=38),opened(),read(value=0),read(seed=44)],calls=2)
    add('cached-device-after-error',[gr(errno=1),opened(),read(errno=5),read(seed=55)],calls=2)
    add('insecure-disabled-two-calls',[gr(errno=22),gr(flags=1,seed=66),gr(flags=1,seed=77)],calls=2)
    add('eagain-does-not-disable',[gr(errno=22),gr(errno=11,flags=1),opened(),read(seed=88),gr(flags=1,seed=99)],calls=2)
    add('eagain-cached-device',[gr(errno=22),gr(errno=11,flags=1),opened(),read(seed=101),gr(errno=11,flags=1),read(seed=111)],calls=2)
    add('partial-disable-next-call',[gr(value=3,seed=4),gr(13,errno=38),opened(),read(13,seed=121),read(seed=131)],calls=2)
    add('poison-only-on-next-fallback',[gr(errno=22),gr(errno=11,flags=1),opened(13),
        gr(flags=1,seed=141),gr(errno=11,flags=1),opened(),read(seed=151)],calls=3)
    for error in (38,1):add('real-fd0-unavailable-%d'%error,[gr(errno=error),opened(),read(seed=161)],close=True)
    add('real-fd0-cached',[gr(errno=38),opened(),read(seed=171),read(seed=181)],calls=2,close=True)
    add('real-fd0-poison-retry',[gr(errno=38),opened(13),opened(),read(seed=191)],calls=2,close=True)
    add('real-fd0-eagain',[gr(errno=22),gr(errno=11,flags=1),opened(),read(seed=201)],close=True)
    assert len({row['name'] for row in rows})==len(rows)
    return rows


def original_wire(case):
    return b'HPRSET01'+struct.pack('<7Q',case['calls'],int(case['close_stdin']),len(case['steps']),0,0,0,0)+b''.join(struct.pack('<6Q',*row) for row in case['steps'])


def parse_original(raw,transport):
    assert len(raw)>=64 and raw[:8]==b'HPRSETO1'
    count,events,used,bad,fd,close,errors=struct.unpack_from('<7Q',raw,8)
    assert count<=16 and events<=2048 and used<=512 and errors<=513
    at=64;table={}
    for _ in range(errors):
        error,n=struct.unpack_from('<2Q',raw,at);at+=16
        assert error<=4095 and error not in table and at+n<=len(raw)
        table[error]=raw[at:at+n].decode('utf-8');at+=n
    calls=[]
    for _ in range(count):
        panic,hash_,n,begin,end=struct.unpack_from('<5Q',raw,at);at+=40
        assert panic<=1 and begin<=end<=events and at+n<=len(raw)
        text=raw[at:at+n].decode('utf-8');at+=n
        assert bool(panic)==bool(n) and (panic==0 or hash_==0)
        calls.append(dict(panic=bool(panic),hash=hash_,panic_payload=text,begin=begin,end=end))
    assert len(raw)==at+events*80
    return dict(calls=calls,events=[transport.event(raw[at+i*80:at+(i+1)*80]) for i in range(events)],
        used=used,fixture_error=bad,fd_token=fd,close_result=close,error_debug=table)


def panic_transport(value,errors):
    kind=value['kind'];error=value['errno']
    if kind==0:return ''
    if kind==1:return 'failed to generate random data'
    if kind in (2,3):
        return 'failed to generate random data: '+errors[error if kind==2 else 0]
    assert kind==4
    return 'range start index %d out of range for slice of length %d'%(value['aux'],16-value['filled'])


def canonical_event(row):
    return {key:row[key] for key in ('kind','arg','requested','value','errno','extent','bytes_hex')}


def capture_mapped_files(guard,images):
    rows=[]
    for line in Path('/proc/self/maps').read_text().splitlines():
        parts=line.split(None,5)
        if len(parts)<6:continue
        path=parts[5]
        if not path.startswith('/'):continue
        low,high=(int(x,16) for x in parts[0].split('-'))
        if path.endswith(' (deleted)'):
            assert path=='/memfd:hepta-runtime-native (deleted)',line
            matched=[name for name,image in images.items() if low<=image._address and image._address+image._size<=high]
            assert len(matched)==1 and parts[1].startswith('r-x'),line
            rows.append(dict(mapping=line,admitted_image=matched[0]));continue
        actual=Path(path).resolve(strict=True);guard.capture(actual)
        rows.append(dict(mapping=line,source=str(actual)))
    return rows


def private_controls(scope,image,flat,transport):
    controls=[];good=struct.pack('<8Q',REQUEST,16,0,0,0,0,0,0)
    with scope['Guarded'](80) as out,scope['Guarded'](4096) as work:
        def invoke(raw=good,oc=80,wc=4096):
            request=ctypes.create_string_buffer(raw,len(raw));before=request.raw
            code=int(image._entry(ctypes.addressof(request),len(raw),out.address,oc,work.address,wc))
            assert request.raw==before;return code
        def record(name,actual,wanted):
            assert actual==wanted,(name,actual,wanted)
            controls.append(dict(name=name,actual=actual,expected=wanted))
        bad=[('length-'+str(n),good[:n]) for n in (0,1,8,63)]
        bad += [('length-65',good+b'\0'),('bad-magic',b'BADMAGIC'+good[8:])]
        for at in range(8,64,8):
            for value in (0 if at==8 else 1,1<<32,MASK):
                bad.append(('word-%d-%d'%(at,value),good[:at]+struct.pack('<Q',value)+good[at+8:]))
        for name,raw in bad:
            ctypes.memset(work.address,0,4096);ctypes.memset(out.address,0xa5,80)
            record(name,invoke(raw),transport.INVALID)
            assert work.read(4096)==b'\0'*4096 and out.read(80)==b'\xa5'*80
        for name,oc,wc in [('output-'+str(n),n,4096) for n in (0,1,79)]+[('work-'+str(n),80,n) for n in (0,1,4095)]:
            ctypes.memset(work.address,0,4096);ctypes.memset(out.address,0xa5,80)
            record(name,invoke(good,oc,wc),transport.SHORT)
            assert work.read(4096)==b'\0'*4096 and out.read(80)==b'\xa5'*80
        ctypes.memset(work.address,0,4096);assert invoke()==transport.CALL
        initial=work.read(4096)
        ack=bytearray(initial);struct.pack_into('<Q',ack,256,ACK);struct.pack_into('<Q',ack,336,1)
        for at in range(0,128,8):
            if at in (80,88,96):continue
            for bit in (1,1<<32):
                mutated=bytearray(ack);old=struct.unpack_from('<Q',mutated,256+at)[0]
                struct.pack_into('<Q',mutated,256+at,old^bit)
                ctypes.memmove(work.address,bytes(mutated),4096);ctypes.memset(out.address,0xa5,80)
                record('ack-shadow-%d-%d'%(at,bit),invoke(),transport.INVALID)
                assert out.read(80)==b'\xa5'*80
        for at,values in ((336,(2,1<<32,MASK)),(344,(1,1<<32)),(352,(1,1<<32))):
            for value in values:
                mutated=bytearray(ack);struct.pack_into('<Q',mutated,at,value)
                ctypes.memmove(work.address,bytes(mutated),4096);ctypes.memset(out.address,0xa5,80)
                record('ack-result-%d-%d'%(at,value),invoke(),transport.INVALID)
                assert out.read(80)==b'\xa5'*80
        ctypes.memmove(work.address,bytes(ack),4096);assert invoke()==transport.CALL
        # The real HIA completes and can redeliver without producing new effects.
        current=bytearray(work.read(4096));struct.pack_into('<Q',current,256,ACK);struct.pack_into('<Q',current,336,1)
        ctypes.memmove(work.address,bytes(current),4096);assert invoke()==transport.CALL
        current=bytearray(work.read(4096));current[1024:1040]=bytes(range(16))
        struct.pack_into('<Q',current,256,ACK);struct.pack_into('<Q',current,336,16);struct.pack_into('<Q',current,352,16)
        ctypes.memmove(work.address,bytes(current),4096);record('exact-terminal',invoke(),80)
        terminal=out.read(80);state=work.read(4096);assert terminal[64:]==bytes(range(16))
        record('terminal-redelivery',invoke(),80);assert out.read(80)==terminal and work.read(4096)==state
        record('terminal-short',invoke(good,79),transport.SHORT);assert work.read(4096)==state
        record('terminal-input-change',invoke(good[:16]+struct.pack('<Q',1)+good[24:]),transport.INVALID)
    init=flat.function('runtime_pool_std_entropy_anchor_init_native',(ctypes.c_void_p,))
    validate=flat.function('runtime_pool_std_entropy_anchor_validate_native',(ctypes.c_void_p,))
    call=flat.function('runtime_pool_std_entropy_native',
        (ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64))
    anchor=(ctypes.c_uint64*8)();assert init(ctypes.addressof(anchor))==0
    original=bytes(anchor);assert init(ctypes.addressof(anchor))==0 and bytes(anchor)==original
    for offset in (0,8,32,56):
        bad=(ctypes.c_uint64*8)();assert init(ctypes.addressof(bad))==0
        raw=(ctypes.c_ubyte*64).from_buffer(bad);raw[offset]^=1
        record('anchor-word-'+str(offset),int(validate(ctypes.addressof(bad))),transport.INVALID)
    output=(ctypes.c_ubyte*80)(*([0xa5]*80))
    for cap in (0,1,79):
        record('carrier-short-'+str(cap),int(call(ctypes.cast(image._entry,ctypes.c_void_p),ctypes.addressof(anchor),ctypes.addressof(output),cap)),transport.SHORT)
        assert bytes(output)==b'\xa5'*80 and bytes(anchor)==original
    signature=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,
        ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
    for value in (80+(1<<32),transport.CALL+(1<<32),transport.RESOURCE+(1<<32),MASK,0,79):
        callback=signature(lambda *_args,v=value:v)
        record('carrier-full-return-'+str(value),int(call(ctypes.cast(callback,ctypes.c_void_p),ctypes.addressof(anchor),ctypes.addressof(output),80)),transport.INVALID)
        assert bytes(output)==b'\xa5'*80 and bytes(anchor)==original
    successful=[RESPONSE,0,0,0,16,16,0,0]
    frames=[]
    for field,value in ((0,0),(1,2),(2,5),(3,1),(3,4096),(4,15),(4,17),(5,15),(6,1),(7,1)):
        words=successful.copy();words[field]=value;frames.append(('terminal-invalid-%d-%d'%(field,value),words,transport.INVALID))
    for field in range(1,8):
        words=successful.copy();words[field]=1<<32;frames.append(('terminal-wide-'+str(field),words,transport.INVALID))
    for kind in (1,2,3,4):
        words=[RESPONSE,1,kind,5 if kind in (1,2) else 0,0,16,17 if kind==4 else 0,0]
        frames.append(('terminal-legal-kind-'+str(kind),words,80))
        fields=[(3,0),(6,1),(4,16)] if kind in (1,2) else [(3,1),(6,1),(4,16)] if kind==3 else [(3,1),(6,16)]
        for field,value in fields:
            bad=words.copy();bad[field]=value;frames.append(('terminal-kind-%d-invalid-%d'%(kind,field),bad,transport.INVALID))
    frames.append(('terminal-legal-success',successful,80))
    for name,words,wanted in frames:
        raw=struct.pack('<8Q',*words)+bytes(16)
        callback=signature(lambda _s,_n,o,_oc,_w,_wc,b=raw:(ctypes.memmove(o,b,len(b)),80)[1])
        ctypes.memset(ctypes.addressof(output),0xa5,80)
        record(name,int(call(ctypes.cast(callback,ctypes.c_void_p),ctypes.addressof(anchor),ctypes.addressof(output),80)),wanted)
        assert bytes(output)==(raw if wanted==80 else b'\xa5'*80) and bytes(anchor)==original
    return controls


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','build','original','math-build','math-qualified','support','runtime','hepta','cold','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.absolute() if name=='output' else value.resolve(strict=True))
    args.output.mkdir(mode=0o700);os.umask(0o022)
    raw=args.support.read_bytes();assert pin(raw)['sha256']==SUPPORT
    support=ModuleType('std_entropy_qualification_custody');support.__file__=str(args.support)
    exec(compile(raw,str(args.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(args.output,guard);began=time.monotonic();images={};flat=None
    result=dict(schema='hepta.runtime.pool-std-entropy-qualification.v1',status='FAIL',cases=[],controls=[],
        process_random_dependency_fixture_explicit=True,original_std_function_source_edited=False,
        native_panic_descriptor_only=True,native_panic_formatting_or_unwinding_qualified=False,
        concurrent_Once_contention_qualified=False,secure_fill_bytes_qualified=False,
        default_RNG_process_counter_or_thread_owner_qualified=False,whole_scheduler_qualified=False,public_pool_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(args.support);guard.capture(Path(__file__));guard.tree(args.source)
        guard.capture(Path(sys.executable).resolve(strict=True));predecessors={}
        for name,root in (('native',args.build),('original',args.original),('math',args.math_build)):
            raw=guard.capture(root/'RESULT.json');report=json.loads(raw)
            if name=='math':assert pin(raw)['sha256']==MATH_BUILD
            assert report['status']=='PASS' and report['all_inputs_terminal_reread'] is True
            for path,row in report['inputs'].items():
                p=Path(path);guard.capture(p,{k:row[k] for k in ('bytes','sha256')});assert guard.files[p]==row
            predecessors[name]=report
        raw=guard.capture(args.math_qualified);assert pin(raw)['sha256']==MATH_QUALIFICATION
        math_qualification=json.loads(raw);assert math_qualification['status']=='PASS'
        assert math_qualification['pure_math_comparisons']==5632 and math_qualification['private_boundary_controls']==37
        for path,row in math_qualification['inputs'].items():
            p=Path(path);guard.capture(p,{k:row[k] for k in ('bytes','sha256')});assert guard.files[p]==row
        result['predecessors']={name:dict(path=str(root/'RESULT.json'),**pin(guard.capture(root/'RESULT.json')))
            for name,root in (('native',args.build),('original',args.original),('math',args.math_build))}
        result['math_qualification']=dict(path=str(args.math_qualified),**pin(raw))
        compiler_path=args.runtime/'scripts/public_hia_service_compiler.py';raw=guard.capture(compiler_path)
        assert pin(raw)['sha256']==COMPILER
        cm=support.module('std_entropy_actual_cold',compiler_path,raw)
        compiler=cm.CurrentServiceCompiler(args.runtime,args.hepta,args.cold,args.output)
        for root in (args.build,args.math_build):
            admission=json.loads(guard.capture(root/'COMPILER_ADMISSION.json'))
            for key in ('source_identity','compiler','profile'):assert admission[key]==compiler.authority[key]
        preflight_path=args.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(preflight_path);assert pin(raw)['sha256']==PREFLIGHT
        preflight=support.module('std_entropy_original_loader',preflight_path,raw);scope,selections=preflight.loader(args.runtime,guard)
        for name,root in (('entropy',args.build),('math',args.math_build)):
            loaded=scope['load_images'](args.runtime,root);assert set(loaded)=={name};images.update(loaded)
            expected=predecessors['native' if name=='entropy' else 'math']['components'][name]['image_identity']
            assert pin(ctypes.string_at(images[name]._address,images[name]._size))==expected
        result['loader_selections']=selections
        path=args.source/'std_entropy_native_transport.py'
        transport=support.module('std_entropy_owned_native_transport',path,guard.capture(path))
        links=predecessors['native']['production_links'];assert len(links)==2 and links[0]['symbols']==links[1]['symbols']
        flat_bytes=guard.capture(Path(links[0]['text']['path']),{k:links[0]['text'][k] for k in ('bytes','sha256')})
        assert guard.capture(Path(links[1]['text']['path']))==flat_bytes
        flat=transport.Flat(flat_bytes,links[0]['symbols'])
        original=predecessors['original'];binary=Path(original['binary']['path']);library_path=Path(original['observed_library']['path'])
        assert original['libc_call_fixture_explicit'] is True and original['original_std_functions_edited'] is False
        assert any(Path(row['resolved']).name=='rust-lld' for row in original['actual_target_linker_tool_closure'])
        for key,path in (('binary',binary),('observed_library',library_path)):
            guard.capture(path,{k:original[key][k] for k in ('bytes','sha256')})
        ldd=Path(shutil.which('ldd')).resolve(strict=True);guard.capture(ldd)
        for name,path in (('original',binary),('observed',library_path)):
            text=commands.run('libraries-'+name,[ldd,path],timeout=30).decode()
            for lib in re.findall(r'/[^\s()]+',text):guard.capture(Path(lib).resolve(strict=True))
        library=ctypes.CDLL(str(library_path),mode=os.RTLD_LOCAL|os.RTLD_NOW);transport.configure_library(library)
        result['loaded_mappings_before']=capture_mapped_files(guard,images)
        cases=corpus();support.write(args.output/'CORPUS.json',cases);guard.capture(args.output/'CORPUS.json')
        with scope['Guarded'](64) as math_out,scope['Guarded'](64) as math_work:
            def hash_key(raw):
                k0,k1=struct.unpack('<2Q',raw)
                request=struct.pack('<8Q',MATH_REQUEST,7,k0,k1,0x12345678,0,0,0)
                ctypes.memset(math_out.address,0xa5,64);ctypes.memset(math_work.address,0,64)
                assert scope['native_call'](images['math'],request,math_out,math_work)==64
                words=list(struct.unpack('<8Q',math_out.read(64)))
                assert words[:2]==[MATH_RESPONSE,7] and words[2:4]==[0,0] and words[5:]==[0,0,0]
                return words[4],dict(request_hex=request.hex(),response_hex=math_out.read(64).hex())
            for index,case in enumerate(cases):
                raw=commands.run('original-case-%02d'%index,[binary],body=original_wire(case),timeout=5)
                reference=parse_original(raw,transport)
                observed,child_raw=transport.owned_fork(lambda:transport.native_case(library,images['entropy'],case),timeout=5)
                stem=args.output/('case-%02d'%index)
                process_path=Path(str(stem)+'.native-process.json');support.write(process_path,observed);guard.capture(process_path)
                path=Path(str(stem)+'.native.json');path.write_bytes(child_raw);guard.capture(path)
                assert observed['status']=='PASS' and observed['returncode']==0,observed
                native=observed['result'];comparisons=[]
                assert len(reference['calls'])==len(native['calls'])==case['calls']
                for i,(old,new) in enumerate(zip(reference['calls'],native['calls'])):
                    value=new['descriptor'];hash_,proof=(0,None) if value['status'] else hash_key(bytes.fromhex(value['bytes_hex']))
                    canonical=dict(panic=bool(value['status']),hash=hash_,panic_payload=panic_transport(value,reference['error_debug']),begin=new['begin'],end=new['end'])
                    comparisons.append(dict(index=i,original=old,native=canonical,strict_equal=strict(old,canonical),
                        native_closed_descriptor=value,math_call=proof))
                old_events=[canonical_event(x) for x in reference['events']]
                new_events=[canonical_event(x) for x in native['events']]
                event_equal=strict(old_events,new_events)
                effects_ok=reference['used']==native['used']==len(case['steps']) and reference['fixture_error']==native['fixture_error']==0
                fd_ok=bool(reference['fd_token'])==bool(native['fd_token'])
                if case['close_stdin'] and reference['fd_token']:fd_ok=fd_ok and reference['fd_token']==native['fd_token']==1
                evidence=dict(case=case,original=reference,native=native,process=observed,
                    comparisons=comparisons,normalized_event_order_equal=event_equal,
                    complete_script_consumed_without_mismatch=effects_ok,fd0_or_presence_equal=fd_ok,
                    original_panic_payload_compared_to_closed_descriptor_transport=True,
                    native_panic_formatter_qualified=False)
                evidence['native_process_wire']=dict(path=str(path),**pin(child_raw))
                evidence['native_process_terminal']=dict(path=str(process_path),**pin(guard.capture(process_path)))
                path=Path(str(stem)+'.json');support.write(path,evidence);guard.capture(path)
                passed=all(x['strict_equal'] for x in comparisons) and event_equal and effects_ok and fd_ok
                result['cases'].append(dict(name=case['name'],calls=case['calls'],passed=passed,
                    comparisons=len(comparisons),events=len(old_events),close_stdin=case['close_stdin'],
                    evidence=dict(path=str(path),**pin(guard.capture(path)))))
                assert passed,evidence
        result['controls']=private_controls(scope,images['entropy'],flat,transport)
        production,wire=transport.owned_fork(lambda:transport.production_case(flat,images['entropy']),timeout=5)
        assert production['status']=='PASS' and production['returncode']==0,production
        path=args.output/'actual-production-kernel.json';support.write(path,production);guard.capture(path)
        result['actual_production_kernel']=dict(path=str(path),**pin(guard.capture(path)))
        result['retirement_controls']=[]
        for pending,close_stdin in ((False,False),(True,False),(True,True)):
            observed,wire=transport.owned_fork(lambda:transport.production_retire_control(flat,images['entropy'],pending=pending,close_stdin=close_stdin),timeout=5)
            path=args.output/('retire-%d-%d.json'%(pending,close_stdin));support.write(path,observed);guard.capture(path)
            result['retirement_controls'].append(dict(path=str(path),**pin(guard.capture(path))))
            assert observed['status']=='PASS' and observed['returncode']==0,observed
        assert flat.read()==flat_bytes
        for name,image in images.items():
            expected=predecessors['native' if name=='entropy' else 'math']['components'][name]['image_identity']
            assert pin(ctypes.string_at(image._address,image._size))==expected
        result['loaded_mappings_after']=capture_mapped_files(guard,images)
        compiler._recheck();support.write(args.output/'COMMANDS.json',commands.rows);guard.capture(args.output/'COMMANDS.json')
        for module in tuple(sys.modules.values()):
            path=getattr(module,'__file__',None)
            if path and Path(path).is_file():guard.capture(Path(path).resolve(strict=True))
        flat.close();flat=None
        for image in images.values():image.close()
        images={};guard.recheck()
        result.update(status='PASS',case_count=len(result['cases']),comparison_count=sum(x['comparisons'] for x in result['cases']),
            libc_dependency_event_count=sum(x['events'] for x in result['cases']),private_control_count=len(result['controls']),
            original_std_dependency_behavior_qualified=True,production_real_kernel_completed=True,
            inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:result['traceback']=traceback.format_exc();raise
    finally:
        if flat is not None:flat.close()
        for image in images.values():image.close()
        result['elapsed_seconds']=time.monotonic()-began
        if not (args.output/'COMMANDS.json').exists():support.write(args.output/'COMMANDS.json',commands.rows)
        support.write(args.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],cases=len(result['cases']),
            comparisons=sum(x['comparisons'] for x in result['cases']),controls=len(result['controls']),
            elapsed_seconds=result['elapsed_seconds'])),flush=True)


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
