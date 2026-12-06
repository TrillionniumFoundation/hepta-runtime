#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual threads, shared native Once, and read-only kernel wait evidence."""
import ctypes
import struct
import threading
import traceback


def configure(library):
    table={
        'hia_std_entropy_fixture_config':(ctypes.c_uint64,)*4,
        'hia_std_entropy_fixture_arm':(ctypes.c_uint64,),
        'hia_std_entropy_fixture_disarm':(ctypes.c_uint64,),
        'hia_std_entropy_fixture_wait_first':(),
        'hia_std_entropy_fixture_control':(ctypes.c_uint64,),
        'hia_std_entropy_fixture_finish':(),
        'hia_std_entropy_fixture_count':(),
        'hia_std_entropy_fixture_open_count':(),
        'hia_std_entropy_fixture_proof_count':(),
        'hia_std_entropy_fixture_fd':(),
        'hia_std_entropy_fixture_event':(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64),
        'hia_std_entropy_fixture_proof':(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64),
        'runtime_pool_std_entropy_anchor_init_native':(ctypes.c_void_p,),
        'runtime_pool_std_entropy_anchor_validate_native':(ctypes.c_void_p,),
        'runtime_pool_std_entropy_native':(ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64),
    }
    for name,args in table.items():
        f=getattr(library,name);f.argtypes=args;f.restype=ctypes.c_uint64
    library.hia_std_entropy_fixture_fd_flags.argtypes=()
    library.hia_std_entropy_fixture_fd_flags.restype=ctypes.c_int64


def event(raw):
    assert len(raw)==96
    row=struct.unpack_from('<10Q',raw)
    return dict(index=row[0],kind=row[1],arg=row[2],requested=row[3],value=row[4],
        errno=row[5],extent=row[6],tid=row[7],fd_token=row[8],ordinal=row[9],bytes_hex=raw[80:].hex())


def proof(raw):
    assert len(raw)==304
    round_,stage,index,tid,signals,length=struct.unpack_from('<6Q',raw)
    assert 0<length<256 and raw[48+length:]==bytes(256-length)
    line=raw[48:48+length].decode('ascii');fields=line.split()
    assert len(fields)==9
    values=[int(x,0) for x in fields]
    assert values[0]==202 and values[2:7]==[137,5,0,0,0xffffffff]
    assert values[1]>0 and values[1]%4==0 and values[7]>0 and values[8]>0
    return dict(round=round_,stage=stage,index=index,tid=tid,signal_count=signals,
        kernel_syscall_line=line,kernel_wait_address=values[1],raw_hex=raw.hex())


def parse_original(raw):
    assert len(raw)>=64 and raw[:8]==b'HPRSECO1'
    workers,failures,signals,close,opens,events,proofs=struct.unpack_from('<7Q',raw,8)
    assert 2<=workers<=32 and failures<=2 and signals<=3 and close<=1
    assert events<=128 and proofs<=512
    at=64;n=struct.unpack_from('<Q',raw,at)[0];at+=8
    assert at+n<=len(raw);error=raw[at:at+n].decode('utf-8');at+=n;rows=[]
    for i in range(workers):
        index,panic,hash_,n=struct.unpack_from('<4Q',raw,at);at+=32
        assert index==i and panic<=1 and at+n<=len(raw)
        text=raw[at:at+n].decode('utf-8');at+=n
        assert bool(panic)==bool(text) and (not panic or hash_==0)
        rows.append(dict(index=index,panic=bool(panic),hash=hash_,panic_payload=text))
    assert len(raw)==at+events*96+proofs*304+16
    event_rows=[event(raw[at+i*96:at+(i+1)*96]) for i in range(events)];at+=events*96
    proof_rows=[proof(raw[at+i*304:at+(i+1)*304]) for i in range(proofs)];at+=proofs*304
    token,flags=struct.unpack_from('<2Q',raw,at)
    return dict(workers=workers,failures=failures,signals=signals,close_stdin=bool(close),
        opens=opens,rows=rows,events=event_rows,proofs=proof_rows,error_debug=error,
        fd_token=token,fd_flags=flags)


def native_case(library,image,case,descriptor):
    workers=case['workers'];failures=case['failures'];signals=case['signals'];close=case['close_stdin']
    assert library.hia_std_entropy_fixture_config(workers,failures,signals,int(close))==0
    anchor=(ctypes.c_uint64*8)();address=ctypes.addressof(anchor)
    assert library.runtime_pool_std_entropy_anchor_init_native(address)==0
    entry=ctypes.cast(image._entry,ctypes.c_void_p).value
    rows=[None]*workers;errors=[]
    def worker(index):
        try:
            assert library.hia_std_entropy_fixture_arm(index)==0
            output=(ctypes.c_ubyte*80)(*([0xa5]*80))
            try:code=int(library.runtime_pool_std_entropy_native(entry,address,ctypes.addressof(output),80))
            finally:assert library.hia_std_entropy_fixture_disarm(index)==0
            assert code==80,(index,code,bytes(output).hex())
            rows[index]=dict(index=index,code=code,frame_hex=bytes(output).hex(),descriptor=descriptor(bytes(output)))
        except BaseException:errors.append(dict(index=index,traceback=traceback.format_exc()))
    threads=[threading.Thread(target=worker,args=(i,)) for i in range(workers)]
    threads[0].start();assert library.hia_std_entropy_fixture_wait_first()==0
    for t in threads[1:]:t.start()
    code=int(library.hia_std_entropy_fixture_control(address+24))
    assert code==0,(code,errors)
    for t in threads:t.join(timeout=5)
    assert not any(t.is_alive() for t in threads) and not errors,errors
    assert library.hia_std_entropy_fixture_finish()==0
    event_rows=[];proof_rows=[]
    for i in range(library.hia_std_entropy_fixture_count()):
        raw=(ctypes.c_ubyte*96)();assert library.hia_std_entropy_fixture_event(i,ctypes.addressof(raw),96)==0
        event_rows.append(event(bytes(raw)))
    for i in range(library.hia_std_entropy_fixture_proof_count()):
        raw=(ctypes.c_ubyte*304)();assert library.hia_std_entropy_fixture_proof(i,ctypes.addressof(raw),304)==0
        proof_rows.append(proof(bytes(raw)))
    assert all(p['kernel_wait_address']==address+24 for p in proof_rows)
    assert library.runtime_pool_std_entropy_anchor_validate_native(address)==0
    return dict(workers=workers,failures=failures,signals=signals,close_stdin=close,
        opens=int(library.hia_std_entropy_fixture_open_count()),rows=rows,events=event_rows,
        proofs=proof_rows,fd_token=int(library.hia_std_entropy_fixture_fd()),
        fd_flags=int(library.hia_std_entropy_fixture_fd_flags()),anchor_address=address,
        anchor_hex=bytes(anchor).hex(),actual_native_once_address_proved=True)


def validate(case,result):
    n=case['workers'];failures=case['failures'];signals=case['signals']
    assert result['workers']==n and result['failures']==failures and result['signals']==signals
    assert result['close_stdin'] is case['close_stdin'] and result['opens']==failures+1
    assert result['fd_token']>0 and result['fd_flags']==1
    if case['close_stdin']:assert result['fd_token']==1
    events=result['events'];assert len(events)==n+2
    gr=events[0];mask=(1<<64)-1
    assert {k:gr[k] for k in ('index','kind','arg','requested','value','errno','extent','fd_token','ordinal','bytes_hex')}==dict(
        index=0,kind=2,arg=4,requested=16,value=mask,errno=38,extent=0,fd_token=0,ordinal=0,bytes_hex=bytes(16).hex())
    opens=events[1:failures+2];reads=events[failures+2:]
    assert len(reads)==n-failures
    leaders=[];failed=[];tids={}
    for e in events:
        assert 0<=e['index']<n and e['tid']>0
        assert e['index'] not in tids or tids[e['index']]==e['tid'];tids[e['index']]=e['tid']
    assert len(tids)==n and len(set(tids.values()))==n
    for ordinal,e in enumerate(opens,1):
        index=e['index'];leaders.append(index)
        assert index not in failed and e['kind']==6 and e['arg']==524288 and e['requested']==0
        assert e['ordinal']==ordinal and e['extent']==0 and e['bytes_hex']==bytes(16).hex()
        if ordinal<=failures:
            assert e['value']==mask and e['errno']==13 and e['fd_token']==0;failed.append(index)
        else:assert e['value']==e['errno']==0 and e['fd_token']==result['fd_token']
    assert leaders[0]==0
    assert {e['index'] for e in reads}==set(range(n))-set(failed)
    for e in reads:
        assert e['kind']==8 and e['arg']==0 and e['requested']==e['value']==e['extent']==16
        assert e['errno']==e['ordinal']==0 and e['fd_token']==result['fd_token']
        assert e['bytes_hex']==bytes(range(160,176)).hex()
    proofs=result['proofs'];expected=[]
    for round_,leader in enumerate(leaders,1):
        for stage in range(signals+1):
            for index in range(n):
                if index!=leader and index not in leaders[:round_-1]:expected.append((round_,stage,index))
    assert [(p['round'],p['stage'],p['index']) for p in proofs]==expected
    assert len({p['kernel_wait_address'] for p in proofs})==1
    seen_signals={i:0 for i in range(n)}
    for p in proofs:
        assert p['tid']==tids[p['index']]
        if p['stage']:seen_signals[p['index']]+=1
        assert p['signal_count']==seen_signals[p['index']]
    assert len(proofs)==(signals+1)*sum(n-round_ for round_ in range(1,failures+2))
    return dict(failed_thread_indices=failed,initializing_thread_indices=leaders,
        real_kernel_wait_rows=len(proofs),signals_observed=sum(seen_signals.values()),
        same_once_wait_address=True,one_committed_fd=True,fd0=case['close_stdin'])
