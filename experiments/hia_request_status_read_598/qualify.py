#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual original Rust request-status vs private HIA Direct / historical B2."""
import argparse,hashlib,json,random,struct,subprocess,ctypes as C,sys
from pathlib import Path
from collections import Counter
D=Path(__file__).resolve().parent
SHA=lambda x:hashlib.sha256(x).hexdigest()
CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SEED='b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
DISPATCH=('accepted','unknown','completed','failed')
LIVE=('unknown','queued','running','settling')
DURABLE=(None,'unknown','completed','failed','cancelled_before_dispatch','cancelled_future')
RECORD=(None,'unknown','stored','overflow','not_retained_dto','not_completed')
ELIGIBLE=('host_list','host_health','effective_config')
TOOLS=ELIGIBLE+('request_status','request_result','read_file','x','_'*64,'z'*64)
INVALID=0xffffffff;SHORT=0xfffffffe;FRAME=0xfffffffd

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('hepta','seed','oracle','area'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();root=a.hepta.resolve(strict=True);area=a.area.absolute();seed=a.seed.resolve(strict=True);oracle=a.oracle.resolve(strict=True)
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).decode().strip()==CORE
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
    assert SHA(seed.read_bytes())==SEED;assert area.resolve()==area and not area.exists();area.mkdir(mode=0o700)
    sys.path.insert(0,str(root))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    from tools.qualify_hia_selfhost import compile_stage
    raw=(D/'request_status_read_projection.hepta').read_bytes();program=assemble_program(raw)
    funcs=program.as_dict()['functions'];stats={'functions':len(funcs),'blocks':sum(len(fn['blocks']) for fn in funcs),'operations':sum(len(b['ops']) for fn in funcs for b in fn['blocks'])}
    binary=area/'direct.so';build_program_machine(program,binary,kind='shared',linker='ld',foreign_buffer_exports=(('f0',1024),))
    lib=C.CDLL(str(binary));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64
    b2,receipt=compile_stage(area,'b2-status',seed,raw);image=NativeHiaJsonImage(b2.read_bytes(),SHA(b2.read_bytes()))
    native={'direct':f,'historical_b2':image._entry}; counts=Counter()
    def call(backend,s,cap,*,expected=None,status=None,w=b''):
        counts[backend]+=1
        ib=C.create_string_buffer(b'I'*16+s+b'I'*16,len(s)+32);wb=C.create_string_buffer(b'W'*16+w+b'W'*16,len(w)+32)
        ob=C.create_string_buffer(b'X'*(cap+32),cap+32)
        ret=native[backend](C.addressof(ib)+16,len(s),C.addressof(ob)+16,cap,C.addressof(wb)+16,len(w))
        assert ret>>32==0,(backend,hex(ret),len(s),cap)
        got=ret&0xffffffff
        assert ib.raw==b'I'*16+s+b'I'*16 and wb.raw==b'W'*16+w+b'W'*16
        if status is not None:
            assert got==status,(backend,hex(got),hex(status),s[:16],len(s),cap)
            assert ob.raw==b'X'*(cap+32)
            return
        assert got<=cap,(backend,hex(got),len(s),cap)
        data=ob.raw[16:16+got]
        assert ob.raw==b'X'*16+data+b'X'*(cap-got+16)
        if expected is not None: assert data==expected,(backend,data[:500],expected[:500],s[:32])
        return data
    rows=[]
    def add(tool='host_list',dispatch='unknown',record=None,elapsed=None,async_=None,second=False,mode='normal'):
        rows.append({'id':SHA(f'synthetic-status-{len(rows)}'.encode()),'mode':mode,'tool':tool,'dispatch':dispatch,'record':record,'elapsed':elapsed,'async':async_,'second_audit_absent':second})
    def record(state,n=0): return None if state is None else {'state':state,'payload_bytes':n if state=='stored' else None}
    def obs(live,durable,audit):return {'live':live,'durable':durable,'audit':audit}
    elapsed_values=(None,0,1,9,10,99,100,999,1000,2**32-1,2**32,2**63-1,2**63,2**64-1)
    for tool in TOOLS:
        for state in RECORD if tool in ELIGIBLE else (None,):
            for dispatch in DISPATCH:
                for e in elapsed_values:add(tool,dispatch,record(state,65536),e)
    for live in LIVE:
        for durable in DURABLE:
            for audit in (False,True):
                for dispatch in DISPATCH:
                    for tool,state in (('host_health','stored'),('effective_config','unknown'),('request_status',None)):
                        add(tool,dispatch,record(state,0),2**64-1,obs(live,durable,audit))
            # Only after actual original double absence and base-reader error.
            add('', 'unknown',None,None,obs(live,durable,False),True,'fallback')
    rng=random.Random(598)
    for i in range(128):
        n=rng.randrange(0,2**64);size=rng.randrange(0,65537)
        add('host_list','completed',record('stored',size),n,obs('unknown','completed',bool(i%2)))
    assert len(rows)==len({row['id'] for row in rows})
    payload=b''.join(json.dumps(v,sort_keys=True,separators=(',',':')).encode()+b'\n' for v in rows)
    out=subprocess.check_output([str(oracle)],input=payload);expected=[json.loads(line) for line in out.splitlines()];assert len(expected)==len(rows)
    def frame(row):
        fallback=row['mode']=='fallback';a=row['async'];rec=row['record'];e=row['elapsed']
        head=bytes([int(fallback),int(a is not None),0 if a is None else LIVE.index(a['live']),0 if a is None else DURABLE.index(a['durable']),
                    0 if a is None else int(a['audit']),int(row['second_audit_absent']),DISPATCH.index(row['dispatch']),
                    RECORD.index(rec['state'] if rec else None),int(e is not None)])+b'\0'*7
        return head+struct.pack('<QQ',e or 0,(rec.get('payload_bytes') or 0) if rec else 0)+row['id'].encode()+row['tool'].encode()
    report={}
    for backend in native:
        r=Counter();sizes=[]
        for row,answer in zip(rows,expected):
            s=frame(row);data=answer['text'].encode();sizes.append(answer['wire_length']);assert answer['wire_length']<=65536
            call(backend,s,len(data),expected=data);call(backend,s,len(data)+32,expected=data);r['positive_exact_and_extra']+=2
            call(backend,s,len(data)-1,status=SHORT);r['one_byte_short_atomic']+=1
            obj=json.loads(data);assert obj['automatic_retry'] is False and obj['metadata_lookup_does_not_prove_delivery_or_business_success'] is True
            if row['async'] is not None:
                assert obj['execution_resume_after_restart'] is False and obj['remote_termination_confirmed'] is False and obj['cancellation_does_not_prove_remote_effect_stopped'] is True
            if row['mode']=='fallback':
                assert obj['dispatch_state']=='unknown' and obj['result_state']=='unavailable' and obj['inner_receipt_available'] is False
                assert not any(x in obj for x in ('tool_name','result_bytes','elapsed_ms','retained_tools'))
                r['original_double_absent_fallback_rows']+=1
            elif row['async'] is None:r['original_v8_base_rows']+=1
            else:r['original_v9_join_rows']+=1
        base=frame(rows[0]); long=bytearray(base[:96]+b'z'*64);long[7]=0
        for at in range(32,96):
            for value in range(256):
                if 48<=value<=57 or 97<=value<=102: continue
                s=base[:at]+bytes([value])+base[at+1:];call(backend,s,1024,status=INVALID);r['invalid_id_byte_atomic']+=1
        for at in range(96,160):
            for value in range(256):
                if 97<=value<=122 or value==95:continue
                s=bytes(long[:at])+bytes([value])+bytes(long[at+1:]);call(backend,s,1024,status=INVALID);r['invalid_tool_byte_atomic']+=1
        for pos,maxv in enumerate((1,1,3,5,1,1,3,5,1,0,0,0,0,0,0,0)):
            for val in (maxv+1,255):
                z=base[:pos]+bytes([val])+base[pos+1:];call(backend,z,1024,status=INVALID);r['invalid_enum_reserved_atomic']+=1
        # Contradictory synthetic facts must never become an owner/fallback result.
        fallback=frame(next(row for row in rows if row['mode']=='fallback'))
        cases=[]
        for pos,val in ((1,0),(4,1),(5,0),(6,0),(7,1),(8,1)):
            cases.append(fallback[:pos]+bytes([val])+fallback[pos+1:])
        cases.append(fallback+b'a')
        for pos,val in ((2,1),(3,2),(4,1),(5,1)):
            cases.append(base[:pos]+bytes([val])+base[pos+1:])
        # Nonstored payload, absent elapsed with nonzero word, over-bound stored,
        # record with noneligible tool and normal mode with no tool.
        cases += [base[:24]+struct.pack('<Q',1)+base[32:],base[:16]+struct.pack('<Q',1)+base[24:],
                  base[:7]+b'\2'+base[8:24]+struct.pack('<Q',65537)+base[32:],
                  base[:7]+b'\1'+base[8:96]+b'request_status',base[:96]]
        for z in cases:call(backend,z,1024,status=INVALID);r['contradictory_facts_atomic']+=1
        for s,w in ((base[:95],b''),(base[:1],b''),(b'',b''),(base[:96]+b'a'*65,b''),(base,b'x')):
            call(backend,s,1024,status=FRAME,w=w);r['framing_atomic']+=1
        report[backend]={**dict(r),'original_sdk_wire_size_range':[min(sizes),max(sizes)],'actual_calls':counts[backend]}
        print(backend,json.dumps(report[backend],sort_keys=True),flush=True)
    summary={'schema':'hepta.runtime.private.request-status-read-native-differential.v1','runtime':'67a406d008a331fa2981ed4a8bf5a75ee478a207','runtime_607_shared_reader_async_server_commit':'b068edc066e9af7c584edd42a814b71c016dbe07','core':CORE,'historical_b2_seed_sha256':SEED,
       'source_sha256':SHA(raw),'source_stats':stats,'direct_image_sha256':SHA(binary.read_bytes()),'historical_b2_image_sha256':SHA(b2.read_bytes()),'oracle_source_sha256':SHA((D/'oracle.rs').read_bytes()),'oracle_executable_sha256':SHA(oracle.read_bytes()),
       'original_rows':len(rows),'original_inputs_sha256':SHA(payload),'original_original_outputs_sha256':SHA(out),'results':report,
       'owner_binding_or_original_audit_reads_executed':False,'twice_absence_is_already_admitted_fixture_fact':True,'scope_annotation_executed':False,'public_route_changed':False,'registered_native_route':False,'execution_resume_or_delivery_proven':False,'production_activated':False}
    (area/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n');print(json.dumps(summary,sort_keys=True),flush=True)
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
if __name__=='__main__':main()
