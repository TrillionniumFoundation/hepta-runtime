#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual original Rust / private HIA search-list cursor & wire budget pages."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from collections import Counter
D=Path(__file__).resolve().parent;SHA=lambda x:hashlib.sha256(x).hexdigest()
CORE='94929879cc198ea2be2e011944dfa471cdd30a37';SEED='b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
INVALID=0xffffffff;SHORT=0xfffffffe;FRAME=0xfffffffd;WIRE=0xfffffffc
OWNER='a'*64;OTHER='b'*64
ERR_OWNER='search session identity unavailable';ERR_LIMIT='search page limit must be 1..32';ERR_CURSOR='invalid search list cursor';ERR_WIRE='search response exceeds fixed 96 KiB MCP envelope cap'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('hepta','seed','oracle','area'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();root=a.hepta.resolve(strict=True);seed=a.seed.resolve(strict=True);oracle=a.oracle.resolve(strict=True);area=a.area.absolute()
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).decode().strip()==CORE
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
    assert SHA(seed.read_bytes())==SEED and area.resolve()==area and not area.exists();area.mkdir(mode=0o700)
    sys.path.insert(0,str(root))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    from tools.qualify_hia_selfhost import compile_stage
    refs=[];pins={};funcs={};counts=Counter()
    for label,name in [('cursor','search_list_cursor'),('budget','search_page_budget'),('render','search_list_render')]:
        raw=(D/(name+'.hepta')).read_bytes();prog=assemble_program(raw);binary=area/(label+'.so')
        build_program_machine(prog,binary,kind='shared',linker='ld',foreign_buffer_exports=(('f0',1048576),))
        lib=C.CDLL(str(binary));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64;refs.append(lib)
        image,receipt=compile_stage(area,label,seed,raw);b=NativeHiaJsonImage(image.read_bytes(),SHA(image.read_bytes()));refs.append(b)
        funcs[label]={'direct':f,'historical_b2':b._entry};pins[label]={'source':SHA(raw),'direct_image':SHA(binary.read_bytes()),'historical_b2_image':SHA(image.read_bytes())}
        print('built',label,pins[label],flush=True)
    def call(backend,label,src,meta,cap,*,expected=None,status=None):
        counts[(backend,label)]+=1
        ib=C.create_string_buffer(b'I'*16+src+b'I'*16,len(src)+32);wb=C.create_string_buffer(b'W'*16+meta+b'W'*16,len(meta)+32);ob=C.create_string_buffer(b'X'*(cap+32),cap+32)
        ret=funcs[label][backend](C.addressof(ib)+16,len(src),C.addressof(ob)+16,cap,C.addressof(wb)+16,len(meta))
        assert ret>>32==0,(backend,label,hex(ret));got=ret&0xffffffff
        assert ib.raw==b'I'*16+src+b'I'*16 and wb.raw==b'W'*16+meta+b'W'*16
        if status is not None:
            assert got==status,(backend,label,hex(got),hex(status),len(src),meta[:24],cap)
            assert ob.raw==b'X'*(cap+32);return None
        assert got<=cap,(backend,label,hex(got),len(src),meta[:24],cap)
        data=ob.raw[16:16+got];assert ob.raw==b'X'*16+data+b'X'*(cap-got+16)
        if expected is not None:assert data==expected,(backend,label,data[:300],expected[:300],len(data),len(expected))
        return data
    def ask(rows):
        raw=b''.join(json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()+b'\n' for x in rows)
        output=subprocess.check_output([str(oracle)],input=raw);decoded=[json.loads(x) for x in output.splitlines()];assert len(decoded)==len(rows)
        return decoded,SHA(raw),SHA(output)
    def record(i,**kwargs):return {'id':f'{i:064x}','owner':OWNER,'allowed':True,'host':'fixture','root':'/synthetic/path','kind':'content','state':'completed','reason':None,'created':str(i),**kwargs}
    rows=[]
    def add(records,after=None,limit=None,owner=OWNER):rows.append({'mode':'list','owner':owner,'rows':records,'after':after,'limit':limit})
    def results(snapshot,limit=32,cursor=0):return {'mode':'results','snapshot':snapshot,'limit':limit,'cursor':cursor,'record':record(1)}
    def extra(data):return data.count(b'"')+data.count(b'\\')
    epoch=(0,1,2**32,2**63,2**64-1)
    cases=[record(1,created=str(epoch[i%len(epoch)]),kind='files' if i%2 else 'content',reason=r,root='/synthetic/"quoted"\\é') for i,r in enumerate((None,'','line\n\r\t\0\x01"\\','雪😀\u2028','a'*500,'\\"'*500))]
    for i in range(len(cases)):cases[i]['id']=f'{i+1:064x}'
    # Every owner/policy/cursor/limit combination uses original sorted receipt order.
    for mask in range(16):
        rs=[{**r,'owner':OTHER if mask&(1<<(i%4)) else OWNER,'allowed':bool((mask+i)%3)} for i,r in enumerate(cases)]
        for after in (None,'0'*64,f'{1:064x}',f'{3:064x}',f'{6:064x}','f'*64):
            for lim in (1,2,3,32,None):add(rs[::-1],after,lim)
    for n in (0,1,2,31,32,33,64):
        rs=[record(i+1,owner=OTHER if i%7==0 else OWNER,allowed=i%5!=0,created=str(epoch[i%5]),reason='x'*(i*2)) for i in range(n)]
        for lim in (1,2,32):add(rs,None,lim)
    for size in (4096,8191,12000,16000):
        rs=[record(i+1,reason=('"\\'*(size//4)+ 'x'*(size//2)) if i%2 else 'm'*size) for i in range(32)]
        add(rs);add(rs,f'{2:064x}',32)
    # Deliberately out-of-domain single huge synthetic row illustrates original
    # first-row inclusion and final response cap, not a valid persisted receipt.
    probe,_,_=ask([{'mode':'list','owner':OWNER,'rows':[record(1,reason='')],'after':None,'limit':1}])
    basis=probe[0]['final_wire']
    for target in (98303,98304,98305,100000):add([record(1,reason='a'*(target-basis))],None,1)
    for lim in (0,33,65535):add([],after='bad',limit=lim);add([],after='bad',limit=lim,owner='bad')
    for after in ('','A'*64,'a'*63,'a'*65,'g'*64,'\u00e9'*32,'a'*63+'\0'):
        add([],after,32)
    # Whole exhaustive invalid single ASCII after_id bytes at every position.
    seed_id='0'*64
    for pos in range(64):
        for v in range(128):
            if 48<=v<=57 or 97<=v<=102:continue
            add([],seed_id[:pos]+chr(v)+seed_id[pos+1:],32)
    expected,li,lo=ask(rows)
    # Actual original budget decisions around exact 96KiB - 1KiB threshold.
    rb=[];base_response,_,_=ask([results({'state':'running','data':''})]);base_wire=base_response[0]['wire']
    for limit in range(1,33):
        for target in (79+base_wire,97279,97280,97281,98304,98305,120000):
            rb.append(results({'state':'running','data':'x'*(target-base_wire)},limit,1000 if target%2 else 0))
    for data in ('é😀\u2028','"\\\0\n\r\t','雪'*1000,'\\"'*30000):
        for limit in (1,2,3,31,32,None):rb.append(results({'state':'invalid-state-not-inspected-until-final','data':data},limit))
    for limit,cursor in ((0,1001),(33,0),(1,1001),(32,0xffffffff)):
        rb.append(results({'state':'running'},limit,cursor))
    rexpected,ri,ro=ask(rb)
    report={}
    def bm(mode,lim,count=0,raw=0,esc=0):return bytes([mode,lim,count,0])+struct.pack('<III',raw,esc,0)
    def rm(count,lim,owned,raw,esc,last):return bytes([count,lim])+b'\0'*6+struct.pack('<QII',owned,raw,esc)+last
    for backend in ('direct','historical_b2'):
        metrics=Counter();final_wires=[];trial_wires=[]
        for row,answer in zip(rows,expected):
            lim=32 if row['limit'] is None else row['limit'];after=row['after'];src=after.encode() if after is not None else b'';present=int(after is not None)
            if answer.get('error') in (ERR_OWNER,ERR_LIMIT):metrics['original_early_owner_limit_refusal']+=1;continue
            if answer.get('error')==ERR_CURSOR:
                call(backend,'cursor',src,bytes([0,present]),0,status=INVALID);metrics['native_bad_cursor_refusal']+=1;continue
            assert 'owned_ids' in answer,(backend,row,answer)
            call(backend,'cursor',src,bytes([0,present]),0,expected=b'');metrics['cursor_preflight']+=1
            owned=[]
            for x in sorted(row['rows'],key=lambda r:r['id']):
                # Original owner and pinned host policy are preserved dependency
                # gates; their synthetic fixture facts alone decide this filter.
                if x['owner']!=row['owner'] or not x['allowed']:continue
                y=int(after is None or x['id']>after)
                call(backend,'cursor',src,bytes([1,present])+x['id'].encode(),1,expected=bytes([y]));metrics['actual_cursor_comparison']+=1
                if y:owned.append(x['id'])
            assert owned==answer['owned_ids']
            count=0;raw=0;esc=0;selected=[];last=b'\0'*64
            for i,trial in enumerate(answer['trace']):
                assert trial['id']==owned[i] and count==i
                data=trial['row'].encode();out=call(backend,'budget',data,bm(0,lim,count,raw,esc),16)
                accept,limit,new_count,zero,wire,new_raw,new_esc=struct.unpack('<BBBBIII',out)
                assert limit==lim and zero==0 and accept==int(trial['accepted']) and wire==trial['trial_wire']
                trial_wires.append(wire);metrics['actual_list_trial_decision']+=1
                if not accept:
                    assert (new_count,new_raw,new_esc)==(count,raw,esc) and i+1==len(answer['trace']);metrics['list_budget_drop']+=1;break
                assert (new_count,new_raw,new_esc)==(count+1,raw+len(data)+int(count>0),esc+extra(data))
                count,raw,esc=new_count,new_raw,new_esc;selected.append(data);last=trial['id'].encode()
            payload=b','.join(selected);assert len(payload)==raw and extra(payload)==esc and b'['+payload+b']'==answer['selected'].encode()
            meta=rm(count,lim,len(owned),raw,esc,last)
            result=answer['result'];final_wires.append(answer['final_wire'])
            if 'error' in result:
                assert result['error']==ERR_WIRE
                call(backend,'render',payload,meta,1048576,status=WIRE);metrics['native_final_wire_refusal']+=1
            else:
                text=result['text'].encode()
                assert answer['final_wire']==79+len(text)+extra(text)
                call(backend,'render',payload,meta,len(text),expected=text);call(backend,'render',payload,meta,len(text)+8,expected=text);metrics['list_full_output_exact_extra']+=2
                call(backend,'render',payload,meta,len(text)-1,status=SHORT);metrics['list_short_atomic']+=1
                obj=json.loads(text)
                assert obj['next_after_id']==(last.decode() if len(owned)>count and count else None) and obj['session_resume_after_restart'] is False
        for row,answer in zip(rb,rexpected):
            if 'error' in answer:metrics['original_result_limit_cursor_refusal']+=1;continue
            text=answer['text'].encode();lim=answer['requested'];out=call(backend,'budget',text,bm(1,lim),16)
            accept,next_limit,count,zero,wire,raw,esc=struct.unpack('<BBBBIII',out)
            assert (accept,next_limit,count,zero,wire,raw,esc)==(int(answer['accepted']),answer['next_limit'],0,0,answer['wire'],0,0)
            assert wire==79+len(text)+extra(text);metrics['actual_result_budget_trial']+=1
            if accept:metrics['result_accept']+=1
            else:metrics['result_halve']+=1
        # Additional private framing/refusal without touching owner/state.
        valid=b'{"search_id":"'+b'a'*64+b'"}'
        for bad in (b'',b'{',b'{}\n',b'{\n}',b'[]'):
            call(backend,'budget',bad,bm(0,32),16,status=FRAME);metrics['budget_frame_atomic']+=1
        for meta in (b'',bm(2,32),bm(0,32,32),bm(0,32,0,1,0),bm(0,32,0,0,1),bm(1,32,1,1,0)):
            call(backend,'budget',valid,meta,16,status=FRAME);metrics['budget_frame_atomic']+=1
        for lim in (0,33,255):call(backend,'budget',valid,bm(0,lim),16,status=INVALID);metrics['budget_limit_atomic']+=1
        call(backend,'budget',valid,bm(0,32),15,status=SHORT);metrics['budget_short_atomic']+=1
        call(backend,'cursor',b'',b'\1\0'+b'a'*64,0,status=SHORT);metrics['cursor_short_atomic']+=1
        for w in (b'',b'\2\0',b'\0\2',b'\1\0',b'\1\0'+b'A'*64):
            call(backend,'cursor',b'',w,1,status=INVALID if w.endswith(b'A'*64) else FRAME);metrics['cursor_frame_atomic']+=1
        raw=len(valid);esc=extra(valid);last=b'a'*64
        for meta in (b'',rm(2,1,2,raw,esc,last),rm(1,32,0,raw,esc,last),rm(1,32,1,raw+1,esc,last),rm(1,32,1,raw,esc+1,last),rm(1,32,2,raw,esc,b'G'*64),rm(0,32,1,raw,esc,b'\0'*64)):
            call(backend,'render',valid,meta,1048576,status=FRAME);metrics['renderer_frame_atomic']+=1
        report[backend]={**dict(metrics),'observed_trial_wire_range':[min(trial_wires),max(trial_wires)],'observed_final_wire_range':[min(final_wires),max(final_wires)]}
        print(backend,json.dumps(report[backend],sort_keys=True),flush=True)
    summary={'schema':'hepta.runtime.private.search-pages-native-differential.v1','runtime':'67a406d008a331fa2981ed4a8bf5a75ee478a207','runtime_607_shared_source':'b068edc066e9af7c584edd42a814b71c016dbe07','core':CORE,'original_search_jobs_source_sha256':'d24a8e03a636cc0ed570fed36ea4d4505c285ddc3e963053c2496f683c127537','historical_b2_seed_sha256':SEED,
       'original_list_rows':len(rows),'original_result_budget_rows':len(rb),'original_list_input_sha256':li,'original_list_output_sha256':lo,'original_result_input_sha256':ri,'original_result_output_sha256':ro,
       'oracle_source_sha256':SHA((D/'oracle.rs').read_bytes()),'oracle_executable_sha256':SHA(oracle.read_bytes()),'image_pins':pins,
       'backend_results':report,'actual_native_calls':{f'{b}:{l}':n for (b,l),n in sorted(counts.items())},
       'canonical_original_brief_and_snapshot_serialization_required':True,'original_owner_or_pinned_host_executed':False,'remote_search_executed':False,'durable_receipt_changed':False,'scope_annotation_executed':False,'registered_native_route':False,'production_activated':False}
    (area/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n');print(json.dumps(summary,sort_keys=True),flush=True)
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
if __name__=='__main__':main()
