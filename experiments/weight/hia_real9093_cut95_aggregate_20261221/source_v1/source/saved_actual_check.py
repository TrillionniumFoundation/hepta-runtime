"""Parent after-only byte comparison. No ELF/ref/plan/old decoder call."""
from pathlib import Path
import struct
from io_support import need,read_file,read_pin,decode,digest
from evidence_stream import COUNTS,RECORD_BYTES,PART_CAPS,FRAME_MAGIC,LIMITS

AXIS=tuple(i for i in range(98) if i not in (25,29,78));NONE=(1<<64)-1
def w(b,o):return struct.unpack_from('<Q',b,o)[0]
def packed(rec,o):
    a,b=struct.unpack_from('<II',rec,o)
    return 1 if (a,b)==(0xffffffff,0xffffffff) else (b<<32)|a
def pack_json(v):return 1 if v is None else (v[1]<<32)|v[0]
def check(p,root):
    root=Path(root);result=decode(read_file(root/'RESULT.json',262144,private=True))
    need(result['passed']is True and result['pending']is None,'complete successful worker')
    need(result['counters']['target_intents']==result['counters']['target_returns']==9188 and
         result['counters']['cut_returns']==9093 and result['counters']['aggregate_returns']==95,'actual9188 returned')
    for k in ('new_projection_target_calls','new_inverse_target_calls','new_row_constructor_calls','reference_calls',
              'source_generation_assemble_verify_emit_link_calls','old_qualification_calls','direct_exported_helper_calls',
              'Actor_DP_solver_training_calls'):
        need(result['counters'][k]==0,'no replay or other numerical operation '+k)
    pack=decode(read_file(root/'PACK_MANIFEST.json',262144,private=True))
    need(pack['result_passed']is True and pack['poisoned']==pack['open_failures']=={} and
         pack['close_or_readback_errors']==[] and pack['completed_actual_frames']==pack['completed_call_records']==9188,
         'complete raw parts and all call records')
    for name,pin in pack['files'].items():
        read_file(root/name,LIMITS[name],private=True,expected=pin)
    pages=[read_pin(p['dataset_roles']['state_%02d'%i]) for i in range(10)]
    geometry=decode(read_pin(p['dataset_roles']['geometry']))['families']
    global_rows=decode(read_pin(p['global_result']))['all147_families']
    states=[]
    for state in range(319):
        off=64+(state%32)*28416;states.append(pages[state//32][off:off+28416])
    oldframes=[]
    for part,n in enumerate((2048,2048,2048,2048,901)):
        raw=read_pin(p['projection_roles']['frames_%02d'%part])
        oldframes.extend(raw[64+i*1648:64+(i+1)*1648] for i in range(n))
    calls=read_file(root/'CALLS.bin',LIMITS['CALLS.bin'],private=True)
    need(len(calls)==64+9188*256 and calls[:64]==struct.pack('<8sIIII32s8x',b'MR9CALL1',1,256,9188,0,
         bytes.fromhex(result['protocol_sha256'])),'complete fixed call header')
    ordinal=0;projection_join_count=0;aggregate_count=0;active_bytes=0
    for part,(count,size) in enumerate(zip(COUNTS,RECORD_BYTES)):
        name=f'FRAMES{part:02d}.bin';raw=read_file(root/name,PART_CAPS[name],private=True)
        first=part*2048 if part<5 else 9093
        need(len(raw)==PART_CAPS[name] and raw[:64]==struct.pack('<8sIIII32s8x',b'MR9PART1',1,size,first,count,
            bytes.fromhex(result['protocol_sha256'])),'full actual part header and byte count')
        for index in range(count):
            offset=64+index*size;frame=raw[offset:offset+size];h=struct.unpack_from('<16Q',frame)
            magic,ver,axis,entry,il,ol,wl,im,om,wm,inside,state,coord,ret,valid,res=h
            need((magic,ver,axis,inside,ret,valid,res)==(FRAME_MAGIC,1,ordinal,64,0,1,0),'full native header and complete u64')
            lens=(64,544,1040) if ordinal<9093 else (10272,10400,128)
            maps=tuple(((n+128+4095)//4096)*4096 for n in lens)
            need((il,ol,wl)==lens and (im,om,wm)==maps and entry==(0 if ordinal<9093 else 1),
                 'reconstructible complete mappings from saved full active bodies')
            inp=frame[128:128+il];out=frame[128+il:128+il+ol];work=frame[128+il+ol:]
            cr=calls[64+ordinal*256:64+(ordinal+1)*256];cv=struct.unpack_from('<16Q',cr)
            need(cv[:5]==(ordinal,entry,state,coord,0) and cv[11:]==(1,1,part,offset,size),'complete call record matches physical frame')
            envs=[cr[128+i*32:160+i*32] for i in range(4)]
            mx=[struct.unpack_from('<I',e,28)[0] for e in envs]
            need(tuple(mx)==cv[5:9] and mx[0]==mx[1] and mx[2]==mx[3] and (mx[0]&0xffc0)==0x1f80,
                 'full recorded MXCSR target preserve and caller restore')
            if ordinal<9093:
                old=oldframes[ordinal];oi=old[64:544];oo=old[544:608]
                need(struct.unpack_from('<HH',old,16)==(state,coord),'same old projection state/coordinate')
                fi=AXIS.index(coord);sr=states[state];rec=sr[4096+fi*256:4096+(fi+1)*256]
                kind=rec[2];t=w(rec,36);aux=w(sr,112+8*(coord%49)) if kind==1 else w(rec,28)
                lo,hi=geometry[coord]['original_rank_interval'];prev=(1<<63)|1 if t&((1<<63)-1)==0 else t+1 if t>>63 else t-1
                expected_in=struct.pack('<8Q',0x3156363254554348,1,64,0 if kind==1 else 1,t,aux,lo,hi)
                expected_out=struct.pack('<8Q',0x3152363254554348,1,1,0,prev,w(oi,32),w(oo,40),w(oo,48))+oi
                need(inp==expected_in and out==expected_out and work[624:1040]==oi[64:480],
                     'complete cut input/output and N/D workspace same retained native input')
                projection_join_count+=1
            else:
                fi=ordinal-9093;need(coord==AXIS[fi] and state==NONE,'canonical aggregate95 axis')
                lo,hi=geometry[coord]['original_rank_interval'];row=coord//49
                expected_in=bytearray(struct.pack('<8Q',0x3137343152474148,1,10272,319,coord,lo,hi,0))
                expected_out=bytearray(10400);struct.pack_into('<6Q',expected_out,0,0x3152343152474148,1,1,319,coord,(hi<<32)|lo)
                for s,sr in enumerate(states):
                    rec=sr[4096+fi*256:4096+(fi+1)*256];legal,inner,outer=sr[14:17]
                    win=packed(rec,4);a,b=packed(rec,12),packed(rec,20)
                    expected_in+=struct.pack('<4Q',s,legal|(inner<<8)|(outer<<16),sr[496+1176*row+2],win)
                    struct.pack_into('<4Q',expected_out,192+s*32,s,a,b,int(a==1)|2*int(b==1))
                expected_work=bytearray(128)
                for arm,o,k in (('inner',48,0),('outer',104,64)):
                    r=global_rows[coord][arm];es=r['empty_states']
                    v=(r['lower'],r['upper'],NONE if r['lower_witness']is None else r['lower_witness'],
                       NONE if r['upper_witness']is None else r['upper_witness'],len(es),NONE if not es else es[0])
                    struct.pack_into('<7Q',expected_out,o,*v,pack_json(r['interval']))
                    struct.pack_into('<8Q',expected_work,k,*v,0,0)
                struct.pack_into('<Q',expected_out,160,319)
                need(inp==bytes(expected_in) and out==bytes(expected_out) and work==bytes(expected_work),
                     'full aggregate input/output/workspace and original strict witnesses')
                aggregate_count+=1
            active_bytes+=il+ol+wl;ordinal+=1
    events=read_file(root/'EVENTS.bin',LIMITS['EVENTS.bin'],private=True)
    need(events[:32]==struct.pack('<8sIIQQ',b'MR9EV001',1,32,0,0) and len(events)==32+18381*32,
         'complete bounded durable event stream')
    expected=[(t,0xffffffff,0xffffffff,0xffffffff) for t in (1,2,3,4)]
    for i in range(9188):
        cr=calls[64+i*256:64+(i+1)*256];v=struct.unpack_from('<16Q',cr)
        expected.extend((tag,i,0xffffffff if v[2]==NONE else v[2],v[3]) for tag in (5,6))
    expected.append((7,0xffffffff,0xffffffff,0xffffffff))
    for i,(tag,axis,state,coord) in enumerate(expected):
        v=struct.unpack_from('<HHIIIQQ',events,32+i*32)
        need(v[:5]==(tag,0,axis,state,coord),'exact event order including each pre-call intent and result')
    need(ordinal==9188 and projection_join_count==9093 and aggregate_count==95,'all actual real calls accounted')
    return {'passed':True,'complete_actual_frames':9188,'complete_cut_full480B_joins':9093,
            'complete_aggregate_outputs_and_workspaces':95,'complete_local_pair_records':30305,
            'full_return_and_MXCSR_records':9188,'complete_events':18381,'active_bytes_retained':active_bytes,
            'new_native_reference_projection_decoder_calls':0,
            'parent_direct_saved_state_word_decodes':319,'parent_direct_saved_family_reads':30305+9093,
            'parent_canaries_reconstructed_from_worker_observation_not_independently_observed':True,
            'M_T_C_slots_retained_without_new_arithmetic_reference':True}
