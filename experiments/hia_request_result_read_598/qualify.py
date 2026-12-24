#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual original Rust vs HIA native decode, integrity and page projection."""
import argparse,base64,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from collections import Counter

SHA=lambda x:hashlib.sha256(x).hexdigest()
D=Path(__file__).resolve().parent
CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SEED='b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
INVALID=0xffffffff; SHORT=0xfffffffe; FRAMING=0xfffffffd; OFFSET=0xfffffffc
ERR_LIMIT='request result page limit must be 1..16384'
ERR_MISSING='original result was not retained; never replay automatically'
ERR_STATE='original result unavailable in retained state; never replay automatically'
ERR_PAYLOAD='retained result refused'
ERR_DECODE='retained bytes refused'
ERR_INTEGRITY='retained result integrity refused'
ERR_OFFSET='request result offset exceeds retained length'

def main():
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('hepta','oracle','area','seed'):a.add_argument('--'+k,type=Path,required=True)
    args=a.parse_args();root=args.hepta.resolve(strict=True);area=args.area.absolute();seed=args.seed.resolve(strict=True);oracle=args.oracle.resolve(strict=True)
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).decode().strip()==CORE
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
    assert SHA(seed.read_bytes())==SEED
    assert area.resolve()==area and not area.exists(); area.mkdir(mode=0o700)
    sys.path.insert(0,str(root))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    from tools.qualify_hia_selfhost import compile_stage
    refs=[];pins={}; funcs={}
    for label,p,cap in [('decode',D/'request_result_read_decode.hepta',87384),('guard',D/'request_result_read_integrity.hepta',128),
                        ('page',D/'request_result_read_page.hepta',65536),('sha',root/'examples/hia_bootstrap/sha256.hepta',1048576)]:
        raw=p.read_bytes(); binary=area/(label+'.so')
        build_program_machine(assemble_program(raw),binary,kind='shared',linker='ld',foreign_buffer_exports=(('f0',cap),))
        lib=C.CDLL(str(binary));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64;refs.append(lib)
        image,receipt=compile_stage(area,label,seed,raw)
        b=NativeHiaJsonImage(image.read_bytes(),SHA(image.read_bytes()));refs.append(b)
        funcs[label]={'direct':f,'historical_b2':b._entry};pins[label]={'source':SHA(raw),'direct_image':SHA(binary.read_bytes()),'historical_b2_image':SHA(image.read_bytes())}
        print('built',label,pins[label],flush=True)

    calls=Counter()
    def call(backend,label,src,meta,cap,*,status=None,expected=None,mutable=False,outer_status=None):
        calls[(backend,label)]+=1
        ib=C.create_string_buffer(b'I'*16+src+b'I'*16,len(src)+32)
        wb=C.create_string_buffer(b'W'*16+meta+b'W'*16,len(meta)+32)
        ob=C.create_string_buffer(b'X'*(cap+32),cap+32)
        ret=funcs[label][backend](C.addressof(ib)+16,len(src),C.addressof(ob)+16,cap,C.addressof(wb)+16,len(meta))
        assert ib.raw==b'I'*16+src+b'I'*16
        assert wb.raw[:16]==b'W'*16 and wb.raw[-16:]==b'W'*16
        if not mutable:assert wb.raw==b'W'*16+meta+b'W'*16
        if outer_status is not None:
            assert ret==outer_status,(backend,label,hex(ret),hex(outer_status));assert ob.raw==b'X'*(cap+32)
            return None
        assert ret>>32==0,(backend,label,hex(ret)); got=ret&0xffffffff
        if status is not None:
            assert got==status,(backend,label,hex(got),hex(status),len(src),len(meta),cap)
            assert ob.raw==b'X'*(cap+32)
            return None
        if got in (INVALID,SHORT,FRAMING,OFFSET):
            assert ob.raw==b'X'*(cap+32)
            return got
        assert got<=cap,(backend,label,got,cap)
        result=ob.raw[16:16+got]
        assert ob.raw==b'X'*16+result+b'X'*(cap-got+16)
        if expected is not None:assert result==expected,(backend,label,result[:120],expected[:120],len(result),len(expected))
        return result

    def ask(rows):
        payload=b''.join(json.dumps(row,ensure_ascii=False,separators=(',',':')).encode()+b'\n' for row in rows)
        result=subprocess.check_output([str(oracle)],input=payload)
        lines=[json.loads(line) for line in result.splitlines()]
        assert len(lines)==len(rows)
        return lines,SHA(payload),SHA(result)

    # Exhaustively compare canonical encodings of all one- and two-byte values.
    strings={''}
    strings.update(base64.b64encode(bytes([x])).decode() for x in range(256))
    strings.update(base64.b64encode(i.to_bytes(2,'little')).decode() for i in range(65536))
    # Mutate every position of valid padded, unpadded and two-quartet examples;
    # Rust receives actual UTF-8 Strings, not impossible invalid UTF-8 inputs.
    for base in ('Zg==','Zm8=','Zm9v','Zm9vYg==','AAAA','////','AA==','AAA='):
        for at in range(len(base)):
            for ch in range(128):strings.add(base[:at]+chr(ch)+base[at+1:])
    strings.update(('A','AA','AAA','AAAAA','====','AA=A','AA==AAAA','AAA=AAAA','A=AA','AA==\n','\u00e9','AA\u00e9','\u2603','😀','ＡＡＡＡ'))
    for n in (0,1,2,3,4,7,8,255,256,16383,16384,16385,65533,65534,65535,65536,65537,65538,65539):
        raw=bytes((i*73+11)&255 for i in range(n));strings.add(base64.b64encode(raw).decode())
    dr=[{'mode':'decode','wire':x} for x in sorted(strings)]
    decoded,di,do=ask(dr)
    for backend in ('direct','historical_b2'):
        results=Counter()
        for row,answer in zip(dr,decoded):
            src=row['wire'].encode()
            if 'error' in answer:
                assert answer['error']==ERR_DECODE
                # Both native profiles have a normal 1MiB ABI; over-bound 87384
                # cannot enter Direct with that exact cap, so use bounded
                # in-cap refusal cases and keep outer ABI refusals separate.
                # build_program_machine cap=87384: any > bound rejected by ABI.
                if len(src)>87384 and backend=='direct':
                    call(backend,'decode',src,b'',65536,outer_status=0x100000000)
                    results['outer_abi_extent_refusal']+=1
                else:call(backend,'decode',src,b'',65536,status=INVALID);results['canonical_refused']+=1
            else:
                raw=base64.b64decode(answer['decoded'],validate=True)
                assert base64.b64encode(raw).decode()==row['wire']
                call(backend,'decode',src,b'',len(raw),expected=raw);results['canonical_accepted']+=1
                if len(raw) in (1,2,3,255,16384,65536) and (len(raw)>2 or raw[0]==0):
                    call(backend,'decode',src,b'',len(raw)-1,status=SHORT);results['short_atomic']+=1
        print('decoder',backend,dict(results),flush=True)
        pins.setdefault('decoder_controls',{})[backend]=dict(results)

    rd=[]
    def record(raw,**changes):
        return {'state':'stored','wire':base64.b64encode(raw).decode(),'length':len(raw),'sha256':SHA(raw),**changes}
    def add(rec,offset=None,limit=None):rd.append({'mode':'page','request_id':SHA(f'fixture-{len(rd)}'.encode()),'record':rec,'offset':offset,'limit':limit})
    def payload(n,seed):return bytes((i*73+seed*17)&255 for i in range(n))
    for n in range(21):
        raw=payload(n,n)
        for off in sorted({0,max(0,n-3),n}):
            for limit in (1,2,3,4,16384):add(record(raw),off,limit)
    for n in (9,10,99,100,999,1000,16383,16384,16385,65534,65535,65536):
        raw=payload(n,17)
        for off in sorted({0,max(0,n-16384),max(0,n-1),n}):add(record(raw),off,16384)
    for n in (0,1,16384,16385,65536):add(record(payload(n,11)))
    rng=random.Random(598)
    for i in range(48):
        n=rng.randrange(0,65537);add(record(payload(n,i)),rng.randrange(0,n+1),rng.randrange(1,16385))
    # Priority mutations: an earlier error must win, even with a later invalid
    # range and corrupt record too. These are intentionally impossible corrupt
    # post-lookup fixture records, not a claim they passed original disk checks.
    for r in (None,{'state':'unknown'}, {'state':'overflow'}, {'state':'not_retained_dto'}, {'state':'not_completed'},
              record(b'abc',wire=None),record(b'abc',wire='AB=='),record(b'abc',length=None),record(b'abc',length=4),
              record(b'abc',sha256=None),record(b'abc',sha256='0'*64),record(b'abc',sha256=SHA(b'abc').upper()),
              record(b'abc',sha256=SHA(b'abc')+'0'),record(b'abc',sha256=SHA(b'abc')[:-1]),record(b'abc',sha256='é'*32),
              record(b'abc',length=4,sha256='0'*64),record(b'abc')):
        for limit in (0,1,16385,65535,None):add(r,0xffffffff,limit)
    for n in (0,1,65536):add(record(payload(n,2)),n+1,1)
    expected,pi,po=ask(rd)
    # Full-length arithmetic domain is tiny; check exact reciprocal formula
    # for all original allowed byte extents and all page lengths.
    for x in range(65537):assert (x*3435973837)>>35==x//10
    for x in range(16385):assert ((x+2)*43691)>>17==(x+2)//3
    report_counts={}
    def metadata(mode,raw,r):
        length=r.get('length'); h=r.get('sha256'); hb=h.encode() if h is not None else b''
        return bytes([mode,int(length is not None),int(h is not None)])+b'\0'*5+struct.pack('<QQQ',len(raw),length or 0,len(hb))+hb[:64].ljust(64,b'\0')
    for backend in ('direct','historical_b2'):
        counted=Counter(); sizes=[]
        def pipeline(row):
            r=row['record'];limit=row['limit'] if row['limit'] is not None else 16384
            off=row['offset'] if row['offset'] is not None else 0
            if limit<1 or limit>16384: counted['original_limit_gate']+=1;return {'error':ERR_LIMIT}
            if r is None: counted['original_lookup_missing_gate']+=1;return {'error':ERR_MISSING}
            if r['state']!='stored':counted['original_nonstored_gate']+=1;return {'error':ERR_STATE}
            if r.get('wire') is None:counted['original_payload_presence_gate']+=1;return {'error':ERR_PAYLOAD}
            raw=call(backend,'decode',r['wire'].encode(),b'',65536)
            if raw==INVALID:counted['native_decode_refusal']+=1;return {'error':ERR_DECODE}
            assert type(raw) is bytes
            assert raw==base64.b64decode(r['wire'],validate=True)
            check=call(backend,'guard',b'',metadata(0,raw,r),0)
            if check==INVALID:counted['native_length_refusal_before_sha']+=1;return {'error':ERR_INTEGRITY}
            assert check==b''
            digest=call(backend,'sha',raw,b'\0'*1088,32,expected=hashlib.sha256(raw).digest(),mutable=True);counted['actual_whole_sha_calls']+=1
            check=call(backend,'guard',digest,metadata(1,raw,r),0)
            if check==INVALID:counted['native_digest_refusal_before_offset']+=1;return {'error':ERR_INTEGRITY}
            assert check==b''
            meta=row['request_id'].encode()+digest+struct.pack('<IH',off,limit)
            text=call(backend,'page',raw,meta,32768)
            if text==OFFSET:counted['native_offset_refusal_after_integrity']+=1;return {'error':ERR_OFFSET}
            assert type(text) is bytes
            call(backend,'page',raw,meta,len(text),expected=text);counted['page_exact_fit']+=1
            if text:call(backend,'page',raw,meta,len(text)-1,status=SHORT);counted['page_short_atomic']+=1
            counted['page_success']+=1
            return {'text':text.decode()}
        for row,answer in zip(rd,expected):
            got=pipeline(row)
            if 'error' in answer: assert got==answer,(backend,row.get('offset'),row.get('limit'),got,answer)
            else:
                assert got['text']==answer['text'],(backend,got['text'][:180],answer['text'][:180])
                assert answer['wire_length']<=65536
                sizes.append(answer['wire_length'])
        # Direct component negative controls outside the typed original fixture.
        r=record(b'abc'); raw=b'abc';digest=hashlib.sha256(raw).digest()
        good=metadata(1,raw,r); meta=SHA(b'fixture').encode()+digest+struct.pack('<IH',0,16384)
        for field in (0,1,2,3,4,5,6,7):
            bad=bytearray(good);bad[field]=255
            call(backend,'guard',digest,bytes(bad),0,status=FRAMING);counted['native_private_guard_atomic']+=1
        for pos in range(64):
            for bad in (0,ord('G'),255):
                mutated=good[:32+pos]+bytes([bad])+good[33+pos:]
                call(backend,'guard',digest,mutated,0,status=INVALID);counted['native_digest_byte_mutations']+=1
        for pos in range(64):
            for bad in (0,ord('G'),255):
                mutated=meta[:pos]+bytes([bad])+meta[pos+1:]
                call(backend,'page',raw,mutated,32768,status=FRAMING);counted['native_private_page_id_atomic']+=1
        for lim in (0,16385,65535):call(backend,'page',raw,meta[:100]+struct.pack('<H',lim),32768,status=INVALID);counted['native_private_page_limit_atomic']+=1
        for bad in (b'x',b'\0'*2):call(backend,'decode',b'YWJj',bad,65536,status=FRAMING);counted['native_private_decode_frame_atomic']+=1
        report_counts[backend]={**dict(counted),'actual_original_sdk_wire_bytes':[min(sizes),max(sizes)]}
        print('page',backend,report_counts[backend],flush=True)
    report={'schema':'hepta.runtime.private.request-result-read-native-differential.v1','runtime':'67a406d008a331fa2981ed4a8bf5a75ee478a207','core':CORE,'runtime_prior_shared_source':'2d84281bc9b7a2502088af9a1cb6c424b96a69c3','original_reader_sha256':'1a61e64ffda7c1a374977ceb6e5cf08ad3062dc71bb826bd4ff89d590e2f432c',
        'oracle_source_sha256':SHA((D/'oracle.rs').read_bytes()),'oracle_executable_sha256':SHA(oracle.read_bytes()),'historical_b2_seed':SEED,
        'images':pins,'original_decode_rows':len(dr),'original_decode_inputs_sha256':di,'original_decode_outputs_sha256':do,
        'original_page_rows':len(rd),'original_page_inputs_sha256':pi,'original_page_outputs_sha256':po,'finite_decimal_checks':65537,'finite_base64_extent_checks':16385,
        'actual_counts':report_counts,'actual_native_calls':{f'{b}:{r}':n for (b,r),n in sorted(calls.items())},
        'uses_original_owner_policy_binding_and_record_lookup_as_unmodified_dependency_boundary':True,'owner_lookup_executed':False,
        'synthetic_post_lookup_fixtures_only':True,'public_router_changed':False,'registered_native_route':False,'delivery_proven':False,'production_activated':False}
    (area/'summary.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True),flush=True)
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
if __name__=='__main__':main()
