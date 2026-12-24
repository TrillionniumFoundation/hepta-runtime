#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private exact request-result read projection (not retention or owner admission)."""
import argparse,hashlib,subprocess,sys
from pathlib import Path

CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
CORE_TREE='e10708287bbabb331b5971695e626cde7047c28d'
DECODE=r'''
def decode(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(w) != 0:
        return 4294967293
    n = length(s)
    if n > 87384 or (n&3)!=0:
        return 4294967295
    # Validate the complete canonical stream before the first output write.
    padding = 0
    if n > 0:
        if byte(s,n-1)==61:
            padding = 1
            if byte(s,n-2)==61:
                padding = 2
    total = (n>>2)*3-padding
    if total > 65536:
        return 4294967295
    i = 0
    while i < n-padding:
        v = decode_digit(byte(s,i))
        if v > 63:
            return 4294967295
        if i+1 == n-padding:
            if padding==1 and (v&3)!=0:
                return 4294967295
            if padding==2 and (v&15)!=0:
                return 4294967295
        i = i+1
    if length(o) < total:
        return 4294967294
    i = 0
    at = 0
    while i < n:
        a = decode_digit(byte(s,i))
        b = decode_digit(byte(s,i+1))
        c = 0
        d = 0
        if byte(s,i+2)!=61:
            c = decode_digit(byte(s,i+2))
        if byte(s,i+3)!=61:
            d = decode_digit(byte(s,i+3))
        store(o,at,(a<<2)|(b>>4))
        at = at+1
        if byte(s,i+2)!=61:
            store(o,at,((b&15)<<4)|(c>>2))
            at = at+1
        if byte(s,i+3)!=61:
            store(o,at,((c&3)<<6)|d)
            at = at+1
        i = i+4
    return at

def decode_digit(v:u64) -> u64:
    if v>=65 and v<=90:
        return v-65
    if v>=97 and v<=122:
        return v-71
    if v>=48 and v<=57:
        return v+4
    if v==43:
        return 62
    if v==47:
        return 63
    return 255
'''
INTEGRITY=r'''
def gate(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    # Native result comparison, only after original owner has admitted the record.
    # w: mode, length-present, hash-present, reserved5, decoded/claimed u64,
    # claimed hash byte length and 64-byte bounded prefix. Perform length check before requesting full hash.
    if length(w)!=96 or length(o)!=0:
        return 4294967293
    mode=byte(w,0)
    length_present=byte(w,1)
    hash_present=byte(w,2)
    if mode>1 or length_present>1 or hash_present>1:
        return 4294967293
    i=3
    while i<8:
        if byte(w,i)!=0:
            return 4294967293
        i=i+1
    actual=get64(w,8)
    claimed=get64(w,16)
    if actual>65536:
        return 4294967293
    if mode==0 and length(s)!=0:
        return 4294967293
    if mode==1 and length(s)!=32:
        return 4294967293
    if length_present==0 or claimed!=actual:
        return 4294967295
    if mode==0:
        return 0
    if hash_present==0 or get64(w,24)!=64:
        return 4294967295
    i=0
    while i<32:
        value=byte(s,i)
        if byte(w,32+i*2)!=hex_digit(value>>4) or byte(w,33+i*2)!=hex_digit(value&15):
            return 4294967295
        i=i+1
    return 0

def get64(w:mutbuf,at:u64) -> u64:
    value=0
    i=0
    while i<8:
        value=value|(byte(w,at+i)<<(i*8))
        i=i+1
    return value

def hex_digit(x:u64) -> u64:
    if x<10:
        return x+48
    return x+87
'''
PARTS=(b'{"automatic_retry":false,"data_base64":"',
    b'","delivery_proven":false,"eof":',
    b',"format":"serialized_native_CallToolResult_with_request_identity_before_retention_ack_and_transport_normalization","immutable_snapshot":true,"next_offset":',
    b',"offset":',b',"request_id":"',b'","result_sha256":"',b'","total_bytes":',b'}')
PAGE=r'''
def page(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    # This function is only for originally authenticated, integrity-checked
    # retained bytes. w = owned request-id, full digest, normalized offset/limit.
    if length(w)!=102 or length(s)>65536:
        return 4294967293
    offset = get32(w,96)
    limit = byte(w,100)|(byte(w,101)<<8)
    if limit<1 or limit>16384:
        return 4294967295
    total = length(s)
    if offset>total:
        return 4294967292
    i = 0
    while i<64:
        x = byte(w,i)
        if (x<48 or x>57) and (x<97 or x>102):
            return 4294967293
        i = i+1
    end = offset+limit
    if end>total:
        end=total
    n=end-offset
    groups=((n+2)*43691)>>17
    eof=0
    if end==total:
        eof=1
    extent=FIXED+groups*4+5-eof+digits(end)+digits(offset)+digits(total)
    if length(o)<extent:
        return 4294967294
    at=part0(o,0)
    i=offset
    while i<end:
        x=byte(s,i)
        y=0
        z=0
        if i+1<end:
            y=byte(s,i+1)
        if i+2<end:
            z=byte(s,i+2)
        store(o,at,alphabet(x>>2))
        store(o,at+1,alphabet(((x&3)<<4)|(y>>4)))
        c=61
        d=61
        if i+1<end:
            c=alphabet(((y&15)<<2)|(z>>6))
        if i+2<end:
            d=alphabet(z&63)
        store(o,at+2,c)
        store(o,at+3,d)
        at=at+4
        i=i+3
    at=part1(o,at)
    at=emit_bool(o,at,eof)
    at=part2(o,at)
    at=emit_number(o,at,end)
    at=part3(o,at)
    at=emit_number(o,at,offset)
    at=part4(o,at)
    i=0
    while i<64:
        store(o,at+i,byte(w,i))
        i=i+1
    at=at+64
    at=part5(o,at)
    i=0
    while i<32:
        v=byte(w,64+i)
        store(o,at+2*i,hex_digit(v>>4))
        store(o,at+2*i+1,hex_digit(v&15))
        i=i+1
    at=at+64
    at=part6(o,at)
    at=emit_number(o,at,total)
    at=part7(o,at)
    return at

def get32(w:mutbuf,i:u64) -> u64:
    return byte(w,i)|(byte(w,i+1)<<8)|(byte(w,i+2)<<16)|(byte(w,i+3)<<24)

def alphabet(x:u64) -> u64:
    if x<26:
        return x+65
    if x<52:
        return x+71
    if x<62:
        return x-4
    if x==62:
        return 43
    return 47

def div10(x:u64) -> u64:
    return (x*3435973837)>>35

def digits(x:u64) -> u64:
    count=1
    while x>=10:
        x=div10(x)
        count=count+1
    return count

def emit_number(o:mutbuf,at:u64,x:u64) -> u64:
    count=digits(x)
    i=count
    while i>0:
        i=i-1
        q=div10(x)
        store(o,at+i,x-q*10+48)
        x=q
    return at+count

def hex_digit(x:u64) -> u64:
    if x<10:
        return x+48
    return x+87
'''

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--hepta',type=Path,required=True);a.add_argument('--output',type=Path,required=True)
    args=a.parse_args(); root=args.hepta.resolve(strict=True); out=args.output.resolve(strict=True)
    assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    assert subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD','HEAD^{tree}']).decode().splitlines()==[CORE,CORE_TREE]
    assert subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=no'])==b''
    sys.path.insert(0,str(root))
    from tools.generate_hia_artifact_publication import document
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_mcp_reply import literal_writes
    def emitter(name,data):
        return 'def '+name+'(o:mutbuf, at:u64) -> u64:\n'+literal_writes(data)+'\n    return at + '+str(len(data))+'\n'
    p=PAGE.replace('FIXED',str(sum(map(len,PARTS))+128))
    p+='\n'+'\n'.join(emitter('part'+str(i),raw) for i,raw in enumerate(PARTS))
    p+='\ndef emit_bool(o:mutbuf, at:u64, code:u64) -> u64:\n    if code==1:\n'+literal_writes(b'true',indent='        ')+'\n        return at+4\n'+literal_writes(b'false')+'\n    return at+5\n'
    for label,source in (('request_result_read_decode',DECODE),('request_result_read_integrity',INTEGRITY),('request_result_read_page',p)):
        raw=render_assembly(document(source,label)).encode()
        path=out/(label+'.hepta'); path.write_bytes(raw)
        print(label,len(raw),hashlib.sha256(raw).hexdigest())
if __name__=='__main__': main()
