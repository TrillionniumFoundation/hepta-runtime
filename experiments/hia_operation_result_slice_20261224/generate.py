"""Pure post-authentication operation_result page slice, no owner/crypto or wire registration."""
from pathlib import Path
from hashlib import sha256
import sys
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parent/'hia-train2-1399-review'))
from tools.generate_hia_artifact_publication import document
from hepta.hia_agent_assembly import render_assembly
SOURCE=r'''
def slice_page(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(w) != 6 or length(s) > 1048576:
        return 4294967293
    offset = byte(w,0) | (byte(w,1)<<8) | (byte(w,2)<<16) | (byte(w,3)<<24)
    limit = byte(w,4) | (byte(w,5)<<8)
    if limit < 1 or limit > 16384:
        return 4294967295
    total = length(s)
    if offset > total:
        return 4294967292
    end = offset + limit
    if end > total:
        end = total
    n = end - offset
    # For n<=16384, floor((n+2)*43691/131072) is exact ceil(n/3).
    extent = 16 + (((n + 2) * 43691) >> 17) * 4
    if length(o) < extent:
        return 4294967294
    put32(o,0,offset)
    put32(o,4,end)
    put32(o,8,total)
    eof = 0
    if end == total:
        eof = 1
    put32(o,12,eof)
    at = 16
    i = offset
    while i < end:
        x = byte(s,i)
        y = 0
        z = 0
        if i+1 < end:
            y = byte(s,i+1)
        if i+2 < end:
            z = byte(s,i+2)
        store(o,at,alphabet(x>>2))
        store(o,at+1,alphabet(((x&3)<<4)|(y>>4)))
        c = 61
        d = 61
        if i+1 < end:
            c = alphabet(((y&15)<<2)|(z>>6))
        if i+2 < end:
            d = alphabet(z&63)
        store(o,at+2,c)
        store(o,at+3,d)
        at = at + 4
        i = i + 3
    return at

def put32(o:mutbuf,at:u64,value:u64) -> u64:
    store(o,at,value&255)
    store(o,at+1,(value>>8)&255)
    store(o,at+2,(value>>16)&255)
    store(o,at+3,(value>>24)&255)
    return 0

def alphabet(x:u64) -> u64:
    if x < 26:
        return x + 65
    if x < 52:
        return x + 71
    if x < 62:
        return x - 4
    if x == 62:
        return 43
    return 47
'''
if __name__=='__main__':
 raw=render_assembly(document(SOURCE,'operation_result_slice')).encode()
 (D/'operation_result_slice.hepta').write_bytes(raw)
 print(len(raw),sha256(raw).hexdigest())
