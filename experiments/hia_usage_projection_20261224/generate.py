"""Bounded pure usage projection after stock validated archive/active/pending observations."""
from pathlib import Path
from hashlib import sha256
import sys
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parent/'hia-train2-1399-review'))
from tools.generate_hia_artifact_publication import document
from hepta.hia_agent_assembly import render_assembly
from tools.generate_hia_mcp_reply import literal_writes
PARTS=(b'{"active":',b',"completed":',b',"contains_parameters_or_output":false,"coverage":"metadata_retained_at_archive_introduction_and_subsequent_admitted_requests","failed":',b',"first_accepted_unix_ms":',b',"last_accepted_unix_ms":',
 b',"retention":"archive_metadata_not_evicted_with_hot_cache","schema":"hepta-private-usage-v1","scope":"same_verified_credential_or_native_session","semantics":"dispatch_observation_not_transport_delivery_or_business_success","tool_counts":{',
 b'},"total_requests":',b',"unknown":',b'}')
def emitter(i,d):
 return 'def part'+str(i)+'(o:mutbuf, at:u64) -> u64:\n'+literal_writes(d)+'\n    return at + '+str(len(d))+'\n'
def source():
 fixed=sum(map(len,PARTS));quotes=sum(p.count(b'"') for p in PARTS)
 p=f'''
def usage(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s) < 68 or length(s) > 74820:
        return 4294967293
    n = byte(s,66) | (byte(s,67)<<8)
    if n > 1024 or length(s) != 68+n*73:
        return 4294967293
    status = header_status(s)
    if status != 0:
        return status
    table = table_extent(s,n)
    if table == 4294967293:
        return table
    extent = fixed_extent(s)+table
    if extent+{quotes}+n*2+79 > 65536:
        return 4294967290
    if length(o) < extent:
        return 4294967294
    at = emit_header(s,o)
    at = emit_table(s,o,at,n)
    at = emit_end(s,o,at)
    return at

def header_status(s:readbuf) -> u64:
    firstflag = byte(s,32)
    lastflag = byte(s,33)
    if firstflag > 1 or lastflag > 1:
        return 4294967293
    if (firstflag == 0 and (get64(s,34) != 0 or get64(s,42) != 0)) or (lastflag == 0 and (get64(s,50) != 0 or get64(s,58) != 0)):
        return 4294967293
    unknown_total = get64(s,0)
    active = get64(s,24)
    if active > unknown_total:
        return 4294967295
    subtotal = unknown_total+get64(s,8)
    if subtotal < unknown_total:
        return 4294967292
    total = subtotal+get64(s,16)
    if total < subtotal:
        return 4294967292
    if get64(s,42) != 0 or get64(s,58) != 0:
        return 4294967291
    return 0

def table_extent(s:readbuf,n:u64) -> u64:
    extent = 0
    i = 0
    while i < n:
        p = 68+i*73
        k = byte(s,p)
        if k == 0 or k > 64:
            return 4294967293
        j = 0
        while j < 64:
            ch = byte(s,p+1+j)
            if j < k:
                if (ch < 97 or ch > 122) and ch != 95:
                    return 4294967293
            else:
                if ch != 0:
                    return 4294967293
            j = j+1
        if i > 0:
            if less(s,p-73,p) == 0:
                return 4294967293
            extent = extent+1
        extent = extent+3+k+digits(get64(s,p+65))
        i = i+1
    return extent

def fixed_extent(s:readbuf) -> u64:
    return {fixed}+digits(get64(s,24))+digits(get64(s,8))+digits(get64(s,16))+optional_digits(byte(s,32),get64(s,34))+optional_digits(byte(s,33),get64(s,50))+digits(get64(s,0)+get64(s,8)+get64(s,16))+digits(get64(s,0)-get64(s,24))

def emit_header(s:readbuf,o:mutbuf) -> u64:
    at = part0(o,0)
    at = emit_number(o,at,get64(s,24))
    at = part1(o,at)
    at = emit_number(o,at,get64(s,8))
    at = part2(o,at)
    at = emit_number(o,at,get64(s,16))
    at = part3(o,at)
    at = emit_optional(o,at,byte(s,32),get64(s,34))
    at = part4(o,at)
    at = emit_optional(o,at,byte(s,33),get64(s,50))
    at = part5(o,at)
    return at

def emit_table(s:readbuf,o:mutbuf,at:u64,n:u64) -> u64:
    i = 0
    while i < n:
        p = 68+i*73
        k = byte(s,p)
        if i > 0:
            store(o,at,44)
            at = at+1
        store(o,at,34)
        j = 0
        while j < k:
            store(o,at+1+j,byte(s,p+1+j))
            j = j+1
        store(o,at+1+k,34)
        store(o,at+2+k,58)
        at = emit_number(o,at+3+k,get64(s,p+65))
        i = i+1
    return at

def emit_end(s:readbuf,o:mutbuf,at:u64) -> u64:
    at = part6(o,at)
    at = emit_number(o,at,get64(s,0)+get64(s,8)+get64(s,16))
    at = part7(o,at)
    at = emit_number(o,at,get64(s,0)-get64(s,24))
    at = part8(o,at)
    return at

def get64(s:readbuf,p:u64) -> u64:
    v = 0
    i = 0
    while i < 8:
        v = v | (byte(s,p+i)<<(i*8))
        i = i+1
    return v

def less(s:readbuf,a:u64,b:u64) -> u64:
    na = byte(s,a)
    nb = byte(s,b)
    i = 0
    while i < na and i < nb:
        x = byte(s,a+1+i)
        y = byte(s,b+1+i)
        if x < y:
            return 1
        if x > y:
            return 0
        i = i+1
    if na < nb:
        return 1
    return 0

def div10(x:u64) -> u64:
    q = 0
    r = 0
    i = 64
    while i > 0:
        i = i-1
        r = (r<<1)|((x>>i)&1)
        if r >= 10:
            r = r-10
            q = q|(1<<i)
    return q

def digits(x:u64) -> u64:
    count = 1
    while x >= 10:
        x = div10(x)
        count = count+1
    return count

def optional_digits(flag:u64,x:u64) -> u64:
    if flag == 0:
        return 4
    return digits(x)

def emit_number(o:mutbuf,at:u64,x:u64) -> u64:
    count = digits(x)
    i = count
    while i > 0:
        i = i-1
        q = div10(x)
        store(o,at+i,x-q*10+48)
        x = q
    return at+count

def emit_optional(o:mutbuf,at:u64,flag:u64,x:u64) -> u64:
    if flag == 0:
        store(o,at,110)
        store(o,at+1,117)
        store(o,at+2,108)
        store(o,at+3,108)
        return at+4
    return emit_number(o,at,x)
'''
 return p+'\n'+'\n'.join(emitter(i,d) for i,d in enumerate(PARTS))
if __name__=='__main__':
 raw=render_assembly(document(source(),'usage_projection')).encode()
 (D/'usage_projection.hepta').write_bytes(raw)
 print(len(raw),sha256(raw).hexdigest())
