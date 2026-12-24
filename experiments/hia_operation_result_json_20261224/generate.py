"""Private canonical result JSON projection from the bounded native range and SHA result."""
from pathlib import Path
from hashlib import sha256
import sys
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parent/'hia-train2-1399-review'))
from tools.generate_hia_artifact_publication import document
from hepta.hia_agent_assembly import render_assembly
from tools.generate_hia_mcp_reply import literal_writes
PARTS=(b'{"automatic_retry":false,"data_base64":"',
 b'","delivery_proven":false,"eof":',
 b',"format":"serialized_original_native_sdk_payload_before_operation_metadata_and_transport_normalization","immutable_snapshot":true,"next_offset":',
 b',"offset":',b',"operation_id":"',b'","payload_kind":"',b'","result_sha256":"',b'","total_bytes":',b'}')
def emitter(name,data):
 return 'def '+name+'(o:mutbuf, at:u64) -> u64:\n'+literal_writes(data)+'\n    return at + '+str(len(data))+'\n'
def variants(name,values):
 s='def emit_'+name+'(o:mutbuf, at:u64, code:u64) -> u64:\n'
 for i,v in enumerate(values[:-1]):
  s+=f'    if code == {i}:\n'+literal_writes(v.encode(),indent='        ')+'\n        return at + '+str(len(v))+'\n'
 s+=literal_writes(values[-1].encode())+'\n    return at + '+str(len(values[-1]))+'\n'
 n='def length_'+name+'(code:u64) -> u64:\n'
 for i,v in enumerate(values[:-1]): n+=f'    if code == {i}:\n        return {len(v)}\n'
 n+=f'    return {len(values[-1])}\n'
 return s+'\n'+n
def source():
 fixed=sum(map(len,PARTS))+128
 p=f'''
def result_json(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s) < 16 or length(s) > 21864 or length(w) != 97:
        return 4294967293
    offset = get32(s,0)
    end = get32(s,4)
    total = get32(s,8)
    eof = get32(s,12)
    kind = byte(w,64)
    if total > 1048576 or offset > end or end > total or eof > 1 or kind > 1:
        return 4294967295
    n = end - offset
    if n > 16384 or (n == 0 and end != total) or (eof == 1 and end != total) or (eof == 0 and end == total):
        return 4294967295
    groups = ((n+2)*43691)>>17
    data_size = groups*4
    if length(s) != 16+data_size:
        return 4294967293
    i = 0
    while i < 64:
        x = byte(w,i)
        if (x < 48 or x > 57) and (x < 97 or x > 102):
            return 4294967295
        i = i + 1
    # The exact native slice produces canonical alphabet, padding and tail bits.
    padding = groups*3-n
    i = 0
    while i < data_size:
        x = byte(s,16+i)
        if i >= data_size-padding:
            if x != 61:
                return 4294967295
        else:
            v = alphabet_value(x)
            if v > 63:
                return 4294967295
            if i+1 == data_size-padding:
                if padding == 1 and (v&3) != 0:
                    return 4294967295
                if padding == 2 and (v&15) != 0:
                    return 4294967295
        i = i + 1
    extent = {fixed}+data_size+length_bool(eof)+length_kind(kind)+digits(end)+digits(offset)+digits(total)
    if length(o) < extent:
        return 4294967294
    at = part0(o,0)
    i = 0
    while i < data_size:
        store(o,at+i,byte(s,16+i))
        i = i+1
    at = at+data_size
    at = part1(o,at)
    at = emit_bool(o,at,eof)
    at = part2(o,at)
    at = emit_number(o,at,end)
    at = part3(o,at)
    at = emit_number(o,at,offset)
    at = part4(o,at)
    i = 0
    while i < 64:
        store(o,at+i,byte(w,i))
        i = i+1
    at = at+64
    at = part5(o,at)
    at = emit_kind(o,at,kind)
    at = part6(o,at)
    i = 0
    while i < 32:
        v = byte(w,65+i)
        store(o,at+i*2,hex_digit(v>>4))
        store(o,at+i*2+1,hex_digit(v&15))
        i = i+1
    at = at+64
    at = part7(o,at)
    at = emit_number(o,at,total)
    at = part8(o,at)
    return at

def get32(s:readbuf,i:u64) -> u64:
    return byte(s,i)|(byte(s,i+1)<<8)|(byte(s,i+2)<<16)|(byte(s,i+3)<<24)

def alphabet_value(x:u64) -> u64:
    if x >= 65 and x <= 90:
        return x-65
    if x >= 97 and x <= 122:
        return x-71
    if x >= 48 and x <= 57:
        return x+4
    if x == 43:
        return 62
    if x == 47:
        return 63
    return 255

def div10(x:u64) -> u64:
    return (x*3435973837)>>35

def digits(x:u64) -> u64:
    count = 1
    while x >= 10:
        x = div10(x)
        count = count+1
    return count

def emit_number(o:mutbuf,at:u64,x:u64) -> u64:
    count = digits(x)
    i = count
    while i > 0:
        i = i-1
        q = div10(x)
        store(o,at+i,x-q*10+48)
        x = q
    return at+count

def hex_digit(x:u64) -> u64:
    if x < 10:
        return x+48
    return x+87
'''
 return p+'\n'+'\n'.join(emitter(f'part{i}',part) for i,part in enumerate(PARTS))+'\n'+variants('bool',('false','true'))+'\n'+variants('kind',('native_result','native_error'))
if __name__=='__main__':
 raw=render_assembly(document(source(),'operation_result_json')).encode()
 (D/'operation_result_json.hepta').write_bytes(raw)
 print(len(raw),sha256(raw).hexdigest())
