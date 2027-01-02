"""Author the final private usage arithmetic and complete JSON projection in HIA.

The original archive transaction, complete source validation, ACTIVE registry,
tool delta application, timestamp bounds and final fences remain their owners.
This component consumes a frozen typed projection; it performs no I/O.
"""
import argparse
import hashlib
import json
from pathlib import Path
from hepta.hia_agent_assembly import render_assembly
from tools.generate_hia_mcp_service import document as author_document

MAGIC = int.from_bytes(b'HUSAGE01', 'little')
OUTPUT_BYTES = 65536
WORKSPACE_BYTES = 4096
PACKET_BYTES = 524416

SOURCE = r'''
def project(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(o) < OUTPUT_BYTES or length(w) < WORKSPACE_BYTES:
        return 17
    if length(s) < 128 or length(s) > PACKET_BYTES:
        return 16
    if take(s,0) != MAGIC or take(s,8) != 0 or take(s,120) != 0:
        return 16
    first_present = take(s,48)
    last_present = take(s,72)
    oversized = take(s,104)
    checked = take(s,112)
    if first_present > 1 or last_present > 1 or oversized > 1 or checked > 1:
        return 16
    if first_present == 0 and (take(s,56) != 0 or take(s,64) != 0):
        return 16
    if last_present == 0 and (take(s,80) != 0 or take(s,88) != 0):
        return 16
    if oversized == 1:
        if length(s) != 128:
            return 16
    else:
        if usage_frame(s) == 0:
            return 16
    unknown = take(s,16)
    active = take(s,40)
    if active > unknown:
        return 10
    unknown = unknown-active
    total = take(s,16)+take(s,24)
    if checked == 1 and total < take(s,16):
        return 11
    previous = total
    total = total+take(s,32)
    if checked == 1 and total < previous:
        return 11
    if first_present == 1 and take(s,64) != 0:
        return 12
    if last_present == 1 and take(s,88) != 0:
        return 13
    if oversized == 1:
        return 14
    put(w,0,0)
    text_active(o,w)
    decimal(o,w,active)
    text_completed(o,w)
    decimal(o,w,take(s,24))
    text_contains_and_coverage(o,w)
    text_failed(o,w)
    decimal(o,w,take(s,32))
    text_first(o,w)
    if first_present == 1:
        decimal(o,w,take(s,56))
    else:
        text_null(o,w)
    text_last(o,w)
    if last_present == 1:
        decimal(o,w,take(s,80))
    else:
        text_null(o,w)
    text_retention_schema_scope_semantics(o,w)
    text_tools(o,w)
    count = take(s,96)
    index = 0
    at = 128
    while index < count:
        size = take(s,at)
        value = take(s,at+8)
        if index != 0:
            emit(o,w,44)
        quoted(s,o,w,at+16,size)
        emit(o,w,58)
        decimal(o,w,value)
        if get(w,0) > OUTPUT_BYTES:
            return 14
        at = at+16+size
        index = index+1
    text_total(o,w)
    decimal(o,w,total)
    text_unknown(o,w)
    decimal(o,w,unknown)
    emit(o,w,125)
    if get(w,0) > OUTPUT_BYTES:
        return 14
    return 0

def usage_frame(s:readbuf) -> u64:
    count = take(s,96)
    if count > (length(s)-128)//16:
        return 0
    at = 128
    index = 0
    previous_at = 0
    previous_size = 0
    while index < count:
        if at > length(s) or length(s)-at < 16:
            return 0
        size = take(s,at)
        if size > length(s)-at-16:
            return 0
        start = at+16
        if utf8(s,start,size) == 0:
            return 0
        if index != 0 and ordered(s,previous_at,previous_size,start,size) == 0:
            return 0
        previous_at = start
        previous_size = size
        at = start+size
        index = index+1
    if at != length(s):
        return 0
    return 1

def ordered(s:readbuf,left:u64,left_size:u64,right:u64,right_size:u64) -> u64:
    limit = left_size
    if right_size < limit:
        limit = right_size
    i = 0
    while i < limit:
        a = byte(s,left+i)
        b = byte(s,right+i)
        if a < b:
            return 1
        if a > b:
            return 0
        i = i+1
    if left_size < right_size:
        return 1
    return 0

def utf8(s:readbuf,start:u64,size:u64) -> u64:
    i = 0
    while i < size:
        a = byte(s,start+i)
        if a < 128:
            i = i+1
        elif a >= 194 and a <= 223:
            if size-i < 2:
                return 0
            b = byte(s,start+i+1)
            if b < 128 or b > 191:
                return 0
            i = i+2
        elif a >= 224 and a <= 239:
            if size-i < 3:
                return 0
            b = byte(s,start+i+1)
            c = byte(s,start+i+2)
            if b < 128 or b > 191 or c < 128 or c > 191:
                return 0
            if a == 224 and b < 160:
                return 0
            if a == 237 and b > 159:
                return 0
            i = i+3
        elif a >= 240 and a <= 244:
            if size-i < 4:
                return 0
            b = byte(s,start+i+1)
            c = byte(s,start+i+2)
            d = byte(s,start+i+3)
            if b < 128 or b > 191 or c < 128 or c > 191 or d < 128 or d > 191:
                return 0
            if a == 240 and b < 144:
                return 0
            if a == 244 and b > 143:
                return 0
            i = i+4
        else:
            return 0
    return 1

def emit(o:mutbuf,w:mutbuf,value:u64) -> u64:
    at = get(w,0)
    if at < OUTPUT_BYTES:
        store(o,at,value)
        put(w,0,at+1)
    else:
        put(w,0,OUTPUT_BYTES+1)
    return 0

def quoted(s:readbuf,o:mutbuf,w:mutbuf,start:u64,size:u64) -> u64:
    emit(o,w,34)
    i = 0
    while i < size:
        value = byte(s,start+i)
        if value == 34 or value == 92:
            emit(o,w,92)
            emit(o,w,value)
        elif value < 32:
            emit(o,w,92)
            if value == 8:
                emit(o,w,98)
            elif value == 9:
                emit(o,w,116)
            elif value == 10:
                emit(o,w,110)
            elif value == 12:
                emit(o,w,102)
            elif value == 13:
                emit(o,w,114)
            else:
                emit(o,w,117)
                emit(o,w,48)
                emit(o,w,48)
                emit(o,w,48+value//16)
                digit = value%16
                if digit < 10:
                    emit(o,w,48+digit)
                else:
                    emit(o,w,87+digit)
        else:
            emit(o,w,value)
        if get(w,0) > OUTPUT_BYTES:
            return 0
        i = i+1
    emit(o,w,34)
    return 0

def decimal(o:mutbuf,w:mutbuf,value:u64) -> u64:
    if value == 0:
        emit(o,w,48)
        return 0
    count = 0
    while value != 0:
        store(w,128+count,48+value%10)
        value = value//10
        count = count+1
    while count != 0:
        count = count-1
        emit(o,w,byte(w,128+count))
    return 0

def take(s:readbuf,at:u64) -> u64:
    value = 0
    i = 0
    while i < 8:
        value = value | (byte(s,at+i) << (i*8))
        i = i+1
    return value

def get(w:mutbuf,at:u64) -> u64:
    value = 0
    i = 0
    while i < 8:
        value = value | (byte(w,at+i) << (i*8))
        i = i+1
    return value

def put(w:mutbuf,at:u64,value:u64) -> u64:
    i = 0
    while i < 8:
        store(w,at+i,(value >> (i*8)) & 255)
        i = i+1
    return 0
'''

LITERALS = {
    'active': b'{"active":',
    'completed': b',"completed":',
    'contains_and_coverage': b',"contains_parameters_or_output":false,"coverage":"metadata_retained_at_archive_introduction_and_subsequent_admitted_requests"',
    'failed': b',"failed":',
    'first': b',"first_accepted_unix_ms":',
    'last': b',"last_accepted_unix_ms":',
    'retention_schema_scope_semantics': b',"retention":"archive_metadata_not_evicted_with_hot_cache","schema":"hepta-private-usage-v1","scope":"same_verified_credential_or_native_session","semantics":"dispatch_observation_not_transport_delivery_or_business_success"',
    'tools': b',"tool_counts":{',
    'total': b'},"total_requests":',
    'unknown': b',"unknown":',
    'null': b'null',
}

def source_program():
    source = SOURCE
    for name, value in (('OUTPUT_BYTES', OUTPUT_BYTES), ('WORKSPACE_BYTES', WORKSPACE_BYTES),
                        ('PACKET_BYTES', PACKET_BYTES), ('MAGIC', MAGIC)):
        source = source.replace(name, str(value))
    for name, raw in LITERALS.items():
        source += f'\ndef text_{name}(o:mutbuf,w:mutbuf) -> u64:\n'
        for value in raw:
            source += f'    emit(o,w,{value})\n'
        source += '    return 0\n'
    return source

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError('author output must be absent')
    args.output.mkdir(parents=True, mode=0o700)
    pseudo = source_program()
    document = author_document(pseudo, 'request_usage_projection_v1')
    raw = render_assembly(document).encode()
    (args.output / 'request_usage_projection_v1.pseudo').write_text(pseudo)
    (args.output / 'request_usage_projection_v1.hepta').write_bytes(raw)
    report = dict(schema='hepta.usage-projection.author.v1',
                  source=dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()),
                  author_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  functions=len(document['functions']), output_bytes=OUTPUT_BYTES,
                  workspace_bytes=WORKSPACE_BYTES, packet_bytes=PACKET_BYTES,
                  original_io_and_final_fences_retained=True,
                  native_executed=False, current_public_route_registered=False,
                  whole_runtime_replaced=False)
    (args.output / 'author.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(report, sort_keys=True), flush=True)

if __name__ == '__main__':
    main()
