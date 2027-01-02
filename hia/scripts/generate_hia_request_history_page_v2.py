"""Author request-history pages and trusted ownership metadata in HIA.

The original private store, directory admission and ACTIVE observation remain
external owners. HIA decides request admission, owner/cursor/page selection,
the ordered ACTIVE requests, state projection and every successful result byte.
The scope word comes from the resolved server OwnerScope, never tool parameters.
Modes 0, 1 and 2 retain raw internal output, native-session metadata and verified
credential metadata respectively. This source does not authenticate credentials.
No malformed/native failure can select the former successful Rust algorithm.
"""
import argparse
import hashlib
import json
from pathlib import Path
from hepta.hia_agent_assembly import render_assembly
from tools.generate_hia_mcp_service import document as author_document

MAX_GLOBAL = 512
MAX_OWNER = 128
MAX_PAGE = 32
ROW_BYTES = 256
FRAME_BYTES = 32 + MAX_GLOBAL * ROW_BYTES
WORKSPACE_BYTES = 4096 + FRAME_BYTES
OUTPUT_BYTES = 65536
PACKET_MAGIC = int.from_bytes(b"HHISP002", "little")
STATE_MAGIC = int.from_bytes(b"HHISST02", "little")
NONE = (1 << 64) - 1

SOURCE = r'''
def advance(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(w) < WORKSPACE_BYTES or length(o) < OUTPUT_BYTES:
        return 17
    if length(s) < 16:
        return 16
    if take(s,0) != PACKET_MAGIC:
        return 16
    operation = take(s,8)
    if operation == 0:
        if get(w,0) != 0:
            return 16
        return history_admit(s,w)
    if get(w,0) != STATE_MAGIC or get(w,112) > 2:
        return 16
    if operation == 1:
        if get(w,8) != 1:
            return 16
        return history_load(s,o,w)
    if operation == 2:
        if length(s) != 24:
            return 16
        if get(w,8) != 2 or take(s,16) > 1:
            return 16
        count = get(w,64)
        position = get(w,56)
        total = get(w,48)
        if count > 32 or position >= count or total > 512:
            return 16
        index = get(w,256+position*8)
        if index >= total or index != get(w,32):
            return 16
        row = 4128+index*256
        if get(w,row+200) != 0:
            return 16
        state = 0
        if take(s,16) == 1:
            state = 3
        put(w,8,3)
        result = widen(history_row(o,w,row,state))
        if result != 0 or get(w,8) == 5:
            return result
        return history_continue(o,w)
    return 16

def history_admit(s:readbuf,w:mutbuf) -> u32:
    if length(s) != 192:
        return 16
    owner_size = take(s,16)
    present = take(s,24)
    cursor_size = take(s,32)
    limit = take(s,40)
    limit_present = take(s,48)
    scope = take(s,56)
    if present > 1 or limit_present > 1 or scope > 2:
        return 16
    if (present == 0 and cursor_size != 0) or limit > 65535 or (limit_present == 0 and limit != 0):
        return 16
    put(w,0,STATE_MAGIC)
    put(w,24,0)
    if history_id(s,64,owner_size) == 0:
        return history_failure(w,10)
    if limit_present == 0:
        limit = 32
    if limit < 1 or limit > 32:
        return history_failure(w,11)
    if present == 1 and history_id(s,128,cursor_size) == 0:
        return history_failure(w,11)
    history_copy_input(s,w,64,128,64)
    if present == 1:
        history_copy_input(s,w,128,192,64)
    put(w,80,limit)
    put(w,88,present)
    put(w,112,scope)
    put(w,8,1)
    put(w,16,1)
    put(w,40,0)
    return 0

def history_load(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s) < 32:
        return 16
    count = take(s,16)
    if count > 512 or take(s,24) != 0 or length(s) != 32+count*256:
        return 16
    i = 0
    while i < count:
        row = 32+i*256
        size = take(s,row+192)
        if history_id(s,row,64) == 0 or history_id(s,row+64,64) == 0:
            return 16
        if size < 1 or size > 64 or take(s,row+200) > 2 or take(s,row+224) > 1:
            return 16
        j = 0
        while j < 64:
            point = byte(s,row+128+j)
            if j < size:
                if (point < 97 or point > 122) and point != 95:
                    return 16
            elif point != 0:
                return 16
            j = j+1
        if take(s,row+224) == 0 and take(s,row+232) != 0:
            return 16
        if take(s,row+240) != 0 or take(s,row+248) != 0:
            return 16
        i = i+1
    history_copy_input(s,w,0,4096,length(s))
    put(w,48,count)
    put(w,56,0)
    put(w,64,0)
    put(w,72,0)
    put(w,104,length(s))
    found = 1
    if get(w,88) == 1:
        found = 0
    i = 0
    while i < count:
        row = 4128+i*256
        if history_same(w,128,row+64,64) != 0:
            if found == 0:
                if history_same(w,192,row,64) != 0:
                    found = 1
            else:
                selected = get(w,64)
                if selected < get(w,80):
                    put(w,256+selected*8,i)
                    put(w,64,selected+1)
                else:
                    put(w,72,1)
        i = i+1
    if found == 0:
        return history_failure(w,12)
    scope = get(w,112)
    if scope == 0:
        at = text_prefix(o,0)
    else:
        at = text_scoped_prefix(o,0)
        at = history_scope_boolean(o,at,scope)
        at = text_cross_session(o,at)
        at = history_scope_boolean(o,at,scope)
        at = text_history_next(o,at)
    count = get(w,64)
    if get(w,72) == 1 and count != 0:
        row = 4128+get(w,256+(count-1)*8)*256
        store(o,at,34)
        at = history_copy_output(w,o,row,at+1,64)
        store(o,at,34)
        at = at+1
    else:
        at = text_null(o,at)
    if scope != 0:
        at = text_ownership(o,at)
        at = history_scope_name(o,at,scope)
    at = text_requests(o,at)
    put(w,96,at)
    put(w,8,3)
    return history_continue(o,w)

def history_continue(o:mutbuf,w:mutbuf) -> u32:
    count = get(w,64)
    position = get(w,56)
    total = get(w,48)
    if count > 32 or position > count or total > 512 or get(w,8) != 3:
        return 16
    while position < count:
        index = get(w,256+position*8)
        if index >= total:
            return 16
        row = 4128+index*256
        state = get(w,row+200)
        if state > 2:
            return 16
        put(w,32,index)
        if state == 0:
            put(w,8,2)
            put(w,16,2)
            put(w,24,0)
            return 0
        result = widen(history_row(o,w,row,state))
        if result != 0 or get(w,8) == 5:
            return result
        position = get(w,56)
    at = get(w,96)
    if at > OUTPUT_BYTES-1024:
        return 16
    scope = get(w,112)
    if scope == 0:
        at = text_suffix(o,at)
    else:
        at = text_scoped_retention(o,at)
        at = history_scope_name(o,at,scope)
        at = text_scoped_semantics(o,at)
    put(w,24,at)
    put(w,16,3)
    put(w,8,4)
    return 0

def history_row(o:mutbuf,w:mutbuf,row:u64,state:u64) -> u32:
    at = get(w,96)
    position = get(w,56)
    if at > OUTPUT_BYTES-1024 or state > 3 or position >= get(w,64):
        return 16
    if get(w,row+216) != 0:
        return history_failure(w,13)
    if position != 0:
        store(o,at,44)
        at = at+1
    at = text_row_time(o,at)
    at = history_decimal(o,w,at,get(w,row+208))
    at = text_row_elapsed(o,at)
    if get(w,row+224) == 1:
        at = history_decimal(o,w,at,get(w,row+232))
    else:
        at = text_null(o,at)
    at = text_row_id(o,at)
    at = history_copy_output(w,o,row,at,64)
    at = text_row_state(o,at)
    if state == 0:
        at = text_unknown(o,at)
    elif state == 1:
        at = text_completed(o,at)
    elif state == 2:
        at = text_failed(o,at)
    else:
        at = text_accepted(o,at)
    at = text_row_tool(o,at)
    at = history_copy_output(w,o,row+128,at,get(w,row+192))
    at = text_row_end(o,at)
    put(w,96,at)
    put(w,56,position+1)
    return 0

def history_scope_boolean(o:mutbuf,at:u64,scope:u64) -> u64:
    if scope == 2:
        return text_true(o,at)
    return text_false(o,at)

def history_scope_name(o:mutbuf,at:u64,scope:u64) -> u64:
    if scope == 2:
        return text_credential_scope(o,at)
    return text_session_scope(o,at)

def widen(value:u32) -> u64:
    return value

def history_failure(w:mutbuf,code:u64) -> u32:
    put(w,8,5)
    put(w,16,4)
    put(w,24,0)
    put(w,40,code)
    return 0

def history_id(s:readbuf,at:u64,size:u64) -> u64:
    if size != 64:
        return 0
    i = 0
    while i < 64:
        point = byte(s,at+i)
        if (point < 48 or point > 57) and (point < 97 or point > 102):
            return 0
        i = i+1
    return 1

def history_same(w:mutbuf,left:u64,right:u64,size:u64) -> u64:
    i = 0
    while i < size:
        if byte(w,left+i) != byte(w,right+i):
            return 0
        i = i+1
    return 1

def history_copy_input(s:readbuf,w:mutbuf,source:u64,target:u64,size:u64) -> u64:
    i = 0
    while i < size:
        store(w,target+i,byte(s,source+i))
        i = i+1
    return target+size

def history_copy_output(w:mutbuf,o:mutbuf,source:u64,target:u64,size:u64) -> u64:
    i = 0
    while i < size:
        store(o,target+i,byte(w,source+i))
        i = i+1
    return target+size

def history_decimal(o:mutbuf,w:mutbuf,at:u64,value:u64) -> u64:
    if value == 0:
        store(o,at,48)
        return at+1
    count = 0
    while value != 0:
        store(w,1024+count,48+value%10)
        value = value//10
        count = count+1
    while count != 0:
        count = count-1
        store(o,at,byte(w,1024+count))
        at = at+1
    return at

def take(s:readbuf,at:u64) -> u64:
    result = 0
    i = 0
    while i < 8:
        result = result | (byte(s,at+i) << (i*8))
        i = i+1
    return result

def get(w:mutbuf,at:u64) -> u64:
    result = 0
    i = 0
    while i < 8:
        result = result | (byte(w,at+i) << (i*8))
        i = i+1
    return result

def put(w:mutbuf,at:u64,value:u64) -> u64:
    i = 0
    while i < 8:
        store(w,at+i,(value >> (i*8)) & 255)
        i = i+1
    return 0
'''

LITERALS = {
    "prefix": b'{"automatic_operation_retry":false,"cross_session_resume":false,"history_is_live":true,"next_after_id":',
    "scoped_prefix": b'{"authenticated_chatgpt_caller_isolation":false,"automatic_operation_retry":false,"credential_metadata_resume":',
    "cross_session": b',"cross_session_resume":',
    "history_next": b',"history_is_live":true,"next_after_id":',
    "ownership": b',"ownership_scope":',
    "scoped_retention": b'],"retention":{"global":512,"per_owner":128},"session_scope":',
    "scoped_semantics": b',"status_semantics":"native_request_dispatch_observation_not_side_effect_delivery_or_business_success"}',
    "credential_scope": b'"authenticated_private_operator_credential"',
    "session_scope": b'"native_mcp_session_only"',
    "true": b'true',
    "false": b'false',
    "requests": b',"requests":[',
    "suffix": b'],"retention":{"global":512,"per_session":128},"session_scope":"native_mcp_session_only","status_semantics":"native_request_dispatch_observation_not_side_effect_delivery_or_business_success"}',
    "row_time": b'{"accepted_unix_ms":',
    "row_elapsed": b',"elapsed_ms":',
    "row_id": b',"request_id":"',
    "row_state": b'","state":',
    "row_tool": b',"tool_name":"',
    "row_end": b'"}',
    "null": b"null",
    "unknown": b'"unknown"',
    "completed": b'"completed"',
    "failed": b'"failed"',
    "accepted": b'"accepted"',
}

def source_program():
    source = SOURCE
    for name, value in (("WORKSPACE_BYTES", WORKSPACE_BYTES), ("OUTPUT_BYTES", OUTPUT_BYTES),
                        ("PACKET_MAGIC", PACKET_MAGIC), ("STATE_MAGIC", STATE_MAGIC)):
        source = source.replace(name, str(value))
    for name, raw in LITERALS.items():
        source += f"\ndef text_{name}(o:mutbuf,at:u64) -> u64:\n"
        for index, value in enumerate(raw):
            source += f"    store(o,at+{index},{value})\n"
        source += f"    return at+{len(raw)}\n"
    return source

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("author output must be a fresh directory")
    args.output.mkdir(parents=True)
    pseudo = source_program()
    document = author_document(pseudo, "request_history_page_v2")
    raw = render_assembly(document).encode()
    (args.output / "request_history_page_v2.pseudo").write_text(pseudo)
    (args.output / "request_history_page_v2.hepta").write_bytes(raw)
    report = {
        "schema": "hepta.request-history-page.author.v2",
        "scope_modes": {"0": "internal_raw", "1": "native_mcp_session_only",
                        "2": "authenticated_private_operator_credential"},
        "scope_input_owner": "resolved server OwnerScope; absent from caller parameters",
        "successful_scope_json_owned_by_hia": True,
        "rust_consumer_integrated": False,
        "source": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "author_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "functions": len(document["functions"]),
        "max_global_records": MAX_GLOBAL, "max_page_records": MAX_PAGE,
        "row_bytes": ROW_BYTES, "workspace_bytes": WORKSPACE_BYTES, "output_bytes": OUTPUT_BYTES,
        "ordered_selected_unknown_observation": True,
        "original_store_and_active_owners_retained": True,
        "selected_wide_u128_refusal_retains_original_diagnostic_carrier": True,
        "native_executed": False, "whole_runtime_replaced": False,
    }
    (args.output / "author.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)

if __name__ == "__main__":
    main()
