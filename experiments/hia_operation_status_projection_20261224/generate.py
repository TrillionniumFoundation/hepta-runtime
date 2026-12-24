"""Author private, non-authoritative operation-status JSON projection for original admitted facts."""
from pathlib import Path
from hashlib import sha256
import json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'hia-train2-1399-review'))
from tools.generate_hia_artifact_publication import document
from hepta.hia_agent_assembly import render_assembly
from tools.generate_hia_mcp_reply import literal_writes
DIR=Path(__file__).resolve().parent
STATES=('unknown','queued','running','settling','completed','failed','cancelled_before_dispatch','cancelled_future')
TOOLS=('read_multiple_files','file_info','binary_read','process_status','process_read','process_wait','process_list','hardware_snapshot','service_status','network_inspect')
# serde_json original default map sorted by key; independently compare actual Rust original statements.
PARTS=(
 b'{"async_state":"',
 b'","audit_metadata_available":',
 b',"automatic_retry":false,"cancellation_does_not_prove_remote_effect_stopped":true,"delivery_proven":false,"early_return_async_start_supported":true,"execution_resume_after_restart":false,"operation_id":"',
 b'","original_payload_is_not_transport_delivery_proof":true,"owned_future_active":',
 b',"payload_available":',
 b',"remote_termination_confirmed":false,"result_state":"',
 b'","retention_max_original_bytes":1048576,"tool_name":"',
 b'"}')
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
 total=sum(map(len,PARTS))+64
 main=f'''
def status(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s) != 69:
        return 4294967293
    live = byte(s,0)
    durable = byte(s,1)
    audit = byte(s,2)
    available = byte(s,3)
    tool = byte(s,4)
    if live > 3 or durable > 4 or audit > 1 or available > 1 or tool > 9:
        return 4294967295
    i = 0
    while i < 64:
        p = byte(s,5+i)
        if (p < 48 or p > 57) and (p < 97 or p > 102):
            return 4294967295
        i = i + 1
    st = live
    active = 1
    if live == 0:
        active = 0
        if durable > 0:
            st = durable + 3
    size = {total} + length_state(st) + length_bool(audit) + length_bool(active) + length_bool(available) + length_result(available) + length_tool(tool)
    if length(o) < size:
        return 4294967294
    at = part0(o,0)
    at = emit_state(o,at,st)
    at = part1(o,at)
    at = emit_bool(o,at,audit)
    at = part2(o,at)
    i = 0
    while i < 64:
        store(o,at+i,byte(s,5+i))
        i = i + 1
    at = at + 64
    at = part3(o,at)
    at = emit_bool(o,at,active)
    at = part4(o,at)
    at = emit_bool(o,at,available)
    at = part5(o,at)
    at = emit_result(o,at,available)
    at = part6(o,at)
    at = emit_tool(o,at,tool)
    at = part7(o,at)
    return at
'''
 return main+'\n'+'\n'.join(emitter(f'part{i}',part) for i,part in enumerate(PARTS))+'\n'+variants('state',STATES)+'\n'+variants('bool',('false','true'))+'\n'+variants('result',('unavailable','stored_observed'))+'\n'+variants('tool',TOOLS)
if __name__=='__main__':
 raw=render_assembly(document(source(),'operation_status_projection')).encode()
 (DIR/'operation_status_projection.hepta').write_bytes(raw)
 print(len(raw),sha256(raw).hexdigest())
