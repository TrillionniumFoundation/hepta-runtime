"""Private input component layout; the accepted receiver owns the shared workspace."""
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
def base_layout():
    path=ROOT/"authoring/stream_handoff_native/layout.py"
    module=ModuleType("receiver_layout")
    module.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),"exec"),module.__dict__)
    return module
STATE=("I_PHASE","I_FD","I_CLOSED","I_CLOSE_PENDING","I_ID_LEN","I_DATA_LEN","I_SCAN_OFF","I_SCAN_LIMIT",
       "I_CHUNK_LEN","I_CHUNK_POS","I_LINE_LEN","I_MATCH","I_OLD_STATE","I_OLD_WRITTEN",
       "I_WRITE_OFF","I_LINE_OFF","I_LINE_SIZE","I_DEADLINE","I_APPEND_KIND","I_ERROR",
       "I_REUSED","I_CODEC_LEN","I_SIGPIPE_READY","I_CREATED","I_RETURN","I_INITIALIZED",
       "I_CLOSE_RESULT","I_OPERATION","I_POISON","I_DIRTY","I_CURRENT_STATE","I_EXPECT_SIZE")
EXTRA=dict(I_ID=2270000,I_DIGEST=2270144,I_DATA=2270208,I_CODEC=2340000,I_CHUNK=2480000,
           I_LINE=2485000,I_JJSON=2490000,I_RECORD=2495000,I_STAT_A=2497000,I_STAT_B=2497144,
           I_MAX_LINE=1024,I_CHUNK_CAP=4096,I_CODEC_MAGIC=int.from_bytes(b"HRCODEC1","little"))
TEXT={
 "I_K_REQUEST_ID":b"request_id","I_K_DATA":b"data_base64","I_K_SHA":b"sha256",
 "I_K_LENGTH":b"length","I_K_STATE":b"state","I_K_WRITTEN":b"bytes_written",
 "I_V_WRITE":b'"write"',"I_V_CLOSE":b'"close"',"I_V_INTENT":b'"intent"',
 "I_V_CONFIRMED":b'"confirmed"',"I_V_PARTIAL":b'"partial_or_uncertain"',
 "I_T_LENGTH":b'{"length":',"I_T_ID":b',"request_id":"',"I_T_SHA":b'","sha256":"',
 "I_T_STATE":b'","state":',"I_T_WRITTEN":b',"bytes_written":',
 "I_T_REUSED":b',"reused":',"I_T_END":b'}\n',
 "I_T_CLOSE":b'{"state":"input_closed","session_id":"',
 "I_E_CLOSED":b'{"error":"stream input is closed or not accepted"}',
 "I_E_REQUEST":b'{"error":"invalid bounded input request"}',
 "I_E_DIFFERENT":b'{"error":"input request ID reused with different bytes"}',
 "I_E_JOURNAL":b'{"error":"input journal outcome uncertain; retain the same request identity"}',
 "I_E_WRITE":b'{"error":"input outcome uncertain; retain the same request identity"}',
 "I_E_CLOSE":b'{"error":"input close outcome uncertain; do not reuse a numeric descriptor"}'
}
def constants():
    base=base_layout()
    result=base.constants()
    result.update({name:3200+i*8 for i,name in enumerate(STATE)})
    result.update(EXTRA)
    cursor=max(base.constants()[k]+((len(v)+7)//8)*8 for k,v in base.LITERALS.items())
    for name,raw in TEXT.items():
        result[name]=cursor+8
        cursor+=8+((len(raw)+7)//8)*8
    assert cursor<result["PROC_STAT_A"]
    assert max(result[k] for k in STATE)<3520
    return result
def pool_source():
    result=["def input_literals(w:mutbuf) -> u64:"]
    for name,raw in TEXT.items():
        at=constants()[name]
        result.append(f"    put(w,{at-8},{len(raw)})")
        for offset in range(0,len(raw),8):
            result.append(f"    put(w,{at+offset},{int.from_bytes(raw[offset:offset+8],'little')})")
    result.append("    return 0")
    return "\n".join(result)
def assembly_layout():
    return "\n".join(f".equ {k},{v}" for k,v in constants().items())+"\n"
