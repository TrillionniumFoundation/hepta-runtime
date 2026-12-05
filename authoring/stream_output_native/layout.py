"""Output-only HIA state and closed effect ABI; disjoint from input and receiver."""
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
BASE=HERE.parent/"stream_handoff_native/layout.py"
module=ModuleType("stream_receiver_layout")
module.__file__=str(BASE)
exec(compile(BASE.read_bytes(),str(BASE),"exec"),module.__dict__)
BASE_CONSTANTS=module.constants()
HEAD=("O_PHASE","O_INITIALIZED","O_ROLE","O_OUT_LOG","O_ERR_LOG","O_OUT_EOF","O_ERR_EOF",
      "O_ERROR","O_COUNT","O_WRITTEN","O_DEADLINE","O_APP_CURSOR","O_APP_END","O_ALIVE",
      "O_FINAL_FD","O_FINAL_SIZE","O_FINAL_OFFSET","O_COMPLETED_MS","O_PUBLISHED",
      "O_DONE","O_OUT_SIZE","O_ERR_SIZE","O_TEMP_OWNED","O_FINAL_ATTEMPT",
      "O_REQUEST_MODE","O_S_PHASE","O_S_RESULT","O_S_CURSOR","O_S_END","O_S_ALIVE",
      "O_RESPONSE_PTR","O_RESPONSE_SIZE","O_S_AT","O_S_COUNT","O_S_ERROR","O_S_OUT_SIZE","O_S_ERR_SIZE","O_S_LAST_ALIVE")
CONSTANTS={**BASE_CONSTANTS,**{name:3520+i*8 for i,name in enumerate(HEAD)}}
CONSTANTS.update(I_CLOSED=3216,O_BUFFER=2800000,O_FINAL=3000000,O_READ=3200000,
 O_FINAL_CAP=131072,O_S_DATA=3300000,O_S_OUTPUT=3400000,O_OUT_STAT=3600000,O_ERR_STAT=3600160,O_STAT=3600320,O_POST=3600480,
 O_TEMP_STAT=3600640,O_FINAL_STAT=3600800,O_LITERALS=3800000,O_RESULT_MAGIC=int.from_bytes(b"HIOUTOR1","little"))
LITERALS={
 "O_T_BEGIN":b'{"all_applications_alive":false,"application_identities":',
 "O_T_STATUS":b',"application_status":[',
 "O_T_APP":b'{"alive":false,"identity":',
 "O_T_TIME":b'],"completed_unix_ms":',
 "O_T_OWNER":b',"output_complete":true,"owner_accepted":true,"owner_identity":',
 "O_T_RECEIVER":b',"receiver_identity":',
 "O_T_SESSION":b',"session_id":"',
 "O_T_STDERR":b'","state":"exited","stderr_available":',
 "O_T_STDIN":b',"stderr_eof":true,"stdin_closed":',
 "O_T_STDOUT":b',"stdout_available":',
 "O_T_END":b',"stdout_eof":true}\n',
 "O_T_S_BEGIN":b'{"all_applications_alive":',
 "O_T_S_IDS":b',"application_identities":',
 "O_T_S_STATUS":b',"application_status":',
 "O_T_S_OWNER":b',"output_complete":false,"owner_accepted":',
 "O_T_S_OWNER_ID":b',"owner_identity":',
 "O_T_S_STATE_ACCEPT":b'","state":"accepted","stderr_available":',
 "O_T_S_STATE_WAIT":b'","state":"waiting_for_owner","stderr_available":',
 "O_T_S_ERR_EOF":b',"stderr_eof":',
 "O_T_S_STDIN":b',"stdin_closed":',
 "O_T_S_OUT":b',"stdout_available":',
 "O_T_S_OUT_EOF":b',"stdout_eof":',
 "O_T_S_ERROR":b',"capture_error":"archive_capture_uncertain"',
 "O_T_S_OBS_ERROR":b',"application_observation_uncertain":true',
 "O_T_S_ITEM":b'{"alive":',
 "O_T_S_IDENT":b',"identity":',
}
def constants():
 result=dict(CONSTANTS);cursor=result["O_LITERALS"]
 for name,raw in LITERALS.items():
  result[name]=cursor+8;cursor+=8+((len(raw)+7)//8)*8
 assert cursor<4000000
 return result
def pool_source():
 result=["def output_literals(w:mutbuf) -> u64:"]
 for name,raw in LITERALS.items():
  at=constants()[name];result.append(f"    put(w,{at-8},{len(raw)})")
  for offset in range(0,len(raw),8):
   result.append(f"    put(w,{at+offset},{int.from_bytes(raw[offset:offset+8],'little')})")
 result.append("    return 0")
 return "\n".join(result)
def assembly_layout():
 return "\n".join(f".equ {name},{value}" for name,value in constants().items())+"\n"
