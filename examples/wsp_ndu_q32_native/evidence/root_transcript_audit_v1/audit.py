"""Independent retained-transcript audit. No producer imports, compilation or native/model calls."""
from pathlib import Path
from fractions import Fraction as F
import base64
import hashlib
import io
import json
import struct
import sys
import time
import zipfile

S=1<<32
MAGIC=int.from_bytes(b"NDQ32V1\0","little")
PROTOCOL="368de19ce9f913fde9bb67cab8ddf3ec98525a6e0de0e557487ae3972952df74"
BINDING="f33a96f41729006e1cf922a9a2d4dc7cd346647fdc99fb2b1b0e6c284c8f8e68"
IMAGE="4b1e077d0b13da249beca8ca34aef00d180a2ca3c32b8e5a7b0274ed9d8c5920"
ENVELOPE="2b3e71e30e7de272ff5b12d69357691d62a22c13ad5dc80ab627fc014df48989"
ARCHIVE="d9e90e01c18470dfa996f6898e79ed2249b7e67e8db171b7c5a638d6e6763956"

def sha(data): return hashlib.sha256(data).hexdigest()
def need(ok,reason):
    if not ok: raise AssertionError(reason)
def save(path,value):
    with path.open("x") as f:
        json.dump(value,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
def decode(packet):
    need(len(packet)>=48,"header")
    magic,n,t,lo,hi,reserved=struct.unpack_from("<QQqqqQ",packet)
    need(magic==MAGIC and 1<=n<=512 and len(packet)==48+16*n and reserved==0,"valid header")
    need(lo<hi and lo<=t<=hi,"valid bounds")
    events=[struct.unpack_from("<qQ",packet,48+16*i) for i in range(n)]
    need(all(lo<=instant<=hi and 0<=g<=S for instant,g in events),"valid events")
    return n,t,lo,hi,events

def expected_invalid_status(packet,size):
    if len(packet)>8240 or size>8240: return 1<<32
    if size<32 or size>4120: return 0xffffffff
    if len(packet)<48 or len(packet)>8240: return 0xfffffffe
    magic,n,t,lo,hi,reserved=struct.unpack_from("<QQqqqQ",packet)
    if magic!=MAGIC: return 0xfffffffd
    if n<1 or n>512: return 0xfffffffc
    if len(packet)!=48+16*n: return 0xfffffffe
    if reserved: return 0xfffffffb
    if not lo<hi: return 0xfffffffa
    if not lo<=t<=hi: return 0xfffffff9
    for i in range(n):
        instant,g=struct.unpack_from("<qQ",packet,48+16*i)
        if not lo<=instant<=hi: return 0xfffffff8
        if g>S: return 0xfffffff7
    if size!=24+8*n: return 0xffffffff
    raise AssertionError("a supposedly invalid packet would be accepted")

def main():
    envelope_path,out=map(Path,sys.argv[1:3])
    out.mkdir(exist_ok=False)
    save(out/"ATTEMPT.json",{"schema":"q32-root-transcript-audit-attempt-v1",
         "source_sha256":sha(Path(__file__).read_bytes()),"envelope_sha256":ENVELOPE,
         "native_calls":0,"model_calls":0,"solver_calls":0,"attempts":1})
    started=time.monotonic()
    try:
        envelope_raw=envelope_path.read_bytes()
        need(sha(envelope_raw)==ENVELOPE,"envelope")
        envelope=json.loads(envelope_raw)
        archive_raw=base64.b64decode(envelope["archive_base64"],validate=True)
        need(len(archive_raw)==38672 and sha(archive_raw)==ARCHIVE,"archive")
        declared={r["path"]:r for r in envelope["manifest"]}
        need(len(declared)==11==len(envelope["manifest"]),"member cardinality")
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as z:
            names=z.namelist()
            need(len(names)==len(set(names))==11 and set(names)==set(declared),"exact archive set")
            need(z.testzip() is None,"CRC")
            data={}
            for name in names:
                raw=z.read(name);record=declared[name]
                need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"member "+name)
                data[name]=raw
        result=json.loads(data["qualification/RESULT.json"])
        need(result["status"]=="PASS" and result["source_protocol_sha256"]==PROTOCOL
             and result["build_binding_sha256"]==BINDING and result["native_image_sha256"]==IMAGE,
             "result binding")
        need(result["native_call_intents"]==result["native_calls_returned"]
             ==result["native_wrapper_attempted_calls"]==86,"counter equality")
        transcripts=[json.loads(line) for line in data["qualification/TRANSCRIPTS.jsonl"].splitlines()]
        ledger=[json.loads(line) for line in data["qualification/CALL_LEDGER.jsonl"].splitlines()]
        need(len(transcripts)==86 and len(ledger)==172 and len(result["cases"])==86,"complete traces")
        expected_count={"valid":62,"invalid":22,"alias":2};counts=dict.fromkeys(expected_count,0)
        exact_expected_digest=hashlib.sha256();largest=F(0);positions=0;projection_total=0
        for i,(trace,reported) in enumerate(zip(transcripts,result["cases"],strict=True),1):
            need(trace["case"]==reported["case"] and trace["kind"]==reported["kind"],"trace order")
            intent,returned=ledger[2*(i-1):2*i]
            packet=bytes.fromhex(trace["input_hex"])
            need(intent["phase"]=="intent" and intent["index"]==i
                 and intent["case"]==trace["case"] and intent["kind"]==trace["kind"]
                 and intent["input_sha256"]==sha(packet),"intent")
            need(returned["phase"]=="returned" and returned["index"]==i
                 and returned["case"]==trace["case"] and returned["completed_native_calls"]==i,"return")
            kind=trace["kind"];counts[kind]+=1
            if kind=="valid":
                n,t,lo,hi,events=decode(packet)
                raw=bytes.fromhex(trace["output_hex"])
                need(len(raw)==24+8*n,"output extent")
                observed_n,observed_projections=struct.unpack_from("<QQ",raw)
                observed=list(struct.unpack_from("<"+"q"*(n+1),raw,16))
                exact=[0]*(n+1);ideal=[F(0)]*(n+1)
                exact[n]=t;ideal[n]=F(t);projections=0
                for j in range(n-1,-1,-1):
                    instant,g=events[j]
                    # Python Fraction.__round__ is exact nearest-even, independent of producer limb/floor code.
                    total=instant+round(F(g*exact[j+1],S))
                    exact[j]=min(hi,max(lo,total))
                    projections+=int(exact[j]!=total)
                    ideal[j]=min(F(hi),max(F(lo),F(instant)+F(g,S)*ideal[j+1]))
                need(observed_n==n and observed_projections==projections and observed==exact,"exact words")
                expected=struct.pack("<QQ",n,projections)+struct.pack("<"+"q"*(n+1),*exact)
                need(raw==expected and trace["reference_output_sha256"]==sha(expected),"expected bytes")
                need(reported["input_sha256"]==sha(packet) and reported["output_sha256"]==sha(raw),"reported hashes")
                need(reported["projection_count"]==projections,"projection count")
                for j in range(n+1):
                    error=abs(F(observed[j])-ideal[j])/S
                    need(error<=F(n-j,2*S),"same-input clipped real-recursion bound")
                    largest=max(largest,error);positions+=1
                exact_expected_digest.update(struct.pack("<Q",len(expected)));exact_expected_digest.update(expected)
                projection_total+=projections
            elif kind=="invalid":
                status=expected_invalid_status(packet,trace["output_size"])
                need(trace["status"]==reported["status"]==reported["expected_status"]==status,"invalid status")
                need(trace["sentinel_unchanged"] is True and reported["sentinel_unchanged"] is True,"sentinel flag")
                need(trace["output_sha256"]==reported["output_sha256"]==
                     sha(bytes([0xa5])*trace["output_size"]),"invalid output digest")
            else:
                need(kind=="alias" and trace["output_offset"] in (0,8)
                     and trace["output_size"]==32 and len(packet)==64,"alias shape")
                need(trace["status"]==reported["status"]==reported["expected_status"]==4<<32,"alias status")
                need(trace["source_unchanged"] is True and reported["source_unchanged"] is True,"alias evidence")
        need(counts==expected_count,"kind totals")
        refusals=json.loads(data["qualification/HOST_REFUSALS.json"])
        need(refusals["count"]==8 and len(refusals["results"])==8
             and refusals["native_image_loaded"] is False and refusals["native_calls"]==0,"host refusal evidence")
        receipt=json.loads(data["transport/RECEIPT.json"])
        need(receipt["child_return_code"]==0 and receipt["timed_out"] is False,"operator completed")
        for key in ("compiler_calls","model_calls","solver_calls","checkpoint_reads","parameter_writes"):
            need(result[key]==0,"unexpected work "+key)
        summary={"schema":"q32-root-transcript-audit-v1","status":"PASS",
          "source_protocol_sha256":PROTOCOL,"build_binding_sha256":BINDING,
          "image_sha256":IMAGE,"archive_sha256":ARCHIVE,"archive_members_checked":11,
          "ledger_entries":len(ledger),"valid_native_transcripts":counts["valid"],
          "invalid_native_transcripts":counts["invalid"],"alias_native_transcripts":counts["alias"],
          "host_refusal_records":8,"value_positions_independently_checked":positions,
          "projection_count_total":projection_total,"every_output_word_matches_exact_Fraction_round":True,
          "all_position_rounding_bounds_verified_exactly":True,
          "expected_valid_output_sequence_sha256":exact_expected_digest.hexdigest(),
          "largest_error_float_diagnostic":float(largest),
          "largest_error_fraction_numerator_hex_sha256":sha(hex(largest.numerator).encode()),
          "largest_error_fraction_denominator_hex_sha256":sha(hex(largest.denominator).encode()),
          "largest_registered_root_bound":"1/16777216",
          "new_native_calls":0,"new_reference_case_generation":0,"model_calls":0,"solver_calls":0,
          "producer_code_imported":False,"audit_wall_seconds":time.monotonic()-started,
          "limits":"Read-only audit of retained observed transcripts; no native rerun, compiler proof, objective authentication or model-quality claim."}
        save(out/"ROOT_TRANSCRIPT_AUDIT.json",summary)
        print(json.dumps(summary,sort_keys=True))
    except BaseException as e:
        save(out/"FAILURE.json",{"status":"FAIL","error_type":type(e).__name__,
                               "error":str(e),"new_native_calls":0,"no_retry":True})
        raise

if __name__=="__main__": main()
