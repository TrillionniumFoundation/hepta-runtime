# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Six new pure domain-gate calls over authenticated historical evidence. No physical edit."""
import struct
from axis1_io import need,canonical,identity,sha,checked_read
from exact_q32 import u64,encode_interval,encode_risk,mathematical_verdict
import domain_contract as c

OPS=(c.INSPECT,c.PLAN,c.EDIT,c.VERIFY,c.ACCEPT,c.ROLLBACK)
OLD_SEQUENCE=(1,2,4,8,9,11)
OP_NAMES=("INSPECT","PLAN","EDIT","VERIFY","ACCEPT","ROLLBACK")
INITIAL=(1,1,0,0)
NAMESPACE="wsp-real-history-domain-consumption-20261215-5177-v1"

def get(raw,at):
    need(type(raw) is bytes and 0<=at and at+8<=len(raw),"complete state word")
    return struct.unpack_from("<Q",raw,at)[0]

def event(state,op,bindings,controller,risk,receipt):
    need(len(state)==1024 and len(bindings)==768 and len(controller)==800
         and type(receipt) is bytes and len(receipt)==32 and receipt!=bytes(32),"whole real event roles")
    out=bytearray(2048)
    if op==c.INSPECT:
        need(state==bytes(1024),"new isolated historical audit namespace")
        active,high,epoch,rev=INITIAL
        fields=(c.EVENT_MAGIC,1,op,0,0,active,epoch,rev,c.SCOPE,0,0,0,high,active,0,0)
    else:
        fields=(c.EVENT_MAGIC,1,op,get(state,16),get(state,24),get(state,32),
             get(state,48),get(state,56),c.SCOPE,0,0,get(state,64),get(state,40),get(state,72),0,0)
    out[:128]=b"".join(u64(v) for v in fields)
    out[128:896]=bindings;out[896:1696]=controller
    if op==c.VERIFY:
        need(type(risk) is bytes and len(risk)==192,"complete12 already outward-encoded intervals")
        out[1696:1760]=b"".join(u64(v) for v in (c.RISK_MAGIC,1,32,4,16,64,64,64))
        out[1760:1952]=risk
    else:need(risk is None,"risk evidence is only supplied at VERIFY")
    out[1952:1984]=receipt
    if op!=c.INSPECT:out[1984:2016]=state[960:992]
    need(out[2016:]==bytes(32),"all reserved event bytes zero")
    return bytes(out)

def expected(previous,packet,op,verdict):
    """Closed six-step historical acceptance oracle; not a general controller implementation."""
    header=list(struct.unpack_from("<12Q",previous))
    if op==c.ACCEPT and verdict!=c.PASS:
        return c.INVALID_TRANSITION,None
    if op==c.INSPECT:
        active,high,epoch,rev=INITIAL
        header=[c.STATE_MAGIC,1,c.INSPECTED,1,active,high,epoch,rev,0,active,c.UNVERIFIED,c.SCOPE]
    else:
        header[3]+=1
        if op==c.PLAN:header[2]=c.PLANNED;header[5]+=1;header[8]=header[5]
        elif op==c.EDIT:header[2]=c.EDITED
        elif op==c.VERIFY:
            header[2]=c.VERIFIED if verdict==c.PASS else c.ROLLBACK_REQUIRED;header[10]=verdict
        elif op==c.ACCEPT:
            header[2]=c.ACCEPTED;header[4]=header[8];header[6]+=1
        elif op==c.ROLLBACK:
            header[2]=c.RESTORED;header[5]+=1;header[4]=header[5];header[6]+=1;header[7]+=1
        else:raise ValueError("only fixed six original operations")
    out=bytearray(previous);out[:96]=b"".join(u64(v) for v in header)
    if op==c.INSPECT:out[128:896]=packet[128:896]
    out[896:928]=packet[896+608:896+640]
    out[960:992]=packet[1952:1984]
    if op==c.VERIFY:out[928:960]=packet[128+21*32:128+22*32]
    if op==c.ACCEPT:out[992:1024]=packet[128+9*32:128+10*32]
    if op in (c.INSPECT,c.ROLLBACK):out[992:1024]=packet[128+6*32:128+7*32]
    return 1024,bytes(out)

def replay(history,native,gate,binding_words,binding_ids,seal,out,check,budget):
    intervals=native["intervals"]
    risk,records=encode_risk(intervals)
    encoded=[encode_interval(row["lower"],row["upper"]) for row in intervals]
    classification=mathematical_verdict(encoded)
    verdict={"PASS":c.PASS,"FAIL":c.FAIL,"UNRESOLVED":c.UNRESOLVED}[classification]
    # Historical controller8 is a verified original five-gate PASS. An unresolved
    # new Q32 certificate cannot be promoted because the historical run accepted.
    need(get(history["controllers"][7],16)==c.C_P_VERIFIED,"verified original controller8")
    interval_pin=out.save("OUTWARD_INTERVALS.json",{"schema":"wsp-exact-outward-original-risk-v1",
      "intervals":intervals,"encoding":records,"mathematical_verdict":classification,
      "rounding":"exact floor/ceil; signed range before serialization; no float or modulo",
      "CVaR_upper_is_verified_true_value":True})
    authority=out.save("AUTHORITY.json",history["report"])
    native_proof=out.save("NATIVE192_HISTORY_AUDIT.json",native["report"])
    image_raw=checked_read(gate["path"],gate["image"],4*1024*1024)
    clone_pin=out.raw("private/qualified_owner_gate.so",image_raw)
    need(clone_pin==gate["image"],"exact qualified gate bytes copied to owned audit namespace")
    clone=out.root/"private/qualified_owner_gate.so"
    checked_read(clone,clone_pin,4*1024*1024)
    import ctypes
    library=ctypes.CDLL(str(clone))
    function=getattr(library,gate["entry"])
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
    function.restype=ctypes.c_uint64
    state=bytes(1024);last_return=None;rows=[]
    for ordinal,(op,old_sequence,name) in enumerate(zip(OPS,OLD_SEQUENCE,OP_NAMES,strict=True),1):
        check();need(budget["attempted"]==budget["returned"]==ordinal-1 and budget["pending"] is None,
                     "one closed prior native call before next")
        controller=history["controllers"][old_sequence-1]
        receipt_obj={"schema":"wsp-real-history-domain-event-receipt-v1","namespace":NAMESPACE,
          "ordinal":ordinal,"operation":name,"source_seal":seal,"original_controller_sequence":old_sequence,
          "original_controller":identity(controller),"original_controller_last_receipt":controller[608:640].hex(),
          "original_history_authority":authority,"native192_original_audit":native_proof,
          "all24_bindings_sha256":sha(binding_words),"outward_intervals":interval_pin,
          "previous_accepted_event_receipt":state[960:992].hex(),
          "previous_full_state":identity(state),"initial_audit_counters":list(INITIAL),
          "production_generation_claim":False,"physical_model_edit":False}
        receipt_raw=canonical(receipt_obj);receipt=bytes.fromhex(sha(receipt_raw))
        out.raw(f"private/call_{ordinal:02d}_RECEIPT.json",receipt_raw)
        packet=event(state,op,binding_words,controller,risk if op==c.VERIFY else None,receipt)
        status_expected,output_expected=expected(state,packet,op,verdict)
        source=ctypes.create_string_buffer(state,1024)
        evt=ctypes.create_string_buffer(packet,2048)
        output=ctypes.create_string_buffer(b"\xa5"*1024,1024)
        before=(source.raw,evt.raw,output.raw)
        intent={"ordinal":ordinal,"operation":name,"attempted_upper_bound":ordinal,
          "original_controller_sequence":old_sequence,"state_hex":state.hex(),"event_hex":packet.hex(),
          "output_before_hex":before[2].hex(),"expected_full_u64":str(status_expected),
          "previous_physical_return":last_return,"new_gate_image":gate["image"],
          "old_kernel_model_DP_calls":0,"no_retry":True}
        out.save(f"private/call_{ordinal:02d}_INTENT.json",intent)
        budget["attempted"]+=1;budget["pending"]=ordinal
        status=int(function(source,1024,evt,2048,output,1024))
        budget["returned"]+=1;budget["pending"]=None
        observed=output.raw
        returned={"ordinal":ordinal,"operation":name,"full_u64_status":str(status),
          "state_input_after_hex":source.raw.hex(),"event_input_after_hex":evt.raw.hex(),
          "output_after_hex":observed.hex(),"expected_output_hex":None if output_expected is None else output_expected.hex(),
          "inputs_unchanged":source.raw==before[0] and evt.raw==before[1],
          "expected_full_u64":str(status_expected),
          "output_exact":observed==(before[2] if output_expected is None else output_expected)}
        last_return=out.save(f"private/call_{ordinal:02d}_RETURN.json",returned)
        need(type(status) is int and 0<=status<(1<<64) and status==status_expected,
             "new gate full64 return must match exact source-derived expectation")
        need(returned["inputs_unchanged"] and returned["output_exact"],"complete native output/input readback")
        if status==1024:state=observed
        rows.append({"ordinal":ordinal,"operation":name,"original_controller_sequence":old_sequence,
          "full_u64_status":str(status),"returned_bytes":identity(observed),"state_after":identity(state),
          "event_receipt":sha(receipt_raw),"accepted_state_transition":status==1024})
    checked_read(gate["path"],gate["image"],4*1024*1024)
    checked_read(clone,clone_pin,4*1024*1024)
    check()
    need(budget=={"attempted":6,"returned":6,"pending":None}
         and get(state,16)==c.RESTORED and state[992:1024]==bytes.fromhex(binding_ids["parent_artifact"]),
         "complete six-return historical audit and parent-content identity")
    out.raw("FINAL_AUDIT_STATE.bin",state)
    return {"schema":"wsp-real-history-domain-consumption-result-v1","status":"COMPLETE_REAL_HISTORY_DOMAIN_CONSUMPTION",
      "historical_original_transaction_accepted_then_inverse":True,
      "new_Q32_interval_verdict":classification,"new_gate_historical_accept_allowed":verdict==c.PASS,
      "new_gate_historical_accept_refused":verdict!=c.PASS,
      "new_native_calls":6,"new_native_returns":6,"old_controller_calls":0,"old_patch_calls":0,
      "old_NDU_calls":0,"model_calls":0,"value_or_distribution_DP_calls":0,"training_calls":0,
      "new_physical_weight_edits":0,"new_production_writes":0,"original_scientific_gates_changed":False,
      "original192_native_outputs_consumed":True,"original11_controller_2patch_26ledger_consumed":True,
      "all24_bindings":binding_ids,"new_namespace_initial":list(INITIAL),
      "final_audit_header_unsigned64":list(map(str,struct.unpack_from("<12Q",state))),
      "fresh_audit_counter_not_actual_production_generation":True,
      "new_physical_crash_restore_or_durability_claim":False,
      "gate":gate["authority"],"calls":rows,"scope":"pure new-gate consumption of authenticated historical evidence"}
