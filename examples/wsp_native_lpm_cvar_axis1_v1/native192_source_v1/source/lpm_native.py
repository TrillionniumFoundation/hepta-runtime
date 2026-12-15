# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""192 fixed-policy FFI calls; full u64 returns retained, no retries."""
import api
from common import need,record
from lpm_support import bump
from lpm_certificates import certify

class RecordingNative(api.NativeQ32DAG):
    def __init__(self,target,binding):
        super().__init__(target,binding);self.last=None
    def _call(self,source,size,output,output_size):
        self.last=None
        status=super()._call(source,size,output,output_size)
        self.last={"status":status,"input_after":bytes(source.raw[:size]),
                   "output":bytes(output.raw[:output_size])}
        return status

def invoke(native,p,index,output,c,check):
    check()
    need(index==c["native_call_intents"]==native.attempted_calls==
         native.returned_calls==c["native_call_returns"],"fixed next call, no unfinished prior call")
    extent=api.output_bytes(len(p["graph"].states));packet=p["packet"]
    need(record(packet)==p["packet_pin"],"prepared packet unchanged")
    bump(c,"native_call_intents")
    output.save("progress/call_%03d_INTENT.json"%index,{
       "world":p["world"],"law":p["law"],"objective":p["objective"],
       "call":index,"packet":p["packet_pin"],"output_bytes":extent,
       "native_intent_upper_bound":c["native_call_intents"],"automatic_retry":False})
    status=raw=None;failure=None
    try:status,raw,_=native.raw(packet,extent)
    except BaseException as exc:failure=exc
    c["native_call_returns"]=native.returned_calls
    snap=native.last
    if snap is not None:
        full=snap["status"]
        need(type(full) is int and 0<=full<1<<64,"full u64 return")
        rr=output.raw("private/call_%03d_output.bin"%index,snap["output"])
        same=snap["input_after"]==packet
        mutated=None if same else output.raw("private/call_%03d_mutated_input.bin"%index,snap["input_after"])
        output.save("progress/call_%03d_RETURN.json"%index,{
           "call":index,"world":p["world"],"law":p["law"],"objective":p["objective"],
           "full_uint64_status_decimal":str(full),"full_uint64_status_hex":hex(full),
           "expected_success_uint64":str(extent),"full_status_equal_to_extent":full==extent,
           "input_before":p["packet_pin"],"input_after":record(snap["input_after"]),
           "input_unchanged":same,"mutated_input_artifact":mutated,"output":rr,
           "wrapper_attempted":native.attempted_calls,"wrapper_returned":native.returned_calls,
           "wrapper_error_type":None if failure is None else type(failure).__name__})
    if failure is not None:raise failure
    need(snap is not None and status==extent==snap["status"] and raw==snap["output"]
         and snap["input_after"]==packet,"native returned full success and preserved input")
    decoded=api.decode_output(raw,p["graph"])
    need(tuple(decoded["chosen_action_rows"])==p["expected_choice_rows"],
         "all rows map to the pre-existing fixed AXIS1 policy")
    bump(c,"native_output_decodes");bump(c,"native_output_states",len(decoded["values_raw"]))
    bump(c,p["objective"]+"_calls");check()
    return decoded

def execute(plans,native,roots,output,c,check):
    need(len(plans)==192,"all plans frozen before any FFI call")
    reports=[]
    for index,p in enumerate(plans):
        decoded=invoke(native,p,index,output,c,check)
        report=certify(p,decoded,roots["1"][p["world"]+"/"+p["law"]],c,check)
        ref=output.save("private/call_%03d_CERTIFICATE.json"%index,report)
        reports.append(report)
        output.save("progress/call_%03d_CERTIFIED.json"%index,{
            "call":index,"world":p["world"],"law":p["law"],"objective":p["objective"],
            "certificate":ref,"counts":dict(c)})
    need(native.attempted_calls==native.returned_calls==192,"complete192 actual returns")
    return reports
