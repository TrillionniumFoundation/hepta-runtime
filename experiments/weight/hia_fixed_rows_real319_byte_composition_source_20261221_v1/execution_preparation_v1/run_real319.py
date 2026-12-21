"""One new real319 constructor call and byte-only joins to completed native evidence.
No old numerical entry is imported or executed. The retained producer/state
bytes provide the expected output; this is not an independent arithmetic oracle.
"""
from pathlib import Path
import ctypes
import json
import os
import resource
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.dont_write_bytecode=True
from io_support import Evidence, need, decode, read_file, digest
from runtime_binding import KEY, check_inputs, check_imports, require_host
from host_buffers import HostBuffers, OFFSET
from float_environment import FloatEnvironment

TARGET="hia_fixed_q147_rows_v1"
START_CPU=time.process_time_ns()
START_WALL=time.monotonic_ns()
COUNTS={"history_intents":0,"history_returns":0,"saved_decoder_intents":0,
    "saved_decoder_returns":0,"saved_join_intents":0,"saved_join_returns":0,
    "ELF_load_intents":0,"ELF_load_returns":0,"target_intents":0,"target_returns":0,
    "libc_handle_acquisitions":0,"source_text_calls":0,"parse_calls":0,
    "verify_calls":0,"emit_calls":0,"link_calls":0,"reference_calls":0,
    "old36_calls":0,"old48_calls":0,"old18117_calls":0,"old9093_calls":0,
    "body_calls":0,"Actor_calls":0,"DP_calls":0,"training_calls":0}
TIMES={}
RUNTIME={}
PENDING=None

def timed(name,function,*args):
    before_c,before_w=time.process_time_ns(),time.monotonic_ns()
    try:
        return function(*args)
    finally:
        TIMES[name]={"CPU_ns":time.process_time_ns()-before_c,
                     "wall_ns":time.monotonic_ns()-before_w}

def budget():
    need(time.monotonic_ns()-START_WALL <= 55_000_000_000,"ordinary worker55s envelope")

def target_once(p,ev,saved):
    global PENDING
    need(COUNTS["ELF_load_intents"] == 0,"one retained ELF load")
    ev.event({"phase":"before_ELF_load","next_ELF_load_intent":1})
    COUNTS["ELF_load_intents"]+=1
    library=ctypes.CDLL(str(ev.root/"fixed_rows.so"),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    COUNTS["ELF_load_returns"]+=1
    function=getattr(library,TARGET)
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
    function.restype=ctypes.c_uint64
    ev.event({"phase":"ELF_load_returned","full_u64_return":True})
    host=HostBuffers(need,RUNTIME["libc"])
    RUNTIME["buffers"]=host
    environment=RUNTIME["fenv"]
    with host.case(0,saved["wire"],saved["trusted"],832016) as buffers:
        input_frame=buffers.initial_frame()
        expected_frame=buffers.expected_frame(saved["expected"])
        need(len(input_frame) == len(expected_frame) == 974912,"complete real319 frame sizes")
        input_pin=ev.put("00.input.frame",input_frame)
        expected_pin=ev.put("00.expected.frame",expected_frame)
        original,original_mxcsr=environment.get()
        configured,mode,requested_mxcsr=environment.case_environment(original,0)
        report={"ordinal":0,"state_count":319,"expected_return":0,"passed":False,
            "input_frame":input_pin,"expected_frame":expected_pin,
            "expected_kind":"serialized immutable original STATE output, no new reference",
            "valid_caller_rounding_mode":mode}
        call_args=tuple(buffers.argv)
        need(COUNTS["target_intents"] == 0,"one new actual real319 target")
        ev.event({"phase":"before_target","ordinal":0,"next_target_intent":1,
                  "all_file_metadata_clocks_and_parameters_outside_window":True})
        call_error=None
        before=after=restored=None
        before_mxcsr=after_mxcsr=restored_mxcsr=None
        returned=None
        PENDING={"ordinal":0,"native_may_have_started":False,"returned":False}
        started_c,started_w=time.process_time_ns(),time.monotonic_ns()
        try:
            environment.set(configured)
            before,before_mxcsr=environment.get()
            # Only integer bookkeeping and this preconstructed FFI call occur
            # between the two observations. No clock/stat/file/event operation.
            need(before_mxcsr == requested_mxcsr,"configured original masked RNE caller")
            PENDING["native_may_have_started"]=True
            COUNTS["target_intents"]+=1
            returned=int(function(*call_args))
            COUNTS["target_returns"]+=1
            PENDING["returned"]=True
            after,after_mxcsr=environment.get()
        except BaseException as error:
            call_error=error
            report["call_error"]=repr(error)
        finally:
            try:
                environment.set(original)
                restored,restored_mxcsr=environment.get()
            except BaseException as error:
                report["restore_error"]=repr(error)
                if call_error is None:
                    call_error=error
            TIMES["target_observation_envelope"]={
                "CPU_ns":time.process_time_ns()-started_c,
                "wall_ns":time.monotonic_ns()-started_w}
            report.update(return_u64=returned,high32=None if returned is None else returned>>32,
                fenv_original_hex=original.hex(),
                fenv_before_hex=None if before is None else before.hex(),
                fenv_after_hex=None if after is None else after.hex(),
                fenv_restored_hex=None if restored is None else restored.hex(),
                mxcsr_original=original_mxcsr,mxcsr_before=before_mxcsr,
                mxcsr_after=after_mxcsr,mxcsr_restored=restored_mxcsr)
            # Complete native pages are retained before accepting or joining.
            actual_frame=buffers.actual_frame()
            report["actual_frame"]=ev.put("00.actual.frame",actual_frame)
            report["whole_three_mappings_equal"]=actual_frame == expected_frame
            report["passed"]=bool(call_error is None and returned == 0 and
                report["high32"] == 0 and report["whole_three_mappings_equal"] and
                before_mxcsr == after_mxcsr and restored_mxcsr == original_mxcsr)
            ev.lines("CALL_RESULTS.jsonl",report)
            ev.event({"phase":"after_target","ordinal":0,"passed":report["passed"],
                      "target_returns":COUNTS["target_returns"]})
        need(report["passed"],"full real319 output/page/return/MXCSR gate")
        actual_output=bytes(buffers.maps[2][OFFSET:OFFSET+832016])
        need(actual_output == saved["expected"],"complete actual output copied unchanged")
        PENDING=None
    need(host.allocations == host.closed == 3 and host.readonly_intents ==
         host.readonly_returns == 2 and not host.close_errors,"all independent mappings closed")
    return actual_output,report

def main(p,ev,protocol_sha):
    host=require_host(p,ROOT,ev.root)
    before_inputs=timed("initial_full_input_SHA",check_inputs,p)
    ev.json("INPUT_BYTE_CHECK_BEFORE.json",before_inputs)
    ev.event({"phase":"all_inputs_checked","files":len(before_inputs)})
    COUNTS["libc_handle_acquisitions"]+=1
    RUNTIME["libc"]=ctypes.CDLL(None)
    RUNTIME["fenv"]=FloatEnvironment(need,RUNTIME["libc"])
    before,mxcsr=RUNTIME["fenv"].get()
    RUNTIME["fenv"].require_default_controls(before,mxcsr)
    ev.json("HOST_PROFILE_BEFORE.json",dict(host,fenv_hex=before.hex(),mxcsr=mxcsr))
    from provenance_binding import bind_history, PARENT, H48, WORLD, OLD_RESULT_SHA
    from saved_rows_adapter import bind_saved_rows
    from saved_native_join import join_all
    ev.event({"phase":"before_history_binding","next_history_intent":1})
    need(COUNTS["history_intents"] == 0,"one original source binding")
    COUNTS["history_intents"]+=1
    raw,groups,history,elf=timed("original_history_binding",bind_history,p)
    COUNTS["history_returns"]+=1
    ev.json("PROVENANCE.json",history)
    ev.put("fixed_rows.so",elf)
    ev.event({"phase":"history_bound","no_old_target_or_math":True})
    commitments=tuple(bytes.fromhex(v) for v in
        (PARENT,H48,WORLD,OLD_RESULT_SHA["all147"],protocol_sha))
    need(list(v.hex() for v in commitments[:4]) == p["first_four_commitments"],
         "five actual model/body/world/producer/new-contract bindings")
    ev.event({"phase":"before_saved_row_decode","next_saved_decoder_intent":1})
    need(COUNTS["saved_decoder_intents"] == 0,"one saved byte decoder")
    COUNTS["saved_decoder_intents"]+=1
    saved=timed("saved_STATE_byte_decode_and_serialization",bind_saved_rows,raw,commitments)
    COUNTS["saved_decoder_returns"]+=1
    ev.json("SOURCE_STATE_INDEX.json",saved["source_index"])
    ev.json("ADAPTER_COUNTS.json",saved["counts"])
    ev.event({"phase":"saved_row_decode_returned","states":319,"new_arithmetic_reference":False})
    budget()
    actual,call=target_once(p,ev,saved)
    budget()
    ev.event({"phase":"before_saved_native_join","next_saved_join_intent":1})
    need(COUNTS["saved_join_intents"] == 0,"one complete historical byte join")
    COUNTS["saved_join_intents"]+=1
    inverse,project,joined=timed("historical_native_byte_joins",join_all,saved,actual,
        saved["trusted"],tuple(groups["inverse18117"]["part_%02d"%i] for i in range(5)),
        tuple(groups["project9093"]["part_%02d"%i] for i in range(5)),
        {k:digest(groups[k]["protocol"]) for k in ("inverse18117","project9093")})
    COUNTS["saved_join_returns"]+=1
    ev.put("JOIN_INVERSE18117.bin",inverse)
    ev.put("JOIN_PROJECTION9093.bin",project)
    ev.json("JOIN_RESULT.json",joined)
    ev.event({"phase":"saved_native_join_returned","inverse_records":18117,
              "projection_records":9093,"old_native_calls_reexecuted":0})
    imported=check_imports(p)
    after,after_mxcsr=RUNTIME["fenv"].get()
    RUNTIME["fenv"].require_default_controls(after,after_mxcsr)
    need((after_mxcsr&0xFFC0) == (mxcsr&0xFFC0),"host default controls preserved")
    need(RUNTIME["fenv"].counts() == {"fegetenv_intents":6,"fegetenv_returns":6,
          "fesetenv_intents":2,"fesetenv_returns":2},"six real reads and two real sets")
    ev.json("HOST_PROFILE_AFTER.json",{"fenv_hex":after.hex(),"mxcsr":after_mxcsr,
             "claim":"whole MXCSR around target; full fenv bytes retained, no full32B equality claim"})
    ev.json("IMPORTED_SOURCE_CLOSURE.json",imported)
    ev.json("INPUT_BYTE_CHECK_AFTER.json",timed("final_full_input_SHA",check_inputs,p))
    need(digest(read_file(ev.root/"fixed_rows.so",38432,private=True)) ==
         p["row_elf"]["sha256"],"same retained ELF after the sole target")
    need(COUNTS["target_intents"] == COUNTS["target_returns"] == 1 and
         COUNTS["ELF_load_intents"] == COUNTS["ELF_load_returns"] == 1,
         "one actual target, no old target repeat")
    budget()
    ev.event({"phase":"worker_complete","counts":dict(COUNTS)})
    need(ev.event_rows == 12,"fixed complete successful event sequence")
    return {"passed":True,"state_count":319,"cache_rows":957,
        "new_target_calls":1,"all_constructor_output_bytes_match":True,
        "complete_saved_inverse_records_joined":18117,
        "complete_saved_projection_records_joined":9093,
        "all_historical_byte_joins_passed":joined["all_joined"],
        "actual_constructor_operation_count":{"RN64_multiply":45936,"RN64_add":46893},
        "adapter_counts":saved["counts"],"join_counts":joined,
        "ELF_sha256":p["row_elf"]["sha256"],"export":TARGET,
        "first_four_commitments":p["first_four_commitments"],"fifth_commitment":protocol_sha}

if __name__ == "__main__":
    need(len(sys.argv) == 4,"protocol, complete SHA, output root")
    protocol_raw=read_file(sys.argv[1],1<<20,private=True)
    need(digest(protocol_raw) == sys.argv[2],"exact frozen protocol")
    p=decode(protocol_raw)
    need(p["key"] == KEY and sys.argv[3] == p["worker_root"],"new task/output identity")
    ev=Evidence(Path(sys.argv[3]),p["worker_output_cap"]-p["terminal_reserve_bytes"],
                p["worker_file_limits"])
    result={"schema":"hepta.fixed-rows.real319.saved-composition-result.v1",
            "passed":False,"scientific_key":KEY,"protocol_sha256":sys.argv[2]}
    try:
        result.update(main(p,ev,sys.argv[2]))
    except BaseException as error:
        result.update(passed=False,error=repr(error),traceback=traceback.format_exc())
    finally:
        fenv=RUNTIME.get("fenv")
        buffers=RUNTIME.get("buffers")
        result.update(counts=dict(COUNTS),pending=PENDING,operation_times=dict(TIMES),
            fenv_counts=None if fenv is None else fenv.counts(),
            buffer_counts=None if buffers is None else buffers.counts(),
            worker_own_CPU_ns=time.process_time_ns()-START_CPU,
            worker_wall_ns=time.monotonic_ns()-START_WALL,
            completed_children_CPU_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+
                resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
            target_time_scope="observation envelope includes fenv setup/reads/restoration",
            zero_measured_duration_means_below_clock_resolution=True,
            old_scientific_calls_reexecuted=0,historical_evidence_composition_only=True,
            new_midpoint_N_native_qualification=False,new_global_aggregation_native=False,
            full_planner_native=False,live_MCP_supported=False,quality_admission=False,
            NDU_admission=False,production_admission=False,automatic_retry=False)
        try:
            result["evidence_before_terminal"]=ev.recheck()
        except BaseException as error:
            result["passed"]=False
            result["evidence_readback_error"]=repr(error)
            result["evidence_before_terminal"]={"objects":dict(ev.objects),
                "poisoned":sorted(ev.poisoned),"total_actual_written":ev.written,
                "event_rows":ev.event_rows}
        ev.total_cap=p["worker_output_cap"]
        try:
            ev.json("RESULT.json",result)
            snapshot=ev.recheck()
            ev.json("PACK_MANIFEST.json",dict(snapshot,result_passed=result["passed"]))
        except BaseException as error:
            print(json.dumps({"passed":False,"terminal_collection_error":repr(error),
                              "native_prefix":dict(COUNTS)},sort_keys=True),flush=True)
            raise SystemExit(1)
        print(json.dumps({"passed":result["passed"],"result":ev.objects["RESULT.json"],
                          "counts":COUNTS},sort_keys=True),flush=True)
        raise SystemExit(0 if result["passed"] else 1)
