"""One root-admitted real9093 cut +95 aggregate. No target work on import."""
from pathlib import Path
import ctypes
import json
import os
import resource
import sys
import time
import traceback
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT));sys.dont_write_bytecode=True
from io_support import need,read_file,read_pin,decode,digest
from closure_binding import KEY,check_inputs,check_imports,require_host
from evidence_stream import Evidence,PART_CAPS,LIMITS,TOTAL_CAP
from retained_binding import bind,ELF_SHA
from real_inputs import RealPlan,CUTS,FAMILIES,TOTAL
from host_buffers import HostBuffers
from float_environment import FloatEnvironment

START_CPU=0
START_WALL=time.monotonic_ns()
COUNTS={'plan_bind_intents':0,'plan_bind_returns':0,'retained_ELF_copy_intents':0,'retained_ELF_copy_returns':0,
 'ELF_load_intents':0,'ELF_load_returns':0,'target_intents':0,'target_returns':0,
 'cut_intents':0,'cut_returns':0,'aggregate_intents':0,'aggregate_returns':0,
 'cut_full480B_matches':0,'retained_projection_outputs_consumed':0,'aggregate_full_output_workspace_matches':0,
 'new_projection_target_calls':0,'new_inverse_target_calls':0,'new_row_constructor_calls':0,
 'reference_calls':0,'source_generation_assemble_verify_emit_link_calls':0,
 'old_qualification_calls':0,'direct_exported_helper_calls':0,'Actor_DP_solver_training_calls':0}
TIMES={'input_binding_cpu_ns':0,'input_binding_wall_ns':0,'byte_plan_cpu_ns':0,'byte_plan_wall_ns':0,
       'target_observation_envelope_cpu_ns':0,'target_observation_envelope_wall_ns':0,
       'actual_byte_retention_and_comparison_cpu_ns':0,'actual_byte_retention_and_comparison_wall_ns':0}
RUNTIME={};PENDING=None

def invoke(call,functions,host,environment,ev,plan):
    global PENDING
    caps=(544,1040) if call.entry=='cut' else (10400,128)
    with host.case(call.ordinal,call.entry,call.wire,*caps) as buffers:
        original,original_mxcsr=environment.get()
        configured,mode,requested=environment.case_environment(original,call.ordinal)
        fn=functions[call.entry]
        args=tuple(kind(value) for kind,value in zip(fn.argtypes,buffers.argv))
        need(COUNTS['target_intents']<TOTAL and COUNTS[call.entry+'_intents']<(CUTS if call.entry=='cut' else FAMILIES),
             'fixed real call caps')
        ev.event(5,call.ordinal,0xffffffff if call.state==(1<<64)-1 else call.state,call.coordinate)
        PENDING={'ordinal':call.ordinal,'entry':call.entry,'state':call.state,'coordinate':call.coordinate,
                 'native_may_have_started':False,'returned':False}
        returned=None;before=after=restored=None;before_mx=after_mx=restored_mx=None;call_error=None
        cpu0,wall0=time.process_time_ns(),time.monotonic_ns()
        try:
            environment.set(configured)
            before,before_mx=environment.get()
            need(before_mx==requested,'exact configured full RNE MXCSR')
            PENDING['native_may_have_started']=True
            COUNTS['target_intents']+=1;COUNTS[call.entry+'_intents']+=1
            returned=int(fn(*args))
            COUNTS['target_returns']+=1;COUNTS[call.entry+'_returns']+=1
            PENDING['returned']=True
            after,after_mx=environment.get()
        except BaseException as e:call_error=e
        finally:
            try:
                environment.set(original);restored,restored_mx=environment.get()
            except BaseException as e:
                if call_error is None:call_error=e
            cpu_ns=time.process_time_ns()-cpu0;wall_ns=time.monotonic_ns()-wall0
            TIMES['target_observation_envelope_cpu_ns']+=cpu_ns
            TIMES['target_observation_envelope_wall_ns']+=wall_ns
        begin_cpu,begin_wall=time.process_time_ns(),time.monotonic_ns()
        pages=tuple(mm[:] for mm in buffers.maps)
        # Actual bytes become durable BEFORE return, fenv or mathematical acceptance.
        position,bodies=ev.frame(call,returned,buffers,pages)
        semantic=False;passed=False;validation_error=None
        try:
            need(call_error is None and returned==0 and before_mx==after_mx and restored_mx==original_mxcsr,
                 'complete u64 return, full MXCSR preserve and exact caller restore')
            need(bodies[0]==call.wire,'full immutable input bytes unchanged')
            if call.entry=='cut':
                plan.accept_cut(call,bodies[1],bodies[2])
                COUNTS['cut_full480B_matches']+=1;COUNTS['retained_projection_outputs_consumed']+=1
            else:
                plan.accept_aggregate(call,bodies[1],bodies[2])
                COUNTS['aggregate_full_output_workspace_matches']+=1
            semantic=True;passed=True
        except BaseException as e:validation_error=e
        ev.call_record(call,returned,(before,after,original,restored),
                       (before_mx,after_mx,original_mxcsr,restored_mx),cpu_ns,wall_ns,passed,semantic,position)
        ev.event(6,call.ordinal,0xffffffff if call.state==(1<<64)-1 else call.state,call.coordinate)
        TIMES['actual_byte_retention_and_comparison_cpu_ns']+=time.process_time_ns()-begin_cpu
        TIMES['actual_byte_retention_and_comparison_wall_ns']+=time.monotonic_ns()-begin_wall
        if validation_error is not None:raise validation_error
        PENDING=None

def main(p,ev):
    need(p['worker_file_limits']==LIMITS and p['worker_output_cap']==TOTAL_CAP,
         'frozen actual-size evidence envelope equals source constants')
    host_info=require_host(p,ROOT,ev.root)
    cpu,wall=time.process_time_ns(),time.monotonic_ns()
    ev.json('INPUT_BYTE_CHECK_BEFORE.json',check_inputs(p));ev.event(1)
    libc=ctypes.CDLL(None)
    env=FloatEnvironment(need,libc);RUNTIME['fenv']=env
    initial,mxcsr=env.get();env.require_default_controls(initial,mxcsr)
    ev.json('HOST_PROFILE_BEFORE.json',dict(host_info,fenv_hex=initial.hex(),mxcsr=mxcsr))
    binding=bind(p);ev.json('BINDING.json',binding)
    TIMES['input_binding_cpu_ns']=time.process_time_ns()-cpu
    TIMES['input_binding_wall_ns']=time.monotonic_ns()-wall
    need(COUNTS['plan_bind_intents']==0,'one fixed saved-byte plan')
    COUNTS['plan_bind_intents']+=1
    cpu,wall=time.process_time_ns(),time.monotonic_ns();plan=RealPlan(p)
    COUNTS['plan_bind_returns']+=1;RUNTIME['plan']=plan
    TIMES['byte_plan_cpu_ns']=time.process_time_ns()-cpu;TIMES['byte_plan_wall_ns']=time.monotonic_ns()-wall
    ev.event(2)
    COUNTS['retained_ELF_copy_intents']+=1
    elf=read_pin(p['elf']);need(len(elf)==71696 and digest(elf)==ELF_SHA,'qualified original image bytes')
    ev.put('midpoint_aggregate.so',elf);COUNTS['retained_ELF_copy_returns']+=1
    ev.event(3);COUNTS['ELF_load_intents']+=1
    library=ctypes.CDLL(str(ev.root/'midpoint_aggregate.so'),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    COUNTS['ELF_load_returns']+=1
    functions={}
    for entry,symbol in (('cut','wsp_midpoint_cut26'),('aggregate','wsp_rank_aggregate')):
        fn=getattr(library,symbol);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
        functions[entry]=fn
    ev.event(4)
    host=HostBuffers(need,libc);RUNTIME['host']=host
    for call in plan.cuts:invoke(call,functions,host,env,ev,plan)
    for family_index in range(FAMILIES):invoke(plan.aggregate(family_index),functions,host,env,ev,plan)
    need(COUNTS['target_intents']==COUNTS['target_returns']==9188 and
         COUNTS['cut_intents']==COUNTS['cut_returns']==9093 and
         COUNTS['aggregate_intents']==COUNTS['aggregate_returns']==95 and
         COUNTS['cut_full480B_matches']==COUNTS['retained_projection_outputs_consumed']==9093 and
         plan.accepted_cuts==9093 and plan.accepted_aggregates==95,'complete9188 exact call/actual join counts')
    need(host.allocations==host.closed_mappings==27564 and host.readonly_intents==host.readonly_returns==9188 and
         host.close_errors==[],'every3-map owned call completely closed')
    final,final_mx=env.get();env.require_default_controls(final,final_mx)
    need(env.counts()=={'fegetenv_intents':36754,'fegetenv_returns':36754,
                       'fesetenv_intents':18376,'fesetenv_returns':18376},'exact observed fenv counts')
    ev.json('HOST_PROFILE_AFTER.json',{'fenv_hex':final.hex(),'mxcsr':final_mx,'target_window_full_MXCSR':True})
    ev.json('PLAN_COUNTS.json',plan.counters)
    ev.json('IMPORTED_SOURCE_CLOSURE.json',check_imports(p))
    ev.json('INPUT_BYTE_CHECK_AFTER.json',check_inputs(p))
    need(read_file(ev.root/'midpoint_aggregate.so',71696,private=True)==elf,'same image after allcalls')
    ev.event(7)
    need(ev.events==18381 and ev.frames==ev.calls==9188 and ev.fallback_intents==0,'complete ordinary retained axis')
    need(all(ev.streams[n].written==size for n,size in PART_CAPS.items()),'all6 complete lossless raw parts')
    return {'passed':True,'new_cut_calls':9093,'new_aggregate_calls':95,
            'retained_projection_reuses_after_actual_full_input_match':9093,
            'all_319_by95_local_inner_outer_intervals_equal':True,
            'all95_global_intervals_and_witnesses_equal':True,'prior_empty_families_preserved':52,
            'empty_interval_is_valid_not_model_admission':True,
            'new_cut_workspaces_fully_retained':True,'new_cut_workspace_M_T_C_reference_recomputed':False,
            'new_aggregate_full_workspace_matches_saved_summary':True,
            'qualified_ELF_sha256':ELF_SHA,'native_external_imports':['abort','memset'],
            'native_memset_calls_instrumented':False,'source_path_implied_memset_calls':18376}

if __name__=='__main__':
    need(len(sys.argv)==4,'protocol SHA output')
    raw=read_file(sys.argv[1],1<<20,private=True);need(digest(raw)==sys.argv[2],'exact frozen protocol')
    p=decode(raw);need(p['key']==KEY and sys.argv[3]==p['worker_root'],'same frozen request')
    ev=Evidence(sys.argv[3],sys.argv[2])
    result={'schema':'hepta.real9093.cut95aggregate.result.v1','key':KEY,'protocol_sha256':sys.argv[2],'passed':False}
    try:result.update(main(p,ev))
    except BaseException as e:result.update(passed=False,error=repr(e),traceback=traceback.format_exc())
    finally:
        env=RUNTIME.get('fenv');host=RUNTIME.get('host');plan=RUNTIME.get('plan')
        result.update(counters=dict(COUNTS),pending=PENDING,operation_times=dict(TIMES),
          fenv_counts=None if env is None else env.counts(),buffer_counts=None if host is None else host.counts(),
          partial_plan_counts=None if plan is None else dict(plan.counters),
          worker_own_CPU_ns=time.process_time_ns()-START_CPU,worker_wall_ns=time.monotonic_ns()-START_WALL,
          timing_is_instrumented_and_nested=True,zero_timing_is_not_zero_cost=True,
          complete_planner_qualified=False,quality_admission=False,production_admission=False,
          live_MCP_supported=False,universal_machine_refinement_proved=False,
          original_cloud_UNKNOWN_unchanged=True,automatic_retry=False)
        snapshot=ev.finish();result['evidence_before_result']=snapshot
        if snapshot['poisoned'] or snapshot['open_failures'] or snapshot['close_or_readback_errors']:
            result['passed']=False
        try:
            pin=ev.json('RESULT.json',result);snapshot=ev.finish()
            ev.json('PACK_MANIFEST.json',dict(snapshot,result_passed=result['passed']))
            ev.finish()
        except BaseException as e:
            print(json.dumps({'passed':False,'terminal_error':repr(e),'counters':COUNTS}),flush=True)
            raise SystemExit(1)
        print(json.dumps({'passed':result['passed'],'result':pin,'counts':COUNTS},sort_keys=True),flush=True)
        raise SystemExit(0 if result['passed'] else 1)
