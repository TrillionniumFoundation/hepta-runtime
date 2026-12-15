"""Seventeen fixed pure-stdlib synthetic cases; no Hepta data, NumPy, solver, or process launch."""
import sys
sys.dont_write_bytecode = True
import argparse
from fractions import Fraction as F
from pathlib import Path
import time
from common import (Refusal, canonical, fresh_dir, pending_quality, pin_one_cpu,
                    regular_bytes, resource_limits, source_seal, wall_limit, write_json)
from exact import (DyadicSum, actual_delta, certify, count_simplex, first_tie_pass,
                   margins, mean_from_record, project_words, upper, valid_simplex)
from worker import cap_wins
from supervise import safe_to_continue, observed_by_acceptance_deadline

def rejected(function):
    try:
        function()
    except (Refusal, ValueError):
        return
    raise AssertionError("expected refusal")

def case_01():
    rows=[((0,F(1)),),((0,F(-1)),)]; rhs=[F(0),F(0)]
    def f(x): return min(F(1),min(margins(rows,rhs,[F(x)])))
    assert f(0)>=F(1,2)*f(-1)+F(1,2)*f(1)
    assert f(0)==0 and f(-1)==f(1)==-1

def case_02():
    r=certify([((0,F(1)),)],[F(0)],1,F(1),[F(-1)],[F(1),F(0)],F(1,2))
    assert r["upper"]=="1" and r["signed_margin"]=="1"
    assert r["dual"]["residual_correction"]=="1" and r["original_primal_dual_gap"]=="0"

def case_03():
    r=certify([()],[F(-2)],1,F(1),[F(0)],[F(1),F(0)],F(1,4))
    assert r["signed_margin"]=="-2" and not r["original_nonnegative_t_primal_valid"]
    assert r["original_primal_dual_gap"] is None and r["exact_maxmin_gap"]=="0"

def case_04():
    r=certify([()],[F(1,4)],1,F(1),[F(0)],[F(1),F(0)],F(1,4))
    assert r["upper"]=="1/4" and not r["required_margin_impossible_proved"]

def case_05():
    r=certify([((0,F(1)),)],[F(0)],1,F(1),[F(2)],[F(1),F(0)],F(1,4))
    assert r["box_violation"]=="1" and r["signed_margin"] is None
    assert r["exact_maxmin_gap"] is None

def case_06():
    rejected(lambda:valid_simplex([F(2),F(-1)],1))

def case_07():
    p=count_simplex([1,1,2],4,2)
    U,_=upper([((0,F(1)),),((0,F(-1)),)],[F(0),F(0)],1,F(1),p)
    assert p==[F(1,4),F(1,4),F(1,2)] and U==F(1,2)

def case_08():
    s=DyadicSum(1)
    for x in (1e16,1.,-1e16): s.add([x])
    assert s.mean()==[F(1,3)]
    assert mean_from_record(s.record(),1,3)==[F(1,3)]

def case_09():
    nu=float.fromhex("0x0.0000000000001p-1022")
    s=DyadicSum(1);s.add([nu]);s.add([-nu])
    assert s.mean()==[F(0)]

def case_10():
    s=DyadicSum(2);s.add([2.,3.]);before=s.record()
    rejected(lambda:s.add([1.,float("nan")]))
    assert s.record()==before

def case_11():
    before=[1.]; after=[1.+2.**-54]
    assert actual_delta(before,after)==[F(0)]

def case_12():
    source=[.2,-.2]; result=project_words(source,F(1,8))
    assert result==[.125,-.125] and source==[.2,-.2]

def case_13():
    assert cap_wins(1.) is False and cap_wins(1.+2.**-52) is True

def case_14():
    assert first_tie_pass(0,1,F(0)) is True and first_tie_pass(1,0,F(0)) is False
    assert first_tie_pass(1,0,F(1,1<<100)) is True

def case_15():
    assert safe_to_continue({"process_started":True,"reaped":False}) is False
    assert safe_to_continue({"process_started":False,"reaped":False}) is False

def case_16():
    q=pending_quality()
    assert q=={"complete_forward":"NOT_RUN","independent_H_audit":"NOT_RUN",
               "NDU":"NOT_RUN","model_quality_acceptance":False,"production_adoption":False}

def case_17():
    deadline = 85.0
    one_ulp = 2.**-46
    assert observed_by_acceptance_deadline(deadline-one_ulp,deadline) is True
    assert observed_by_acceptance_deadline(deadline,deadline) is True
    assert observed_by_acceptance_deadline(deadline+one_ulp,deadline) is False
    assert observed_by_acceptance_deadline(90.0,deadline) is False
    assert observed_by_acceptance_deadline(None,deadline) is False

CASES=[
("concave_two_row_example",case_01),("residual_corrected_dual",case_02),
("negative_signed_not_original_primal",case_03),("upper_equality_not_impossibility",case_04),
("out_of_box_has_no_primal",case_05),("negative_simplex_refusal",case_06),
("active_counts_include_cap",case_07),("dyadic_cancellation_mean",case_08),
("subnormal_dyadic_mean",case_09),("bad_vector_does_not_mutate_average",case_10),
("stored_addition_is_not_requested_delta",case_11),("common_projection_preserves_raw_input",case_12),
("cap_tie_keeps_real_row",case_13),("original_action_first_tie",case_14),
("unreaped_worker_blocks_next",case_15),("affine_success_cannot_pass_quality_gate",case_16),
("wait_observation_85_second_boundary_without_waiting",case_17)]

def purity():
    forbidden=("numpy","scipy","torch","jax")
    present=[name for name in sys.modules if any(name==x or name.startswith(x+".") for x in forbidden)]
    if present:
        raise Refusal("pure qualification imported numeric/model packages")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-seal-sha256",required=True)
    ap.add_argument("--out",type=Path,required=True)
    args=ap.parse_args()
    root=Path(__file__).absolute().parent
    resource_limits(10,128*1024*1024)
    pin_one_cpu()
    before=source_seal(root,args.source_seal_sha256)
    purity()
    out=fresh_dir(args.out.absolute())
    started_cpu,started_wall=time.process_time(),time.monotonic()
    completed=[]
    try:
        with wall_limit(30):
            write_json(out/"STARTED.json",{"source_seal_sha256":before,"planned_cases":17,
                       "real_input_reads":0,"optimizer_calls":0})
            for name,function in CASES:
                function()
                completed.append({"name":name,"passed":True})
            purity()
            after=source_seal(root,args.source_seal_sha256)
            assert after==before
            result={"schema":"fair-margin-pure-qualification-v1","status":"PASS",
                "cases":completed,"case_count":17,"source_seal_sha256":before,
                "python":sys.version,"python_executable":sys.executable,
                "NumPy_imports":0,"solver_calls":0,"process_launches":0,"model_calls":0,
                "real_checkpoint_or_array_reads":0,"real_candidates":0,"DP_calls":0,"native_calls":0,
                "CPU_seconds":time.process_time()-started_cpu,"wall_seconds":time.monotonic()-started_wall,
                "scope":"Pure synthetic arithmetic/control functions only; not an end-to-end optimizer or input-loader execution."}
            digest=write_json(out/"RESULT.json",result)
            write_json(out/"COMPLETE.json",{"status":"PASS","result":digest})
            print(canonical({"status":"PASS","case_count":17,"result":digest}).decode(),flush=True)
    except BaseException as error:
        write_json(out/"FAILURE.json",{"status":"FAIL_NO_RETRY","completed_cases":completed,
                   "exception":type(error).__name__,"message":str(error)[:500],"source_seal_sha256":before})
        raise

if __name__=="__main__":
    main()
