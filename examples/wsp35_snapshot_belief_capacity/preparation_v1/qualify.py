"""Bounded pure-arithmetic and source-boundary checks; no arrays, model, or optimizer."""
from pathlib import Path
from fractions import Fraction as F
import argparse, ast, datetime, hashlib, json, sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import certificate as cert
import postprocess
from semantics import terminal_label
from supervise_lp import result_in_window
from freeze_protocol import CODE_FILES

def sha(b): return hashlib.sha256(b).hexdigest()
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output",type=Path,default=HERE/"QUALIFICATION.json")
    args=ap.parse_args();checks=[]
    def check(name,value):
        if not value: raise AssertionError(name)
        checks.append(dict(name=name,passed=True))
    def records(labels):
        return [dict(law="independent",context_sha256=str(i)) for i,_ in enumerate(labels)]
    protocol=dict(solver_options=dict(presolve=True,time_limit=30.0),
        reconstruction_limits=dict(max_support=1004,max_equations=50,max_fraction_bits=65536,wall_seconds=30.0))
    def run(X,y,parent,beta=None,marginals=None,status=2):
        return postprocess.diagnose_fixed(X,y,records(y),len(X[0]),protocol,parent,
            (beta,marginals,dict(solver_calls=1,status=status,synthetic_test_record=True)))[0]
    mask=[True]*6
    a=terminal_label(mask,{0:F(0),4:F(-1,3),5:F(1,3)})
    check("exact_positive_gap_label",a["label"]==1 and a["gap_exact"]=="2/3" and a["terminal_optimal_set"]==[5])
    a=terminal_label(mask,{0:F(0),4:F(1,3),5:F(-1,3)})
    check("exact_negative_gap_label",a["label"]==-1 and a["terminal_optimal_set"]==[4])
    a=terminal_label(mask,{0:F(0),4:F(0),5:F(0)})
    check("zero_gap_has_no_direction",a["label"] is None and a["optimal_submit_set"]==[4,5])
    m=mask.copy();m[5]=False
    a=terminal_label(m,{0:F(0),4:F(-1)})
    check("illegal_submit_excluded",a["role"]=="excluded_submits_not_both_legal" and a["label"] is None)
    invalid=False
    try: terminal_label([1]*6,{0:F(0),4:F(0),5:F(0)})
    except ValueError: invalid=True
    check("non_boolean_mask_refused",invalid)
    X=[(F(1),F(1)),(F(2),F(1))];y=[1,1]
    r=run(X,y,[1.,0.])
    check("synthetic_numeric_infeasible_not_negative_certificate",
        r["status"]=="strictly_affine_separable" and r["negative_certificate"] is None)
    r=run(X,y,[-1.,0.],beta=[1.,0.],status=1)
    check("exact_returned_beta_can_certify_without_numeric_success",
        r["positive_certificate"]["strict_positive"] and r["status"]=="strictly_affine_separable")
    eps=F(1,2**60)
    r=run([(eps,F(1)),(-eps,F(1))],[1,1],[1.,0.])
    check("tiny_wrong_sign_never_tolerance_accepted",
        r["status"]=="unresolved" and r["original_parent_direction"]["negative_rows"]==1)
    r=run([(F(-1,4),F(1))],[1],[8.,4.])
    check("normalization_includes_bias_and_margin",r["normalized_lower_exact"]=="1/4")
    r=run([(F(0),F(1)),(F(0),F(1))],[1,-1],[0.,0.],status=0)
    check("exact_alias_zero_stationarity",r["status"]=="not_strictly_affine_separable"
        and r["negative_certificate"]["stationarity_l1_exact"]=="0")
    r=run([(eps,F(1)),(F(0),F(1))],[1,-1],None,marginals=[-1.,-1.],status=0)
    check("positive_tiny_upper_is_unresolved",r["status"]=="unresolved"
        and F(r["normalized_upper_exact"])>0 and r["negative_certificate"] is None
        and r["exact_reconstruction"]["attempted"])
    check("deadline_rejects_late_and_misordered_result",
        result_in_window(10.,39.,40.,30.) and not result_in_window(10.,39.,40.0001,30.)
        and not result_in_window(10.,9.,11.,30.))
    original=(HERE/"diagnose.py").read_text()
    expected=original[original.index("def diagnose("):].replace(
        "def diagnose(features,labels,metadata,width,protocol,parent_beta=None,before_solve=None):",
        "def diagnose_fixed(features,labels,metadata,width,protocol,parent_beta,numeric_result):").replace(
        '    beta,marginals,search=numeric_lp(G,width,protocol["solver_options"],before_solve)',
        '    beta,marginals,search=numeric_result')
    actual=(HERE/"postprocess.py").read_text()
    check("exact_certificate_order_source_derivation",actual[actual.index("def diagnose_fixed("):]==expected)
    trees={n:ast.parse((HERE/n).read_text(),filename=n) for n in CODE_FILES}
    worker_calls=[n for n in ast.walk(trees["lp_worker.py"]) if isinstance(n,ast.Call)
        and isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name)
        and n.func.value.id=="diagnose" and n.func.attr=="numeric_lp"]
    forbidden={"prepare_world","predict","represent","NumpyPolicy","ActualPolicy"}
    inspected=("load_snapshot.py","run_capacity.py","lp_worker.py","supervise_lp.py","postprocess.py")
    names={getattr(n,"attr",getattr(n,"id","")) for f in inspected for n in ast.walk(trees[f])}
    check("single_numeric_entry_and_no_model_entry",len(worker_calls)==1 and not (names&forbidden))
    check("no_numerical_or_model_module_imported",not any(
        n=="numpy" or n.startswith("numpy.") or n=="scipy" or n.startswith("scipy.")
        or n=="torch" or n.startswith("torch.") for n in sys.modules))
    result=dict(schema="wsp35-pure-arithmetic-qualification-v1",status="passed",checks=checks,
        check_count=len(checks),source_sha256={n:sha((HERE/n).read_bytes()) for n in CODE_FILES},
        actual_lp_calls=0,actual_model_calls=0,actual_snapshot_arrays_loaded=0,
        actual_native_calls=0,actual_data_files_read=0,tiny_exact_RREF_calls=1,
        synthetic_solver_records_are_not_solver_calls=True,
        source_AST_files=len(trees),utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    with args.output.open("x") as stream:
        json.dump(result,stream,indent=2,sort_keys=True,allow_nan=False);stream.write("\n")
    print(json.dumps(dict(status="passed",checks=len(checks),sha256=sha(args.output.read_bytes()),
        actual_lp_calls=0,actual_model_calls=0),sort_keys=True))

if __name__=="__main__": main()
