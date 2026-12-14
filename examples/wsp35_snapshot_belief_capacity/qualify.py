"""Revision-2 pure control qualification; retain, do not rerun, the 15 v1 checks."""
from pathlib import Path
import argparse, ast, datetime, hashlib, io, json, sys, tempfile
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import supervise_lp
from freeze_protocol import CODE_FILES

def sha(b): return hashlib.sha256(b).hexdigest()

class FakeProcess:
    def __init__(self,*args,**kwargs):
        self.pid=990001;self.returncode=None
        self.stdin=io.BytesIO();self.stdout=io.BytesIO()
    def poll(self): return self.returncode
    def kill(self): self.returncode=-9
    def wait(self,timeout=None):
        if self.returncode is None: self.returncode=0
        return self.returncode

class FakeSelector:
    def register(self,*args): pass
    def close(self): pass

def control_case(mode):
    progress=dict(numeric_worker_launch_attempts=0,numeric_workers_started=0,
        solver_returns=0,solver_call_upper_bound=0)
    with tempfile.TemporaryDirectory(prefix="wsp35_pure_control_") as temp:
        root=Path(temp);evidence=root/"public";private=root/"private"
        evidence.mkdir();private.mkdir()
        protocol=dict(backend_identity={"fixture":"no_solver"},
            solver_options=dict(presolve=True,time_limit=30.0))
        ready=dict(event="READY",law="independent",rows=1004,width=49,
            input_sha256="1"*64,exact_G_sha256="2"*64,backend_identity=protocol["backend_identity"])
        messages=0
        def receive(*args):
            nonlocal messages
            messages+=1
            if messages==1: return ready,b"",0.0
            if mode=="bad_result": return dict(event="BROKEN"),b"",0.0
            raise RuntimeError("synthetic early close after GO")
        def popen(*args,**kwargs):
            if mode=="popen_failure": raise OSError("synthetic Popen failure")
            return FakeProcess(*args,**kwargs)
        original_write=supervise_lp.write
        def write(path,value):
            if mode=="receipt_failure" and path.name=="LP_SUPERVISOR.json":
                raise OSError("synthetic supervisor receipt write failure")
            return original_write(path,value)
        error=None
        with patch.object(supervise_lp.subprocess,"Popen",popen), \
             patch.object(supervise_lp.selectors,"DefaultSelector",FakeSelector), \
             patch.object(supervise_lp,"receive_line",receive), \
             patch.object(supervise_lp,"write",write):
            try:
                supervise_lp.run_once(root/"protocol.json","3"*64,protocol,root/"input.gz",
                    "1"*64,private/"numeric.json",evidence,private,progress)
            except Exception as exc: error=type(exc).__name__
        receipt_path=evidence/"LP_SUPERVISOR.json"
        receipt=None if not receipt_path.exists() else json.loads(receipt_path.read_text())
        return progress,receipt,error

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output",type=Path,default=HERE/"QUALIFICATION.json")
    args=ap.parse_args();checks=[]
    def check(name,condition):
        if not condition: raise AssertionError(name)
        checks.append(dict(name=name,passed=True))
    old_raw=(HERE/"V1_QUALIFICATION.json").read_bytes()
    if sha(old_raw)!="30c3d45d30f1dcc9f19a3cbf93a0421546a025362b1ec6e3ee7ac05e508e1635":
        raise ValueError("preserved v1 qualification SHA")
    old=json.loads(old_raw)
    changed={"supervise_lp.py","run_capacity.py","qualify.py"}
    unchanged=[n for n in CODE_FILES if n not in changed]
    check("unchanged_math_loader_worker_bound_to_passed_v1",
        old["status"]=="passed" and old["check_count"]==15 and all(c["passed"] for c in old["checks"])
        and all(sha((HERE/n).read_bytes())==old["source_sha256"][n] for n in unchanged))
    p,r,e=control_case("popen_failure")
    check("Popen_failure_counts_attempt_not_started",e=="OSError" and r is None
        and p==dict(numeric_worker_launch_attempts=1,numeric_workers_started=0,
                    solver_returns=0,solver_call_upper_bound=0))
    p,r,e=control_case("early_close")
    check("GO_then_early_close_retains_call_upper_bound",e=="RuntimeError"
        and p==dict(numeric_worker_launch_attempts=1,numeric_workers_started=1,
                    solver_returns=0,solver_call_upper_bound=1)
        and r["GO_sent"] and r["solver_call_upper_bound"]==1 and r["worker_processes_started"]==1)
    p,r,e=control_case("bad_result")
    check("GO_then_bad_RESULT_retains_call_upper_bound",e=="ValueError"
        and p["solver_call_upper_bound"]==1 and p["numeric_workers_started"]==1
        and p["solver_returns"]==0 and r["solver_call_upper_bound"]==1)
    p,r,e=control_case("receipt_failure")
    check("GO_then_failed_receipt_still_retains_call_upper_bound",e=="OSError" and r is None
        and p["solver_call_upper_bound"]==1 and p["numeric_workers_started"]==1 and p["solver_returns"]==0)
    trees={n:ast.parse((HERE/n).read_text(),filename=n) for n in CODE_FILES}
    forbidden={"prepare_world","predict","represent","NumpyPolicy","ActualPolicy"}
    names={getattr(n,"attr",getattr(n,"id","")) for f in
        ("load_snapshot.py","run_capacity.py","lp_worker.py","supervise_lp.py","postprocess.py")
        for n in ast.walk(trees[f])}
    check("source_AST_and_no_numeric_or_model_imports",not (names&forbidden) and not any(
        n=="numpy" or n.startswith("numpy.") or n=="scipy" or n.startswith("scipy.")
        or n=="torch" or n.startswith("torch.") for n in sys.modules))
    result=dict(schema="wsp35-pure-control-qualification-v2",status="passed",checks=checks,
        check_count=len(checks),source_sha256={n:sha((HERE/n).read_bytes()) for n in CODE_FILES},
        retained_v1_qualification_sha256=sha(old_raw),retained_v1_checks=15,
        cumulative_new_preparation_checks=21,unchanged_core_files=unchanged,
        actual_lp_calls=0,actual_model_calls=0,actual_snapshot_arrays_loaded=0,actual_data_files_read=0,
        actual_native_calls=0,actual_worker_processes_spawned=0,simulated_control_cases=4,
        tiny_exact_RREF_calls_this_revision=0,retained_prior_tiny_exact_RREF_calls=1,
        source_AST_files=len(trees),utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    with args.output.open("x") as f: json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(dict(status="passed",checks=len(checks),sha256=sha(args.output.read_bytes()),
        actual_lp_calls=0,actual_model_calls=0,actual_worker_processes_spawned=0),sort_keys=True))

if __name__=="__main__": main()
