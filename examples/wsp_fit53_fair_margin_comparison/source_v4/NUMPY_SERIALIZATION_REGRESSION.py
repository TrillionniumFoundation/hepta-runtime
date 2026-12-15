"""One real-NumPy JSON-type regression; no solver, model, or real arrays."""
import sys
sys.dont_write_bytecode=True
import argparse
from pathlib import Path
import os,time
from common import (Refusal,canonical,fresh_dir,pin_one_cpu,resource_limits,
                    source_seal,thread_env,wall_limit,write_json)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-seal-sha256",required=True)
    ap.add_argument("--out",type=Path,required=True)
    args=ap.parse_args()
    resource_limits(10,512*1024*1024);pin_one_cpu();os.environ.update(thread_env())
    root=Path(__file__).absolute().parent
    sealed=source_seal(root,args.source_seal_sha256)
    out=fresh_dir(args.out.absolute());done=[]
    start_cpu,start_wall=time.process_time(),time.monotonic()
    try:
        with wall_limit(30):
            write_json(out/"STARTED.json",{"source_seal_sha256":sealed,"planned_checks":5,
                "solver_calls":0,"model_calls":0,"real_array_reads":0})
            import numpy as np
            if np.__version__!="2.3.5":raise Refusal("frozen real NumPy version")
            from worker import valid_lp_vector
            x=np.zeros(148,dtype=np.float64)
            legacy=(x is not None and np.asarray(x).shape==(148,) and np.isfinite(x).all())
            assert isinstance(legacy,np.bool_)
            try:canonical({"recommendation_available":legacy})
            except TypeError:pass
            else:raise AssertionError("legacy NumPy bool serialization unexpectedly succeeded")
            done.append("legacy_np_bool_reproduces_JSON_type_error")
            fixed=valid_lp_vector(x)
            assert type(fixed) is bool and fixed is True
            assert canonical({"recommendation_available":fixed})==b'{"recommendation_available":true}'
            done.append("actual_helper_finite_vector_serializes_builtin_bool")
            assert valid_lp_vector(None) is False
            done.append("None_returns_builtin_false")
            assert valid_lp_vector(np.zeros(147,dtype=np.float64)) is False
            done.append("wrong_shape_returns_builtin_false")
            x[0]=np.nan
            assert valid_lp_vector(x) is False
            done.append("nonfinite_returns_builtin_false")
            assert source_seal(root,args.source_seal_sha256)==sealed
            result={"schema":"fair-margin-real-numpy-type-regression-v1","status":"PASS",
                "checks":done,"count":len(done),"source_seal_sha256":sealed,
                "numpy":np.__version__,"Python":sys.version,"executable":sys.executable,
                "solver_calls":0,"scipy_imported":"scipy" in sys.modules,
                "model_calls":0,"real_checkpoint_or_snapshot_reads":0,"real_candidates":0,
                "CPU_seconds":time.process_time()-start_cpu,"wall_seconds":time.monotonic()-start_wall,
                "scope":"Real NumPy bool_ versus builtin bool at the actual helper/JSON boundary; no LP reproduction."}
            assert result["scipy_imported"] is False and len(done)==5
            rid=write_json(out/"RESULT.json",result)
            write_json(out/"COMPLETE.json",{"status":"PASS","result":rid})
            print(canonical({"status":"PASS","checks":5,"result":rid}).decode(),flush=True)
    except BaseException as error:
        write_json(out/"FAILURE.json",{"status":"FAIL_NO_RETRY","completed_checks":done,
            "exception":type(error).__name__,"message":str(error)[:500],"source_seal_sha256":sealed})
        raise

if __name__=="__main__":main()
