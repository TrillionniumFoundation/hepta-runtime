"""Bind original sources and instantiate no policy until the frozen run."""
from pathlib import Path
import sys
import numpy as np
import scipy
from common import bound,module

def bind(args,p):
    root=args.research_root.resolve(strict=True)
    if list(sys.version_info[:3])!=[3,12,16] or np.__version__!="2.3.5" or scipy.__version__!="1.17.0" or sys.byteorder!="little":
        raise ValueError("original numerical runtime")
    for name,expected in p["source_binding"]["research_files"].items():
        bound(root/name,expected)
    historical=root/"fit53_historical/value_edit"
    for name,expected in p["source_binding"]["historical_files"].items():
        bound(historical/name,expected)
    sys.path.insert(0,str(root/"guard_weight_compile"))
    compile_ref=module("run_compile",root/"guard_weight_compile/run_compile.py")
    follow,audit=compile_ref.follow,compile_ref.audit
    expected_modules={
        "run_compile":root/"guard_weight_compile/run_compile.py",
        "run_followup":root/"robust_law_followup/run_followup.py",
        "run_audit":root/"fresh_law_audit/run_audit.py",
        "artifact_io":historical/"artifact_io.py",
        "task_graph":historical/"task_graph.py",
    }
    for name,path in expected_modules.items():
        mod=sys.modules.get(name)
        if mod is None or Path(mod.__file__).resolve()!=path.resolve():
            raise ValueError("bound original module shadowing: "+name)
    if audit.SOURCE.resolve()!=historical.resolve():
        raise ValueError("original research source root")
    ctx=audit.p.load_context(historical/"vendor/frozen_joint")
    Policy=compile_ref.actual_policy_class(ctx)
    return follow,ctx,Policy
