"""Real original supervisor controls; no checkpoint, NumPy, or research entry."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time

PIN='8757bcae47d800b077085b07a9d053e4231071c062ca97b44ef2c2e3c1206d9a'

def one(source, ceiling, root):
    raw=Path(source).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==PIN
    spec=importlib.util.spec_from_file_location('_original_supervisor',source)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    resource.setrlimit(resource.RLIMIT_CPU,(90,95) if ceiling==95 else (480,485))
    entry="import resource,json; before=resource.getrlimit(resource.RLIMIT_CPU); assert before==(480,485); resource.setrlimit(resource.RLIMIT_CPU,(60,65)); print(json.dumps(dict(entered=True,before=before,after=resource.getrlimit(resource.RLIMIT_CPU))))"
    launch, result=mod.supervise([sys.executable,'-B','-c',entry],root,
        dict(schema='hepta.original-supervisor-limit-control.v1',manufactured=True),run_wall=3,cleanup_wall=5)
    stdout=Path(root)/'STDOUT.log'
    text=stdout.read_text() if stdout.is_file() else ''
    assert result['child_reaped'] and result['cleanup_certain'] and result['process_group_terminated']
    if ceiling==95:
        assert result['child_exit_code']==126 and text==''
    else:
        assert result['child_exit_code']==0
        data=json.loads(text);assert data==dict(entered=True,before=[480,485],after=[60,65])
    print(json.dumps(dict(ceiling=ceiling,passed=True,process_result=result,entry_stdout=text)))

if __name__=='__main__' and len(sys.argv)==5 and sys.argv[1]=='--child':
    one(sys.argv[2],int(sys.argv[3]),sys.argv[4])
elif __name__=='__main__':
    source=Path(sys.argv[1]).resolve();output=Path(sys.argv[2]);output.mkdir(exist_ok=False)
    rows=[];start=time.monotonic()
    for ceiling in (95,485):
        root=output/str(ceiling)
        proc=subprocess.run([sys.executable,'-B',__file__,'--child',str(source),str(ceiling),str(root)],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12,check=False)
        (output/f'{ceiling}_stdout.log').write_bytes(proc.stdout)
        (output/f'{ceiling}_stderr.log').write_bytes(proc.stderr)
        assert proc.returncode==0,dict(ceiling=ceiling,stdout=proc.stdout,stderr=proc.stderr)
        rows.append(json.loads(proc.stdout))
    receipt=dict(schema='hepta.native221.outer-limit-control.v1',supervisor_sha256=PIN,
        cases=rows,passed=True,actual_models=0,actual_native_calls=0,actual_research_entries=0,
        cpu_self_cumulative=sum(resource.getrusage(resource.RUSAGE_SELF)[:2]),
        waited_children_cpu=sum(resource.getrusage(resource.RUSAGE_CHILDREN)[:2]),
        wall_after_stdlib_imports=time.monotonic()-start,
        timeout_boundary='No timeout observed. An interrupted control would retain UNKNOWN cleanup, not zero child cost.')
    (output/'RESULT.json').write_text(json.dumps(receipt,sort_keys=True)+'\n')
    print(json.dumps(receipt))
