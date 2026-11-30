# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile fixed metadata and a read-only inspector; never load private inputs."""
import hashlib,json,os,resource,subprocess,sys,time
from pathlib import Path
root=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(mode=0o700)
record=dict(schema="hepta.scalenet.original-layout.public-build.v1",source=os.environ["EXPECTED_SOURCE"],
    commands=[],complete=False,original_checkpoint_reads=0,model_forwards=0,torch_loads=0,
    actual_original_admission=False,runtime_owner_trial_qualified=False,production_eligible=False)
commands=[("check",["cargo","+1.95.0","check","--locked","--all-targets"]),
    ("clippy",["cargo","+1.95.0","clippy","--locked","--all-targets","--","-D","warnings"]),
    ("identity-control",["cargo","+1.95.0","test","--locked","--release","--lib","tests::old_profile_identity_cannot_be_used_without_layout","--","--exact","--test-threads=1"]),
    ("readonly-executable",["cargo","+1.95.0","build","--locked","--release","--bin","original_layout_inspect"])]
try:
    for name,args in commands:
        start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
        with (out/(name+".stdout")).open("xb") as stdout,(out/(name+".stderr")).open("xb") as stderr:
            completed=subprocess.run(args,cwd=root,stdout=stdout,stderr=stderr,check=False)
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        record["commands"].append(dict(name=name,args=args,exit_code=completed.returncode,
            complete_waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            wall_seconds=time.monotonic()-start))
        if completed.returncode:raise RuntimeError("required command failed: "+name)
    text=(out/"identity-control.stdout").read_text()
    if "1 passed" not in text or "0 failed" not in text:raise ValueError("one actual identity control required")
    worker=(root/"target/release/original_layout_inspect").read_bytes()
    (out/"original_layout_inspect").write_bytes(worker)
    record["worker"]=dict(bytes=len(worker),sha256=hashlib.sha256(worker).hexdigest())
    record["complete"]=True
except BaseException as error:
    record["error"]=dict(type=type(error).__name__,message_sha256=hashlib.sha256(str(error).encode()).hexdigest())
finally:
    record["artifacts"]={str(p.relative_to(out)):dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(out.iterdir()) if p.is_file()}
    (out/"RESULT.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
print("SCALENET_ORIGINAL_LAYOUT_BUILD "+json.dumps(record,sort_keys=True))
raise SystemExit(0 if record["complete"] else 1)
