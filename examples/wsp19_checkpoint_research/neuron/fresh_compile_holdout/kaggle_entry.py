"""Generic Kaggle bootstrap; downloads public code and pinned CPU dependencies.

The runner commit (published after preparation) and the already frozen research
source commit are distinct. No model arrays or credentials are uploaded.
"""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner-commit",required=True)
    parser.add_argument("--runtime-commit",default="01487bc6076a23e72d5a447d37a15752ef4efe8b")
    parser.add_argument("--output",default="/kaggle/working/fresh_compile_holdout_result")
    parser.add_argument("--prepare-only",action="store_true")
    args=parser.parse_args()
    start=time.perf_counter()
    output=Path(args.output)
    output.mkdir(parents=True,exist_ok=False)
    def receipt(name,record):
        with (output/name).open("x") as stream:json.dump(record,stream,indent=2,sort_keys=True);stream.write("\n")
    receipt("LAUNCHER_STARTED.json",dict(runner_commit=args.runner_commit,runtime_commit=args.runtime_commit,
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),python=sys.version,
        expected_python="3.12",launcher_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        child_output_directory="run",new_schedule_generation_started=False))
    stage="input_and_python_version_check";child_started=False;identities={}
    try:
        if not all(re.fullmatch(r"[0-9a-f]{40}",x) for x in (args.runner_commit,args.runtime_commit)):
            raise ValueError("immutable full commits required")
        if sys.version_info[:2]!=(3,12):
            raise RuntimeError("frozen runner requires Python3.12; no schedule generated and no protocol amendment")
        base="https://raw.githubusercontent.com/TrillionniumFoundation/hepta-runtime/"+args.runner_commit+"/examples/wsp19_checkpoint_research/neuron/fresh_compile_holdout/"
        with tempfile.TemporaryDirectory(prefix="hepta_holdout_launcher_",dir="/tmp") as temporary:
            root=Path(temporary);code=root/"code";code.mkdir();stage="public_runner_download"
            for name in ("PROTOCOL_FROZEN.json","PUBLIC_RUNTIME_BINDING.json","fetch_source_bundle.py","run_kaggle_holdout.py","requirements.txt"):
                request=urllib.request.Request(base+name,headers={"User-Agent":"Hepta-fit53-frozen-launcher/1"})
                with urllib.request.urlopen(request,timeout=30) as response:data=response.read(2097153)
                if len(data)>2097152:raise ValueError("launcher code exceeds size bound")
                (code/name).write_bytes(data);identities[name]=hashlib.sha256(data).hexdigest()
            deps=root/"deps";stage="pinned_dependency_install"
            with (output/"dependency_install.log").open("x") as log:
                subprocess.run([sys.executable,"-m","pip","install","--disable-pip-version-check","--no-cache-dir",
                    "--target",str(deps),"-r",str(code/"requirements.txt")],check=True,stdout=log,stderr=subprocess.STDOUT)
            environment=dict(os.environ);environment["PYTHONPATH"]=str(deps)
            for key in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):environment[key]="1"
            command=[sys.executable,str(code/"run_kaggle_holdout.py"),"--runtime-commit",args.runtime_commit,
                     "--output",str(output/"run")]
            if args.prepare_only:command.append("--prepare-only")
            stage="child_reconstruction_then_holdout";child_started=True
            status=subprocess.run(command,env=environment).returncode
            receipt("LAUNCHER_RECEIPT.json",dict(runner_commit=args.runner_commit,runtime_commit=args.runtime_commit,
                code_sha256=identities,complete_launcher_wall_seconds=time.perf_counter()-start,child_return_code=status,
                includes_dependency_install_and_download=True,private_model_upload=False))
            if status:raise RuntimeError("child failed closed; collect run/FAILURE.json and preceding evidence")
    except BaseException as error:
        receipt("LAUNCHER_FAILURE.json",dict(status="incomplete_fail_closed",stage=stage,
            error_type=type(error).__name__,message=str(error),traceback=traceback.format_exc(),
            python=sys.version,expected_python="3.12",runner_commit=args.runner_commit,runtime_commit=args.runtime_commit,
            code_sha256=identities,child_started=child_started,new_schedule_generation_possible=child_started,
            no_parameter_repair_or_retuning=True,elapsed_wall_seconds=time.perf_counter()-start))
        raise

if __name__=="__main__":main()
