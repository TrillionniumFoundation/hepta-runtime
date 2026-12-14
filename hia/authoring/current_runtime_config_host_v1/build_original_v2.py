#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the pure original configuration oracle, preserving every outcome."""
if not __debug__:raise SystemExit('run without -O/-OO')
import argparse,hashlib,json,os,subprocess,time,tomllib
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def require(ok,message):
    if not ok:raise ValueError(message)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--project',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    files={n:(a.project/n).read_bytes() for n in ('src/main.rs','Cargo.toml','Cargo.lock','original-runtime-Cargo.lock','ORIGINAL_SOURCE.json')}
    proof=json.loads(files['ORIGINAL_SOURCE.json']);require(proof['source']==PIN(files['src/main.rs']) and proof['complete_validate_method_unchanged'],'original source differs')
    project=a.output/'project';project.mkdir()
    for name,raw in files.items():
        path=project/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    env=os.environ.copy();env['CARGO_BUILD_JOBS']='2';env['CARGO_TARGET_DIR']=str(a.output/'target')
    commands=[('version',['/home/qq/.cargo/bin/cargo','+1.95.0','--version'],30),
              ('build-resolve',['/home/qq/.cargo/bin/cargo','+1.95.0','build','--offline','--manifest-path',str(project/'Cargo.toml')],600),
              ('build',['/home/qq/.cargo/bin/cargo','+1.95.0','build','--offline','--locked','--manifest-path',str(project/'Cargo.toml')],600)]
    result=dict(schema='hepta.runtime.current-config-host.original-build.v1',status='RUNNING',
        driver=PIN(Path(__file__).read_bytes()),source_inputs={n:PIN(b) for n,b in files.items()},steps=[],
        HIA_native_executed=False,original_runtime_loader_executed=False,service_started=False)
    def save():(a.output/'BUILD.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    try:
        for name,cmd,timeout in commands:
            before=time.monotonic();process=subprocess.run(cmd,cwd=project,env=env,capture_output=True,timeout=timeout,check=False)
            (a.output/(name+'.stdout')).write_bytes(process.stdout);(a.output/(name+'.stderr')).write_bytes(process.stderr)
            result['steps'].append(dict(name=name,args=cmd,exit_code=process.returncode,seconds=time.monotonic()-before,stdout=PIN(process.stdout),stderr=PIN(process.stderr)));save()
            require(process.returncode==0,'original '+name+' failed')
            if name=='build-resolve':
                original=tomllib.loads(files['original-runtime-Cargo.lock'].decode())['package']
                keys={(p['name'],p['version'],p.get('source'),p.get('checksum')) for p in original}
                selected=tomllib.loads((project/'Cargo.lock').read_text())['package']
                packages=[p for p in selected if p.get('source')]
                mismatches=[p for p in packages if (p['name'],p['version'],p.get('source'),p.get('checksum')) not in keys]
                result['locked_packages']=packages;result['lock_identity_mismatches']=mismatches
                result['selected_lock']=PIN((project/'Cargo.lock').read_bytes());save()
                require(not mismatches,'resolved package not in exact current Runtime lock')
        binary=a.output/'target/debug/hia-current-config-host-original'
        result.update(status='BUILT',binary_path=str(binary),binary=PIN(binary.read_bytes()),
            inputs_unchanged=all((project/n).read_bytes()==b for n,b in files.items() if n!='Cargo.lock'))
        require(result['inputs_unchanged'],'source inputs changed')
    except BaseException as error:
        result.update(status='FAILED',error=repr(error));save();raise
    save();print(json.dumps(result,sort_keys=True),flush=True)
if __name__=='__main__':main()
