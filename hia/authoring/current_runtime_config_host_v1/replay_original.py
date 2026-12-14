#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the unchanged original Rust pure-data oracle on frozen JSONL requests."""
if not __debug__:raise SystemExit('run without -O/-OO')
import argparse,hashlib,json,subprocess,tarfile,time
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def require(ok,message):
    if not ok:raise ValueError(message)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['build','cases','output']:p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    build_raw=(a.build/'BUILD.json').read_bytes();built=json.loads(build_raw);require(built['status']=='BUILT' and built['inputs_unchanged'],'original build not complete')
    binary=Path(built['binary_path']);image=binary.read_bytes();require(PIN(image)==built['binary'],'original binary identity differs')
    project=a.build/'project';captured={n:(project/n).read_bytes() for n in ['src/main.rs','Cargo.toml','Cargo.lock','ORIGINAL_SOURCE.json']}
    require(PIN(captured['Cargo.lock'])==built['selected_lock'],'selected lock differs')
    raw=a.cases.read_bytes();rows=json.loads(raw)
    requests=''.join(json.dumps(dict(label=r['label'],payload=r['payload'],default_state_dir=r['default_state_dir']),ensure_ascii=False,separators=(',',':'))+'\n' for r in rows).encode()
    (a.output/'requests.jsonl').write_bytes(requests)
    before=time.monotonic();result=subprocess.run([str(binary)],input=requests,capture_output=True,timeout=180,check=False)
    (a.output/'stdout.jsonl').write_bytes(result.stdout);(a.output/'stderr.txt').write_bytes(result.stderr)
    observed=[json.loads(line) for line in result.stdout.splitlines()]
    unchanged=binary.read_bytes()==image and all((project/n).read_bytes()==b for n,b in captured.items())
    passed=result.returncode==0 and len(observed)==len(rows) and [r['label'] for r in observed]==[r['label'] for r in rows] and unchanged
    receipt=dict(schema='hepta.runtime.current-config-host.original-replay.v1',status='OBSERVED' if passed else 'FAILED',
        cases=len(rows),distinct_requests=len({(r['payload'],r['default_state_dir']) for r in rows}),exit_code=result.returncode,
        binary=PIN(image),binary_path=str(binary),build_receipt=PIN(build_raw),source_inputs={n:PIN(b) for n,b in captured.items()},
        source_inputs_unchanged=unchanged,cases_input=PIN(raw),requests=PIN(requests),stdout=PIN(result.stdout),stderr=PIN(result.stderr),
        seconds=time.monotonic()-before,driver=PIN(Path(__file__).read_bytes()),HIA_native_executed=False,
        complete_runtime_loader_executed=False,post_host_profile_validators_executed=False,
        original_regex_calls=sum(len(r['result'].get('regex_calls',[])) for r in observed),
        deserialized_cases=sum(r['result']['phase']=='host_prefix' for r in observed))
    (a.output/'REPLAY.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    with tarfile.open(a.output.parent/(a.output.name+'.tar.gz'),'w:gz') as archive:
        for name in ['requests.jsonl','stdout.jsonl','stderr.txt','REPLAY.json']:archive.add(a.output/name,arcname=name)
    print(json.dumps(receipt,sort_keys=True),flush=True);require(passed,'original replay failed')
if __name__=='__main__':main()
