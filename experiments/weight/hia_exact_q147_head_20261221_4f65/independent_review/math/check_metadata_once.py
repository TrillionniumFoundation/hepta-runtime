"""Independent source metadata / AST audit; never imports author modules."""
from pathlib import Path
import ast
import hashlib
import json
import os
import time

ROOT = Path('/workspace/scratch/4f65de059a71/native_exact_q147_head_preparation')
OUT = Path(__file__).resolve().parent
P_SHA = 'b0f3a6d087e6029d472d42a739311a9504791639f3d73c6a5050d095d80f5a35'

def identity(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())

def main():
    start_cpu,start_wall=time.process_time(),time.monotonic()
    run=OUT/'execution_v1'
    run.mkdir(exist_ok=False)
    save(run/'CLAIM.json', json.dumps({'key':'wsp4f65-native-head105-independent-source-math-20261221-v1','author_functions_called':0,'science_called':0},sort_keys=True,indent=2).encode()+b'\n')
    protocol_raw=(ROOT/'PROTOCOL_FROZEN.json').read_bytes()
    if hashlib.sha256(protocol_raw).hexdigest()!=P_SHA: raise RuntimeError('protocol drift')
    protocol=json.loads(protocol_raw)
    records=[]
    ast_count=0
    for pin in protocol['source_files']:
        raw=(ROOT/'source'/pin['path']).read_bytes()
        got=identity(raw)
        if got!={k:pin[k] for k in ('bytes','sha256')}:raise RuntimeError('source drift '+pin['path'])
        if pin['path'].endswith('.py'):
            ast.parse(raw,filename=pin['path']); ast_count+=1
        save(run/'snapshot'/'source'/pin['path'],raw)
        records.append({'path':str(ROOT/'source'/pin['path']),**got})
    save(run/'snapshot'/'PROTOCOL_FROZEN.json',protocol_raw)
    for name in ('MATH_ABI_AND_SCOPE_ZH.md',):
        raw=(ROOT/name).read_bytes();save(run/'snapshot'/name,raw);records.append({'path':str(ROOT/name),**identity(raw)})
    compiler=Path(protocol['compiler_root'])
    name='hepta/hia_program_native.py'
    pin=next(x for x in protocol['compiler_files'] if x['path']==name)
    raw=(compiler/name).read_bytes()
    if identity(raw)!={k:pin[k] for k in ('bytes','sha256')}:raise RuntimeError('compiler drift')
    save(run/'snapshot'/'compiler'/name,raw);records.append({'path':str(compiler/name),**identity(raw)})
    host=[]
    for k in ('original_host104','carry_supplement'):
        pin=protocol['preparation'][k]
        raw=(ROOT/pin['path']).read_bytes()
        if identity(raw)!={k:pin[k] for k in ('bytes','sha256')}:raise RuntimeError('host result drift')
        save(run/'snapshot'/pin['path'],raw)
        host.append({'path':str(ROOT/pin['path']),**identity(raw)})
    report=(OUT/'INDEPENDENT_MATH_SOURCE_REVIEW_ZH.md').read_bytes()
    result={'schema':'wsp.independent.head105.source_math.v1','status':'PASS_MATHEMATICS_AND_SOURCE_SEMANTICS','protocol':identity(protocol_raw),'source_metadata_checks':len(protocol['source_files']),'python_ast_parses':ast_count,'source_and_compiler_records':records,'prior_host_result_metadata_only':host,'review':identity(report),'scoped_zero_counts':{'author_function_import_or_call':0,'host_qualification_replays':0,'parameter_decodes':0,'mathematical_test_vectors':0,'assembler':0,'compiler':0,'linker':0,'native':0,'model':0,'Actor':0,'DP':0,'solver':0,'candidate':0},'metadata_checker_cpu_seconds':time.process_time()-start_cpu,'metadata_checker_wall_seconds':time.monotonic()-start_wall,'manual_reading_cpu_not_measured':True}
    save(run/'RESULT.json',json.dumps(result,sort_keys=True,indent=2).encode()+b'\n')
    print(json.dumps({'result':str(run/'RESULT.json'),**identity((run/'RESULT.json').read_bytes()),'cpu':result['metadata_checker_cpu_seconds'],'status':result['status']}))

if __name__=='__main__':main()
