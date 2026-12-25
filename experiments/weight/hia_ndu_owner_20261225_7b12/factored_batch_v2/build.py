# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen build-only phase; never invokes a native function or model."""
import argparse
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback
from contract import TARGET,OWNED_HEAP_BYTES,pin

def write(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',required=True);args=ap.parse_args()
    here=Path(__file__).resolve().parent;out=Path(args.out).resolve();out.mkdir(parents=True,exist_ok=False)
    freeze=json.loads((here/'FREEZE.json').read_bytes())
    for name,expected in freeze['files'].items():
        if pin((here/name).read_bytes())!=expected:raise RuntimeError('frozen source changed '+name)
    for name,expected in freeze['reused_files'].items():
        if pin((here.parent/name).read_bytes())!=expected:raise RuntimeError('reused source changed '+name)
    write(out/'INTENT.json',{'phase':'build_only','source_freeze':pin((here/'FREEZE.json').read_bytes()),'native_calls':0,'model_or_DP_calls':0})
    start=time.monotonic_ns();cpu=time.process_time_ns();children=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'completed':False,'native_calls':0,'model_or_DP_calls':0,'phase':'compiler_identity'}
    try:
        root=here.parent;compiler=root/'compiler_62649';identity=json.loads((root/'COMPILER_62649_OWNER_IDENTITY.json').read_bytes())
        for name,expected in identity['files'].items():
            if pin((compiler/name).read_bytes())!={k:expected[k] for k in ('bytes','sha256')}:raise RuntimeError('compiler input changed '+name)
        sys.path.insert(0,str(compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        import generate
        source,bounds=generate.build_source()
        if source.encode()!=(here/'GENERATED.hia').read_bytes():raise RuntimeError('generated source differs')
        if bounds!=json.loads((here/'LOOP_BOUNDS.json').read_bytes()):raise RuntimeError('loop bounds differ')
        result['phase']='core_admission';program=assemble_program(source)
        (out/'CORE.json').write_bytes(program.canonical_bytes)
        from bound import analyze
        result['phase']='structural_budget';budget=analyze(program.as_dict(),bounds,TARGET)
        write(out/'STRUCTURAL_BUDGET.json',budget)
        result['budget']={k:budget[k] for k in ('max_vm_ticks','max_call_depth')};result['owned_heap_bytes']=OWNED_HEAP_BYTES
        if budget['max_vm_ticks']>10000000 or OWNED_HEAP_BYTES>16777216:raise RuntimeError('original VM budget not satisfied')
        result['phase']='native_emission';image=emit_program_machine(program,foreign_buffer_exports=((TARGET,65536),))
        (out/'MACHINE.o').write_bytes(image.object_bytes);commands=[]
        result['phase']='link';built=compile_program_machine(image,program=program,output=out/'BATCH.so',linker='/usr/bin/ld',timeout_seconds=30,parent_death_guard=True,command_log=commands)
        write(out/'LINK.json',built);write(out/'COMMANDS.json',commands)
        result.update(completed=True,phase='built',core=pin(program.canonical_bytes),object=pin(image.object_bytes),elf=pin((out/'BATCH.so').read_bytes()),implementation_sha256=image.implementation_sha256)
    except Exception as e:
        result['error']={'type':type(e).__name__,'message':str(e)}
        (out/'TRACEBACK.txt').write_text(traceback.format_exc())
    finally:
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        result['self_cpu_ns']=time.process_time_ns()-cpu;result['wall_ns']=time.monotonic_ns()-start
        result['child_cpu_seconds']=(after.ru_utime+after.ru_stime)-(children.ru_utime+children.ru_stime)
        write(out/'RESULT.json',result);print(json.dumps(result,sort_keys=True))
    if not result['completed']:raise SystemExit(1)

if __name__=='__main__':main()
