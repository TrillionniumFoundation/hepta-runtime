# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import time
from contract import MAX_EVENTS,SCALE,TARGET,pack,reference
from generate import source_text


def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def save(path,value):
    raw=value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    with path.open('xb') as f:f.write(raw)
    if path.read_bytes()!=raw:raise RuntimeError('Incomplete write')


def cases():
    result=[]
    def add(name,wire,outlen,kind):
        status,expected=reference(wire,outlen)
        result.append(dict(name=name,wire=wire,status=status,expected=expected,kind=kind))
    def valid(name,lo,hi,terminal,events,kind='arithmetic'):
        add(name,pack(lo,hi,terminal,events),72+8*len(events),kind)
    low,high=-(1<<63),(1<<63)-1
    terminals=[low,low+1,-5,-3,-1,0,1,3,5,high]
    discounts=[0,1,SCALE//2-1,SCALE//2,SCALE//2+1,SCALE-1,SCALE]
    for t in terminals:
        for d in discounts:valid('product_'+str(t)+'_'+str(d),low,high,t,[(0,d)])
    valid('positive_i64_sum_overflow',low,high,high,[(high,SCALE)])
    valid('negative_i64_sum_overflow',low,high,low,[(low,SCALE)])
    valid('positive_only_bounds',7,10,7,[(7,0),(8,SCALE)])
    valid('negative_only_bounds',-10,-7,-7,[(-7,0),(-8,SCALE)])
    valid('max_horizon',low,high,high,[(low if i%2 else high,SCALE) for i in range(MAX_EVENTS)],'boundary')
    rng=random.Random(202612210467)
    for i in range(384):
        lo,hi=sorted((rng.randrange(low,high),rng.randrange(low,high)))
        if lo==hi:hi=lo+1
        n=rng.randrange(1,MAX_EVENTS+1);terminal=rng.randrange(lo,hi+1)
        events=[(rng.randrange(lo,hi+1),rng.choice(discounts) if j%3==0 else rng.randrange(SCALE+1)) for j in range(n)]
        valid('random_'+str(i),lo,hi,terminal,events,'random_full_i64')
    good=pack(-SCALE,SCALE,0,[(0,SCALE),(0,SCALE)])
    for name,offset,word in [('magic',0,0),('version',8,2),('zero_events',16,0),('many_events',16,MAX_EVENTS+1),
        ('reserved',56,1),('equal_bounds',24,SCALE),('inverted_bounds',24,2*SCALE),('terminal_outside',40,2*SCALE),
        ('first_sequence',64,0),('last_sequence',88,3),('last_instant',96,2*SCALE),('discount_above_one',104,SCALE+1),('negative_discount',104,(1<<64)-1)]:
        wire=bytearray(good);struct.pack_into('<Q',wire,offset,word);add(name,bytes(wire),88,'refusal')
    for name,wire,outlen in [('short_header',good[:63],88),('short_body',good[:-1],88),('long_body',good+b'\0',88),('short_output',good,87),('empty_output',good,0)]:add(name,wire,outlen,'refusal')
    return result


def main(args):
    start,cpu=time.monotonic_ns(),time.process_time_ns();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    own=Path(__file__).resolve().parent;source=source_text().encode();frozen=cases()
    if source!=(own/'recursive_value.hepta').read_bytes():raise ValueError('Generated source mismatch')
    compiler=args.compiler.resolve();head=subprocess.check_output(['git','-C',str(compiler),'rev-parse','HEAD'],text=True).strip()
    if head!='10ffde1cc407f6779fb42a575ddc14edc8a14b95':raise ValueError('Unexpected compiler revision')
    if subprocess.check_output(['git','-C',str(compiler),'status','--porcelain','--untracked-files=no']):raise ValueError('Modified compiler source')
    helpers=[own.parent/'hia_support_edit_reachability_20261221_0b80/source/hia_builder.py',own.parent/'hia_policy_step_gate_20261221_a467/native_buffers.py']
    helper_pins={str(p.relative_to(own.parent)):pin(p.read_bytes()) for p in helpers}
    save(output/'PROTOCOL.json',dict(schema='hepta.hia-recursive-q32-numeric.v1',compiler_commit=head,
        sources={p.name:pin(p.read_bytes()) for p in [own/'contract.py',own/'generate.py',own/'qualify.py',own/'recursive_value.hepta']},
        helpers=helper_pins,cases=len(frozen),reference='Python Fraction round-to-nearest ties-to-even; arbitrary precision signed addition and clamp',
        rust_spec_commit='fb62276bd763c49fc44b86c4b835bc2aa2a8bd56',rust_files=['codex-rs/hepta-ndu/src/recursive.rs','codex-rs/hepta-ndu/src/fixed.rs'],
        scope='Arithmetic path core only; no provenance authentication, global NDU profile, model-quality claim or deployment',production_adoption=False))
    manifest=[]
    for i,c in enumerate(frozen):
        save(output/(f'{i:03}.input.bin'),c['wire']);save(output/(f'{i:03}.expected.bin'),c['expected'])
        manifest.append({k:c[k] for k in ('name','kind','status')}|dict(wire=pin(c['wire']),expected=pin(c['expected'])))
    save(output/'FROZEN_CASES.json',manifest);save(output/'SOURCE.hepta',source)
    sys.path.insert(0,str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    program=assemble_program(source);machine=emit_program_machine(program,foreign_buffer_exports=((TARGET,1<<20),))
    save(output/'CORE.json',program.canonical_bytes);save(output/'MACHINE.o',machine.object_bytes)
    commands=[];build=compile_program_machine(machine,program=program,output=output/'recursive_value.so',linker='/usr/bin/ld',timeout_seconds=30,command_log=commands)
    save(output/'BUILD.json',build);save(output/'LINK_COMMANDS.json',commands)
    if set(build['binary_inventory']['unresolved_imports'])-{'abort'}:raise RuntimeError('Unexpected native import')
    module_path=own.parent/'hia_policy_step_gate_20261221_a467/native_buffers.py'
    spec=importlib.util.spec_from_file_location('q32_native_buffers',module_path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    native=module.Native(output/'recursive_value.so',TARGET);observed=[]
    for c in frozen:
        result=native.call(c['wire'],c['expected']);passed=result['return_u64']==c['status'] and result['abi_high_word']==0 and result['input_unchanged'] and result['complete_output_and_canaries_match']
        observed.append(dict(name=c['name'],kind=c['kind'],passed=passed,**result))
        if not passed:
            save(output/'FAILED_CALLS.json',observed);raise ArithmeticError('Native mismatch: '+c['name'])
    save(output/'CALLS.json',observed)
    if helper_pins!={str(p.relative_to(own.parent)):pin(p.read_bytes()) for p in helpers}:raise ValueError('Helper source changed')
    if subprocess.check_output(['git','-C',str(compiler),'status','--porcelain','--untracked-files=no']):raise ValueError('Compiler source changed')
    loaded={}
    for name,module in tuple(sys.modules.items()):
        file=getattr(module,'__file__',None)
        if file:
            path=Path(file).resolve()
            if path.is_relative_to(compiler) and path.is_file():loaded[str(path.relative_to(compiler))]=pin(path.read_bytes())
    save(output/'LOADED_COMPILER_FILES.json',loaded)
    result=dict(completed=True,cases=len(observed),passed=sum(c['passed'] for c in observed),refusals=sum(c['status']!=0 for c in frozen),
        native_library=pin((output/'recursive_value.so').read_bytes()),native_call_wall_ns=sum(c['call_wall_ns'] for c in observed),
        CPU_ns=time.process_time_ns()-cpu,wall_ns=time.monotonic_ns()-start,compiler_commit=head,production_adoption=False,live_MCP_deployment=False)
    save(output/'RESULT.json',result);print(json.dumps(result),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--compiler',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    main(parser.parse_args())
