"""Compile, execute and independently check the interval aggregation kernel."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback

from generate_intersections import (TARGET,MAGIC,OUT_MAGIC,HEADER,FAMILIES,MAX_STATES,
                                    MAX_RANK,DOMAINS,OUTPUT_BYTES,CAP,source_text)

def sha(data): return hashlib.sha256(data).hexdigest()
def save(path,obj): path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
def pair(value): return (1,0) if value is None else tuple(value)
def okay(p): return p==(1,0) or 0<=p[0]<=p[1]<=MAX_RANK
def inside(p,q): return p[0]>p[1] or q[0]<=p[0]<=p[1]<=q[1]

def pack(domains,states,generation=1):
    assert len(domains)==FAMILIES and 1<=len(states)<=MAX_STATES
    body=b''.join(struct.pack('<2Q',*pair(d)) for d in domains)
    body+=b''.join(struct.pack('<4Q',*pair(x[0]),*pair(x[1])) for row in states for x in row)
    header=struct.pack('<8Q',MAGIC,1,len(states),FAMILIES,generation,8,0,0)
    header+=hashlib.sha256(body).digest()+hashlib.sha256(b'hepta.allowed-intersection.schema.v1').digest()
    return header+body,header

def reference(wire,trusted,output):
    if len(wire)<HEADER or len(trusted)!=HEADER or len(output)!=OUTPUT_BYTES: return 2,output
    h=struct.unpack_from('<8Q',wire)
    if h[0]!=MAGIC or h[1]!=1 or h[3]!=FAMILIES or h[4]<1 or h[5:]!=(8,0,0): return 1,output
    n=h[2]
    if not 1<=n<=MAX_STATES or len(wire)!=HEADER+DOMAINS+n*FAMILIES*32: return 2,output
    if wire[:HEADER]!=trusted: return 3,output
    aggregate=[]
    for i in range(FAMILIES):
        domain=struct.unpack_from('<2Q',wire,HEADER+16*i)
        if not okay(domain): return 4,output
        lo1,hi1=domain;lo2,hi2=domain
        for s in range(n):
            raw=struct.unpack_from('<4Q',wire,HEADER+DOMAINS+32*(s*FAMILIES+i))
            inner,outer=raw[:2],raw[2:]
            if not okay(inner) or not okay(outer) or not inside(inner,outer) or not inside(outer,domain): return 5,output
            lo1=max(lo1,inner[0]);hi1=min(hi1,inner[1]);lo2=max(lo2,outer[0]);hi2=min(hi2,outer[1])
        aggregate.append((*((1,0) if lo1>hi1 else (lo1,hi1)),*((1,0) if lo2>hi2 else (lo2,hi2))))
    result=struct.pack('<8Q',OUT_MAGIC,1,n,FAMILIES,h[4],1,0,0)
    result+=b''.join(struct.pack('<4Q',*x) for x in aggregate)
    return 0,result

def cases():
    import random
    rng=random.Random(20261221)
    result=[]
    def add(name,domains,states):
        w,t=pack(domains,states);result.append({'name':name,'wire':w,'trusted':t,'out_bytes':OUTPUT_BYTES,'status':0})
    domains=[(0,MAX_RANK)]*FAMILIES
    add('full_domain_one_state',domains,[[[d,d] for d in domains]])
    zero=0x7f7fffff
    single=[(zero,zero),(0,0),(MAX_RANK,MAX_RANK),None]*36+[(0,MAX_RANK)]*3
    add('rank_endpoints_zero_and_empty',single,[[[d,d] for d in single]])
    add('opposing_valid_states_empty_intersection',domains,
        [[[(0,1),(0,10)] for _ in domains],[[(20,21),(20,30)] for _ in domains]])
    rd=[None if i%4==0 else (rng.randrange(0,MAX_RANK-100000),0) for i in range(FAMILIES)]
    rd=[None if d is None else (d[0],d[0]+rng.randrange(1,100000)) for d in rd]
    states=[]
    for s in range(MAX_STATES):
        row=[]
        for i,d in enumerate(rd):
            if d is None: row.append([None,None]);continue
            ol=rng.randrange(d[0],d[1]+1);ou=rng.randrange(ol,d[1]+1)
            il=rng.randrange(ol,ou+1);iu=rng.randrange(il,ou+1)
            row.append([None if (s+i)%19==0 else (il,iu),(ol,ou)])
        states.append(row)
    add('all192_seeded_intersections',rd,states)
    add('all192_unchanged_nonempty',domains,[[[d,d] for d in domains] for _ in range(MAX_STATES)])
    base=result[0]
    def word(name,offset,value,status):
        w=bytearray(base['wire']);struct.pack_into('<Q',w,offset,value)
        result.append(dict(base,name=name,wire=bytes(w),status=status))
    for name,off,value,status in [('bad_magic',0,0,1),('bad_version',8,2,1),('zero_states',16,0,2),
        ('too_many_states',16,MAX_STATES+1,2),('bad_family_count',24,146,1),('zero_generation',32,0,1),
        ('bad_word_width',40,4,1),('reserved',48,1,1),('mismatched_binding',64,0,3),
        ('domain_out_of_range',HEADER+8,MAX_RANK+1,4),('domain_noncanonical_empty',HEADER,MAX_RANK+1,4),
        ('late_state_out_of_range',HEADER+DOMAINS+32*(FAMILIES-1)+24,MAX_RANK+1,5),
        ('late_inner_not_subset',HEADER+DOMAINS+32*(FAMILIES-1)+16,1,5)]: word(name,off,value,status)
    result += [dict(base,name='short_header',wire=base['wire'][:HEADER-1],status=2),
               dict(base,name='short_payload',wire=base['wire'][:-1],status=2),
               dict(base,name='extra_payload',wire=base['wire']+b'0',status=2),
               dict(base,name='short_trusted',trusted=base['trusted'][:-1],status=2),
               dict(base,name='short_output',out_bytes=OUTPUT_BYTES-1,status=2),
               dict(base,name='extra_output',out_bytes=OUTPUT_BYTES+1,status=2)]
    return result

def main(args):
    start_wall,start_cpu=time.perf_counter_ns(),time.process_time_ns()
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    source=Path(args.source).resolve();compiler=Path(args.compiler).resolve()
    qualifier=Path(args.row_qualification).resolve()
    reuse=json.loads((source/'REUSE_SOURCE_MAP.json').read_text())
    for pin in reuse['compiler']['compiler_files']:
        raw=(compiler/pin['path']).read_bytes()
        assert len(raw)==pin['bytes'] and sha(raw)==pin['sha256']
    pins=json.loads((source/'SOURCE_READY.json').read_text())['files']
    for pin in pins:
        raw=(source/pin['path']).read_bytes()
        assert len(raw)==pin['bytes'] and sha(raw)==pin['sha256']
    sys.path[:0]=[str(source/'source'),str(compiler),str(qualifier)]
    from qualify_rows import execute_case,Fenv
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    generated=source_text().encode();(out/'allowed_intersections.hepta').write_bytes(generated)
    result={'passed':False,'native_calls':0,'source_sha256':sha(generated),'cases':[],
            'scope':'interval aggregation only; no inverse projection, joint edit or NDU solver',
            'compiler_implementation_sha256':reuse['compiler']['compiler_implementation_sha256']}
    save(out/'INPUTS.json',{'compiler_pins':reuse['compiler']['compiler_files'],
         'retained_source_pins':pins,'driver_sha256':sha(Path(__file__).read_bytes()),
         'generator_sha256':sha(Path(__file__).with_name('generate_intersections.py').read_bytes())})
    try:
        t=time.perf_counter_ns();program=assemble_program(generated)
        machine=emit_program_machine(program,foreign_buffer_exports=((TARGET,CAP+4096),))
        assert machine.implementation_sha256==reuse['compiler']['compiler_implementation_sha256']
        assert machine.exports==(TARGET,)
        commands=[];library=out/'allowed_intersections.so'
        build=compile_program_machine(machine,program=program,output=library,linker='/usr/bin/ld',
            timeout_seconds=20,command_log=commands,parent_death_guard=True)
        save(out/'BUILD.json',build);save(out/'LINK_COMMANDS.json',commands)
        assert set(build['binary_inventory']['unresolved_imports']) <= {'abort','memset'}
        result['build_wall_ns']=time.perf_counter_ns()-t
        result['artifact_sha256']=sha(library.read_bytes());result['artifact_bytes']=library.stat().st_size
        (out/'allowed_intersections.o').write_bytes(machine.object_bytes)
        (out/'allowed_intersections.core.json').write_bytes(program.canonical_bytes)
        handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        fn=getattr(handle,TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
        allcases=cases()
        actual_names=[];actual_outputs=[]
        def returned_row(output):
            row=[]
            for j in range(FAMILIES):
                il,iu,ol,ou=struct.unpack_from('<4Q',output,64+32*j)
                row.append([None if il>iu else (il,iu),None if ol>ou else (ol,ou)])
            return row
        if args.actual_json:
            raw=Path(args.actual_json).read_bytes();data=json.loads(raw)
            assert len(data['states'])==319 and len(data['domains'])==147
            expected_batch_rows=[]
            for first in range(0,len(data['states']),MAX_STATES):
                batch=data['states'][first:first+MAX_STATES]
                wire,trusted=pack(data['domains'],batch)
                name=f'actual_batch_{first}_{len(batch)}';actual_names.append(name)
                allcases.append({'name':name,'wire':wire,'trusted':trusted,'out_bytes':OUTPUT_BYTES,'status':0})
                code,expected_batch=reference(wire,trusted,b'\xa5'*OUTPUT_BYTES)
                assert code==0;expected_batch_rows.append(returned_row(expected_batch))
            wire,trusted=pack(data['domains'],expected_batch_rows)
            allcases.append({'name':'actual_native_merge_all319','wire':wire,'trusted':trusted,'out_bytes':OUTPUT_BYTES,'status':0})
            result['actual_input_json_sha256']=sha(raw)
        save(out/'FROZEN_CASES.json',[{'name':c['name'],'wire_sha256':sha(c['wire']),
            'trusted_sha256':sha(c['trusted']),'out_bytes':c['out_bytes'],'expected_status':c['status']} for c in allcases])
        fenv=Fenv()
        for i,case in enumerate(allcases):
            if case['name']=='actual_native_merge_all319':
                assert len(actual_outputs)==len(actual_names)
                wire,trusted=pack(data['domains'],[returned_row(output) for output in actual_outputs])
                assert wire==case['wire'] and trusted==case['trusted']
                case=dict(case,wire=wire,trusted=trusted)
                result['merge_uses_actual_native_returns']=True
            status,expected=reference(case['wire'],case['trusted'],b'\xa5'*case['out_bytes'])
            assert status==case['status'],(case['name'],status,case['status'])
            record,output=execute_case(fn,case,status,expected,out,i,fenv)
            result['native_calls']+=1;result['cases'].append(record)
            if case['name'] in actual_names: actual_outputs.append(output)
            if case['name']=='actual_native_merge_all319':
                result['actual_output_intervals']=[list(struct.unpack_from('<4Q',output,64+32*j)) for j in range(FAMILIES)]
                result['actual_output_sha256']=sha(output)
        result['passed']=True
    except BaseException as exc:
        result['error']={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
        raise
    finally:
        result['total_wall_ns']=time.perf_counter_ns()-start_wall
        result['total_cpu_ns']=time.process_time_ns()-start_cpu
        save(out/'RESULT.json',result)
        print(json.dumps({k:v for k,v in result.items() if k not in ('cases','actual_output_intervals')}))

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for key in ['source','compiler','row_qualification','output']:parser.add_argument('--'+key.replace('_','-'),required=True)
    parser.add_argument('--actual-json')
    main(parser.parse_args())
