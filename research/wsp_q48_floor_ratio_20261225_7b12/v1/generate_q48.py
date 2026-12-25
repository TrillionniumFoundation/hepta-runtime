# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate one fixed unsigned Q48 ratio kernel and deterministic workload."""
from pathlib import Path
import json
TARGET='hia_q48_floor_ratio_v1'
CAP=(1<<62)-1
ERROR=(1<<63)+1
ROOT=Path(__file__).resolve().parent
def canonical(x):
    return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode()
def fresh(name,raw):
    import os
    with (ROOT/name).open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.chmod(ROOT/name,0o600)
def generate():
    lines=['hia-asm.v1 hepta.hia.program.v9 q48_floor_ratio_v1',
        'fn '+TARGET+'(v1:u64,v2:u64,v3:u64) -> (u64) effects(trap) entry(entry)',
        'block entry(v1:u64,v2:u64,v3:u64)']
    counter,operations=3,0
    def value():
        nonlocal counter
        counter+=1
        return 'v'+str(counter)
    def emit(kind,op,args=(),imm=None):
        nonlocal operations
        v=value();line='  '+v+':'+kind+' = '+op+'('+','.join(args)+')'
        if imm is not None:line+=' '+json.dumps(imm,separators=(',',':'))
        lines.append(line);operations+=1
        return v
    def const(x):return emit('u64','const',imm={'value':x})
    z=const(0);cap=const(CAP)
    tests=[emit('bool','compare.gt',('v2',z)),emit('bool','compare.le',('v2',cap)),
        emit('bool','compare.le',('v1','v2')),emit('bool','compare.eq',('v3',z))]
    valid=tests[0]
    for t in tests[1:]:valid=emit('bool','bool.and',(valid,t))
    lines.append('  branch '+valid+' equality(v1,v2) invalid()')
    n,d=value(),value()
    lines.append('block equality('+n+':u64,'+d+':u64)')
    equal=emit('bool','compare.eq',(n,d))
    lines.append('  branch '+equal+' unity() divide('+n+','+d+')')
    n,d=value(),value()
    lines.append('block divide('+n+':u64,'+d+':u64)')
    z,one=const(0),const(1);q,r=z,n
    for _ in range(48):
        rr=emit('u64','int.add.checked',(r,r))
        qq=emit('u64','int.add.checked',(q,q))
        hit=emit('bool','compare.ge',(rr,d))
        sub=emit('u64','select',(hit,d,z))
        r=emit('u64','int.sub.checked',(rr,sub))
        bit=emit('u64','select',(hit,one,z))
        q=emit('u64','int.add.checked',(qq,bit))
    lines.append('  ret('+q+')')
    lines.append('block unity()');u=const(1<<48);lines.append('  ret('+u+')')
    lines.append('block invalid()');err=const(ERROR);lines.append('  ret('+err+')')
    lines.append('end')
    denominators=[1,2,3,5,7,11,31,32,63,64,127,257,65535,65536,65537,
        (1<<31)-1,1<<31,(1<<31)+1,(1<<48)-1,1<<48,(1<<48)+1,CAP-1,CAP]
    rows=[];seen=set();valid_count=0
    def add(tag,args):
        nonlocal valid_count
        key=tuple(args)
        if key in seen:return
        seen.add(key);n,d,r=args;valid=r==0 and 0<d<=CAP and 0<=n<=d
        expected=(n<<48)//d if valid else ERROR;valid_count+=int(valid)
        rows.append({'tag':tag,'arguments':args,'expected':{'status':'returned','values':[expected]},'valid':valid})
    for d in denominators:
        for n in (0,1,d//3,d//2,d-1,d):add('ratio_'+str(n)+'_'+str(d),[n,d,0])
    invalid=([0,0,0],[1,0,0],[(1<<64)-1,0,0],[0,CAP+1,0],[CAP+1,CAP+1,0],
        [0,(1<<64)-1,0],[2,1,0],[CAP+1,CAP,0],[(1<<64)-1,1,0],
        [0,1,1],[0,1,(1<<64)-1],[1,1,1])
    for i,args in enumerate(invalid):add('invalid_'+str(i),list(args))
    workload={'schema':'hepta.hia.agent.workload.v1','warmup_iterations':0,'repetitions':1,
        'cases':[{'function':TARGET,'arguments':x['arguments'],'expected':x['expected']} for x in rows]}
    fresh('ratio.hia',('\n'.join(lines)+'\n').encode())
    fresh('WORKLOAD.json',canonical(workload));fresh('CASE_TAGS.json',canonical(rows))
    meta={'schema':'hepta-q48-generation-v1','cases':len(rows),'valid_cases':valid_count,
        'invalid_cases':len(rows)-valid_count,'reference_values_generated':len(rows),
        'HIA_operations':operations,'HIA_blocks':5,'unrolled_rounds':48,
        'new_model_calls':0,'new_DP':0,'new_HIA_imports_or_calls':0}
    fresh('GENERATION.json',canonical(meta));print(json.dumps(meta,sort_keys=True))
if __name__=='__main__':generate()
