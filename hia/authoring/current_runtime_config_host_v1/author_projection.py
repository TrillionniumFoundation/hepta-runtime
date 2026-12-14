#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a pure current typed-arena to Worker profile/host projection.

The projection is data only and is not host or profile admission. Its required
caller chain is current JSON, full host-prefix, Weight, REA and Worker23 owners.
"""
if not __debug__: raise SystemExit('run without -O/-OO')
import argparse, copy, hashlib, importlib.util, json
from pathlib import Path
import sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
ENCODE=lambda x:(json.dumps(x,sort_keys=True,indent=2)+'\n').encode()
def require(ok,message):
    if not ok:raise ValueError(message)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--generated',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    spec=importlib.util.spec_from_file_location('current_projection_support',HERE/'baseline/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(a.hepta);assemble,render=api[3:]
    inputs={name:(a.generated/(name+'.hepta')).read_bytes() for name in ('json','host_prefix')}
    programs={name:assemble(raw).as_dict() for name,raw in inputs.items()}
    imports={'json':{'schema_init':'f19','serialize':'f12','quote':'f16','emit':'f14','get':'f37','put':'f38','arena_get':'f6'},
             'host_prefix':{'admit_arena':'f7','read64':'f78','field':'f8','first':'f10','next':'f11','data':'f13','slen':'f14','key':'f15','keylen':'f16','present':'f17'}}
    merged=[];roots={};proofs={};serializer_edit=None
    for kind,aliases in imports.items():
        old={f['name']:f for f in programs[kind]['functions']};closure=set();queue=list(aliases.values())
        while queue:
            name=queue.pop()
            if name in closure:continue
            closure.add(name);queue.extend(op['attrs']['function'] for b in old[name]['blocks'] for op in b['ops'] if op['op']=='call')
        ordered=sorted(closure,key=lambda n:int(n[1:]));mapping={name:'f'+str(len(merged)+i) for i,name in enumerate(ordered)}
        for name in ordered:
            f=copy.deepcopy(old[name]);f['name']=mapping[name]
            if kind=='json' and name=='f12':
                block=f['blocks'][0];op=block['ops'][2]
                require(op==dict(args=['v0','v3','v4'],attrs=dict(function='f38'),op='call',out=[dict(name='v5',type='u64')]),'serializer cursor anchor changed')
                serializer_edit=dict(function=name,block=block['id'],index=2,before=copy.deepcopy(op))
                block['ops'][2]=dict(args=[],attrs=dict(value=0),op='const',out=[dict(name='v5',type='u64')])
                serializer_edit['after']=copy.deepcopy(block['ops'][2])
            for b in f['blocks']:
                for op in b['ops']:
                    if op['op']=='call':op['attrs']['function']=mapping[op['attrs']['function']]
            merged.append(f)
        roots.update({alias:mapping[name] for alias,name in aliases.items()})
        # Invert every relocated import, including call targets, against the
        # actual source AST. Only the declared serializer cursor edit differs.
        reverse={value:key for key,value in mapping.items()}
        for imported in merged[-len(ordered):]:
            restored=copy.deepcopy(imported);restored['name']=reverse[restored['name']]
            for block in restored['blocks']:
                for op in block['ops']:
                    if op['op']=='call':op['attrs']['function']=reverse[op['attrs']['function']]
            if kind=='json' and restored['name']=='f12':
                block=next(b for b in restored['blocks'] if b['id']==serializer_edit['block'])
                require(block['ops'][serializer_edit['index']]==serializer_edit['after'],'serializer edit differs')
                block['ops'][serializer_edit['index']]=copy.deepcopy(serializer_edit['before'])
            require(restored==old[restored['name']],'import inverse differs '+kind+':'+restored['name'])
        proofs[kind]=dict(source=PIN(inputs[kind]),relocation=mapping,original_ast_sha256={name:hashlib.sha256(support.CANON(old[name])).hexdigest() for name in ordered})
    literals=[b'{"profile":',b',"host_policy":',b'null',b'{"name":',b',"platform":',b',"allow_execute":',b',"allow_write":',b',"allowed_read_path_prefixes":',b',"protected_path_prefixes":',b',"allowed_write_path_prefixes":',b',"allowed_cwd_prefixes":']
    literal='\ndef literal(w:mutbuf,o:mutbuf,index:u64) -> u64:\n'
    for index,raw in enumerate(literals,1):
        literal+=f'    if index=={index}:\n'+''.join(f'        emit(w,o,{byte})\n' for byte in raw)+'        return 0\n'
    literal+='    return 0\n'
    pseudo=(HERE/'projection.pseudo').read_text()+literal
    seed=dict(schema=programs['json']['schema'],module='runtime_current_config_projection_imports',functions=merged)
    source,names,proof=support.compile_new(api,render(seed).encode(),roots,pseudo,
        dict(REQUEST=support.WORD('HRCFWP01'),RESPONSE=support.WORD('HRCFWM01'),
             INVALID=0xffffffff,CAPACITY=0xfffffffe,LIMIT=0xfffffffb,MAX_OUTPUT=4294901760,MAX_ARENA=262144,WORKSPACE=524288),
        'runtime_current_config_worker_host_projection_v1')
    proof.update(schema='hepta.runtime.current-config-host-projection.source.v1',author=PIN(Path(__file__).read_bytes()),pseudo=PIN(pseudo.encode()),
        input_imports=proofs,serializer_cursor_append_edit=serializer_edit,aliases=names,
        source_import_inverse_exact_except_declared_cursor_edit=True,
        fields=['name','platform','allow_execute','allow_write','allowed_read_path_prefixes','protected_path_prefixes','allowed_write_path_prefixes','allowed_cwd_prefixes'],
        exact_host_name_lookup=True,ssh_alias_lookup=False,host_prefix_validation_performed=False,
        weight_rea_worker_validation_performed=False,native_qualified=False,default_route_enabled=False)
    a.output.mkdir(parents=True,exist_ok=False);(a.output/'projection.hepta').write_bytes(source);(a.output/'projection-composition.json').write_bytes(ENCODE(proof));(a.output/'projection-complete.pseudo').write_text(pseudo)
    require(all((a.generated/(name+'.hepta')).read_bytes()==raw for name,raw in inputs.items()),'inputs changed during authoring')
    print(json.dumps(dict(status='SOURCE_AUTHORED',source=proof['source'],functions=proof['functions'],blocks=proof['blocks'],operations=proof['operations']),sort_keys=True))
if __name__=='__main__':main()
