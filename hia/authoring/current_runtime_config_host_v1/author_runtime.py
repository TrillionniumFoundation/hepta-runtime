#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Produce current typed JSON and host-prefix HIA data components.

This is source authoring only. It does not compile or execute native images.
The historical 12-field sources remain immutable. Host-prefix success stops
before Weight, REA and HIA profile validation and grants no runtime admission.
"""
if not __debug__:
    raise SystemExit('run without -O/-OO')
import argparse
import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path
import struct
import sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PIN = lambda b: dict(bytes=len(b), sha256=hashlib.sha256(b).hexdigest())
ENCODE = lambda x: (json.dumps(x, sort_keys=True, indent=2) + '\n').encode()
WORD = lambda x: int.from_bytes(x.encode(), 'little')
BASE_PINS = {
    'config_json_span_rea.hepta': 'ace597420cd04be87ae0a7a933c020bc1bca06938cfd560662057c1e0794a530',
    'config_validation_span_rea.hepta': '937c32bd8b99e6353e5aea181630889ac1444ba0ccf8062dfcd3753832aa8e94',
    'source_support.py': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8',
    'native_jobs_author.py': '73a91c2ace6ba1adff27313ed009a110837b031e38c5eff40d054de3f5ffef0f',
}
RUNTIME_PINS = {
    'Cargo.lock': '1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631',
    'Cargo.toml': 'bf00111f6ec88df9df4d0d1d14c125a64ce4f6bdc6724ba20e70498f56dcae7f',
    'config.rs': '3e35a9741717ae626c8def3225ed7da142e22ba01281762509f2ddc7d1197593',
    'hia_provider.rs': '5c829476943c06513dd9156b792da7ae819ccff9c9eb1355a0ce2680071538f1',
    'rea_engine_profile.rs': '8ae64270b19420a1d96e08bc8de34fbeae54d3e1af62b3df6fdcc8dd2ecbe39e',
    'rea_provider.rs': 'c3a440361c7bcc45b6ea8673f4fb0a8988cd524bcac2530d64597660bbe1a7aa',
    'weight_config.rs': '13c2a3c98298ca270e73c8181c52107bbf6ac1a9ad34e2b9e725f8957177b9f5',
}
EXTRA_FIELDS = [
    ('selfhost_compiler_manifest',1001), ('selfhost_compiler_sha256',1001),
    ('selfhost_delivery_profile',1001), ('selfhost_execution_profile',1001),
    ('typed_scalar_workspace_profile',1014),
    ('typed_scalar_workspace_graph_manifest',1001),
    ('typed_scalar_workspace_graph_manifest_sha256',1001),
    ('typed_scalar_workspace_object_manifest',1001),
    ('typed_scalar_workspace_object_manifest_sha256',1001),
    ('typed_scalar_workspace_linker_manifest',1001),
    ('typed_scalar_workspace_linker_manifest_sha256',1001),
]

def require(ok, text):
    if not ok: raise ValueError(text)

def captured_module(name, path, raw):
    spec = importlib.util.spec_from_file_location(name,path)
    mod = importlib.util.module_from_spec(spec)
    exec(compile(raw,str(path),'exec'),mod.__dict__)
    return mod

def schema_extension(memory, validation):
    words=lambda at,n:list(struct.unpack_from('<'+str(n)+'Q',memory,at))
    require(words(8704,4)==[12296,12,0 if validation else 239,0 if validation else 1],
            'historical Worker12 descriptor changed')
    require(words(8256,4)==[9456,19,0 if validation else 40,0],
            'current Host19 descriptor differs')
    require(not any(memory[18000:22000]),'schema extension storage occupied')
    lines=['def schema_init(w:mutbuf) -> u64:', '    retained_schema_init(w)',
           '    copy_range(w,w,18000,12296,400)',
           '    copy_range(w,w,18840,12696,80)']
    writes=[]
    def put(at,value):
        lines.append(f'    put(w,{at},{value})');writes.append([at,struct.pack('<Q',value).hex()])
    cursor=20000
    def string(raw):
        nonlocal cursor
        at=cursor
        for off in range(0,len(raw),8):put(at+off,int.from_bytes(raw[off:off+8].ljust(8,b'\0'),'little'))
        cursor+=(len(raw)+7)//8*8
        return at,len(raw)
    put(8704,18000);put(8712,23)
    for index,(name,typ) in enumerate(EXTRA_FIELDS):
        pointer,size=(0,0) if validation else string(name.encode())
        for column,value in enumerate((pointer,size,typ,0,0 if validation else 2)):
            put(18400+index*40+column*8,value)
    for column,value in enumerate((19264,1,0,0 if validation else 1,0,0,0,0)):
        put(19200+column*8,value)
    pointer,size=(0,0) if validation else string(b'hepta.hia.agent.typed-scalar-workspace-elf.v1')
    for column,value in enumerate((pointer,size,0,0,0)):put(19264+column*8,value)
    require(cursor<=22000,'schema strings exceed reserved area')
    lines.append('    return 0')
    lines+=['','def schema_type(typ:u64) -> u64:',
            '    if typ==14:', '        return 19200',
            '    return retained_schema_type(typ)']
    return '\n'.join(lines)+'\n',writes

def build_kind(api,support,reader,kind,raw):
    assemble,render=api[3:]
    before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']}
    validate=kind=='host_prefix'
    init,put,typ=('f71','f77','f74') if validate else ('f19','f38','f24')
    memory,calls=reader.constant_table(old,init,put)
    pseudo,writes=schema_extension(memory,validate)
    seed=copy.deepcopy(before);aliases=dict(schema_init=init,put=put,schema_type=typ)
    retained={}
    for name,alias in ((init,'retained_schema_init'),(typ,'retained_schema_type')):
        fn=copy.deepcopy(old[name]);fn['name']='f'+str(len(seed['functions']));seed['functions'].append(fn)
        aliases[alias]=fn['name'];retained[fn['name']]=name
    generated,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,{},before['module'])
    after=assemble(generated).as_dict();now={f['name']:f for f in after['functions']};edits=[]
    def constant(fn,block,index,old_value,new_value):
        b=next(b for b in now[fn]['blocks'] if b['id']==block);op=b['ops'][index]
        require(op['op']=='const' and op['attrs']=={'value':old_value},'constant anchor differs')
        before_op=copy.deepcopy(op);op['attrs']['value']=new_value
        edits.append(dict(function=fn,block=block,index=index,before=before_op,after=copy.deepcopy(op)))
    if validate:
        constant('f7','b66',0,13,14)
        constant('f0','b5',0,3,1)
        host_loop=now['f2'];stop=next(b for b in host_loop['blocks'] if b['id']=='b3')
        retained_stop=copy.deepcopy(stop)
        stop['ops']=[dict(args=[],attrs=dict(value=0),op='const',out=[dict(name='v186',type='u64')])]
        stop['term']=dict(op='ret',values=['v186'])
        removed=[b for b in host_loop['blocks'] if b['id'] in ('b19','b20','b21','b22')]
        require([b['id'] for b in removed]==['b19','b20','b21','b22'],'profile suffix changed')
        host_loop['blocks']=[b for b in host_loop['blocks'] if b not in removed]
        edits.append(dict(function='f2',block='b3',before=retained_stop,after=copy.deepcopy(stop),removed_blocks=removed))
        labels={'HRCFGV01':'HRCFHP01','HRCFGR01':'HRCFHR01'}
    else:
        constant('f1','b25',2,13,14);constant('f13','b10',2,13,14)
        labels={'HRCFGJ01':'HRCCJ001'}
    magics={WORD(a):WORD(b) for a,b in labels.items()};seen=set()
    for f in after['functions']:
        for b in f['blocks']:
            for index,op in enumerate(b['ops']):
                if op['op']=='const' and op['attrs']['value'] in magics:
                    old_value=op['attrs']['value'];constant(f['name'],b['id'],index,old_value,magics[old_value]);seen.add(old_value)
    require(seen==set(magics),'private protocol anchor missing')
    after['module']='runtime_current_config_'+kind+'_v1'
    generated,stats=support.checked_program(api,after)
    changed={init,typ}|{e['function'] for e in edits}
    for name,fn in old.items():
        if name not in changed:require(now[name]==fn,'unrelated historical function changed '+name)
    for dest,src in retained.items():
        fn=copy.deepcopy(now[dest]);fn['name']=src;require(fn==old[src],'retained original changed')
    inverse=copy.deepcopy(after);inverse['module']=before['module']
    inverse['functions']=[old[f['name']] if f['name'] in changed else f for f in after['functions'] if f['name'] in old]
    require(render(inverse).encode()==raw,'full baseline inverse differs')
    # compile_delta sees only the schema replacement. Recompute this map after
    # all explicitly declared protocol, enum and host-prefix edits as well.
    proof['retained_exact_functions'] = {
        name:hashlib.sha256(support.CANON(fn)).hexdigest()
        for name,fn in old.items() if name not in changed
    }
    proof.update(schema='hepta.runtime.current-config-'+kind+'.source.v1',source=PIN(generated),**stats,
        baseline=PIN(raw),aliases=names,changed_functions=sorted(changed),ast_edits=edits,
        retained_function_destinations=retained,schema_literal_writes=writes,initializer_graph=calls,
        historical_worker_fields=12,current_worker_fields=23,current_host_fields=19,
        current_enum_14='hepta.hia.agent.typed-scalar-workspace-elf.v1',
        whole_original_program_inverse_exact=True,private_protocols=labels,
        host_prefix_only=validate,post_host_profile_validators_executed=False,
        regex_owner_required=validate,raw_configuration_loaded=False,
        native_qualified=False,default_route_enabled=False,whole_runtime_qualified=False)
    return generated,proof,pseudo

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    captured={name:(HERE/'baseline'/name).read_bytes() for name in BASE_PINS}
    original={name:(HERE/'original'/name).read_bytes() for name in RUNTIME_PINS}
    for name,pin in RUNTIME_PINS.items():require(PIN(original[name])['sha256']==pin,'current Runtime source changed: '+name)
    worker=original['hia_provider.rs'].decode().split('pub struct HiaWorkerProfile {',1)[1].split('\n}',1)[0]
    fields=re.findall(r'^\s*pub ([a-z_0-9]+):',worker,re.M)
    require(fields==['host','python_executable','working_directory','state_root','artifact_roots','worker_sha256','backend_sha256','catalog_sha256','native_helpers_manifest','native_helpers_sha256']+[name for name,_ in EXTRA_FIELDS]+['timeout_seconds','memory_max_bytes'],'current Worker23 declaration order changed')
    for name,pin in BASE_PINS.items():require(PIN(captured[name])['sha256']==pin,'baseline changed: '+name)
    support=captured_module('current_config_source_support',HERE/'baseline/source_support.py',captured['source_support.py'])
    reader=captured_module('current_config_literal_table',HERE/'baseline/native_jobs_author.py',captured['native_jobs_author.py'])
    api=support.tools(a.hepta);a.output.mkdir(parents=True,exist_ok=False)
    results={}
    for kind,name in [('json','config_json_span_rea.hepta'),('host_prefix','config_validation_span_rea.hepta')]:
        raw,proof,pseudo=build_kind(api,support,reader,kind,captured[name]);proof['author']=PIN(Path(__file__).read_bytes())
        proof['current_runtime_inputs']={name:PIN(raw) for name,raw in original.items()}
        proof['current_worker_declaration_fields']=fields
        (a.output/(kind+'.hepta')).write_bytes(raw);(a.output/(kind+'-composition.json')).write_bytes(ENCODE(proof));(a.output/(kind+'-schema.pseudo')).write_text(pseudo)
        results[kind]=proof['source']
    require(all((HERE/'baseline'/n).read_bytes()==v for n,v in captured.items()),'source changed during authoring')
    require(all((HERE/'original'/n).read_bytes()==v for n,v in original.items()),'current Runtime input changed during authoring')
    print(json.dumps(dict(status='SOURCE_AUTHORED',members=results,native_executed=False),sort_keys=True))

if __name__=='__main__':main()
