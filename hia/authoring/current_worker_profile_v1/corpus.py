#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Deterministic pure-data cases for the current Worker profile successor."""
if not __debug__:
    raise SystemExit('run without -O/-OO')
import argparse
import copy
import hashlib
import itertools
import json
from pathlib import Path
import sys

FIELDS = (
    'host', 'python_executable', 'working_directory', 'state_root', 'artifact_roots',
    'worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_manifest',
    'native_helpers_sha256', 'selfhost_compiler_manifest', 'selfhost_compiler_sha256',
    'selfhost_delivery_profile', 'selfhost_execution_profile', 'typed_scalar_workspace_profile',
    'typed_scalar_workspace_graph_manifest', 'typed_scalar_workspace_graph_manifest_sha256',
    'typed_scalar_workspace_object_manifest', 'typed_scalar_workspace_object_manifest_sha256',
    'typed_scalar_workspace_linker_manifest', 'typed_scalar_workspace_linker_manifest_sha256',
    'timeout_seconds', 'memory_max_bytes')
CATALOG = 'ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
TYPED = 'hepta.hia.agent.typed-scalar-workspace-elf.v1'
DELIVERIES = ('selfhost-scalar-shared-v1', 'selfhost-scalar-leaf-v1')
EXECUTIONS = ('selfhost-scalar-shared-execution-v1', 'selfhost-scalar-leaf-execution-v1')

def base():
    return dict(host='fixture-host', python_executable='/usr/bin/python3',
        working_directory='/opt/worker', state_root='/var/worker',
        worker_sha256='a' * 64, backend_sha256='b' * 64, catalog_sha256=CATALOG)

def host():
    return dict(name='fixture-host', platform='linux', allow_execute=True, allow_write=True,
        allowed_read_path_prefixes=['/'], protected_path_prefixes=['/secret'],
        allowed_write_path_prefixes=['/var'], allowed_cwd_prefixes=['/opt'])

def native():
    return dict(native_helpers_manifest='/tools/native.json', native_helpers_sha256='c' * 64)

def compiler():
    return dict(selfhost_compiler_manifest='/tools/compiler.json', selfhost_compiler_sha256='d' * 64)

def typed():
    return dict(typed_scalar_workspace_profile=TYPED,
        typed_scalar_workspace_graph_manifest='/tools/graph.json',
        typed_scalar_workspace_graph_manifest_sha256='a' * 64,
        typed_scalar_workspace_object_manifest='/tools/object.json',
        typed_scalar_workspace_object_manifest_sha256='b' * 64,
        typed_scalar_workspace_linker_manifest='/tools/linker.json',
        typed_scalar_workspace_linker_manifest_sha256='c' * 64)

def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))

def cases():
    rows = []
    missing = object()
    def add(label, profile=missing, policy=missing, *, payload=None, kind='semantic'):
        if payload is None:
            payload = encode(dict(profile=base() if profile is missing else profile,
                                  host_policy=host() if policy is missing else policy))
        rows.append(dict(label=label, payload=payload, kind=kind))
    add('base-defaults')
    add('disabled', None)
    add('disabled-no-host', None, None)
    add('enabled-no-host', policy=None)
    add('host-lookup', policy={**host(), 'name':'another-host'})
    for key in FIELDS:
        value=base();value.pop(key,None)
        add('missing-'+key, value)
    for key in ('host','python_executable','working_directory','state_root','worker_sha256','backend_sha256','catalog_sha256'):
        for index,value in enumerate((None,False,True,0,1.5,[],{},['x'])):
            add('required-type-'+key+'-'+str(index), {**base(),key:value})
    for key in FIELDS[8:21]:
        add('optional-null-'+key, {**base(),key:None})
        for index,value in enumerate((False,True,0,1.5,[],{})):
            add('optional-type-'+key+'-'+str(index), {**base(),key:value})
    for index,value in enumerate((None,False,0,'/tmp',{},[0],[None],['/tmp',False])):
        add('artifact-type-'+str(index), {**base(),'artifact_roots':value})
    for n in (0,1,31,32,33):
        add('artifact-count-'+str(n), {**base(),'artifact_roots':['/tmp/a'+str(i) for i in range(n)]})
    for key,values in (
        ('timeout_seconds',(None,False,True,-1,0,1,120,3599,3600,3601,2**64-1,2**64)),
        ('memory_max_bytes',(None,False,True,-1,0,67108863,67108864,1073741824,17179869184,17179869185,2**64-1,2**64))):
        for i,value in enumerate(values):add('resource-'+key+'-'+str(i),{**base(),key:value})
        for lexeme in ('-0','0.0','1.0','1e0','1E+0','18446744073709551615.0'):
            raw=encode(dict(profile={**base(),key:'REPLACE_NUMBER'},host_policy=host())).replace('"REPLACE_NUMBER"',lexeme)
            add('resource-lexeme-'+key+'-'+lexeme,payload=raw)
    for i,name in enumerate(('', 'a'*128,'a'*129,'A._-@09','主机','a\x00b','a/b','a b')):
        add('host-name-'+str(i),{**base(),'host':name},{**host(),'name':name})
    for platform,execute,write in itertools.product(('linux','macos'),(False,True),(False,True)):
        add('host-caps-'+platform+'-'+str(int(execute))+str(int(write)),policy={**host(),'platform':platform,'allow_execute':execute,'allow_write':write})
    for key in ('worker_sha256','backend_sha256','catalog_sha256'):
        for i,value in enumerate(('', 'a'*63,'a'*65,'A'*64,'g'*64,'0'*64,'é'*32)):
            add('digest-'+key+'-'+str(i),{**base(),key:value})
    for i,profile in enumerate((True,False,1,'profile',{},[],[None],{**base(),'unexpected':1})):
        add('profile-shape-'+str(i),profile)
    complete={**base(),'artifact_roots':[],**{key:None for key in FIELDS[8:21]},'timeout_seconds':120,'memory_max_bytes':1073741824}
    sequence=[complete[key] for key in FIELDS]
    for n in range(25):add('struct-sequence-'+str(n),(sequence+[None])[:n])
    for name,extra in (('native',native()),('compiler',compiler())):
        keys=list(extra)
        for mask in range(4):
            add(name+'-pair-'+str(mask),{**base(),**{key:extra[key] for i,key in enumerate(keys) if mask & (1<<i)}})
        for key in keys:
            add(name+'-null-'+key,{**base(),**extra,key:None})
        for i,value in enumerate(('relative','/tools/./x','/tools/../x','/secret/x','/var/worker/x','/tools/x\x00','/tools/x\n','/tools/x\r','/'+'x'*4096)):
            add(name+'-path-'+str(i),{**base(),**extra,keys[0]:value})
        for i,digest in enumerate(('A'*64,'g'*64,'a'*63,'')):
            add(name+'-digest-'+str(i),{**base(),**extra,keys[1]:digest})
        for i,state in enumerate(('', 'relative', '/', '/var/./worker', '/tools', '//tools//', '/tools/../state')):
            add(name+'-early-state-'+str(i),{**base(),**extra,'state_root':state})
    for i,delivery in enumerate((None,*DELIVERIES,'invalid','')):
        for with_compiler in (False,True):
            add('delivery-'+str(i)+'-'+str(with_compiler),{**base(),**(compiler() if with_compiler else {}),'selfhost_delivery_profile':delivery})
        for j,execution in enumerate((None,*EXECUTIONS,'invalid','')):
            add('execution-combination-'+str(i)+'-'+str(j),{**base(),**compiler(),'selfhost_delivery_profile':delivery,'selfhost_execution_profile':execution})
    for mask in range(128):
        add('typed-mask-'+str(mask),{**base(),**{key:value for i,(key,value) in enumerate(typed().items()) if mask&(1<<i)}})
    for i,value in enumerate(({TYPED:None},{TYPED:{}},{TYPED:[]},{TYPED:False},{'invalid':None},{TYPED:None,'extra':None},'invalid','')):
        add('typed-enum-'+str(i),{**base(),**typed(),'typed_scalar_workspace_profile':value})
    for name,extra in (('native',native()),('compiler',compiler()),('delivery',{**compiler(),'selfhost_delivery_profile':DELIVERIES[0]}),('execution',{**compiler(),'selfhost_delivery_profile':DELIVERIES[0],'selfhost_execution_profile':EXECUTIONS[0]})):
        add('typed-exclusion-'+name,{**base(),**typed(),**extra})
    paths=('typed_scalar_workspace_graph_manifest','typed_scalar_workspace_object_manifest','typed_scalar_workspace_linker_manifest')
    for i,j in ((0,1),(0,2),(1,2)):
        add('typed-distinct-'+str(i)+str(j),{**base(),**typed(),paths[j]:typed()[paths[i]]})
    add('typed-distinct-original-strings',{**base(),**typed(),**dict(zip(paths,('/tools/same','//tools///same','/tools/same/')))})
    for key in paths:
        for i,value in enumerate(('relative','/tools/./x','/tools/../x','/secret/x','/var/worker/x')):
            add('typed-path-'+key+'-'+str(i),{**base(),**typed(),key:value})
        for i,value in enumerate(('A'*64,'a'*63,'x'*64)):
            add('typed-digest-'+key+'-'+str(i),{**base(),**typed(),key+'_sha256':value})
    for key in ('python_executable','working_directory','state_root'):
        for i,value in enumerate(('', 'relative','/a/./b','/a/../b','/secret/x','/a\x00b','/a\nb','/a\rb','//opt///x/','/'+'x'*4095,'/'+'x'*4096,'/'+'é'*2047+'x','/'+'é'*2048)):
            add('ordinary-path-'+key+'-'+str(i),{**base(),key:value})
    for i,state in enumerate(('/', '//', '/opt', '/opt/worker', '/opt/worker/state','/var','/var/worker','/var/worker/','/variable')):
        add('state-overlap-'+str(i),{**base(),'state_root':state})
    for i,roots in enumerate(([],['/var'],['/'],['/variable'],[''],['relative'],['/./var'],['//var//'])):
        add('state-write-policy-'+str(i),policy={**host(),'allowed_write_path_prefixes':roots})
    for i,roots in enumerate(([],['/opt'],['/'],['/options'],[''],['relative'],['/./opt'],['//opt//'],['/opt/..'])):
        add('cwd-policy-'+str(i),policy={**host(),'allowed_cwd_prefixes':roots})
    for i,prefix in enumerate(('/opt/worker','/opt/./worker','//opt///worker/','/opt/../worker','/opt/work','/opt/worker2','', '.', 'relative','/')):
        policy={**host(),'allowed_read_path_prefixes':['/usr','/var',prefix]}
        add('read-component-prefix-'+str(i),policy=policy)
    for i,prefix in enumerate(('/opt/worker','/opt/work','/opt/./worker','/','', '/opt/../worker')):
        add('protected-component-prefix-'+str(i),policy={**host(),'protected_path_prefixes':[prefix]})
    add('unicode-non-bmp-path',{**base(),'python_executable':'/usr/🧪/python'})
    add('unicode-escaped-key',payload=encode(dict(profile=base(),host_policy=host())).replace('"working_directory"','"working_\\u0064irectory"'))
    valid=encode(dict(profile=base(),host_policy=host()))
    guards=(
        ('duplicate-profile',valid.replace('"profile":','"profile":null,"profile":',1)),
        ('duplicate-escaped-key',valid.replace('"host":"fixture-host"','"host":"fixture-host","ho\\u0073t":"fixture-host"')),
        ('lone-surrogate',valid.replace('/usr/bin/python3','/usr/\\ud800')),
        ('trailing-garbage',valid+'x'), ('bom','\ufeff'+valid), ('truncated',valid[:-1]),
        ('nan',valid.replace('"worker_sha256":"'+'a'*64+'"','"worker_sha256":NaN')),
    )
    for label,payload in guards:add('json-guard-'+label,payload=payload,kind='json_guard')
    add('maximum-json-bytes',payload=valid+' '*(65536-len(valid.encode())))
    labels=[row['label'] for row in rows]
    if len(labels)!=len(set(labels)):raise ValueError('duplicate case labels')
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    rows=cases()
    raw=(json.dumps(rows,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
    requests=''.join(encode(dict(label=row['label'],payload=row['payload']))+'\n' for row in rows).encode()
    (args.output/'CASES.json').write_bytes(raw)
    (args.output/'requests.jsonl').write_bytes(requests)
    print(json.dumps(dict(cases=len(rows),semantic=sum(r['kind']=='semantic' for r in rows),
        guards=sum(r['kind']=='json_guard' for r in rows),requests_bytes=len(requests),
        requests_sha256=hashlib.sha256(requests).hexdigest()),sort_keys=True))

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
