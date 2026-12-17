#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current raw configuration cases; expected answers come only from Rust."""
if not __debug__: raise SystemExit('run without -O/-OO')
import copy,json

def cases():
    out=[]
    def add(label,value,category='semantic',default='/controller',raw=False):
        payload=value if raw else json.dumps(value,ensure_ascii=False,separators=(',',':'))
        out.append(dict(label=label,payload=payload,default_state_dir=default,category=category))
    host=dict(ssh_target='ssh-h',remote_state_dir='/remote')
    base=dict(hosts={'h':host})
    profile=dict(host='h',python_executable='/python',working_directory='/source',state_root='/state',worker_sha256='a'*64,backend_sha256='b'*64,catalog_sha256='c'*64)
    def cfg_host(**changes):
        obj=copy.deepcopy(base);obj['hosts']['h'].update(changes);return obj
    def cfg_profile(**changes):
        obj=copy.deepcopy(base);obj['hia_worker']=dict(profile,**changes);return obj
    add('base-defaults',base);add('empty-object',{});add('empty-root-sequence',[])
    for i,value in enumerate([None,True,1,1.0,'x']):add('root-type-'+str(i),value)
    for i,value in enumerate(['','relative','/','//double','/a/../b','/a/./b','/a\x00b','/a\nb','/é/😀']):add('state-'+str(i),dict(base,state_dir=value))
    for i,value in enumerate(['','relative','/default','//double','/é']):add('default-state-'+str(i),base,default=value)
    for name in ['state_dir','controller_workspace_roots','hosts','weight_workers','rea_static_profiles','hia_worker']:
        for i,value in enumerate([None,False,0,'x',[],{}]):add('root-field-'+name+'-'+str(i),dict(base,**{name:value}),'schema')
    add('unknown-root-member',dict(base,unknown={'deep':[1,False,None,{'x':'value'}]}))
    add('unknown-host-native-jobs',cfg_host(native_jobs={'nonsense':True}))
    for i,value in enumerate([[],['/a'],['/a','relative'],['relative','/a'],['/a/..'],['/a\x00b'],['/é','/😀']]):
        add('workspace-roots-'+str(i),dict(base,controller_workspace_roots=value))
    for i,name in enumerate(['','!',' space','h/h','é','😀','a.b_c-d','A0','x'*63,'x'*64,'x'*65]):
        add('host-name-'+str(i),dict(base,hosts={name:copy.deepcopy(host)}))
    for name in ['ssh_target','remote_state_dir']:
        obj=copy.deepcopy(base);del obj['hosts']['h'][name];add('host-required-'+name,obj,'schema')
        for i,value in enumerate([None,False,0,[],{}]):add('host-field-type-'+name+'-'+str(i),cfg_host(**{name:value}),'schema')
    for i,value in enumerate(['',' ','\t','\u0085','\u00a0','\u1680','\u180e','\u2000','\u2007','\u200b','\u2028','\u2029','\u202f','\u205f','\u3000','\ufeff','-h',' h','\x00','h\n','h\r','h\t','é😀']):add('ssh-'+str(i),cfg_host(ssh_target=value))
    for i,value in enumerate([None,'LINUX','other',{'linux':None},{'macos':None},{'linux':False},{'linux':None,'macos':None},[],0]):add('platform-form-'+str(i),cfg_host(platform=value),'schema')
    for i,value in enumerate(['isolated','operator',{'operator':None},{'isolated':None},'Operator',None,True]):add('mode-form-'+str(i),cfg_host(execution_mode=value),'schema')
    booleans=['allow_execute','allow_pty','allow_write','allow_job_network','allow_detached_fallback']
    for key in booleans:
        for i,value in enumerate([None,0,1,'false',[],{}]):add('host-bool-'+key+'-'+str(i),cfg_host(**{key:value}),'schema')
    for mode in ['isolated','operator']:
        for execute in [False,True]:
            for pty in [False,True]:
                for network in [False,True]:add('mode-combination-'+mode+'-'+str(int(execute))+str(int(pty))+str(int(network)),cfg_host(execution_mode=mode,allow_execute=execute,allow_pty=pty,allow_job_network=network))
    for platform in ['linux','macos']:
        for execute in [False,True]:
            for fallback in [False,True]:
                for network in [False,True]:add('platform-combination-'+platform+'-'+str(int(execute))+str(int(fallback))+str(int(network)),cfg_host(platform=platform,allow_execute=execute,allow_detached_fallback=fallback,allow_job_network=network))
    for i,value in enumerate(['relative','','/r/..','/r/./x','/r\x00','/r\n','//r']):
        for active in [False,True]:add('remote-state-'+str(i)+'-'+str(active),cfg_host(remote_state_dir=value,allow_execute=active))
    prefixes=['allowed_cwd_prefixes','allowed_read_path_prefixes','allowed_write_path_prefixes','protected_path_prefixes']
    for key in prefixes:
        for i,value in enumerate([['relative'],['/'],['/x/..'],['/x\n'],['/x\x00'],['/a','relative'],['relative','/a'],None,[1],{},'x']):add('prefix-'+key+'-'+str(i),cfg_host(**{key:value}),'semantic' if i<7 else 'schema')
    for key in ['protected_path_prefixes','protected_argument_substrings','denied_executables','allowed_cwd_prefixes','allowed_dangerous_executables']:
        add('operator-sandbox-'+key,cfg_host(execution_mode='operator',**{key:['/a']}))
    checkpoint=dict(execution_mode='operator',allow_execute=True,allow_job_network=True,checkpoint_binary='/usr/criu',checkpoint_binary_sha256='a'*64)
    add('checkpoint-good',cfg_host(**checkpoint))
    for key in ['checkpoint_binary','checkpoint_binary_sha256']:
        obj=dict(checkpoint);obj[key]=None;add('checkpoint-pair-'+key,cfg_host(**obj))
    for key,value in [('execution_mode','isolated'),('platform','macos'),('allow_execute',False),('allow_job_network',False)]:
        obj=dict(checkpoint);obj[key]=value;add('checkpoint-cap-'+key,cfg_host(**obj))
    for i,value in enumerate(['/a/../b','/a/./b','/a//b','relative','/a\n','/a\r','/a\x00','/a/..','/a/.','/é/😀']):
        obj=dict(checkpoint);obj['checkpoint_binary']=value;add('checkpoint-path-'+str(i),cfg_host(**obj))
    for i,value in enumerate(['','a'*63,'a'*65,'A'*64,'g'*64,'0'*64,'é'*32]):
        obj=dict(checkpoint);obj['checkpoint_binary_sha256']=value;add('checkpoint-sha-'+str(i),cfg_host(**obj))
    action=dict(executable='/usr/action')
    def actions(values):return cfg_host(privileged_actions=values)
    add('action-default',actions({'a':action}));add('action-unknown',actions({'a':dict(action,unknown=1)}))
    for i,name in enumerate(['','!','/x','a.b_c-d','é']):add('action-name-'+str(i),actions({name:action}))
    for i,value in enumerate(['relative','','/a/..','/a\x00','/a\n','/']):add('action-executable-'+str(i),actions({'a':dict(action,executable=value)}))
    for i,value in enumerate([0,1,30,300,301,2**64-1,2**64,-1,1.0,True,None]):add('action-timeout-'+str(i),actions({'a':dict(action,timeout_seconds=value)}),'semantic' if i<6 else 'schema')
    for allowed in [False,True]:
        for i,patterns in enumerate([[],['a'],['['],['a']*32,['a']*33]):add('action-pair-'+str(allowed)+'-'+str(i),actions({'a':dict(action,allow_extra_args=allowed,extra_arg_patterns=patterns)}),'regex')
    for i,pattern in enumerate(['','a','[','(?i)a','a{2}','\\p{Greek}+','(?=a)','\\1','é😀','^a$','(?-u:\\xFF)','a|b','(a?)*','a{999999999999}']):
        add('regex-'+str(i),actions({'a':dict(action,allow_extra_args=True,extra_arg_patterns=[pattern])}),'regex')
    add('action-order-error-before-regex',actions({'z':dict(action,allow_extra_args=True,extra_arg_patterns=['[']),'a':dict(action,timeout_seconds=0)}))
    add('action-order-regex-before-error',actions({'a':dict(action,allow_extra_args=True,extra_arg_patterns=['a']),'z':dict(action,timeout_seconds=0)}),'regex')
    add('host-sorted-error',dict(base,hosts={'z':dict(host,ssh_target=''),'a':dict(host,remote_state_dir='bad',allow_execute=True)}))
    add('host-sorted-regex',dict(base,hosts={'z':dict(host,ssh_target=''),'a':dict(host,privileged_actions={'a':dict(action,allow_extra_args=True,extra_arg_patterns=['a'])})}),'regex')
    add('global-priority',dict(state_dir='bad',controller_workspace_roots=['bad'],hosts={'!':dict(host,ssh_target='')}))
    add('hosts-empty-priority',dict(controller_workspace_roots=['bad'],hosts={}))
    add('deserialize-before-global',dict(state_dir='bad',hosts={'h':dict(host,allow_write=0)}),'schema')
    add('nonselected-host-parse-error',dict(base,hosts={'h':host,'z':dict(host,allow_write=0)},hia_worker=profile),'schema')
    add('profile-base',cfg_profile())
    extra=['native_helpers_manifest','native_helpers_sha256','selfhost_compiler_manifest','selfhost_compiler_sha256','selfhost_delivery_profile','selfhost_execution_profile','typed_scalar_workspace_graph_manifest','typed_scalar_workspace_graph_manifest_sha256','typed_scalar_workspace_object_manifest','typed_scalar_workspace_object_manifest_sha256','typed_scalar_workspace_linker_manifest','typed_scalar_workspace_linker_manifest_sha256']
    for key in extra:
        add('worker23-string-'+key,cfg_profile(**{key:'/opaque'}));add('worker23-null-'+key,cfg_profile(**{key:None}));add('worker23-number-'+key,cfg_profile(**{key:0}),'schema')
    enum='hepta.hia.agent.typed-scalar-workspace-elf.v1'
    for i,value in enumerate([enum,{enum:None},None,'other',{enum:True},{enum:None,'other':None},[],0]):add('worker23-enum-'+str(i),cfg_profile(typed_scalar_workspace_profile=value),'schema')
    add('worker23-all',cfg_profile(**{key:'/opaque' for key in extra},typed_scalar_workspace_profile=enum,timeout_seconds=2**64-1,memory_max_bytes=2**64-1))
    add('worker23-alias-rejected',cfg_profile(host='ssh-h'));add('worker23-absent-host',cfg_profile(host='missing'))
    selected=cfg_profile();selected['hosts']['other']=dict(host,ssh_target='h');add('worker23-exact-over-alias',selected)
    escaped=cfg_profile();escaped['hia_worker']['python_executable']='/é/😀/"/\\/\n/\x00';add('projection-escaped',escaped)
    projected=cfg_profile();projected['hosts']['h'].update(platform='macos',allow_write=True,allowed_read_path_prefixes=['/a','/é'],protected_path_prefixes=['/p'],allowed_write_path_prefixes=['/w'],allowed_cwd_prefixes=['/c']);add('projection-eight-fields',projected)
    host_sequence=[None,None,'isolated','ssh-h','linux','/remote']
    add('host-struct-sequence',dict(base,hosts={'h':host_sequence}));add('runtime-struct-sequence',['/s',[],{'h':host_sequence}])
    add('action-struct-sequence',actions({'a':['/x']}))
    worker_sequence=[profile[k] if k!='artifact_roots' else [] for k in ['host','python_executable','working_directory','state_root','artifact_roots','worker_sha256','backend_sha256','catalog_sha256']]
    add('worker23-struct-sequence-short',dict(base,hia_worker=worker_sequence))
    add('worker23-struct-sequence-full',dict(base,hia_worker=worker_sequence+[None]*6+[enum]+[None]*6+[120,1073741824]))
    add('worker23-struct-sequence-legacy-tail',dict(base,hia_worker=worker_sequence+[None,None,120,1073741824]),'schema')
    add('known-root-duplicate','{"hosts":{},"hosts":{"h":{"ssh_target":"h","remote_state_dir":"/r"}}}',raw=True)
    add('known-host-duplicate','{"hosts":{"h":{"ssh_target":"h","ssh_target":"later","remote_state_dir":"/r"}}}',raw=True)
    add('host-map-last-wins','{"hosts":{"h":{"ssh_target":"","remote_state_dir":"/r"},"h":{"ssh_target":"ok","remote_state_dir":"/r"}}}',raw=True)
    add('action-map-last-wins','{"hosts":{"h":{"ssh_target":"h","remote_state_dir":"/r","privileged_actions":{"a":{"executable":"bad"},"a":{"executable":"/ok"}}}}}',raw=True)
    add('unknown-root-duplicate','{"hosts":{"h":{"ssh_target":"h","remote_state_dir":"/r"}},"unknown":0,"unknown":1}',raw=True)
    add('escaped-root-known-key','{"ho\\u0073ts":{"h":{"ssh_target":"h","remote_state_dir":"/r"}}}',raw=True)
    weight=dict(host='h',python_executable='/p',worker_path='/w',worker_sha256='a',session_root='/s',input_roots=[],allowed_providers=[])
    rea=dict(host='h',runtime_executable='/r',runtime_sha256='a',provider='ghidra',backend_executable='/b',backend_sha256='b',backend_version='v',working_directory='/w',input_roots=[],allowed_operations=['instructions'])
    add('foreign-weight-deserializes-not-validates',dict(base,weight_workers={'w':weight}),'foreign-prefix')
    add('foreign-rea-deserializes-not-validates',dict(base,rea_static_profiles={'r':rea}),'foreign-prefix')
    for key,obj in [('weight_workers',weight),('rea_static_profiles',rea)]:
        add('foreign-'+key+'-unknown',dict(base,**{key:{'x':dict(obj,unknown=True)}}),'schema')
        add('foreign-'+key+'-missing',dict(base,**{key:{'x':{}}}),'schema')
    for i,raw in enumerate(['','{','[] trailing','{"hosts":{}} trailing','{"hosts":{"h":{"ssh_target":"\\ud800","remote_state_dir":"/r"}}}','{"hosts":{"h":{"ssh_target":"h","remote_state_dir":"/r","allow_write":NaN}}}']):add('json-guard-'+str(i),raw,'json-guard',raw=True)
    labels=[r['label'] for r in out]
    if len(labels)!=len(set(labels)):raise ValueError('duplicate labels')
    return out

if __name__=='__main__':
    import argparse
    from pathlib import Path
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();rows=cases();a.output.write_text(json.dumps(rows,ensure_ascii=False,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(cases=len(rows),distinct=len({(r['payload'],r['default_state_dir']) for r in rows}))))
