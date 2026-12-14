#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the stdio metadata scope over the entire retained native Value owner.

This is source authoring only. The public query routes remain unregistered
until trusted root transport, unified admission/completion and capacity parity
are implemented and independently exercised.
"""
from __future__ import annotations
import argparse
import ast
import base64
import copy
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import types

HERE = 'authoring/public_request_audit_v1/'
UPSTREAM = 'authoring/public_hia_service_upstream/'
BASE = UPSTREAM + 'examples/hia_bootstrap/mcp_canonical.hepta'
SUPPORT = 'authoring/public_publication_v1/source_support.py'
SUPPORT_PIN = {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
TARGET = '0d6496483b0119bc8a55ee08779ac4e4d4ec0366'
TARGET_TREE = 'd6b9a47719781b41a9660420ba44b2311b9ef63f'
CALLER = HERE + 'target/src/mcp/runtime/caller_scope.rs'
CALLER_PIN = {'bytes': 8967, 'sha256': '1db8a3f4235339d8a7aef6e247ddc8f42f4791a26efe4dd298490421b8ca1d9a'}
CALLER_BLOB = 'ea360b7627695d212fd4fbe9f7e71d1dc8858591'
LABELS = ('ownership_scope', 'authenticated_chatgpt_caller_isolation',
          'credential_metadata_resume', 'session_scope', 'cross_session_resume',
          'native_mcp_session_only', 'per_owner', 'retention', 'per_session')
REPLAY = r"""
import ast,base64,hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(root))
from tools.generate_hia_mcp_canonical import source_program
from tools.generate_hia_worker_config_json import document
from hepta.hia_agent_assembly import render_assembly
pseudo=source_program()
raw=render_assembly(document(pseudo,'mcp_canonical')).encode()
bounded=render_assembly(document(source_program(maximum_nodes=32768),'mcp_canonical')).encode()
loaded={}
for module in tuple(sys.modules.values()):
    name=getattr(module,'__file__',None)
    if not name:continue
    path=Path(name).resolve()
    if path.is_relative_to(root) and path.suffix=='.py':
        value=path.read_bytes()
        loaded[str(path.relative_to(root))]={'bytes':len(value),'sha256':hashlib.sha256(value).hexdigest()}
print(json.dumps({'source':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},
 'pseudo':pseudo,'aliases':{node.name:'f'+str(i) for i,node in enumerate(ast.parse(pseudo).body)},
 'bounded_base64':base64.b64encode(bounded).decode(),'loaded':loaded},sort_keys=True))
"""

def require(value, reason):
    if not value:
        raise ValueError(reason)

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def encoded(value):
    return (json.dumps(value,indent=2,sort_keys=True)+'\n').encode()

def ordinary(path):
    before=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1,
            'canonical ordinary file required: '+str(path))
    raw=path.read_bytes()
    after=path.lstat()
    require(all(getattr(before,k)==getattr(after,k) for k in
                ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),
            'source changed during capture: '+str(path))
    return raw

def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def literal_source():
    starts={}
    data=b''
    for value in LABELS:
        starts[value]=len(data)
        data+=value.encode()
    source='\ndef scope_literals(w:mutbuf,pool:u64) -> u64:\n'
    for at in range(0,len(data),8):
        source+='    put(w,pool+'+str(at)+','+str(int.from_bytes(data[at:at+8],'little'))+')\n'
    source+='    return 0\n'
    for name,field in [('scope_key_at','start'),('scope_key_bytes','size')]:
        source+='\ndef '+name+'(index:u64) -> u64:\n'
        for i,key in enumerate(LABELS[:5]):
            n=starts[key] if field=='start' else len(key)
            source+='    if index=='+str(i)+':\n        return '+str(n)+'\n'
        source+='    return 0\n'
    constants={'LITERAL_BYTES':len(data)}
    for name,key in [('SCOPE','native_mcp_session_only'),('PER_OWNER','per_owner'),
                     ('RETENTION','retention'),('PER_SESSION','per_session')]:
        constants[name+'_AT']=starts[key]
        constants[name+'_BYTES']=len(key)
    return source,constants

def derive(runtime,hepta):
    runtime=Path(runtime).resolve(strict=True)
    hepta=Path(hepta).resolve(strict=True)
    captured={}
    def read(name):
        raw=ordinary(runtime/name)
        require(name not in captured or captured[name]==raw,'source changed: '+name)
        captured[name]=raw
        return raw
    inputs=json.loads(read(HERE+'SCOPE_INPUTS.json'))
    require(inputs['target_commit']==TARGET and inputs['target_tree']==TARGET_TREE,
            'complete target differs')
    for name,expected in inputs['files'].items():
        require(pin(read(name))==expected,'retained scope input differs: '+name)
    require(pin(read(SUPPORT))==SUPPORT_PIN and pin(read(CALLER))==CALLER_PIN
            and git_blob(captured[CALLER])==CALLER_BLOB,'complete source authority differs')
    target=json.loads(read('native/migration_target.json'))
    def rows(value):
        if isinstance(value,dict):
            yield value
            for v in value.values():yield from rows(v)
        elif isinstance(value,list):
            for v in value:yield from rows(v)
    matching=[row for row in rows(target) if row.get('path')=='src/mcp/runtime/caller_scope.rs']
    require(len(matching)==1 and matching[0].get('git_blob')==CALLER_BLOB
            and matching[0].get('mode')=='100644' and matching[0].get('bytes')==8967,
            'whole frozen target caller scope row differs')
    process=subprocess.run([sys.executable,'-I','-B','-c',REPLAY,str(runtime/UPSTREAM)],
                           capture_output=True,timeout=90)
    require(process.returncode==0,'complete canonical author failed: '+process.stderr.decode(errors='replace'))
    replay=json.loads(process.stdout)
    original=read(BASE)
    require(replay['source']==pin(original),'complete canonical replay differs')
    binding=json.loads(read('native/runtime_mcp_sources.json'))
    bound=binding['sources']
    for name,expected in replay['loaded'].items():
        raw=read(UPSTREAM+name)
        require(pin(raw)==expected,'transitive canonical author changed: '+name)
        require(bound.get(UPSTREAM+name)==expected,
                'transitive original author absent from runtime binding: '+name)
    support=types.ModuleType('stdio_scope_source_support')
    support.__file__=str(runtime/SUPPORT)
    exec(compile(captured[SUPPORT],support.__file__,'exec',dont_inherit=True),support.__dict__)
    api=support.tools(hepta)
    before=api[3](original).as_dict()
    aliases=replay['aliases']
    nodes=ast.parse(replay['pseudo']).body
    serial=[n for n in nodes if n.name=='serialize']
    require(len(serial)==1,'complete original serializer missing')
    serializer=ast.get_source_segment(replay['pseudo'],serial[0])
    anchor='            if kind == 4:\n                append_string(o, w, start, size)\n'
    replacement='            if kind == 8:\n                scope_false(o, w)\n            elif kind == 4:\n                append_string(o, w, start, size)\n'
    require(serializer.count(anchor)==1,'exact serializer annotation anchor differs')
    changed=serializer.replace(anchor,replacement,1)
    require(changed.replace(replacement,anchor,1)==serializer,'whole serializer inverse differs')
    literal,constants=literal_source()
    wire=b'{"content":[{"type":"text","text":""}],"isError":false,"resultType":"complete"}'
    history=read(UPSTREAM+'tools/generate_hia_mcp_request_audit_history.py')
    require(wire in history,'complete original MCP wire overhead differs')
    constants.update(INVALID=0xffffffff,SHORT=0xfffffffe,MAXIMUM=(1<<64)-1,
                     NOT_OBJECT=4294967279,WIRE_OVERFLOW=4294967278,WIRE_OVERHEAD=len(wire))
    pseudo=read(HERE+'scope.pseudo').decode()+'\n'+changed+'\n'+literal
    raw,names,proof=support.compile_delta(api,original,aliases,pseudo,constants,
                                       'runtime_public_request_audit_stdio_scope_v1')
    after=api[3](raw).as_dict()
    generated=set(proof['generated_functions'])
    replaced={aliases['canonical'],aliases['serialize']}
    require(generated & {f['name'] for f in before['functions']}==replaced,
            'unexpected original function changed')
    old={f['name']:f for f in before['functions']}
    inverse=copy.deepcopy(after)
    inverse['module']=before['module']
    inverse['functions']=[copy.deepcopy(old[f['name']]) if f['name'] in replaced else f
                          for f in after['functions'] if f['name'] in old]
    require(api[4](inverse).encode()==original,'whole original HIA inverse differs')
    reference=base64.b64decode(replay['bounded_base64'],validate=True)
    bounded=api[3](reference).as_dict()
    require(bounded['functions'][1:]==before['functions'][1:],
            'bounded reference changed original Value helper')
    inverse_ref=copy.deepcopy(bounded)
    inverse_ref['functions'][0]=before['functions'][0]
    require(api[4](inverse_ref).encode()==original,'bounded reference whole inverse differs')
    proof.update(schema='hepta.runtime.public-request-audit-stdio-scope.v1',aliases=names,
        baseline=pin(original),pseudo=pin(captured[HERE+'scope.pseudo']),
        caller_scope=CALLER_PIN,target_commit=TARGET,target_tree=TARGET_TREE,
        scope_kind='native_mcp_session_only',public_authentication_selector=False,
        metadata_search_mode=False,input_maximum=65536,output_scratch_bytes=524288,
        workspace_bytes=2097152,maximum_original_nodes=32768,maximum_depth=127,
        complete_mcp_wire_maximum=65536,complete_mcp_wire_overhead=wire.decode(),
        false_tag=8,false_tag_private=True,original_decoder_cannot_emit_false_tag=True,
        fields={k:('native_mcp_session_only' if i in (0,3) else False) for i,k in enumerate(LABELS[:5])},
        retention_per_session_moved_to_per_owner=True,duplicate_keys_original_last_wins=True,
        all_original_value_helpers_exact=True,whole_original_source_inverse_exact=True,
        complete_original_author_replayed=True,transitive_original_author_sources=replay['loaded'],
        changed_original_functions=sorted(replaced),native_executed=False,
        root_audit_lifecycle_integrated=False,scope_annotation_integrated=False,
        public_route_registered=False,public_route_qualified=False,
        complete_cold_qualified=False,installed_qualified=False)
    outputs={'public_request_audit_stdio_scope_v1.hepta':raw,
             'public_request_audit_stdio_scope_v1_composition.json':encoded(proof),
             'bounded_original_canonical_reference.hepta':reference}
    read(HERE+'author_scope.py')
    for name,value in captured.items():
        require(ordinary(runtime/name)==value,'terminal source readback differs: '+name)
    outputs['SCOPE_COMPONENTS.json']=encoded({
        'schema':'hepta.runtime.public-request-audit-stdio-scope-source.v1',
        'inputs':{name:pin(value) for name,value in captured.items()},
        'outputs':{name:pin(value) for name,value in outputs.items()},
        'bounded_reference':{'input_public_domain':65536,'output_bytes':8388608,
          'workspace_bytes':64+32768*56+8388608+16384,'whole_original_inverse_exact':True,
          'all_original_helpers_exact':True,'original_entry_node_constants_only':True},
        'native_executed':False,'original_rust_differential_executed':False,
        'root_audit_lifecycle_integrated':False,'scope_annotation_integrated':False,
        'public_route_registered':False,'complete_cold_qualified':False,'installed_qualified':False})
    return outputs

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    outputs=derive(args.runtime,args.hepta)
    args.output.mkdir(parents=True,exist_ok=False)
    for name,raw in outputs.items():(args.output/name).write_bytes(raw)
    print(json.dumps({name:pin(raw) for name,raw in outputs.items()},sort_keys=True))

if __name__=='__main__':
    main()
