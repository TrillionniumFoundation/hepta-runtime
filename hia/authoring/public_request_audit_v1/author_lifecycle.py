#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author root admission/completion decisions from the complete frozen owner.

All 136 canonical names and read-only annotations are independently checked
against the complete original Rust tool declarations. The exact original
native audit reply validator remains an unchanged HIA import. Actual result
storage and root task integration retain their separate qualification gates.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import types

HERE='authoring/public_request_audit_v1/'
SUPPORT='authoring/public_publication_v1/source_support.py'
SUPPORT_PIN={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
CATALOG='tests/hia_native/catalog_policy_ci/source/catalog-input.json'
RESULTS=HERE+'target/src/mcp/runtime/request_results.rs'
RESULTS_PIN={'bytes':48434,'sha256':'f1003ad4de7448d601d0536d3a7c4f0d72790e732e8301d6c36349035ca3c439'}
MAX_SLOTS=((1<<63)-1-4096-33554432)//1024

def need(value,reason):
    if not value:raise ValueError(reason)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def ordinary(path):
    before=path.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1,
         'canonical ordinary source required: '+str(path))
    raw=path.read_bytes();after=path.lstat()
    need(all(getattr(before,k)==getattr(after,k) for k in
        ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),'source changed')
    return raw

def catalog_policy(server,results,catalog,target):
    rows=re.findall(r'#\[tool\((.*?)\)\]\s*(?:pub\s+)?async\s+fn\s+(\w+)',server,re.S)
    need(len(rows)==136 and len({name for _,name in rows})==136,'complete frozen router domain differs')
    tools={name:re.findall(r'read_only_hint\s*=\s*(true|false)',attrs) for attrs,name in rows}
    need(all(len(row)==1 for row in tools.values()),'ambiguous frozen read-only annotation')
    need(set(tools)==set(target['tools'])=={row['name'] for row in catalog},'target/catalog name domain differs')
    for row in catalog:
        need(row.get('annotations',{}).get('readOnlyHint') is (tools[row['name']]==['true']),
             'full catalog/frozen Rust annotation differs: '+row['name'])
    eligible=re.search(r'pub fn eligible\(tool: &str\) -> bool \{\s*matches!\(tool, (.*?)\)\s*\}',results,re.S)
    need(eligible is not None,'frozen result-admission policy absent')
    names=re.findall(r'"([a-z_]+)"',eligible.group(1))
    need(names==['host_list','host_health','effective_config'],'complete frozen result admission set differs')
    metadata=('request_history','request_archive','usage_stats')
    need('"request_history" | "request_archive" | "usage_stats"' in server,
         'frozen metadata exemption differs')
    ordering=['_ if cancelled.is_cancelled() => AuditCompletion::Unknown',
              'Ok(CallToolResponse::Complete(value)) if !value.is_error.unwrap_or(false)',
              '_ if !visible || readonly => AuditCompletion::Failed',
              '_ => AuditCompletion::Unknown']
    positions=[server.index(x) for x in ordering];need(positions==sorted(positions),'completion precedence differs')
    lines=['def root_catalog_name(s:readbuf,at:u64,size:u64) -> u64:','    result=0']
    proof=[]
    for ordinal,name in enumerate(sorted(tools),1):
        raw=name.encode('ascii');need(0<len(raw)<=64,'canonical tool name exceeds original daemon domain')
        padded=raw.ljust(64,b'\0');words=[int.from_bytes(padded[i:i+8],'little') for i in range(0,64,8)]
        args=','.join(map(str,[len(raw),*words]))
        lines.append('    result=choose(root_name_matches(s,at,size,'+args+'),'+str(ordinal)+',result)')
        readonly=tools[name]==['true'];expose=name in names or name in ('request_status','request_result','request_start','request_cancel')
        flags=int(readonly)+2*int(name in metadata)+4*int(name in names)+8*int(expose)+16*int(name in ('request_status','request_result'))
        proof.append(dict(name=name,ordinal=ordinal,read_only=readonly,metadata_exempt=name in metadata,
                          result_admission_required=name in names,exposes_identity=expose,
                          read_target_supported=name in ('request_status','request_result'),flags=flags))
    lines+=['    return result','','def root_catalog_flags(kind:u64) -> u64:','    result=0']
    for row in proof:lines.append('    result=choose(kind=='+str(row['ordinal'])+','+str(row['flags'])+',result)')
    lines+=['    return result','']
    return '\n'.join(lines).encode(),proof

def derive(runtime,hepta):
    runtime,hepta=Path(runtime).resolve(strict=True),Path(hepta).resolve(strict=True);captured={}
    def read(name):
        raw=ordinary(runtime/name);need(name not in captured or captured[name]==raw,'source changed during capture')
        captured[name]=raw;return raw
    inputs=json.loads(read(HERE+'INPUTS.json'))
    target=json.loads(read('native/migration_target.json'))
    need(pin(captured['native/migration_target.json'])==inputs['files']['native/migration_target.json'],
         'original migration target differs')
    server_path=HERE+'target/src/mcp/server.rs';server=read(server_path)
    need(pin(server)==inputs['files'][server_path],'entire frozen server source differs')
    results=read(RESULTS);need(pin(results)==RESULTS_PIN,'entire frozen result owner differs')
    row=next(x for x in target['source_files'] if x['path']=='src/mcp/runtime/request_results.rs')
    need(row['bytes']==len(results) and row['git_blob']==hashlib.sha1(b'blob '+str(len(results)).encode()+b'\0'+results).hexdigest(),
         'complete result owner is not the frozen Git blob')
    catalog=read(CATALOG)
    policy,table=catalog_policy(server.decode(),results.decode(),json.loads(catalog),target)
    transport=types.ModuleType('root_lifecycle_original_transport_author');transport.__file__=str(runtime/HERE/'author_transport.py')
    exec(compile(read(HERE+'author_transport.py'),transport.__file__,'exec',dont_inherit=True),transport.__dict__)
    replay=transport.derive(runtime,hepta)
    for name,raw in replay.items():need(read(HERE+'transport-generated/'+name)==raw,'complete transport replay differs: '+name)
    original=replay['relocated_original_audit_transport_reference.hepta']
    prior=json.loads(replay['public_request_audit_query_transport_v1_composition.json'])
    transitive=json.loads(replay['TRANSPORT_COMPONENTS.json'])
    for name,expected in transitive['inputs'].items():need(pin(read(name))==expected,'transport original source closure differs')
    need(pin(read(SUPPORT))==SUPPORT_PIN,'pinned source support differs')
    support=types.ModuleType('root_lifecycle_source_support');support.__file__=str(runtime/SUPPORT)
    exec(compile(captured[SUPPORT],support.__file__,'exec',dont_inherit=True),support.__dict__)
    api=support.tools(hepta);before=api[3](original).as_dict()
    constants={'INVALID':0xffffffff,'SHORT':0xfffffffe,'STATE_BYTES':262144,'OUTPUT_BYTES':8192,
               'STATE':16384,'REPLY':73728,'AUDIT_ID':33312,'MAX_SLOTS':MAX_SLOTS,
               'UNKNOWN_WORD0':int.from_bytes(b'_unknown','little'),'UNKNOWN_WORD1':int.from_bytes(b'_tool','little'),
               **{name:support.WORD(value) for name,value in dict(REQUEST='HRALFQ01',RESPONSE='HRALFR01',
                   STAMP='HRALFS01',CONTEXT='PRACTX01',OWNER='HROWR001',BEGIN='HIAAUD01',FINISH='HIAAUF01').items()}}
    pseudo=read(HERE+'lifecycle.pseudo')+b'\n'+policy
    raw,aliases,proof=support.compile_new(api,original,prior['import_aliases'],pseudo.decode(),constants,
                                        'runtime_public_root_request_lifecycle_v1')
    after=api[3](raw).as_dict();imports=proof['imports_inverse_ast_exact']
    need(set(imports)=={f['name'] for f in before['functions']},'complete original reply owner import omitted')
    reverse={row['destination']:name for name,row in imports.items()};restored=[]
    for f in after['functions']:
        if f['name'] not in reverse:continue
        f=copy.deepcopy(f);f['name']=reverse[f['name']]
        for block in f['blocks']:
            for op in block['ops']:
                if op['op']=='call':op['attrs']['function']=reverse[op['attrs']['function']]
        restored.append(f)
    inverse=dict(schema=before['schema'],module=before['module'],functions=restored)
    need(api[4](inverse).encode()==original,'entire original transport inverse differs')
    proof.update(schema='hepta.runtime.root-request-lifecycle-composition.v1',aliases=aliases,constants=constants,
        source_profile='private actual root context, complete daemon responses, actual task outcomes',
        target_commit=target['target_commit'],target_tree=target['target_tree'],catalog=table,
        complete_original_transport_source_inverse_exact=True,complete_original_transport_author_replayed=True,
        full_frozen_server_annotations_checked=True,canonical_unknown='_unknown_tool',
        result_admission_mandatory_before_dispatch=True,completion_failure_preserves_dispatch_result=True,
        physical_result_storage_executed=False,root_dispatch_lifecycle_integrated=False,
        public_route_registered=False,complete_cold_qualified=False,installed_qualified=False)
    outputs={'root_request_lifecycle_v1.hepta':raw,'root_request_lifecycle_v1_composition.json':encode(proof),
             'catalog_policy.pseudo':policy}
    read(HERE+'author_lifecycle.py')
    for name,raw0 in captured.items():need(ordinary(runtime/name)==raw0,'source changed before final capture')
    outputs['LIFECYCLE_COMPONENTS.json']=encode(dict(schema='hepta.runtime.root-request-lifecycle-source.v1',
        inputs={name:pin(raw0) for name,raw0 in captured.items()},outputs={name:pin(raw0) for name,raw0 in outputs.items()},
        original_reply_owner_unchanged=True,full_frozen_server_and_result_owner=True,
        root_dispatch_lifecycle_integrated=False,physical_result_storage_executed=False,
        public_route_registered=False,complete_cold_qualified=False,installed_qualified=False))
    return outputs

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();outputs=derive(args.runtime,args.hepta);args.output.mkdir(parents=True,exist_ok=False)
    for name,raw in outputs.items():(args.output/name).write_bytes(raw)
    print(json.dumps({name:pin(raw) for name,raw in outputs.items()},sort_keys=True))

if __name__=='__main__':main()
