#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose all ordinary and metadata audit exchanges for the growing root owner.

The entire original transport and author closure are replayed. Only the two
legacy stale-slot bounds change for the separate growing root profile, with a
complete source inverse. All original syscall and reply ownership stays in HIA.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import stat
import types

HERE='authoring/public_request_audit_v1/'
SUPPORT='authoring/public_publication_v1/source_support.py'
SUPPORT_PIN={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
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

def derive(runtime,hepta):
    runtime,hepta=Path(runtime).resolve(strict=True),Path(hepta).resolve(strict=True);captured={}
    def read(name):
        raw=ordinary(runtime/name);need(name not in captured or captured[name]==raw,'source changed during capture')
        captured[name]=raw;return raw
    author=types.ModuleType('root_complete_audit_transport_author');author.__file__=str(runtime/HERE/'author_transport.py')
    exec(compile(read(HERE+'author_transport.py'),author.__file__,'exec',dont_inherit=True),author.__dict__)
    replay=author.derive(runtime,hepta)
    for name,raw in replay.items():need(read(HERE+'transport-generated/'+name)==raw,'complete original transport replay differs: '+name)
    prior=json.loads(replay['public_request_audit_query_transport_v1_composition.json'])
    for name,expected in json.loads(replay['TRANSPORT_COMPONENTS.json'])['inputs'].items():
        need(pin(read(name))==expected,'original source closure differs')
    original=replay['relocated_original_audit_transport_reference.hepta']
    need(pin(read(SUPPORT))==SUPPORT_PIN,'pinned source support differs')
    support=types.ModuleType('root_complete_transport_support');support.__file__=str(runtime/SUPPORT)
    exec(compile(captured[SUPPORT],support.__file__,'exec',dont_inherit=True),support.__dict__)
    api=support.tools(hepta);before=api[3](original).as_dict();current=copy.deepcopy(before)
    edits=[]
    for owner,block_id,out_name in [('received','b26','v176'),('history_received','b19','v170')]:
        f=next(x for x in current['functions'] if x['name']==prior['import_aliases'][owner])
        b=next(x for x in f['blocks'] if x['id']==block_id)
        need(len(b['ops'])==2 and b['ops'][0]==dict(args=[],attrs={'value':32},op='const',out=[{'name':out_name,'type':'u64'}])
             and b['ops'][1]['op']=='compare.ge' and b['ops'][1]['args'][1]==out_name,
             'complete original stale-slot comparison anchor differs: '+owner)
        edits.append(dict(owner=owner,function=f['name'],block=block_id,out=out_name,before=32,after=MAX_SLOTS))
        b['ops'][0]['attrs']['value']=MAX_SLOTS
    reference=api[4](current).encode()
    constants={'INVALID':0xffffffff,'SHORT':0xfffffffe,'MAXIMUM':(1<<64)-1,'MAX_SLOTS':MAX_SLOTS,
        'STATE_BYTES':262144,'STAMP':262080,'WIRE':65536,'REPLY':131072,'AUDIT_REPLY':73728,'AUDIT_ID':33312,
        **{name:support.WORD(value) for name,value in dict(REQUEST='HRATRQ01',RESUME='HRATRS01',CANCEL='HRATRC01',
            RESPONSE='HRATRO01',BEGIN_IN='HIAAUD01',FINISH_IN='HIAAUF01',HISTORY_IN='HIAAHQ01',
            ARCHIVE_IN='HIARQY02',USAGE_IN='HIAUSQ02',ARCHIVE_OUT='HIARQO02',USAGE_OUT='HIAUSO02').items()}}
    raw,names,proof=support.compile_new(api,reference,prior['import_aliases'],read(HERE+'root_transport.pseudo').decode(),
                                      constants,'runtime_root_request_audit_transport_v1')
    after=api[3](raw).as_dict();imports=proof['imports_inverse_ast_exact']
    need(set(imports)=={f['name'] for f in before['functions']},'complete original transport function omitted')
    reverse={row['destination']:name for name,row in imports.items()};restored=[]
    for f in after['functions']:
        if f['name'] not in reverse:continue
        f=copy.deepcopy(f);f['name']=reverse[f['name']]
        for b in f['blocks']:
            for op in b['ops']:
                if op['op']=='call':op['attrs']['function']=reverse[op['attrs']['function']]
        restored.append(f)
    inverse=dict(schema=before['schema'],module=before['module'],functions=restored)
    need(api[4](inverse).encode()==reference,'whole current transport import inverse differs')
    for row in edits:
        f=next(x for x in inverse['functions'] if x['name']==row['function'])
        b=next(x for x in f['blocks'] if x['id']==row['block'])
        need(b['ops'][0]['attrs']['value']==row['after'],'stale-slot inverse differs')
        b['ops'][0]['attrs']['value']=row['before']
    need(api[4](inverse).encode()==original,'whole complete original source inverse differs')
    proof.update(schema='hepta.runtime.root-request-audit-transport.v1',aliases=names,original=pin(original),reference=pin(reference),
        constants=constants,stale_slot_domain_changes=edits,complete_original_author_replayed=True,
        all_original_functions_retained=True,whole_original_source_inverse_exact=True,
        entry_domain='private canonical begin/finish/query packets, actual syscall results and cancellation',
        root_profile='HRAAUD02',private_protocol_version=2,workspace_bytes=262144,output_bytes=256,
        original_query_seconds=3,original_deadline_preserved=True,query_deadline_never_restarted=True,
        actual_ordinary_refusal_bytes_preserved=True,public_authority_selector=False,
        same_process_legacy_exchange_serialization_supplied_by_root=True,
        root_transport_integrated=False,root_dispatch_lifecycle_integrated=False,physical_result_storage_executed=False,
        public_route_registered=False,complete_cold_qualified=False,installed_qualified=False)
    outputs={'root_request_audit_transport_v1.hepta':raw,'growing_original_audit_transport_reference.hepta':reference,
             'root_request_audit_transport_v1_composition.json':encode(proof)}
    read(HERE+'author_root_transport.py')
    for name,value in captured.items():need(ordinary(runtime/name)==value,'terminal source readback differs: '+name)
    outputs['ROOT_TRANSPORT_COMPONENTS.json']=encode(dict(schema='hepta.runtime.root-request-audit-transport-source.v1',
        inputs={name:pin(value) for name,value in captured.items()},outputs={name:pin(value) for name,value in outputs.items()},
        whole_original_source_inverse_exact=True,root_profile='HRAAUD02',original_query_seconds=3,
        root_transport_integrated=False,root_dispatch_lifecycle_integrated=False,public_route_registered=False,
        complete_cold_qualified=False,installed_qualified=False))
    return outputs

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();outputs=derive(args.runtime,args.hepta);args.output.mkdir(parents=True,exist_ok=False)
    for name,raw in outputs.items():(args.output/name).write_bytes(raw)
    print(json.dumps({name:pin(raw) for name,raw in outputs.items()},sort_keys=True))

if __name__=='__main__':main()
