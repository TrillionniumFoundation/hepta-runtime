#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive a query-only root facade over the entire native audit transport.

The complete original source and author closure are replayed. Only two scratch
address regions relocate; all original policy functions remain present with an
exact whole-source inverse. This author does not register a public root route.
"""
from __future__ import annotations
import argparse
import ast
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
BASE = UPSTREAM + 'examples/hia_bootstrap/mcp_service_audit_transport.hepta'
SUPPORT = 'authoring/public_publication_v1/source_support.py'
SUPPORT_PIN = {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
REPLAY = r'''
import ast,hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0,str(root))
from tools.generate_hia_mcp_service_audit_transport import source
from tools.generate_hia_mcp_service import document
from hepta.hia_agent_assembly import render_assembly
pseudo=source()
raw=render_assembly(document(pseudo,'mcp_service_audit_transport')).encode()
loaded={}
for module in tuple(sys.modules.values()):
    name=getattr(module,'__file__',None)
    if not name:continue
    path=Path(name).resolve()
    if path.is_relative_to(root) and path.suffix=='.py':
        value=path.read_bytes()
        loaded[str(path.relative_to(root))]={'bytes':len(value),'sha256':hashlib.sha256(value).hexdigest()}
print(json.dumps({'source':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},
 'aliases':{node.name:'f'+str(i) for i,node in enumerate(ast.parse(pseudo).body)},
 'loaded':loaded},sort_keys=True))
'''

def require(value, reason):
    if not value:
        raise ValueError(reason)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2)+'\n').encode()

def ordinary(path):
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, 'canonical single-link source required: '+str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require(all(getattr(before, k) == getattr(after, k) for k in
                ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')),
            'source changed while reading: '+str(path))
    return raw

def derive(runtime, hepta):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    captured = {}
    def read(name):
        raw = ordinary(runtime/name)
        require(name not in captured or captured[name] == raw, 'source changed: '+name)
        captured[name] = raw
        return raw
    bound = json.loads(read('native/runtime_mcp_sources.json'))['sources']
    original = read(BASE)
    require(pin(original) == bound[BASE], 'retained complete HIA transport differs')
    run = subprocess.run([sys.executable,'-I','-B','-c',REPLAY,str(runtime/UPSTREAM)],
                         capture_output=True,timeout=90)
    require(run.returncode == 0, 'complete native transport author failed: '+run.stderr.decode(errors='replace'))
    replay = json.loads(run.stdout)
    require(replay['source'] == pin(original), 'complete original transport replay differs')
    for name, expected in replay['loaded'].items():
        require(pin(read(UPSTREAM+name)) == expected and bound.get(UPSTREAM+name) == expected,
                'complete original author closure differs: '+name)
    require(pin(read(SUPPORT)) == SUPPORT_PIN, 'pinned source support differs')
    support = types.ModuleType('query_transport_source_support')
    support.__file__ = str(runtime/SUPPORT)
    exec(compile(captured[SUPPORT],support.__file__,'exec',dont_inherit=True),support.__dict__)
    api = support.tools(hepta)
    before = api[3](original).as_dict()
    compact = copy.deepcopy(before)
    changes = []
    regions = [(368<<20, (368<<20)+32768, 65536), (369<<20, (369<<20)+131072, 131072)]
    for function in compact['functions']:
        for block in function['blocks']:
            for op in block['ops']:
                if op['op'] != 'const' or type(op['attrs']['value']) is not int:
                    continue
                value = op['attrs']['value']
                for start, end, target in regions:
                    if start <= value < end:
                        relocated = target+value-start
                        changes.append([function['name'],block['id'],op['out'],value,relocated])
                        op['attrs']['value'] = relocated
    require(changes and {row[3] for row in changes} >= {368<<20,369<<20},
            'complete scratch-region source anchors missing')
    reference = api[4](compact).encode()
    constants = {'INVALID':0xffffffff,'SHORT':0xfffffffe,'MAXIMUM':(1<<64)-1,
        'STATE_BYTES':262144,'STAMP':262080,'WIRE':65536,'REPLY':131072,
        **{name:support.WORD(value) for name,value in {
            'REQUEST':'PRAIOQ01','RESUME':'PRAIOS01','CANCEL':'PRAIOC01','RESPONSE':'PRAIOR01',
            'HISTORY_IN':'HIAAHQ01','ARCHIVE_IN':'HIARQY02','USAGE_IN':'HIAUSQ02',
            'ARCHIVE_OUT':'HIARQO02','USAGE_OUT':'HIAUSO02'}.items()}}
    raw, names, proof = support.compile_new(api,reference,replay['aliases'],
        read(HERE+'query_transport.pseudo').decode(),constants,
        'runtime_public_request_audit_query_transport_v1')
    after = api[3](raw).as_dict()
    imports = proof['imports_inverse_ast_exact']
    require(set(imports) == {f['name'] for f in before['functions']},
            'a complete original transport function was omitted')
    inverse_names = {row['destination']:name for name,row in imports.items()}
    functions = []
    for function in after['functions']:
        if function['name'] not in inverse_names:
            continue
        f = copy.deepcopy(function)
        f['name'] = inverse_names[f['name']]
        for block in f['blocks']:
            for op in block['ops']:
                if op['op'] == 'call':
                    op['attrs']['function'] = inverse_names[op['attrs']['function']]
        functions.append(f)
    restored = dict(schema=before['schema'],module=before['module'],functions=functions)
    require(api[4](restored).encode() == reference, 'whole relocated transport inverse differs')
    reverse = {(f,b,json.dumps(o,sort_keys=True)):(old,new) for f,b,o,old,new in changes}
    found = set()
    for function in restored['functions']:
        for block in function['blocks']:
            for op in block['ops']:
                key = (function['name'],block['id'],json.dumps(op.get('out'),sort_keys=True))
                if key in reverse:
                    old,new = reverse[key]
                    require(op['op'] == 'const' and op['attrs']['value'] == new,
                            'scratch inverse operation differs')
                    op['attrs']['value'] = old
                    found.add(key)
    require(found == set(reverse) and api[4](restored).encode() == original,
            'whole original transport source inverse differs')
    proof.update(schema='hepta.runtime.public-request-audit-query-transport.v1',aliases=names,
        baseline=pin(original),reference=pin(reference),scratch_relocations=changes,
        scratch_regions=regions,constants=constants,complete_original_author_replayed=True,
        transitive_original_author_sources=replay['loaded'],all_original_functions_retained=True,
        whole_original_source_inverse_exact=True,entry_domain='private query packets, syscall results and cancellation',
        kernel_lease_established_by_this_component=False,public_authority_selector=False,
        output_bytes=256,workspace_bytes=262144,original_query_seconds=3,
        original_deadline_preserved=True,query_context_deadline_never_restarted=True,
        cancellation='consume completed mechanical action, then retain each required close/unlock plan',
        root_transport_integrated=False,root_audit_lifecycle_integrated=False,
        active_ticket_capacity_parity=False,public_route_registered=False,
        complete_cold_qualified=False,installed_qualified=False)
    outputs = {'public_request_audit_query_transport_v1.hepta':raw,
        'relocated_original_audit_transport_reference.hepta':reference,
        'public_request_audit_query_transport_v1_composition.json':encode(proof)}
    read(HERE+'author_transport.py')
    for name,value in captured.items():
        require(ordinary(runtime/name) == value, 'source changed at terminal readback: '+name)
    outputs['TRANSPORT_COMPONENTS.json'] = encode(dict(
        schema='hepta.runtime.public-request-audit-query-transport-source.v1',
        inputs={name:pin(value) for name,value in captured.items()},
        outputs={name:pin(value) for name,value in outputs.items()},
        whole_original_source_inverse_exact=True,original_query_seconds=3,
        root_transport_integrated=False,root_audit_lifecycle_integrated=False,
        active_ticket_capacity_parity=False,public_route_registered=False,
        complete_cold_qualified=False,installed_qualified=False))
    return outputs

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    outputs=derive(args.runtime,args.hepta)
    args.output.mkdir(parents=True,exist_ok=False)
    for name,raw in outputs.items():
        (args.output/name).write_bytes(raw)
    print(json.dumps({name:pin(raw) for name,raw in outputs.items()},sort_keys=True))

if __name__=='__main__':
    main()
