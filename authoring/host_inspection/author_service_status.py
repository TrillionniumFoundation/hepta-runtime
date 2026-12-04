#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the complete original Linux service observation/resolution value owner."""
from pathlib import Path
import argparse, ast, hashlib, importlib.util, json, sys
sys.dont_write_bytecode = True
HERE=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('runtime','hepta','output'):
        p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();r=a.runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location('host_service_source_support',r/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    original=(r/'src/mcp/runtime/service_inspect.py').read_bytes()
    support.require(support.SHA(original)=='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1','original complete service owner differs')
    source_tree=ast.parse(original)
    values={}
    for node in source_tree.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            if node.targets[0].id in ('PROPERTIES','LOAD_STATES'):
                values[node.targets[0].id]=ast.literal_eval(node.value)
    properties=values['PROPERTIES'];states=values['LOAD_STATES']
    support.require(len(properties)==9 and len(states)==7,'complete original domains differ')
    literals={
        1:'false',2:'true',3:'null',4:'"system"',5:'"user"',10:'"error":',
        11:'"manager_query_failed_or_incomplete"',12:'"manager_query_timeout"',13:'"manager_unavailable"',14:'"budget_exhausted"',
        15:'"exit_code":',16:',"observation_complete":',17:',"properties":',18:',"properties_truncated":',19:',"scope":',
        20:',"stderr":',21:',"stderr_truncated":',22:',"name":',23:',"observations":[',
        24:'{"LoadState":"not-found"}',25:'{}',26:',"resolution":',27:'"unique"',28:'"present_other_scope_unknown"',
        29:'"ambiguous"',31:'"not_found"',32:'"unknown"',33:',"resolution_complete":',34:'""',
    }
    literals.update({100+i:json.dumps(name) for i,name in enumerate(properties)})
    pseudo=(HERE/'service_status.pseudo').read_text()
    pseudo+='\ndef literal(o:mutbuf,w:mutbuf,id:u64) -> u64:\n'
    for key,value in sorted(literals.items()):
        pseudo+='    if id=='+str(key)+':\n'
        pseudo+=''.join('        emit(o,w,'+str(b)+')\n' for b in value.encode())
        pseudo+='        return 0\n'
    pseudo+='    return 0\n'
    def predicate(name, pairs, fallback):
        out='\ndef '+name+'(w:mutbuf,at:u64,n:u64) -> u64:\n'
        for key,value in pairs:
            raw=value.encode()
            condition='n=='+str(len(raw))
            condition+=''.join(' and byte(w,at+'+str(i)+')=='+str(b) for i,b in enumerate(raw))
            out+='    if '+condition+':\n        return '+str(key)+'\n'
        return out+'    return '+str(fallback)+'\n'
    pseudo+=predicate('property_id',list(enumerate(properties)),9)
    pseudo+=predicate('state_id',list(enumerate(sorted(states))),99)
    pseudo+='\ndef load_state_valid(w:mutbuf,at:u64,n:u64) -> bool:\n    return state_id(w,at,n)!=99\n'
    pseudo+=predicate('not_found',[(1,'not-found')],0)
    pseudo+='\ndef equal_literal(w:mutbuf,at:u64,n:u64,id:u64) -> bool:\n    return id==30 and not_found(w,at,n)==1\n'
    pseudo+='\ndef sorted_property(i:u64) -> u64:\n'
    for i,name in enumerate(sorted(properties)):
        pseudo+='    if i=='+str(i)+':\n        return '+str(properties.index(name))+'\n'
    pseudo+='    return 9\n'
    api=support.tools(a.hepta)
    raw,names,proof=support.compile_new(api,(r/'native/binary_call_plan.hepta').read_bytes(),
        {'read64':'f1','get':'f2','put':'f3','utf8':'f34'},pseudo,
        {'REQUEST':support.WORD('HSVCQ001'),'RESPONSE':support.WORD('HSVCR001'),'INVALID':0xffffffff,'SHORT':0xfffffffe},
        'runtime_host_service_status_result')
    proof.update(schema='hepta.runtime.host-service-status-result.author.v1',aliases=names,
        original_service=support.identity(original),original_functions=['bounded_text','probe','inspect_linux_service'],
        original_properties=properties,original_load_states=sorted(states),
        original_max_probe_seconds=3,original_total_seconds=15,
        complete_observation_fields=True,complete_scope_resolution=True,
        manager_invocation_qualified=False,public_handler_qualified=False,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
    (out/'host_service_status_result.hepta').write_bytes(raw)
    (out/'host_service_status_result_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')},sort_keys=True))
if __name__=='__main__':main()
