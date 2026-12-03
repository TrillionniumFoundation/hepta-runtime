#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Classify actual completed captures in HIA with the original precedence."""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import sys

HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['runtime','hepta','output']:
        p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();runtime=a.runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location('health_result_support',runtime/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(a.hepta);Builder,compact,total_functions,assemble,render=api
    original=(runtime/'src/mcp/runtime/health.rs').read_bytes()
    assert SHA(original)=='5a6f8b483ac0a4f077da9aeea975baa03dee7e6f4e62369d4d31967d8bea79bf'
    expected=b'hepta-host-health-v1\n'
    assert b'const PROBE_RESPONSE: &[u8] = b"hepta-host-health-v1\\n";' in original
    pseudo=(HERE/'probe_result.pseudo').read_text()
    conditions=[f'read64(s,{64+i})=={int.from_bytes(expected[i:i+8],"little")}' for i in range(0,len(expected)//8*8,8)]
    conditions += [f'byte(s,{64+i})=={expected[i]}' for i in range(len(expected)//8*8,len(expected))]
    pseudo+='\ndef exact_response(s:readbuf) -> bool:\n    return '+' and '.join(conditions)+'\n'
    constants=dict(REQUEST=support.WORD('HHPSQ001'),RESPONSE=support.WORD('HHPSR001'),
        EXPECTED_BYTES=len(expected),INVALID=0xffffffff,SHORT=0xfffffffe)
    nodes=support.parsed_nodes(pseudo,constants)
    names={n.name:'f'+str(i) for i,n in enumerate(nodes)}
    signatures={n.name:([v.annotation.id for v in n.args.args],n.returns.id) for n in nodes}
    original_helpers=(runtime/'native/ssh_capture_io.hepta').read_bytes()
    assert SHA(original_helpers)=='d703b52577d4e6bc16a4c5a4ae68d72576fbb4b185a0775af6dcaa240e79299d'
    old={f['name']:f for f in assemble(original_helpers).as_dict()['functions']}
    roots={'read64':'f9','put':'f11'}
    mapping={v:'f'+str(len(nodes)+i) for i,v in enumerate(roots.values())}
    imports=[];proof={}
    for name,index in roots.items():
        names[name]=mapping[index];signatures[name]=support.signature(old[index])
        f=copy.deepcopy(old[index]);f['name']=mapping[index]
        assert not any(op['op']=='call' for b in f['blocks'] for op in b['ops'])
        restored=copy.deepcopy(f);restored['name']=index;assert restored==old[index]
        imports.append(f);proof[index]=dict(destination=f['name'],ast_sha256=SHA(support.CANON(restored)))
    new=[]
    for node in nodes:
        b=Builder(node,names,signatures,total_functions(nodes));b.statements(node.body)
        new.append(dict(name=names[node.name],params=[b.param(v) for v in b.params],returns=[b.returns],
            effects=['read','write','trap'],entry='b0',blocks=b.blocks))
    doc=compact(dict(schema='hepta.hia.program.v8',module='runtime_host_health_probe_result',functions=new+imports))
    doc['functions']=doc['functions'][:len(new)]+imports
    raw,stats=support.checked_program(api,doc)
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='hepta.runtime.host-health-probe-result.author.v1',source=support.identity(raw),**stats,
        constants=constants,names=names,imports_inverse_ast_exact=proof,
        original_health=support.identity(original),original_helpers=support.identity(original_helpers),
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
        actual_probe_qualified=False,public_route_qualified=False)
    (out/'host_health_probe_result.hepta').write_bytes(raw)
    (out/'host_health_probe_result_composition.json').write_bytes(support.ENCODE(report))
    print(json.dumps(dict(source=report['source'],**stats)))


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
