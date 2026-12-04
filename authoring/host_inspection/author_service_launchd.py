#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the complete original launchd system-domain service result."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('runtime','hepta','output'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();r=a.runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location('host_launchd_source_support',r/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    original=(r/'src/mcp/runtime/service_inspect.py').read_bytes()
    support.require(support.SHA(original)=='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1','original complete service source differs')
    prior=(r/'native/host_service_status_result.hepta').read_bytes()
    composition=json.loads((r/'native/host_service_status_result_composition.json').read_bytes())
    support.require(support.identity(prior)==composition['source'],'complete shared source differs')
    aliases=composition['aliases']
    helper_names=['read64','get','put','utf8','valid_name','clear','normalize','width','point','whitespace','emit','literal','text','number']
    roots={name:aliases[name] for name in helper_names}
    pseudo=(HERE/'service_launchd.pseudo').read_text()
    literals={1:',"resolution":"system_domain_only","scope":"system","scopes_checked":["system"],"stderr":',
              2:',"stdout":'}
    pseudo+='\ndef mac_literal(o:mutbuf,w:mutbuf,id:u64) -> u64:\n'
    for key,value in literals.items():
        pseudo+='    if id=='+str(key)+':\n'
        pseudo+=''.join('        emit(o,w,'+str(c)+')\n' for c in value.encode())
        pseudo+='        return 0\n'
    pseudo+='    return 0\n'
    raw,names,proof=support.compile_new(support.tools(a.hepta),prior,roots,pseudo,
       {'REQUEST':support.WORD('HSVMQ001'),'RESPONSE':support.WORD('HSVMR001'),'INVALID':0xffffffff,'SHORT':0xfffffffe},
       'runtime_host_service_launchd_result')
    proof.update(schema='hepta.runtime.host-service-launchd-result.author.v1',aliases=names,
        original_service=support.identity(original),shared_original_source=support.identity(prior),
        original_scope='system',stdout_tail_characters=65536,stderr_prefix_characters=2048,
        original_max_probe_seconds=3,original_total_seconds=15,
        character_limits_preserved=True,manager_invocation_qualified=False,public_handler_qualified=False,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
    (out/'host_service_launchd_result.hepta').write_bytes(raw)
    (out/'host_service_launchd_result_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']},sort_keys=True))
if __name__=='__main__':main()
