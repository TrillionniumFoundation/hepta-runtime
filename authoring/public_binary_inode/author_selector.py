#!/usr/bin/env python3
"""Pure request-magic selector for the original shared asynchronous lifetime."""
import argparse,copy,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 sys.path.insert(0,str(root/'authoring/public_publication_v1'));import source_support as support
 api=support.tools(a.hepta.resolve(strict=True))
 raw=(root/'native/public_binary_write_gateway.hepta').read_bytes()
 composition=json.loads((root/'native/public_binary_write_gateway_composition.json').read_bytes())
 original=api[3](raw).as_dict();name=composition['aliases']['load']
 retained=next(f for f in original['functions'] if f['name']==name)
 support.require(not any(op['op']=='call' for b in retained['blocks'] for op in b['ops']),'load primitive unexpectedly calls another function')
 seed=b'hia-asm.v1 hepta.hia.program.v8 runtime_public_inode_selector\nfn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)\nblock b0(v0:readbuf,v1:mutbuf,v2:mutbuf)\n  v3:u32 = const() {"value":0}\n  ret(v3)\nend\n'
 document=api[3](seed).as_dict();load=copy.deepcopy(retained);load['name']='f1';document['functions'].append(load)
 pseudo='''def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s)>=8:
        magic=load(s,0)
        if magic==INODE_REQUEST or magic==INODE_REQUEST_SECOND:
            return 1
    return 0
'''
 value,aliases,proof=support.compile_delta(api,api[4](document).encode(),{'entry':'f0','load':'f1'},pseudo,
   {'INODE_REQUEST':support.WORD('HBIWQ002'),'INODE_REQUEST_SECOND':support.WORD('HBIWQ003')},document['module'])
 actual=api[3](value).as_dict()
 support.require(len(actual['functions'])==2,'selector must contain exactly entry and load')
 restored=copy.deepcopy(next(f for f in actual['functions'] if f['name']==aliases['load']));restored['name']=name
 support.require(restored==retained,'complete original load function inverse differs')
 op_names=sorted({op['op'] for f in actual['functions'] for b in f['blocks'] for op in b['ops']})
 support.require(not any('store' in op or 'copy' in op or 'fill' in op for op in op_names),'selector contains mutation')
 proof.update(schema='hepta.runtime.public-inode-selector.recovered-author.v2',aliases=aliases,
   original_load=support.identity(api[4]({**original,'functions':[retained]}).encode()),
   exactly_two_functions=True,whole_load_inverse=True,operation_names=op_names,
   stable_request_only=True,output_and_workspace_unmodified=True,physical_slot=97,
   zero_selects_retained_slot73=True,one_selects_inode_slot96=True,public_route_qualified=False)
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 (out/'public_inode_selector.hepta').write_bytes(value)
 (out/'public_inode_selector_composition.json').write_bytes(support.ENCODE(proof))
 (out/'public_inode_selector.pseudo').write_text(pseudo)
 print(json.dumps(dict(source=proof['source'],functions=proof['functions'],operations=proof['operations'],operation_names=op_names),sort_keys=True))
if __name__=='__main__':main()
