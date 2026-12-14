#!/usr/bin/env python3
"""Author the fixed receipt actor with exact retained JSON transport helpers."""
import argparse, importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LITERALS = {
    1:'null', 2:'{"action":', 3:',"name":', 4:',"prior":', 5:',"sha256":',
    6:',"size":', 7:',"fingerprint":', 8:',"update":', 9:'{"expected_version":',
    10:',"state":"staging"}', 11:'{"sha256":', 12:',"state":"publishing"}',
    13:'{"result":', 14:',"state":"committed"}', 15:'{"name":', 16:',"state":"aborted"}',
    17:'{"name": ',18:', "state": "aborted"}',
}
def generated():
    text='\ndef literal(w:mutbuf,at:u64,which:u64,writing:bool) -> u64:\n'
    for key,value in LITERALS.items():
        text+=f'    if which=={key}:\n        if writing:\n'
        raw=value.encode()
        for at,byte in enumerate(raw):
            text+=f'            store(w,at+{at},{byte})\n'
        text+=f'        return at+{len(raw)}\n'
    return text+'    return at\n'
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ['runtime','hepta','output']:
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    spec=importlib.util.spec_from_file_location('receipt_actor_support',a.runtime/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    baseline=(HERE/'json-native-v3/binary_upload_json.hepta').read_bytes()
    assert support.SHA(baseline)=='d1016791e16f006f6f339a3921f9e7cce5ab6fc048ff2326f64d802b4d58c5cd'
    composition=json.loads((HERE/'json-native-v3/binary_upload_json_composition.json').read_bytes())
    aliases=composition['names']
    roots={name:aliases[name] for name in ['load','get','put','copy_in','copy_out','copy_within','short','child','decoded']}
    constants=dict(composition['constants'])
    constants.update({key:support.WORD(value) for key,value in {
        'RECEIPT_WORK':'HBURW001','RECEIPT_REQUEST':'HBURQ001',
        'POLICY_REQUEST':'HBURV001','POLICY_RESPONSE':'HBURR001'}.items()})
    constants.update(ABORT_PREFIX_SIZE=len(LITERALS[17]),ABORT_SUFFIX_SIZE=len(LITERALS[18]))
    pseudo=(HERE/'receipt_actor.pseudo').read_text()+generated()
    raw,names,proof=support.compile_new(support.tools(a.hepta),baseline,roots,pseudo,constants,'runtime_binary_upload_receipt')
    proof.update(schema='hepta.runtime.binary-upload-receipt.author.v1',names=names,constants=constants,
        baseline=support.identity(baseline),author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()),abi=support.identity((HERE/'RECEIPT_ABI.md').read_bytes()),
        retained_transport_helper_inverse=True,actual_children_required=True,raw_receipts_preserved=True,
        native_executed=False,public_route_qualified=False,filesystem_effects=False)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'binary_upload_receipt.hepta').write_bytes(raw)
    (a.output/'binary_upload_receipt_composition.json').write_bytes(support.ENCODE(proof))
    (a.output/'generated_actor.pseudo').write_text(pseudo)
    print(json.dumps({key:proof[key] for key in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
