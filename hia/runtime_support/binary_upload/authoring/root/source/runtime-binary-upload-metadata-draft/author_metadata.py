#!/usr/bin/env python3
"""Author original upload metadata ownership as native HIA continuations."""
import argparse, importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def generated():
    literals={3:"ValueError: sidecar exceeds size bound",4:"TypeError: object of type 'NoneType' has no len()",
              6:"ValueError: invalid buffering size",7:"MemoryError: "}
    text='\ndef diagnostic(w:mutbuf,at:u64,code:u64) -> u64:\n'
    for code,value in literals.items():
        text+=f'    if code=={code}:\n'
        for index,octet in enumerate(value.encode()):text+=f'        store(w,at+{index},{octet})\n'
        text+=f'        return at+{len(value.encode())}\n'
    text+='    return at\n\ndef temp_prefix(w:mutbuf,at:u64) -> u64:\n'
    for index,octet in enumerate(b'.hepta-meta-'):text+=f'    store(w,at+{index},{octet})\n'
    return text+'    return at+12\n'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    spec=importlib.util.spec_from_file_location('metadata_source_support',HERE/'source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    inputs=json.loads((HERE/'INPUTS.json').read_bytes())
    for item in inputs:assert support.identity((HERE/item['path']).read_bytes())=={k:item[k] for k in ('bytes','sha256')}
    baseline=(HERE/'baseline/binary_write_body.hepta').read_bytes()
    composition=json.loads((HERE/'baseline/binary_write_body_composition.json').read_bytes())
    roots={name:composition['aliases'][name] for name in ('load','get','put','copy_in','copy_out','copy_within',
        'negative','u32_at','lower_hex','error_class','error_header','literal_embedded','literal_regular','literal_no_progress','complete_child')}
    constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,NEXT=0xfffffffd,LIMIT=0xffff0000,
        NO_FD=2**64-1,EINTR=2**64-4,ENOENT=2**64-2,EBADF=2**64-9,EAGAIN=2**64-11,
        META_PREFIX0=int.from_bytes(b'.hepta-u','little'),META_PREFIX1=int.from_bytes(b'pload-','little'))
    constants.update({key:support.WORD(value) for key,value in {
        'REQUEST':'HBUMQ001','RESPONSE':'HBUMR001','WORK':'HBUMW001',
        'READ_ERROR':'HBRDS001','METADATA_ERROR':'HMDSR001','PATH_ERROR':'HOSER001',
        'JSON_REQUEST':'HBUJQ001','JSON_RESPONSE':'HBUJR001','VALUE_RESPONSE':'HPYJSR01','DECODED':'HPYDER01',
        'RECEIPT_REQUEST':'HBURQ001','RECEIPT_RESPONSE':'HBURR001',
        'ENTROPY_REQUEST':'HENTQ001','ENTROPY_RESPONSE':'HENTR001'}.items()})
    pseudo=(HERE/'metadata.pseudo').read_text()+generated()
    source,names,proof=support.compile_new(support.tools(a.hepta),baseline,roots,pseudo,constants,'runtime_binary_upload_metadata')
    proof.update(schema='hepta.runtime.binary-upload-metadata.author.v1',names=names,constants=constants,
        baseline=support.identity(baseline),author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()),original=support.identity((HERE/'original/binary_file.py').read_bytes()),
        parser_before_read_close=True,serialization_after_temp_open=True,private_regular_both_roles=True,
        python_buffered_read_boundaries=True,original_finally_order=True,
        native_executed=False,public_route_qualified=False)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'binary_upload_metadata.hepta').write_bytes(source)
    (a.output/'binary_upload_metadata_composition.json').write_bytes(support.ENCODE(proof))
    (a.output/'generated_metadata.pseudo').write_text(pseudo)
    print(json.dumps({key:proof[key] for key in ('source','functions','blocks','operations')}),flush=True)
if __name__=='__main__':main()
