#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the original public VerifyEvidenceParams projection in HIA."""
from pathlib import Path
import argparse, importlib.util, json, sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LITERALS = {1:b'missing field `path`', 2:b'missing field `path`',
    3:b'invalid type: ',4:b', expected ',5:b'a string',6:b'a boolean',
    7:b'string or map',8:b'invalid value: map, expected map with a single key',
    9:b'unit',10:b'unknown variant `',11:b'`, expected one of ',
    14:b'unknown field `',15:b'`, expected `path`',16:b'invalid value: ',
    17:b'u64',101:b'missing field `path`'}
ORIGINALS = {
    'rea_evidence.rs':(20926,'6586a51457a711ede1ce44c64a61f77b39d9fecffa460260d35951bbd53e7b18'),
    'rea_evidence_stream.rs':(5083,'473e1e4b35d315d2632560fb9e795b24b68702ef5b9089e27801b1962d33832f'),
    'rea_evidence_creation.rs':(5847,'571b60e4121d434af5902eeb2813a04bc461bb17f08d47c87966dffeb1c858e7'),
    'rea_files.rs':(8671,'a4c920dd16647f3a61cbf1f9e68b9510ae123d2d7b2a8fd6b72f13ec147f0d11'),
}
def generated_literals():
    result='\ndef literal(w:mutbuf,o:mutbuf,code:u64) -> u64:\n'
    for code,raw in sorted(LITERALS.items()):
        result+=f'    if code=={code}:\n'
        result+=''.join(f'        emit(w,o,{byte})\n' for byte in raw)
        result+='        return 0\n'
    return result+'    return 0\n'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['runtime','hepta','output']:
        p.add_argument('--'+n,required=True,type=Path)
    a=p.parse_args(); r=a.runtime.resolve(strict=True)
    support_path=r/'authoring/public_publication_v1/source_support.py'
    import hashlib
    assert hashlib.sha256(support_path.read_bytes()).hexdigest()=='2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'
    spec=importlib.util.spec_from_file_location('rea_verify_params_support',support_path)
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    source=(r/'native/file_info_params.hepta').read_bytes()
    metadata=(r/'native/file_info_params_composition.json').read_bytes()
    assert support.SHA(source)=='244a0ff281d5c3a35464d8ad2a0b043bb3525958f82629fcc078dc7f580ae883'
    assert support.SHA(metadata)=='c2b7bf88a0b94427e6d4c78e74485ea36468a861c6eb5a81e9d97cef27d11228'
    originals={}
    for name,(size,sha) in ORIGINALS.items():
        original=(HERE/'original'/name).read_bytes()
        assert len(original)==size and support.SHA(original)==sha,name
        originals[name]=support.identity(original)
    assert b'pub struct VerifyEvidenceParams' in (HERE/'original/rea_evidence.rs').read_bytes()
    aliases=json.loads(metadata)['aliases']
    constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,MAXIMUM=2**64-1,META=65536,
        REQUEST=support.WORD('HRVPQ001'),RESPONSE=support.WORD('HRVPR001'))
    pseudo_bytes=(HERE/'params.pseudo').read_bytes()
    pseudo=pseudo_bytes.decode()+generated_literals()
    raw,names,proof=support.compile_delta(support.tools(a.hepta),source,aliases,pseudo,constants,'runtime_rea_verify_params')
    assert proof['functions']==49
    proof.update(schema='hepta.runtime.rea-verify-params.author.v4',aliases=names,
        baseline=support.identity(source),baseline_composition=support.identity(metadata),
        original_sources=originals,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo_bytes),literal_bytes={str(k):v.hex() for k,v in LITERALS.items()},
        constants=constants,typed_canonical_map=True,root_value_reentry=False,
        unknown_fields_ignored=True,fields=[{'name':'path','type':'String','required':True}],
        request={'magic':'HRVPQ001','header_bytes':24,'kind':1},
        response={'magic':'HRVPR001','header_bytes':256,'success_kind':1,'other_kind':0,
            'status_offset':8,'kind_offset':16,'path_length_offset':56,'error_length_offset':72,
            'needed_offset':80,'payload_offset':256,'other_reserved_words_zero':True},
        returned_code_is_header_extent=True,private_global_slot=106,
        config_authority=False,native_executed=False,original_compared=False,
        public_route_qualified=False,whole_runtime_qualified=False)
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
    (out/'rea_verify_params.hepta').write_bytes(raw)
    (out/'rea_verify_params_composition.json').write_bytes(support.ENCODE(proof))
    assert (r/'native/file_info_params.hepta').read_bytes()==source
    assert (r/'native/file_info_params_composition.json').read_bytes()==metadata
    print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations','generated_functions']},sort_keys=True),flush=True)

if __name__=='__main__':main()
