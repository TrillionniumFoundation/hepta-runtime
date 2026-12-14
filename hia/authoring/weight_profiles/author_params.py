#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the exact original empty HostListParams canonical-map admission."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
LITERALS={1:b'missing field `host`',2:b'missing field `host`',
 3:b'invalid type: ',4:b', expected ',5:b'a string',6:b'a boolean',
 7:b'string or map',8:b'invalid value: map, expected map with a single key',
 9:b'unit',10:b'unknown variant `',11:b'`, expected one of ',
 14:b'unknown field `',15:b'`, there are no fields',16:b'invalid value: ',
 17:b'u64',101:b'missing field `host`'}
def generated_literals():
 text='\ndef literal(w:mutbuf,o:mutbuf,code:u64) -> u64:\n'
 for code,raw in LITERALS.items():
  text+='    if code=='+str(code)+':\n'
  text+=''.join('        emit(w,o,'+str(byte)+')\n' for byte in raw)
  text+='        return 0\n'
 return text+'    return 0\n'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location('weight_profiles_params_support',root/'authoring/public_publication_v1/source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 source=(root/'native/file_info_params.hepta').read_bytes();metadata=(root/'native/file_info_params_composition.json').read_bytes()
 assert support.SHA(source)=='244a0ff281d5c3a35464d8ad2a0b043bb3525958f82629fcc078dc7f580ae883'
 assert support.SHA(metadata)=='c2b7bf88a0b94427e6d4c78e74485ea36468a861c6eb5a81e9d97cef27d11228'
 original=(HERE/'original/inspect.rs').read_bytes();assert b'#[serde(deny_unknown_fields)]\npub struct HostListParams {}' in original
 aliases=json.loads(metadata)['aliases']
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,MAXIMUM=2**64-1,META=65536,REQUEST=support.WORD('HWPPQ001'),RESPONSE=support.WORD('HWPPR001'))
 pseudo=(HERE/'params.pseudo').read_text()+generated_literals()
 raw,names,proof=support.compile_delta(support.tools(a.hepta),source,aliases,pseudo,constants,'runtime_weight_profiles_params')
 proof.update(schema='hepta.runtime.weight-profiles-params.author.v1',aliases=names,baseline=support.identity(source),baseline_composition=support.identity(metadata),original=support.identity(original),author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity((HERE/'params.pseudo').read_bytes()),literal_bytes={str(k):v.hex() for k,v in LITERALS.items()},constants=constants,typed_canonical_map=True,root_value_reentry=False,unknown_fields_refused=True,config_authority=False,native_executed=False,original_compared=False,public_route_qualified=False)
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 (out/'weight_profiles_params.hepta').write_bytes(raw);(out/'weight_profiles_params_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}))
if __name__=='__main__':main()
