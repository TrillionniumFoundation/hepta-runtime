#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the exact HostHealthParams canonical map projection in HIA."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

HERE=Path(__file__).resolve().parent


def generated_literals():
    literals={1:b'missing field `host`',2:b'missing field `host`',
        3:b'invalid type: ',4:b', expected ',5:b'a string',6:b'a boolean',
        7:b'string or map',8:b'invalid value: map, expected map with a single key',
        9:b'unit',10:b'unknown variant `',11:b'`, expected one of ',
        14:b'unknown field `',15:b'`, expected `host`',16:b'invalid value: ',
        17:b'u64',101:b'missing field `host`'}
    result='\ndef literal(w:mutbuf,o:mutbuf,code:u64) -> u64:\n'
    for code,raw in literals.items():
        result+=f'    if code=={code}:\n'
        result+=''.join(f'        emit(w,o,{byte})\n' for byte in raw)
        result+='        return 0\n'
    return result+'    return 0\n'


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['runtime','hepta','output']:p.add_argument('--'+n,required=True,type=Path)
    a=p.parse_args();r=a.runtime.resolve(strict=True)
    path=r/'authoring/public_publication_v1/source_support.py'
    spec=importlib.util.spec_from_file_location('health_params_support',path)
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    source=(r/'native/file_info_params.hepta').read_bytes()
    metadata=(r/'native/file_info_params_composition.json').read_bytes()
    assert support.SHA(source)=='244a0ff281d5c3a35464d8ad2a0b043bb3525958f82629fcc078dc7f580ae883'
    assert support.SHA(metadata)=='c2b7bf88a0b94427e6d4c78e74485ea36468a861c6eb5a81e9d97cef27d11228'
    aliases=json.loads(metadata)['aliases']
    constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,MAXIMUM=2**64-1,META=65536,
        REQUEST=support.WORD('HHPRQ001'),RESPONSE=support.WORD('HHPRR001'))
    pseudo=(HERE/'params.pseudo').read_text()+generated_literals()
    raw,names,proof=support.compile_delta(support.tools(a.hepta),source,aliases,pseudo,constants,'runtime_host_health_params')
    proof.update(schema='hepta.runtime.host-health-params.author.v1',aliases=names,
        baseline=support.identity(source),baseline_composition=support.identity(metadata),
        original=support.identity((r/'src/mcp/runtime/health.rs').read_bytes()),
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity((HERE/'params.pseudo').read_bytes()),
        constants=constants,typed_canonical_map=True,root_value_reentry=False,
        config_authority=False,native_executed=False,original_compared=False,public_route_qualified=False)
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
    (out/'host_health_params.hepta').write_bytes(raw)
    (out/'host_health_params_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations','generated_functions']}))


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
