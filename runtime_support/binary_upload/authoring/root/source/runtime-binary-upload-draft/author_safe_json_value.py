#!/usr/bin/env python3
"""Preserve every frozen JSON function behind a safe malformed-input arena guard."""
import argparse, importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    spec=importlib.util.spec_from_file_location('safe_json_support',a.runtime/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    base=HERE/'retained-json/qualification/python_json_value/v2/final/native'
    source=(base/'python_json_value.hepta').read_bytes()
    assert support.SHA(source)=='6f80633f2037b8d21d19cd56bb9ba7755e769913068c1422ffc239d233d65a65'
    composition=json.loads((base/'python_json_value_composition.json').read_bytes())
    roots={'original_entry':'f0','load':composition['aliases']['load'],'character':composition['aliases']['character']}
    original_pseudo=(HERE/'json-value-author/authoring/parser.pseudo').read_text()
    prefix=original_pseudo.split('    put(w,NEXT,16384)\n',1)[0]
    assert prefix.startswith('def entry(') and prefix.count('16480+40*(count+extra)')==1
    pseudo=prefix.replace('16480+40*(count+extra)','16480+72*(count+extra)')+'    return original_entry(s,o,w)\n'
    raw,names,proof=support.compile_new(support.tools(a.hepta),source,roots,pseudo,
        composition['constants'],'runtime_binary_upload_json_value_safe')
    proof.update(schema='hepta.runtime.binary-upload-json-value-safe.author.v1',names=names,
        original_source=support.identity(source),author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()),all_original_functions_retained=True,
        only_new_rule='workspace >= 16480 + 72 * combined_codepoints before original entry',
        reason='Unclosed arrays need one 64-byte node per input code point; original 40-byte guard is insufficient.',
        native_executed=False,public_route_qualified=False)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'binary_upload_json_value_safe.hepta').write_bytes(raw)
    (a.output/'binary_upload_json_value_safe_composition.json').write_bytes(support.ENCODE(proof))
    (a.output/'safe_entry.pseudo').write_text(pseudo)
    print(json.dumps({key:proof[key] for key in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
