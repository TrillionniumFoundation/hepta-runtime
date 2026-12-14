#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Upload receipt transitions using exact original Python JSON native functions."""
from pathlib import Path
import argparse, importlib.util, json, sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WORDS = {1:'name', 2:'state', 3:'expected_version', 4:'size', 5:'sha256',
         6:'result', 7:'version', 8:'action', 9:'prior', 10:'fingerprint',
         11:'update', 12:'staging', 13:'publishing', 14:'committed', 15:'aborted'}
ERRORS = {
    1:'upload target binding differs',
    2:'publication uncertain; inspect destination before abort',
    3:'upload was aborted', 4:'upload request or state differs',
    5:'unknown upload', 6:'commit replay parameters differ',
    7:'published destination changed; do not re-publish this upload',
    8:'upload checksum or size differs', 9:'published destination version changed',
}
def generated():
    text = '\ndef constant_size(key:u64) -> u64:\n'
    for key, word in WORDS.items():
        text += f'    if key=={key}:\n        return {len(word)}\n'
    text += '    return 0\n\ndef constant_byte(key:u64,index:u64) -> u64:\n'
    for key, word in WORDS.items():
        text += f'    if key=={key}:\n'
        for at in range(0, len(word), 8):
            data = word.encode()[at:at+8]
            text += f'        if index>={at} and index<{at+len(data)}:\n            return ({int.from_bytes(data,"little")}>>((index-{at})*8))&255\n'
        text += '        return 0\n'
    text += '    return 0\n\ndef literal_error(o:mutbuf,code:u64) -> u32:\n'
    errors = {key: ('ValueError: ' + value).encode() for key, value in ERRORS.items()}
    errors.update({100+key: ("KeyError: '"+value+"'").encode() for key, value in WORDS.items() if key<=11})
    for key, value in errors.items():
        text += f'    if code=={key}:\n        if length(o)<{64+len(value)}:\n            return CAPACITY\n        result_header(o,1,0,1,{len(value)})\n'
        whole = len(value)//8*8
        for at in range(0, whole, 8):
            text += f'        put(o,{64+at},{int.from_bytes(value[at:at+8],"little")})\n'
        for at in range(whole, len(value)):
            text += f'        store(o,{64+at},{value[at]})\n'
        text += f'        return {64+len(value)}\n'
    return text + '    return INVALID\n'
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['runtime','hepta','output']:
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    spec=importlib.util.spec_from_file_location('receipt_support',args.runtime/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    source_root=HERE/'retained-json/qualification/python_json_value/v2/final'
    source=(source_root/'native/python_json_value.hepta').read_bytes()
    assert support.SHA(source)=='6f80633f2037b8d21d19cd56bb9ba7755e769913068c1422ffc239d233d65a65'
    composition_raw=(source_root/'native/python_json_value_composition.json').read_bytes()
    assert support.SHA(composition_raw)=='4260e36ff8b8e2710530edf6d65cf2774e76945266797003112874888d16fe83'
    composition=json.loads(composition_raw);aliases=composition['aliases']
    imports=['load','get','put','get32','character','parse','report_error','scalar_truth',
             'serialize','equal_values','merge_update','value_result','integer_negative','integer_size']
    roots={name:aliases[name] for name in imports}
    constants=dict(composition['constants'])
    constants.update(NEXT_NODE=constants.pop('NEXT'),INVALID=0xffffffff,CAPACITY=0xfffffffe,
                     WORKSPACE=0xfffffffd,REFUSAL=0xffff0000,CONTEXT=12416,ACTION=12424,ERROR_KEY=12432,
                     POLICY_REQUEST=support.WORD('HBURV001'),POLICY_RESPONSE=support.WORD('HBURR001'))
    pseudo=(HERE/'receipt_value.pseudo').read_text()+generated()
    raw,names,proof=support.compile_new(support.tools(args.hepta),source,roots,pseudo,constants,'runtime_binary_upload_receipt_value')
    proof.update(schema='hepta.runtime.binary-upload-receipt-value.author.v1',names=names,constants=constants,
        original_json_source=support.identity(source),original_json_composition=support.identity(composition_raw),
        target_binary_source=support.identity((HERE/'original/binary_file.py').read_bytes()),
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
        key_words=WORDS,literal_errors=ERRORS,original_parser_equality_update_serializer_exact=True,
        actual_callsite_budgets_required=True,filesystem_effects=False,native_executed=False,public_route_qualified=False)
    out=args.output.absolute();out.mkdir(parents=True,exist_ok=False)
    (out/'binary_upload_receipt_value.hepta').write_bytes(raw)
    (out/'binary_upload_receipt_value_composition.json').write_bytes(support.ENCODE(proof))
    (out/'generated_value.pseudo').write_text(pseudo)
    print(json.dumps({key:proof[key] for key in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
