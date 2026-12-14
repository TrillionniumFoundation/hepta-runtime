#!/usr/bin/env python3
"""Reproduce the five-operation audit admission from the frozen four-operation HIA source."""
from pathlib import Path
import argparse, hashlib, importlib.util, json, sys
sys.dont_write_bytecode = True
OPERATIONS = ('write', 'upload_chunk', 'upload_commit', 'upload_abort', 'inode_patch')
OLD = {'append':'7ef37b0a5aea23e62c77c8d47665b3f740362e8a9dbabdfa5b92d1398e2d63f7',
       'event':'df05f4884d08a16630b160121fe5637ac465f9485b883142ead840e3c069e5d1'}
NEW = {'append':'2d1484449fb181f0a381c4eb1e62164d9e07c7a108435a3a04593c9ae10d31a5',
       'event':'3ccea700de44c2b38817425e8cfacd9a91ea13b4cdebb04f5af1b4ca4fd3671f'}
def pin(path):
    data=path.read_bytes()
    return {'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
def imported(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
def operation_helper(operations):
    lines=['def operation_admitted(s:readbuf,at:u64,n:u64) -> u64:']
    for text in operations:
        raw=text.encode('ascii')
        lines += [f'    if n=={len(raw)}:',
                  '        if '+' and '.join(f'byte(s,at+{i})=={b}' for i,b in enumerate(raw))+':',
                  '            return 1']
    return '\n'.join(lines+['    return 0'])+'\n'
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('runtime','hepta','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute()
    assert not out.exists();out.mkdir(parents=True)
    support=imported('inode_public_audit_support',root/'authoring/public_publication_v1/source_support.py')
    api=support.tools(a.hepta.resolve(strict=True));rows={}
    for kind in ('append','event'):
        old=root/f'native/jobs_audit_upload_{kind}.hepta'
        composition=root/f'native/jobs_audit_upload_{kind}_composition.json'
        data=old.read_bytes();info=json.loads(composition.read_bytes())
        assert pin(old)['sha256']==OLD[kind]
        document=api[3](data).as_dict()
        prior,_,_=support.compile_delta(api,data,info['names'],operation_helper(OPERATIONS[:-1]),
                                       info['constants'],document['module'])
        assert prior==data,'four-operation author must reproduce the complete old source'
        raw,names,proof=support.compile_delta(api,data,info['names'],operation_helper(OPERATIONS),
                         info['constants'],'runtime_jobs_audit_'+kind+'_inode_v1')
        assert proof['generated_functions']==[info['names']['operation_admitted']]
        inverse,_,_=support.compile_delta(api,raw,names,operation_helper(OPERATIONS[:-1]),
                                         info['constants'],document['module'])
        assert inverse==data,'entire original HIA source must be recovered by the inverse'
        assert hashlib.sha256(raw).hexdigest()==NEW[kind],'qualified fifth-operation source changed'
        target=out/f'jobs_audit_inode_{kind}.hepta';target.write_bytes(raw)
        proof.update(schema='hepta.runtime.inode-audit.portable-admission.v1',
            names=names,constants=info['constants'],
            original_source={'path':old.relative_to(root).as_posix(),**pin(old)},
            original_composition={'path':composition.relative_to(root).as_posix(),**pin(composition)},
            admitted_operations=list(OPERATIONS),only_changed_alias='operation_admitted',
            four_label_author_reproduction_byte_exact=True,inverse_entire_hia_source_byte_exact=True,
            all_other_hia_function_asts_unchanged=True,
            native_component_qualified_separately=True,public_route_qualified=False,whole_runtime_replaced=False)
        (out/f'jobs_audit_inode_{kind}_composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
        rows[kind]=pin(target)
        assert old.read_bytes()==data
    (out/'REPRODUCTION.json').write_text(json.dumps({'status':'PASS','sources':rows,
        'whole_original_source_inverse':True,'all_qualified_hia_bytes_equal':True,
        'public_route_qualified':False},sort_keys=True,indent=2)+'\n')
    print(json.dumps(rows,sort_keys=True),flush=True)
if __name__=='__main__':main()
