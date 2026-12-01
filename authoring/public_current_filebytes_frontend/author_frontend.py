#!/usr/bin/env python3
"""Select the configured file owner while retaining the complete current frontend."""
from __future__ import annotations
import argparse,copy,hashlib,importlib.util,json,pathlib,sys
sys.dont_write_bytecode=True
HERE=pathlib.Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda b:{'bytes':len(b),'sha256':SHA(b)}
ENC=lambda j:(json.dumps(j,sort_keys=True,indent=2)+'\n').encode()

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--original',type=pathlib.Path,required=True)
    p.add_argument('--hepta',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    names=['native/public_inode_frontend.hepta','native/public_inode_frontend_composition.json',
           'authoring/public_publication_v1/source_support.py']
    inputs={n:(a.original/n).read_bytes() for n in names}
    raw=inputs[names[0]];metadata=json.loads(inputs[names[1]])
    assert PIN(raw)=={'bytes':412902,'sha256':'cdf3f9c997c05222a3e3d49af4c8b04c4d8735eeed336c4782fb3c405eb645e7'}
    assert metadata['source']==PIN(raw)
    spec=importlib.util.spec_from_file_location('original_file_frontend_support',a.original/names[2])
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(a.hepta);assemble,render=api[3:]
    before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']}
    assert len(old)==103
    seed=copy.deepcopy(before);aliases=dict(metadata['aliases']);relocated={}
    for alias,new_alias in [('prepare','retained_current_file_prepare'),('after_tool','retained_current_file_after_tool')]:
        original_name=aliases[alias];new_name='f'+str(len(seed['functions']))
        assert new_alias not in aliases
        clone=copy.deepcopy(old[original_name]);clone['name']=new_name
        seed['functions'].append(clone);aliases[new_alias]=new_name;relocated[original_name]=new_name
    pseudo=(HERE/'frontend.pseudo').read_bytes()
    constants={'CALL':0xfffffff0,'CANCELLED':0xfffffff7,'INVALID':0xffffffff,
               'FILE_SELECTION':support.WORD('HFBSEL01')}
    generated,new_aliases,proof=support.compile_delta(api,render(seed).encode(),aliases,
        pseudo.decode(),constants,'runtime_current_filebytes_frontend')
    after=assemble(generated).as_dict();current={f['name']:f for f in after['functions']}
    retained={}
    for name,function in old.items():
        destination=relocated.get(name,name)
        restored=copy.deepcopy(current[destination]);restored['name']=name
        assert restored==function,name
        retained[name]={'current':destination,'ast_sha256':SHA(support.CANON(function))}
    inverse=copy.deepcopy(after);inverse['module']=before['module']
    inverse['functions']=[copy.deepcopy(old[f['name']]) if f['name'] in relocated else copy.deepcopy(f)
                          for f in after['functions'] if f['name'] in old]
    assert render(inverse).encode()==raw
    proof.update(schema='hepta.runtime.current-filebytes.frontend-author.v1',
        aliases=new_aliases,baseline=PIN(raw),whole_original_program_inverse_exact=True,
        complete_original_functions=retained,changed_original_functions=sorted(relocated),
        original_prepared_request_functions_unchanged=True,
        original_17_child_and_all_nonfile_routes_retained=True,
        first_file_selection_child=23,first_file_selection_global_slot=98,
        selection_response={'code':32,'bytes':32,'magic':'HFBSEL01','classification':[0,1,2],
                            'reserved_words':[0,0]},
        selection_before_asynchronous_effect=True,
        no_transport_error_fallback=True,
        actual_inputs={name:PIN(b) for name,b in inputs.items()},
        author=PIN(pathlib.Path(__file__).read_bytes()),pseudo=PIN(pseudo),
        native_compiled=False,native_executed=False,public_route_qualified=False,whole_runtime_qualified=False)
    assert all((a.original/n).read_bytes()==b for n,b in inputs.items())
    a.output.mkdir(parents=True,exist_ok=False)
    out=a.output/'native';out.mkdir()
    (out/'public_current_filebytes_frontend.hepta').write_bytes(generated)
    (out/'public_current_filebytes_frontend_composition.json').write_bytes(ENC(proof))
    (a.output/'frontend.pseudo').write_bytes(pseudo)
    assert all((a.original/n).read_bytes()==b for n,b in inputs.items())
    print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations','whole_original_program_inverse_exact']}))

if __name__=='__main__':main()
