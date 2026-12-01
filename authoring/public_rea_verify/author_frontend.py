#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add the REA public route to the complete pinned frontend with exact AST custody."""
from pathlib import Path
import argparse, copy, hashlib, importlib.util, json, sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
NAME_KINDS={
    "batch_edit": 10,
    "binary_patch_inode": 22,
    "binary_read": 15,
    "binary_upload": 21,
    "binary_write": 17,
    "directory_create": 6,
    "directory_move": 8,
    "effective_config": 2,
    "execution_shadow_admit": 3,
    "extract_lines": 12,
    "file_info": 14,
    "file_move": 7,
    "host_health": 18,
    "host_list": 1,
    "rea_static_profiles": 20,
    "read_multiple_files": 16,
    "text_editor": 9,
    "text_file_write": 13,
    "view": 4,
    "weight_bellman_plan": 11,
    "weight_profiles": 19,
    "workdir": 5,
    "rea_verify_evidence": 23
}
SHA=lambda b:hashlib.sha256(b).hexdigest()
def literal_names():
    rows=['def tool_kind(w:mutbuf,at:u64,size:u64) -> u64:',
          '    if at>length(w):','        return 0',
          '    if size>length(w)-at:','        return 0']
    for name,kind in sorted(NAME_KINDS.items(),key=lambda x:(len(x[0]),x[0])):
        raw=name.encode();terms=[];split=len(raw)//8*8
        for at in range(0,split,8):
            word=int.from_bytes(raw[at:at+8],'little')
            terms.append(f'choose(get(w,at+{at})=={word},1,0)')
        for at in range(split,len(raw)):
            terms.append(f'choose(byte(w,at+{at})=={raw[at]},1,0)')
        rows+=['    if size=='+str(len(raw))+':','        matched='+'*'.join(terms),
               '        if matched!=0:','            return '+str(kind)]
    return '\n'.join(rows+['    return 0',''])

def closure(functions,roots):
    pending=list(roots);seen=set()
    while pending:
        name=pending.pop()
        if name in seen:continue
        assert name in functions,name
        seen.add(name)
        pending.extend(op['attrs']['function'] for b in functions[name]['blocks'] for op in b['ops'] if op['op']=='call')
    return seen

def rewrite(function,mapping):
    f=copy.deepcopy(function);f['name']=mapping[f['name']]
    for b in f['blocks']:
        for op in b['ops']:
            if op['op']=='call':op['attrs']['function']=mapping[op['attrs']['function']]
    return f

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ['runtime','hepta','output']:p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args();r=a.runtime.resolve(strict=True)
    support_path=r/'authoring/public_publication_v1/source_support.py'
    assert SHA(support_path.read_bytes())=='2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'
    spec=importlib.util.spec_from_file_location('rea_frontend_support',support_path)
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(a.hepta);assemble,render=api[3:]
    raw=(r/'native/public_current_filebytes_frontend.hepta').read_bytes()
    metadata_bytes=(r/'native/public_current_filebytes_frontend_composition.json').read_bytes()
    assert support.identity(raw)=={'bytes':419251,'sha256':'915a94c312563d4fbf3c51344d5eb6d931dab49a7875febbc83cb1fff5129292'}
    assert SHA(metadata_bytes)=='0f13cdb653ce8ada76c2c4a272cce1e2f5df99198c4aa37426c98c109d056a65'
    metadata=json.loads(metadata_bytes);assert metadata['source']==support.identity(raw)
    before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']}
    assert len(old)==106 and set(metadata['aliases'].values())==set(old)-{'f36'}
    aliases=dict(metadata['aliases']);seed=copy.deepcopy(before);relocated={}
    for alias,new_alias in [('prepare','retained_rea_verify_prepare'),('after_tool','retained_rea_verify_after_tool')]:
        original_name=aliases[alias];new_name='f'+str(len(seed['functions']))
        assert new_alias not in aliases
        clone=copy.deepcopy(old[original_name]);clone['name']=new_name
        seed['functions'].append(clone);aliases[new_alias]=new_name;relocated[original_name]=new_name
    new_prepare='f'+str(len(seed['functions']))
    clone=copy.deepcopy(old[aliases['prepare_extract']]);clone['name']=new_prepare;changes=[]
    for block in clone['blocks']:
        for op in block['ops']:
            if op['op']!='const':continue
            previous=op['attrs']['value']
            if previous==support.WORD('HEXWGQ02'):
                op['attrs']['value']=support.WORD('HRVWQ002')
                changes.append([block['id'],copy.deepcopy(op['out']),previous,op['attrs']['value']])
            elif block['id']=='b16' and op['out']==[{'name':'v177','type':'u64'}]:
                assert previous==15
                op['attrs']['value']=24
                changes.append([block['id'],copy.deepcopy(op['out']),15,24])
    assert len(changes)==2
    seed['functions'].append(clone);aliases['prepare_rea_verify']=new_prepare
    # Only this definition is replaced before computing its former helper closure.
    # The placeholder never becomes a generated or executed production function.
    tool_name=aliases['tool_kind'];tool=next(f for f in seed['functions'] if f['name']==tool_name)
    tool['blocks']=[{'id':'b0','params':copy.deepcopy(tool['params']),
        'ops':[{'op':'const','args':[],'attrs':{'value':0},'out':[{'name':'v900000','type':'u64'}]}],
        'term':{'op':'ret','values':['v900000']}}];tool['entry']='b0'
    seeded={f['name']:f for f in seed['functions']}
    roots=[aliases['entry'],*relocated.values(),new_prepare]
    keep=closure(seeded,roots)
    removed=set(seeded)-keep
    expected={'f20','f30','f43','f70','f75','f83','f84','f94','f97'}
    assert removed==expected,(sorted(removed),sorted(expected))
    mapping={name:'f'+str(i) for i,name in enumerate(sorted(keep,key=lambda n:int(n[1:])))}
    inverse={v:k for k,v in mapping.items()}
    seed['functions']=[rewrite(seeded[name],mapping) for name in sorted(keep,key=lambda n:int(n[1:]))]
    aliases={name:mapping[value] for name,value in aliases.items() if value in mapping}
    pseudo_bytes=(HERE/'frontend.pseudo').read_bytes()
    constants={'INVALID':0xffffffff,'CANCELLED':0xfffffff7,'MESSAGE':support.WORD('HRCFGM01')}
    generated,new_aliases,proof=support.compile_delta(api,render(seed).encode(),aliases,
        literal_names()+'\n'+pseudo_bytes.decode(),constants,'runtime_rea_verify_public_frontend')
    after=assemble(generated).as_dict();current={f['name']:f for f in after['functions']}
    assert len(current)==100
    assert closure(current,[new_aliases['entry']])==set(current)
    retained={}
    for name,f in old.items():
        if name in removed or name==tool_name:continue
        destination=mapping[relocated.get(name,name)]
        restored=rewrite(current[destination],inverse);restored['name']=name
        assert restored==f,name
        retained[name]={'current':destination,'ast_sha256':SHA(support.CANON(f))}
    prepared=rewrite(current[mapping[new_prepare]],inverse);prepared['name']=metadata['aliases']['prepare_extract']
    for block_id,outputs,previous,new in changes:
        op=next(op for b in prepared['blocks'] if b['id']==block_id for op in b['ops'] if op['out']==outputs)
        assert op['attrs']['value']==new
        op['attrs']['value']=previous
    assert prepared==old[metadata['aliases']['prepare_extract']]
    original_inverse=copy.deepcopy(after);original_inverse['module']=before['module'];original_inverse['functions']=[]
    for f in before['functions']:
        name=f['name']
        if name in removed or name==tool_name or name in relocated:
            restored=copy.deepcopy(f)
        else:
            restored=rewrite(current[mapping[name]],inverse)
            assert restored==f
        original_inverse['functions'].append(restored)
    assert render(original_inverse).encode()==raw
    proof.update(schema='hepta.runtime.rea-verify-frontend.author.v5',aliases=new_aliases,
        baseline=support.identity(raw),baseline_composition=support.identity(metadata_bytes),
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo_bytes),
        generated_name_function=support.identity(literal_names().encode()),name_kinds=NAME_KINDS,
        original_tool_names_retained=22,new_exact_tool_name='rea_verify_evidence',new_tool_kind=23,
        new_private_selector=24,new_global_slot=105,new_request='HRVWQ002',
        new_result='HRCFGM01',new_result_statuses=[0,1,2],phase=6,growth_phase=106,
        entry_inverse_ast_exact=True,whole_original_program_inverse_exact=True,
        complete_original_functions=retained,relocated_original_functions=relocated,
        function_remap=mapping,removed_unreachable_functions={n:{
          'ast_sha256':SHA(support.CANON(old[n])),'aliases':[k for k,v in metadata['aliases'].items() if v==n],
          'blocks':len(old[n]['blocks']),'operations':sum(len(b['ops']) for b in old[n]['blocks'])} for n in sorted(removed,key=lambda n:int(n[1:]))},
        removed_only_after_name_chain_replacement=True,
        prepared_request_inverse_ast_exact=True,prepared_request_changes=changes,
        cancellation_silently_finishes_original_reply=True,
        original_prepared_request_functions_unchanged=True,
        native_compiled=False,native_executed=False,public_route_qualified=False,whole_runtime_qualified=False)
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
    (out/'rea_verify_public_frontend.hepta').write_bytes(generated)
    (out/'rea_verify_public_frontend_composition.json').write_bytes(support.ENCODE(proof))
    assert (r/'native/public_current_filebytes_frontend.hepta').read_bytes()==raw
    assert (r/'native/public_current_filebytes_frontend_composition.json').read_bytes()==metadata_bytes
    print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations','removed_unreachable_functions']},sort_keys=True),flush=True)
if __name__=='__main__':main()
