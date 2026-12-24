#!/usr/bin/env python3
"""Selected, nondefault source-only candidate for locally constructed verify rejection.

Original response service source remains unchanged. No compiler, target, native
service, business owner or install executes in this author.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys

BASE='4544be62643af7116c2a59a588f685dd0dfafa7e'
SCHEMA='hepta.audit.current-1420-verify-rejection-role-candidate.v1'
CATALOG_SHA='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171'


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def git(root,*args):
    return subprocess.check_output(['git','-C',str(root),*args])


def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    rt,out=a.runtime.resolve(strict=True),a.output.absolute()
    assert out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt)
    assert git(rt,'rev-parse','HEAD').decode().strip()==BASE and not git(rt,'status','--short')
    hia=rt/'hia'; retained=hia/'authoring/public_hia_service_current_1420'
    manifest=json.loads((hia/'native/public_hia_service_current_1420_sources.json').read_bytes())
    raw_catalog=(retained/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').read_bytes()
    assert pin(raw_catalog)['sha256']==CATALOG_SHA and raw_catalog==(rt/'src/mcp/hia_tool_catalog.json').read_bytes()
    catalog=json.loads(raw_catalog)['tools']
    assert catalog[6]['name']=='hia_verify' and catalog[2]['name']=='hia_read'
    def rejected_projection(schema):
        reduced=json.loads(json.dumps(schema))
        branches=[x for x in reduced['oneOf'] if x.get('properties',{}).get('status')=={'const':'rejected'}]
        assert len(branches)==1 and branches[0]['not']=={'required':['result']}
        assert reduced['properties']['status']['enum']==['completed','accepted','rejected','unknown']
        assert reduced['additionalProperties'] is False
        del reduced['properties']['result']
        return reduced
    assert rejected_projection(catalog[6]['outputSchema'])==rejected_projection(catalog[2]['outputSchema'])
    sys.path.insert(0,str(retained))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from tools import generate_hia_mcp_service_response as response
    from tools.generate_hia_mcp_service import document
    from tools.generate_hia_mcp_service_owner_common import C
    original=retained/'examples/hia_bootstrap/mcp_service_response.hepta'
    original_bytes=original.read_bytes()
    assert pin(original_bytes)=={k:manifest['files'][str(original.relative_to(retained))][k] for k in ('bytes','sha256')}
    pseudo=response.source()
    old_selector=f'    put(w, {C["PURE_WORK"]}, choose(get(w, 264) == 12, 3, choose(get(w, 264) == 16, 12, get(w, 264))))'
    new_selector=f'    put(w, {C["PURE_WORK"]}, choose(get(w, 264) == 7, 3, choose(get(w, 264) == 12, 3, choose(get(w, 264) == 16, 12, get(w, 264)))))'
    assert pseudo.count(old_selector)==1 and new_selector not in pseudo
    changed=pseudo.replace(old_selector,new_selector,1)
    assert changed.count(new_selector)==1 and changed.replace(new_selector,old_selector,1)==pseudo
    original_tree=ast.parse(pseudo); candidate_tree=ast.parse(changed)
    f0=[n for n in original_tree.body if isinstance(n,ast.FunctionDef) and n.name=='advance']
    assert len(f0)==1
    phase104=[n for n in f0[0].body if isinstance(n,ast.If) and ast.unparse(n.test)=='phase == 104']
    assert len(phase104)==1
    phase=phase104[0]
    assert len([n for n in phase.body if ast.get_source_segment(pseudo,n)==old_selector.strip()])==1
    # The local body is generated and sent to the output schema role. The
    # rejected payload is not taken from a business success or caller output.
    before_statements=[ast.unparse(n) for n in phase.body]
    assert any(s=='at = rejection(w)' for s in before_statements)
    assert any(s==f'bind(w, {32768+18*16}, {C["PURE_OUTPUT"]}, at - {C["PURE_OUTPUT"]})' for s in before_statements)
    assert any('return pure(o, w, 105, 8,' in n for n in before_statements)
    generator_bytes=Path(response.__file__).read_bytes()
    tree=ast.parse(generator_bytes)
    literals=next(ast.literal_eval(x.value) for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='source'
                  for x in ast.walk(n) if isinstance(x,ast.keyword) and x.arg=='text')
    assert literals['reject_suffix']=='","status":"rejected"}'
    assert literals['reject_prefix']=='{"contract_version":"hepta.hia.agent-native.v1","error":{"code":'
    assert literals['request_prefix']=='},"request_id":"hia_'
    assert literals['message_prefix']==',"details_artifact":null,"message":'
    a_doc=document(pseudo,'mcp_service_response');b_doc=document(changed,'mcp_service_response')
    a_raw=render_assembly(a_doc).encode();b_raw=render_assembly(b_doc).encode()
    assert a_raw==original_bytes
    assert assemble_program(a_raw).canonical_bytes==assemble_program(original_bytes).canonical_bytes
    b_checked=assemble_program(b_raw)
    assert render_assembly(b_checked.as_dict()).encode()==b_raw
    before={n['name']:n for n in a_doc['functions']};after={n['name']:n for n in b_doc['functions']}
    assert list(before)==list(after)
    changed_functions=[name for name in before if before[name]!=after[name]]
    assert changed_functions==['f0']
    out.mkdir(mode=0o700)
    (out/'mcp_service_response_verify_rejection_v1.hepta').write_bytes(b_raw)
    (out/'mcp_service_response_verify_rejection_v1.pseudo.py').write_text(changed)
    loaded={}
    for name,mod in sorted(sys.modules.items()):
        if name=='hepta' or name.startswith('hepta.') or name.startswith('tools.'):
            path=getattr(mod,'__file__',None)
            if not path:continue
            src=Path(path).resolve();rel=str(src.relative_to(retained)); raw=src.read_bytes()
            assert pin(raw)=={k:manifest['files'][rel][k] for k in ('bytes','sha256')},rel
            loaded[rel]=pin(raw)
    assert not git(rt,'status','--short')
    report={'schema':SCHEMA,'status':'EXPLICIT_SOURCE_ONLY_CANDIDATE_NOT_SELECTED','old_source':pin(a_raw),'candidate_source':pin(b_raw),
            'old_pseudo':pin(pseudo.encode()),'candidate_pseudo':pin(changed.encode()),
            'current_catalog':pin(raw_catalog),'original_author_exact_source_reproduced':True,
            'single_exact_pseudo_edit':{'function':'advance','phase':104,'before':old_selector,'after':new_selector},
            'complete_original_pseudo_inverse_exact':True,'changed_core_functions':changed_functions,
            'all_other_core_functions_exact':True,'candidate_core_sha256':b_checked.sha256,
            'local_constructed_rejected_response_result_absent':True,
            'full_rejected_response_schema_projection_exact':True,'historical_and_current_schema_catalogs_unchanged':True,
            'loaded_original_author_module_inputs':loaded,'candidate_default_selected':False,
            'native_compiler_calls':0,'native_service_executed':False,'native_target_executed':False,'production_activated':False}
    (out/'SOURCE_RELATION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'bytes':len(b_raw),'changed_functions':changed_functions,'loaded_modules':len(loaded)},sort_keys=True))


if __name__=='__main__':main()
