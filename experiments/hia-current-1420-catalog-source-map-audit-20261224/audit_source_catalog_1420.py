#!/usr/bin/env python3
"""Exact root/selected current catalog vs historical compact source admission.
No native compiler, target, ordinary service or deployment is executed.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    a = parser.parse_args()
    rt, core, output = a.runtime.resolve(strict=True), a.hepta.resolve(strict=True), a.output.absolute()
    assert output.parent.resolve(strict=True)==output.parent and not output.exists() and not output.is_relative_to(rt) and not output.is_relative_to(core)
    require_runtime='4544be62643af7116c2a59a588f685dd0dfafa7e'
    require_core='9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
    assert git(rt,'rev-parse','HEAD').decode().strip()==require_runtime
    assert git(core,'rev-parse','HEAD').decode().strip()==require_core
    assert not git(rt,'status','--short') and not git(core,'status','--short')
    hia=rt/'hia'
    registry=load(hia/'scripts/hia_native_compact_dispatch_registry.py','stock_compact_catalog_registry')
    owner=load(hia/'scripts/public_hia_service_external.py','stock_current_service_owner')
    root_pair=json.loads((rt/'config/hia-source-pair.json').read_bytes())
    current=rt/'src/mcp/hia_tool_catalog.json'
    current_core=core/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
    old_compact=hia/registry.CURRENT_CATALOG
    old_manifest=json.loads((hia/'native/public_hia_service_current_sources.json').read_bytes())
    current_manifest=json.loads((hia/'native/public_hia_service_current_1420_sources.json').read_bytes())
    old_selected=owner.admit(hia,old_manifest)
    new_selected=owner.admit(hia,current_manifest)
    old_contract=owner.current_author_contract(old_manifest,old_selected)
    new_contract=owner.current_author_contract(current_manifest,new_selected)
    assert owner.source_prefix(old_manifest)!=owner.source_prefix(current_manifest)
    old_native=hia/owner.source_prefix(old_manifest)/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
    new_native=hia/owner.source_prefix(current_manifest)/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
    raw={'ordinary_runtime':current.read_bytes(),'exact_core':current_core.read_bytes(),
         'selected_current_1420_author':new_native.read_bytes(),'historical_compact_hia':old_compact.read_bytes(),
         'historical_current_03b2_author':old_native.read_bytes()}
    assert raw['ordinary_runtime']==raw['exact_core']==raw['selected_current_1420_author']
    assert (root_pair['catalog_bytes'],root_pair['catalog_sha256'])==(len(raw['ordinary_runtime']),pin(raw['ordinary_runtime'])['sha256'])
    docs={k:json.loads(v) for k,v in raw.items()}
    catalogs={k:{**pin(raw[k]),'tools':[row['name'] for row in val['tools']]} for k,val in docs.items()}
    old={r['name']:r for r in docs['historical_compact_hia']['tools']}
    new={r['name']:r for r in docs['ordinary_runtime']['tools']}
    changed={name:sorted(key for key in set(old[name])|set(new[name]) if old[name].get(key)!=new[name].get(key))
             for name in old.keys()&new.keys() if old[name]!=new[name]}
    assert sorted(set(new)-set(old))==['hia_slot_status'] and not set(old)-set(new)
    assert sorted(changed)==['hia_adopt','hia_candidate','hia_describe','hia_emit','hia_evaluate','hia_verify']
    # Only the historical selected source is admitted by the unchanged compact author.
    old_result=registry.verify_current_validator(hia)
    compact_source=registry.verify_registry_documents(hia)
    assert len(compact_source['registered_tools'])==39 and compact_source['declaration_count']==136
    assert 'hia_slot_status' not in compact_source['registered_tools']
    assert old_result['whole_prior_program_inverse_exact'] and old_result['tool_schemas_unchanged']
    assert old_result['native_executed'] is False
    cases=[]
    with tempfile.TemporaryDirectory(prefix='catalog-validator-source-proof-',dir=output.parent) as path:
        fixture=Path(path)
        for name in (registry.PRIOR_VALIDATOR,registry.PRIOR_COMPOSITION,registry.PRIOR_CATALOG,registry.CURRENT_CATALOG):
            dest=fixture/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(hia/name,dest)
        emitted, proof=registry.derive_current_validator(fixture)
        assert emitted==(hia/registry.CURRENT_VALIDATOR).read_bytes()
        assert registry.encoded(proof)==(hia/registry.CURRENT_COMPOSITION).read_bytes()
        cases.append({'case':'original_11_tool_selected_profile','status':'PASS','complete_original_source_inverse_exact':proof['whole_prior_program_inverse_exact'],'changed_constant_words':len(proof['catalog_constant_changes'])})
        def refused(name, content, exact_current):
            (fixture/registry.CURRENT_CATALOG).write_bytes(content)
            try:
                registry.derive_current_validator(fixture)
            except ValueError as error:
                assert str(error)=='catalog tool schema changed; digest-only validator adaptation is insufficient',str(error)
                cases.append({'case':name,'status':'REFUSED','exact_input':exact_current,'message':str(error),'input':pin(content)})
            else:
                raise AssertionError('unreviewed catalog unexpectedly admitted: '+name)
        refused('exact_current_12_tool_source',raw['ordinary_runtime'],True)
        # Explicitly synthetic countercontrol: even preserving all 11 old names
        # cannot hide the actual current common tool schema modifications.
        same_names=dict(docs['ordinary_runtime'],tools=[new[name] for name in old])
        assert [t['name'] for t in same_names['tools']]==catalogs['historical_compact_hia']['tools']
        refused('synthetic_current_schemas_same_historical_11_names',
                registry.encoded(same_names),False)
        (fixture/registry.CURRENT_CATALOG).write_bytes(raw['historical_compact_hia'])
        restored, proof2=registry.derive_current_validator(fixture)
        assert restored==emitted and proof2==proof
        cases.append({'case':'restored_original_historical_profile','status':'PASS','byte_identical':True})
    source_map_paths=('hepta/hia_source_map.py','hepta/hia_diagnostics.py','hepta/hia_agent_assembly.py')
    source_maps={}
    for rel in source_map_paths:
        retained=hia/owner.source_prefix(current_manifest)/rel
        before=retained.read_bytes()
        assert before==(core/rel).read_bytes()
        assert pin(before)=={k:current_manifest['files'][rel][k] for k in ('bytes','sha256')}
        source_maps[rel]=pin(before)
    assert not git(rt,'status','--short') and not git(core,'status','--short')
    report={'schema':'hepta.audit.exact-current-1420-catalog-compatibility.v1','status':'CURRENT_SOURCE_CATALOG_EXACT_HISTORICAL_COMPACT_SCHEMA_REFUSAL',
            'runtime_source':{'commit':require_runtime,'tree':git(rt,'rev-parse','HEAD^{tree}').decode().strip()},
            'hepta_source':{'commit':require_core,'tree':git(core,'rev-parse','HEAD^{tree}').decode().strip()},
            'catalogs':catalogs,'selected_current_pair_complete_catalog_bytes_exact':True,
            'added_tools':sorted(set(new)-set(old)),'removed_tools':sorted(set(old)-set(new)),'changed_common_tool_fields':dict(sorted(changed.items())),
            'actual_original_compact_validator_controls':cases,'actual_original_compact_source_registry':{'declarations':compact_source['declaration_count'],'registered':len(compact_source['registered_tools']),'unregistered':compact_source['source_unregistered_route_count'],'slot_status_registered':False},
            'old_current_author_input_count':len(old_manifest['files']),'new_current_author_input_count':len(current_manifest['files']),
            'old_original_role_count':len(old_contract['author_closure']['roles']),'new_original_role_count':len(new_contract['author_closure']['roles']),
            'versioned_current_source_map_inputs_exact':source_maps,
            'new_native_catalog_configuration_admitted':False,'native_target_executed':False,'ordinary_service_qualified':False,'installed_owner_qualified':False,'production_activated':False,'whole_runtime_replaced':False}
    output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'cases':len(cases),'source_catalogs':len(catalogs),'changed_common':len(changed),'status':report['status']},sort_keys=True))


if __name__=='__main__':
    main()
