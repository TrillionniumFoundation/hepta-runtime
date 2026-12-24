#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read-only source projection of the private slot-status route against #1399.

The diagnostic does not publish a route, execute/construct a service, or grant
native owner authority. It deliberately refuses the existing selected owner.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import types

RUNTIME = '67a406d008a331fa2981ed4a8bf5a75ee478a207'
RUNTIME_PRIOR = '2d84281bc9b7a2502088af9a1cb6c424b96a69c3'
CORE = '804e19ddb20f96d9b4bcc5eac35ea0e561ba8701'
CORE_TREE = '616a1b9363df3b7d2a8a5d613d056f506a82f495'
RUNTIME_TREE = '7469ca371826acf8d80595ee94d6fc1ec5496bb3'
PACKAGE_RECEIPT = {'bytes': 7973, 'sha256': '6f8ed2c0b593ca1e8a0b89365d922c5d5b26c09bd7d106991260550f3c4d7d98'}
RUNTIME_CATALOG = {'bytes': 679909, 'sha256': 'f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171'}
CORE_CATALOG = {'bytes': 560412, 'sha256': '6b30c5ea00eae39bd586ed9a64665e0f9c0c8951175ebe5bbfde8ce40bd903fe'}
SERVICE = {'bytes': 10709754, 'sha256': '2a67deeff75d91b8ff82d77fc9b760acee7e65dc88a295104af9c57706e6e217'}
SLOT_OBJECT = {'bytes': 7722, 'sha256': '2e4fd83fe7e38c273182333e683b894266a11801fc9134dca3e7cdfc8fc9eb2c'}
NAME = 'hia_slot_status'
MAGIC = b'HHIQ0012'
ROLE_SOURCES = {
    'sdk_request': ('tools/generate_hia_mcp_sdk_request.py', "'usage_stats', 'hia_slot_status'"),
    'service_session': ('tools/generate_hia_mcp_service_session.py', 'if action == 2 and tool >= 12:\n        tool = tool+1'),
    'service_dispatch': ('tools/generate_hia_mcp_service_dispatch.py', '4294967296 + choose(get(w, 264) == 16, 12, get(w, 264))'),
    'service_response': ('tools/generate_hia_mcp_service_response.py', 'choose(get(w, 264) == 12, 3, choose(get(w, 264) == 16, 12, get(w, 264)))'),
    'service_admission': ('tools/generate_hia_mcp_service_admission.py', 'lookup(w, 64, K_TOOL), 0, 1, 16)'),
    'job_bridge_provider': ('tools/generate_hia_mcp_job_bridge_provider.py', "'explicit-request-v1','hia_slot_status'"),
    'job_bridge_result': ('tools/generate_hia_mcp_job_bridge_result.py', 'choose(ordinal == 12, 3, choose(ordinal == 13, 12, ordinal))'),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON field: ' + key)
        result[key] = value
    return result


def document(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.PIPE)


def check_source(root, commit, tree):
    require(git(root, 'rev-parse', 'HEAD').decode().strip() == commit
            and git(root, 'rev-parse', 'HEAD^{tree}').decode().strip() == tree,
            'reviewed source commit/tree differs')
    require(git(root, 'status', '--porcelain', '--untracked-files=no') == b'',
            'reviewed tracked source is dirty')


def source_reader(root, commit):
    captured = {}
    def read(name):
        path = root / name
        require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1,
                'source is not an ordinary physical file: ' + name)
        raw = path.read_bytes()
        require(raw == git(root, 'show', commit + ':' + name), 'source bytes differ from Git: ' + name)
        require(captured.setdefault(name, raw) == raw, 'source changed: ' + name)
        return raw
    return read, captured


def module(name, raw, path):
    result = types.ModuleType(name)
    result.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), result.__dict__)
    return result


def package_service(raw):
    require(identity(raw) == PACKAGE_RECEIPT, 'exact published #1418 package receipt differs')
    evidence = document(raw)
    require(evidence['source'] == {'commit': CORE, 'tree': CORE_TREE}
            and evidence['terminal']['status'] == 'CURRENT_MCP_THREE_NATIVE_ELFS_ASSEMBLED_UNEXECUTED'
            and evidence['terminal']['exit_code'] == 0 and evidence['packers_total'] == 35
            and evidence['target_services_executed'] is False and evidence['production_activation'] is False,
            'historical package scope differs')
    report = evidence['payloads']['service']
    actual = {key: report[key] for key in ('bytes', 'sha256')}
    rows = [row for row in evidence['actual_independent_file_info'] if row['name'] == 'hia-mcp-service']
    require(len(rows) == 1 and {key: rows[0][key] for key in ('bytes','sha256')} == actual == SERVICE,
            'historical physical service extent differs')
    return actual


def owner_blockers(*, selector, target_count, gateway_kind, runtime_catalog, service_catalog,
                   service_bytes, fixed_copy):
    """Independent diagnostic refusal reasons; not a new admission authority."""
    require(type(selector) is int and type(target_count) is int and type(gateway_kind) is int
            and type(service_bytes) is int and type(fixed_copy) is int
            and 0 <= selector and 0 <= gateway_kind and target_count > 0
            and service_bytes > 0 and fixed_copy > 0, 'malformed diagnostic boundary')
    for obj in (runtime_catalog, service_catalog):
        require(type(obj) is dict and set(obj) == {'bytes','sha256'}
                and type(obj['bytes']) is int and obj['bytes'] > 0
                and isinstance(obj['sha256'], str) and re.fullmatch('[0-9a-f]{64}', obj['sha256']),
                'malformed catalog identity')
    result = []
    if selector != 46: result.append('selected_frontend_slot_selector_absent')
    if target_count <= 46: result.append('selected_continuation_46_unbound')
    if gateway_kind != 12: result.append('selected_gateway_rejects_slot_magic')
    if runtime_catalog != service_catalog: result.append('complete_catalog_identity_mismatch')
    if service_bytes != fixed_copy: result.append('embedded_fixed_copy_extent_mismatch')
    # Even a synthetically aligned tuple is not an admission receipt. Selection
    # would need the separately reviewed actual owner, source/build relation and
    # original physical qualification. Do not permit a successful synthetic join.
    result.append('no_reviewed_matching_embedded_service_owner_qualification')
    return result


def observe(runtime, hepta, receipt):
    runtime, hepta = (Path(p).resolve(strict=True) for p in (runtime, hepta))
    check_source(runtime, RUNTIME, RUNTIME_TREE)
    check_source(hepta, CORE, CORE_TREE)
    rr, rs = source_reader(runtime, RUNTIME)
    cr, cs = source_reader(hepta, CORE)
    package = package_service(receipt)
    runtime_catalog = rr('src/mcp/hia_tool_catalog.json')
    core_catalog = cr('docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')
    require(identity(runtime_catalog) == RUNTIME_CATALOG and identity(core_catalog) == CORE_CATALOG,
            'exact whole catalogs differ')
    slot_rows = []
    for raw in (runtime_catalog, core_catalog):
        tools = document(raw)['tools']
        require(len(tools) == 12 and tools[-1]['name'] == NAME and len({row['name'] for row in tools}) == 12,
                'twelve-tool order differs')
        slot_rows.append(tools[-1])
    require(slot_rows[0] == slot_rows[1] and identity(json.dumps(slot_rows[0],sort_keys=True,separators=(',',':')).encode()) == SLOT_OBJECT,
            'slot-specific complete tool object differs')
    pair = document(rr('config/hia-source-pair.json'))
    require(pair['catalog_sha256'] == RUNTIME_CATALOG['sha256'] and pair['catalog_bytes'] == RUNTIME_CATALOG['bytes']
            and pair['hepta_source_sha'] != CORE and pair['production_activated'] is False,
            'current source pair differs')
    registry_path = 'hia/scripts/hia_native_compact_dispatch_registry.py'
    reg = module('selected_compact_registry', rr(registry_path), runtime/registry_path)
    reg.read = lambda root,name: rr('hia/' + name) if root == runtime/'hia' else (_ for _ in ()).throw(ValueError('source root differs'))
    selected = reg.source_registry(runtime/'hia')
    require(selected == document(rr('hia/native/runtime_mcp_sources.json'))['source_registration'],
            'selected source registration document differs from original replay')
    decl_path = 'scripts/check_hia_rewrite_coverage.py'
    coverage = module('selected_coverage', rr(decl_path), runtime/decl_path)
    names = sorted(coverage.declared_tools(rr('src/mcp/server.rs')))
    require(len(names) == 138 and selected['source_registered_route_count'] == 39
            and set(names) - set(selected['registered_tools']) - set(selected['unregistered_tools']) == {NAME, 'process_retire_unobserved'},
            'current declaration registration domain differs')
    def reader(path, composition):
        raw, comp = rr(path), document(rr(composition))
        require(identity(raw) == comp['source'],'complete HIA source identity differs')
        a = comp['aliases']
        return reg.HiaSelector(raw, a['child']), a, comp
    front0,a0,_ = reader('hia/'+selected['frontend'], 'hia/'+reg.FRONTEND_COMPOSITION)
    front1,a1,proj = reader('hia/native/public_hia_slot_frontend_v1.hepta','hia/native/public_hia_slot_frontend_v1_composition.json')
    gate0,g0,_ = reader('hia/native/public_hia_worker_gateway_v1.hepta','hia/native/public_hia_worker_gateway_v1_composition.json')
    gate1,g1,gateproj = reader('hia/native/public_hia_slot_gateway_v1.hepta','hia/native/public_hia_slot_gateway_v1_composition.json')
    for comp in (proj,gateproj):
        require(comp['public_selector'] == 46 and comp['private_owner_slot'] == 98
                and comp['whole_predecessor_source_inverse_exact'] is True
                and comp['default_route_enabled'] is False and comp['public_route_qualified'] is False,
                'private transport profile scope differs')
    def selector(f,a,name):
        w=bytearray(65536); w[4096:4096+len(name)] = name
        return f.run(a['tool_kind'],[w,4096,len(name)])
    def child(f,a,sel):
        w=bytearray(65536)
        struct.pack_into('<Q',w,112,sel); struct.pack_into('<Q',w,384,4160)
        struct.pack_into('<3Q',w,544,4096,64,34)
        struct.pack_into('<4Q',w,4096,int.from_bytes(b'HJSVR002','little'),0,2,0)
        w[4128:4130]=b'{}'
        try: f.run(a['after_value'],[b'',bytearray(4096),w,32,34],stop_child=True)
        except reg.ChildRequest as request: return request.selector
        raise ValueError('projected owner continuation missing')
    for name in names:
        old,new=(selector(f,a,name.encode('ascii')) for f,a in ((front0,a0),(front1,a1)))
        require((old,new)==(0,46) if name==NAME else old==new, 'unexpected projected selector difference: '+name)
    for row in selected['routes']:
        require(child(front0,a0,row['tool_selector'])==child(front1,a1,row['tool_selector'])==row['child_selector'],
                'existing continuation changed: '+row['name'])
    controls=(b'hia_slot_stat',b'Hia_slot_status',b'hia_slot_status\0',b'hia_slot_statusx',b'process_retire_unobserved')
    for name in controls:
        require(selector(front0,a0,name)==selector(front1,a1,name)==0, 'invalid name admitted')
    require(child(front1,a1,46)==46, 'private slot continuation differs')
    w=bytearray(65536); struct.pack_into('<Q',w,112,46)
    require(front1.run(a1['binary_request_magic'],[w])==int.from_bytes(MAGIC,'little'), 'private magic differs')
    value=lambda f,a,magic: f.run(a['request_kind'],[int.from_bytes(magic,'little')])
    for i in range(1,12):
        magic=f'HHIQ{i:04}'.encode(); require(value(gate0,g0,magic)==value(gate1,g1,magic)==i,'old gateway ordinal changed')
    require(value(gate0,g0,MAGIC)==0 and value(gate1,g1,MAGIC)==12,'slot magic boundary differs')
    for magic in (b'HHIQ0013',b'HHIQ0000',b'HHIQ001x'):
        require(value(gate0,g0,magic)==value(gate1,g1,magic)==0,'invalid magic admitted')
    targets=reg.frontend_targets(runtime/'hia')
    members,extra,_=reg.build_tables(runtime/'hia')
    require(len(targets)==46 and extra[98]=='hia_gateway' and ('hia_gateway','public_hia_worker_gateway_v1','history.v1') in members,
            'original selected owner map differs')
    # Use the original bound copy-extent gate, not a permissive copy-length inference.
    service_path='hia/scripts/public_hia_service_build.py'
    service_source=rr(service_path)
    proc_path='hia/authoring/public_hia_worker_v1/native_service_process.S'
    rr(proc_path); rr('hia/native/runtime_mcp_sources.json'); rr('hia/scripts/public_hia_service_external.py')
    sys.path.insert(0,str(runtime/'hia/scripts'))
    try:
        build=module('selected_service_build',service_source,runtime/service_path)
        fixed=build.embedded_service_copy_extent(runtime/'hia')
    finally: sys.path.pop(0)
    require(fixed==9128893 and package['bytes']==10709754,'observed extent domain differs')
    for role,(author,anchor) in ROLE_SOURCES.items():
        require(anchor in cr(author).decode(), 'current Core role source anchor differs: '+role)
        cr('examples/hia_bootstrap/mcp_'+role+'.hepta')
    # Bind the complete emitted catalog and input/output schema sources too;
    # source captures are not native executions of those roles.
    for name in ('examples/hia_bootstrap/mcp_catalog_wire.hepta',
                 'examples/hia_bootstrap/mcp_input_diagnostic.hepta',
                 'examples/hia_bootstrap/agent_response_schema.hepta',
                 'tools/hia_mcp_service_tool_ordinals.py'):
        cr(name)
    # These are immutable current-vs-historical catalog *source* observations;
    # no qualification transfers from the externally reported #1399 service.
    for name in (registry_path, 'hia/'+selected['frontend'], proc_path, service_path,
                 'src/mcp/hia_tool_catalog.json','hia/native/public_hia_slot_frontend_v1.hepta',
                 'hia/native/public_hia_slot_gateway_v1.hepta'):
        require(rr(name)==git(runtime,'show',RUNTIME_PRIOR+':'+name), 'selected #591/#598 shared source differs: '+name)
    reasons=owner_blockers(selector=selector(front0,a0,NAME.encode()),target_count=len(targets),gateway_kind=value(gate0,g0,MAGIC),
        runtime_catalog=identity(runtime_catalog),service_catalog=identity(core_catalog),service_bytes=package['bytes'],fixed_copy=fixed)
    require(len(reasons)==6,'existing owner unexpectedly no longer refused')
    for read,captured in ((rr,rs),(cr,cs)):
        for name,raw in tuple(captured.items()): require(read(name)==raw,'reviewed source changed')
    check_source(runtime,RUNTIME,RUNTIME_TREE); check_source(hepta,CORE,CORE_TREE)
    return {'schema':'hepta.runtime.hia-slot-selected-source-projection.v1','status':'SOURCE_PROJECTION_OBSERVED_EXISTING_OWNER_REFUSED',
        'runtime_commit':RUNTIME,'runtime_tree':RUNTIME_TREE,'runtime_prior_shared_source_commit':RUNTIME_PRIOR,'core_commit':CORE,'core_tree':CORE_TREE,
        'exact_current_declaration_count':138,'actual_source_registered_route_count':39,'actual_unregistered_route_count':99,
        'source_selector_comparisons':138,'original_source_continuations_preserved':39,'invalid_name_controls':len(controls),'original_gateway_ordinals_preserved':11,'invalid_magic_controls':3,
        'selected':{'selector':0,'target_count':46,'gateway_kind':0,'gateway_role_at_98':extra[98]},
        'private_projection':{'selector':46,'child':46,'proposed_owner_slot':98,'magic':MAGIC.decode(),'gateway_kind':12,
            'source_only':True,'registered':False,'owner_selection_changed':False},
        'core_role_source_namespaces':{'sdk_tool_ordinal':15,'service_tool_ordinal':16,'public_schema_ordinal':12,'bridge_tool_ordinal':13},
        'slot_tool_object':SLOT_OBJECT,'slot_tool_object_exact_across_catalogs':True,'runtime_catalog':RUNTIME_CATALOG,'historical_core_catalog':CORE_CATALOG,
        'runtime_paired_core':pair['hepta_source_sha'],'reported_historical_service':package,'published_package_receipt':PACKAGE_RECEIPT,
        'fixed_service_copy_bytes':fixed,'extent_difference_bytes':package['bytes']-fixed,'existing_owner_blockers':reasons,
        'runtime_sources':{n:identity(r) for n,r in sorted(rs.items())},'core_sources':{n:identity(r) for n,r in sorted(cs.items())},
        'native_service_binary_read_or_launched_here':False,'actual_owner_admitted':False,'source_registration_changed':False,
        'installed_service_observed':False,'production_activated':False,'old_stack_removal_qualified':False}


def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, 'use isolated nonoptimized python -I -B')
    require(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'ambient owner selectors refused')
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('runtime','hepta','package-receipt'): parser.add_argument('--'+key,type=Path,required=True)
    args=parser.parse_args()
    p=args.package_receipt.resolve(strict=True)
    require(p.is_file() and p.stat().st_nlink==1,'package receipt must be a regular file')
    result=observe(args.runtime,args.hepta,p.read_bytes())
    print(json.dumps(result,sort_keys=True,indent=2))

if __name__=='__main__': main()
