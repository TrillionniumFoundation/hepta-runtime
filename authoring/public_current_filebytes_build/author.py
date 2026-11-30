#!/usr/bin/env python3
"""Compose the current and filebytes build recipes without changing retained recipes."""
from __future__ import annotations
import argparse,ast,hashlib,json,pathlib,sys
sys.dont_write_bytecode=True
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parent
SOURCE=ROOT/'root-hia/originals'
OUT=HERE/'generated-v1'
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda b:{'bytes':len(b),'sha256':SHA(b)}
ledger=[]

def edit(text,old,new,label):
    assert text.count(old)==1,(label,text.count(old))
    at=text.index(old);result=text[:at]+new+text[at+len(old):]
    ledger.append({'label':label,'offset':at,'old':old,'new':new,'before':PIN(text.encode()),'after':PIN(result.encode())})
    return result

def main():
    global SOURCE, OUT
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--current',type=pathlib.Path,required=True)
    parser.add_argument('--filebytes',type=pathlib.Path,required=True)
    parser.add_argument('--output',type=pathlib.Path,required=True)
    args=parser.parse_args();OUT=args.output
    current=args.current.resolve(strict=True);filebytes=args.filebytes.resolve(strict=True)
    originals={n:(current/'scripts'/n).read_bytes() for n in ['public_nine_build.py','hia_native_runtime_mcp_build.py']}
    assert PIN(originals['public_nine_build.py'])=={'bytes':44204,'sha256':'6ab24bf48a1e92ea94bd4373b08292b9f3a70333b4e55d4551f112fec42efe79'}
    assert PIN(originals['hia_native_runtime_mcp_build.py'])=={'bytes':11302,'sha256':'e55c3b99ea5218349777fff3646f7aa00e7473d33e8aff90dd9ebdd115844ef5'}
    source=originals['public_nine_build.py'].decode();begin=len(ledger)
    source=edit(source,'from public_inode_build import source_paths as read_source_paths, constants as read_constants, build_images as read_build_images, verify_base as verify_public_base',
        'from public_filebytes_build import source_paths as read_source_paths, constants as read_constants, build_images as read_build_images, verify_base as verify_public_base, reproduce_sources as reproduce_combined_sources',
        'admit complete independent physical original domains')
    source=edit(source,'    verify_public_base(root)\n','    original_domains = verify_public_base(root)\n','observe original complete source checks')
    source=edit(source,"return {'manifest_sha256': sha(raw), 'files': binding['sources']}",
        "return {'manifest_sha256': sha(raw), 'files': binding['sources'], 'original_domains': original_domains}",
        'retain complete original source admissions in new generation provenance')
    source=edit(source,'    started = time.monotonic()\n    members, images, processes = [], {}, []',
        '    started = time.monotonic()\n    composed_author = reproduce_combined_sources(root, hepta, folder)\n    members, images, processes = [], {}, []',
        'reproduce new HIA and mechanical products before their actual compilation')
    source=edit(source,"              'public_io_dependencies': read_build,",
        "              'combined_author_reproduction': composed_author,\n              'public_io_dependencies': read_build,",
        'bind actual combined author reproduction')
    source=edit(source,'from text_editor_create_private_pack import pack\n',
        'from text_editor_create_private_pack import pack\nfrom runtime_ssh_generic_source import generic_owner_source, SOURCES as GENERIC_SSH_SOURCES, EXTENSION as GENERIC_SSH_EXTENSION\n','import original generic owner source')
    source=edit(source,"    'scripts/runtime_mcp_task_publication.S',\n","    'scripts/runtime_mcp_task_publication.S',\n    'scripts/runtime_mcp_task_ssh.S',\n",'append SSH task boundary')
    source=edit(source,"    'scripts/runtime_mcp_extra_engine.S',\n","    'scripts/runtime_mcp_extra_engine.S',\n    'scripts/runtime_ssh_generic_worker.S',\n    'scripts/runtime_ssh_generic_install.S',\n    'scripts/runtime_ssh_file_bridge.S',\n",'append SSH owner boundaries')
    source=edit(source,"           'scripts/text_editor_create_private_pack.py']","           'scripts/text_editor_create_private_pack.py',\n           'scripts/runtime_ssh_generic_source.py']",'bind generic source helper')
    choices={'config_rea_profiles_owner_span':'config_current_filebytes_owner_span',
        'config_json_span_rea':'config_json_current_filebytes_span',
        'config_validation_span_rea':'config_validation_current_filebytes_span',
        'config_identity_rea':'config_identity_current_filebytes',
        'public_inode_frontend':'public_current_filebytes_frontend'}
    for old,new in choices.items():source=edit(source,"'"+old+"', 'history.v1'","'"+new+"', 'history.v1'",'select new '+new)
    added=[('file_gateway','filebytes_gateway_combined','history.v1'),
           ('file_transport_call','file_transport_call','history.v1'),
           ('file_transport_policy','file_transport_policy_v3','history.v1'),
           ('file_transport_result','file_transport_result','history.v1'),
           ('ssh_child','ssh_original_child','history.v1'),('ssh_admission','ssh_request_admission','history.v1'),
           ('ssh_core','ssh_shared_owner','history.v1'),('ssh_io','ssh_capture_io','history.v1'),
           ('ssh_future','ssh_capture_future','history.v1'),('ssh_file_adapter','ssh_generic_file_adapter','history.v1')]
    anchor="    ('rf_owner', 'effect_owner_fence', 'standard'),\n"
    source=edit(source,anchor,''.join('    '+repr(row)+',\n' for row in added)+anchor,'append ten distinct members before fence')
    anchor="EXTRA.extend(['binary_patch_inode_params', 'inode_gateway', 'inode_selector'])\n"
    new_slots=['file_gateway','file_info_params','binary_read_params','file_transport_call','file_transport_policy','file_transport_result',None]
    source=edit(source,anchor,anchor+'EXTRA.extend('+repr(new_slots)+')\n','append seven independently owned descriptors')
    source=edit(source,"    required = {BASE, TRANSPORT, *BOUNDARIES, *FIXTURE_BOUNDARIES, *HELPERS, *read_source_paths(root), *catalog_source_paths(root),\n", "    required = {BASE, TRANSPORT, *BOUNDARIES, *FIXTURE_BOUNDARIES, *HELPERS, *read_source_paths(root), *catalog_source_paths(root),\n                *GENERIC_SSH_SOURCES, GENERIC_SSH_EXTENSION,\n",'bind eight original SSH bodies and extension')
    anchor="    source = ('.equ PM_FIXED_PUBLICATION_TRACE,' + str(int(private_publication_trace)) + '\\n'\n"
    source=edit(source,anchor,"    source = generic_owner_source(root) + '\\n' + source\n"+anchor,'include original generic owner')
    source=edit(source,'len(MEMBERS) != 144','len(MEMBERS) != 154','new composed physical member count')
    anchor="                                    extract_images=[images[n] for n in ('extract_body','lc_read','key','tb_lock','tb_edit','extract_data','tb_history','tb_atomic','cache','lc_path','lc_mkdir','view_error','endpoint','extract_line_verify')])"
    # Keep the existing list-comprehension closing bracket before the new argument.
    replacement=anchor[:-1]+",\n                                    ssh_images=[images[n] for n in ('ssh_child','ssh_admission','ssh_core','ssh_io','ssh_future','ssh_file_adapter')])"
    source=edit(source,anchor,replacement,'supply six actual SSH component images')
    source=edit(source,"'private_slots': 98, 'private_work_high': 14464, 'private_output_high': 14472,",
        "'private_slots': 105, 'private_work_high': 14912, 'private_output_high': 14920,\n              'file_gateway_slots': [98,99,100,101,102,103,104],\n              'file_frontend_selector': 23, 'file_selection_config_query': 20,\n              'file_transport_config_queries': [17,19],\n              'ssh_shared_process_hub_offsets': [224,232],\n              'ssh_active_context_offset': 504,\n              'ssh_request_owned_node_span': [2592,3544],\n              'file_foreground_hia_route_integrated': True,\n              'file_foreground_public_qualified': False,\n              'ssh_original_nineteen_qualified': False,\n              'ssh_default_generic_owner_qualified': False,",
        'record actual appended ownership and leave qualification pending')
    outputs={'public_nine_build.py':source.encode()}
    ranges={'public_nine_build.py':(begin,len(ledger))}
    source=originals['hia_native_runtime_mcp_build.py'].decode();begin=len(ledger)
    changes=[('includes 144 direct HIA members','includes 154 direct HIA members','document selected members'),
        ('hepta.runtime.public249-inode-route.build.v1','hepta.runtime.public259-filebytes-joined.build.v1','new generation schema'),
        ('len(MEMBERS) == 144 and len(EXTRA) == 98','len(MEMBERS) == 154 and len(EXTRA) == 105','new exact graph counts'),
        ('and EXTRA[83:] == [','and EXTRA[83:98] == [','preserve complete old tail'),
        ('"binary_patch_inode_params", "inode_gateway", "inode_selector"],','"binary_patch_inode_params", "inode_gateway", "inode_selector"]\n                and EXTRA[98:] == '+repr(new_slots)+',','check complete appended seven descriptors'),
        ('md["physical_images"] == 148 and len(md["members"]) == 144 and md["runtime_hia_images"] == 249',
         'md["physical_images"] == 158 and len(md["members"]) == 154 and md["runtime_hia_images"] == 259','check actual composed image cardinalities'),
        ('fresh == 144 - len(reuse)','fresh == 154 - len(reuse)','check actual fresh member count'),
        ('physical_images=148, runtime_hia_images=249,','physical_images=158, runtime_hia_images=259,','report new generation counts'),
        ('direct_hia_members=144, packed_hia_members=8,','direct_hia_members=154, packed_hia_members=8,','report direct and preserved packed graph'),
        ('public_read_routes_qualified=False,','public_read_routes_qualified=False,\n            configured_file_gateway_slots=[98,99,100,101,102,103,104],\n            configured_file_selection_operation=20, configured_file_frontend_selector=23,\n            configured_file_public_qualified=False, generic_ssh_lifecycle_qualified=False,','retain pending combined public qualification')]
    for old,new,label in changes:source=edit(source,old,new,label)
    outputs['hia_native_runtime_mcp_build.py']=source.encode();ranges['hia_native_runtime_mcp_build.py']=(begin,len(ledger))
    for name,raw in outputs.items():
        ast.parse(raw);restored=raw.decode()
        for step in reversed(ledger[slice(*ranges[name])]):
            at=step['offset'];assert restored[at:at+len(step['new'])]==step['new']
            restored=restored[:at]+step['old']+restored[at+len(step['new']):]
            assert PIN(restored.encode())==step['before']
        assert restored.encode()==originals[name]
    # Evaluate only the literal member and descriptor declarations; no build is run.
    parsed=ast.parse(outputs['public_nine_build.py']);env={}
    for node in parsed.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('MEMBERS','EXTRA','FENCE'):
            env[node.targets[0].id]=ast.literal_eval(node.value)
        if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call) and isinstance(node.value.func,ast.Attribute) and isinstance(node.value.func.value,ast.Name) and node.value.func.value.id=='EXTRA':
            arg=ast.literal_eval(node.value.args[0])
            if node.value.func.attr=='extend':env['EXTRA'].extend(arg)
            elif node.value.func.attr=='append':env['EXTRA'].append(arg)
    assert len(env['MEMBERS'])==154 and len({m[0] for m in env['MEMBERS']})==154 and len(env['EXTRA'])==105
    assert env['EXTRA'][98:]==new_slots and [m[0] for m in env['MEMBERS'][-5:]]==env['FENCE']
    def tables(raw):
        found={}
        for node in ast.parse(raw).body:
            if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('MEMBERS','EXTRA'):
                found[node.targets[0].id]=ast.literal_eval(node.value)
            if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call) and isinstance(node.value.func,ast.Attribute) and isinstance(node.value.func.value,ast.Name) and node.value.func.value.id=='EXTRA':
                getattr(found['EXTRA'],node.value.func.attr)(ast.literal_eval(node.value.args[0]))
        return found
    previous=tables(originals['public_nine_build.py'])
    filebytes_raw=(filebytes/'scripts/public_nine_build.py').read_bytes()
    assert PIN(filebytes_raw)=={'bytes':39739,'sha256':'ca7283a24031abf3da070cca09660aae311e3b54ca987ccec4549680f8387a16'}
    contributed=tables(filebytes_raw)
    assert env['EXTRA'][:98]==previous['EXTRA']
    assert {m[0] for m in contributed['MEMBERS']}<={m[0] for m in env['MEMBERS']}
    assert next(m for m in env['MEMBERS'] if m[0]=='catalog')==('catalog','runtime_mcp_catalog_ninth','history.v1')
    OUT.mkdir(parents=True,exist_ok=False);scripts=OUT/'scripts';scripts.mkdir()
    for name,raw in outputs.items():(scripts/name).write_bytes(raw)
    report={'schema':'hepta.runtime.current-filebytes.build-composition.v1',
        'inputs':{name:PIN(b) for name,b in originals.items()},'outputs':{name:PIN(b) for name,b in outputs.items()},
        'edits':ledger,'inverse_complete_original_bytes':True,'members':env['MEMBERS'],'extra':env['EXTRA'],
        'new_members':added,'current_slots_0_to_97_exact':True,'catalog_selection_unchanged':True,
        'independent_original_source_checks_integrated':True,'native_build_executed':False,'whole_runtime_qualified':False}
    (OUT/'composition.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    assert all((current/'scripts'/name).read_bytes()==raw for name,raw in originals.items())
    print(json.dumps({k:report[k] for k in ('outputs','inverse_complete_original_bytes','current_slots_0_to_97_exact','native_build_executed')}))

if __name__=='__main__':main()
