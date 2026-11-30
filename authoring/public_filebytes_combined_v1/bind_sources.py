#!/usr/bin/env python3
"""Bind the actual combined source bytes without replacing either historical authority."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
CATALOG='authoring/public_filebytes_combined_v1/SOURCE_PATHS.json'
ENC=lambda j:(json.dumps(j,sort_keys=True,indent=2)+'\n').encode()
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=ROOT)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();root=args.source.resolve(strict=True)
    sys.path.insert(0,str(root/'scripts'))
    from public_filebytes_build import profiles,read_source,source_paths,pin,require
    from public_nine_build import MEMBERS,EXTRA,FENCE,BASE,TRANSPORT,BOUNDARIES,FIXTURE_BOUNDARIES,HELPERS,GENERIC_SSH_SOURCES,GENERIC_SSH_EXTENSION,catalog_source_paths
    raw,_=read_source(root,CATALOG);catalog=json.loads(raw)
    require(catalog.get('schema')=='hepta.runtime.combined-source-paths.v1','combined source catalog differs')
    names=catalog['paths']
    require(type(names) is list and names==sorted(set(names)) and CATALOG in names
            and 'native/runtime_mcp_sources.json' not in names,'combined source catalog is not exact and acyclic')
    required={BASE,TRANSPORT,*BOUNDARIES,*FIXTURE_BOUNDARIES,*HELPERS,*GENERIC_SSH_SOURCES,GENERIC_SSH_EXTENSION,
              *source_paths(root),*catalog_source_paths(root),'native/runtime_mcp_image_packer.hepta',
              *('native/'+source+'.hepta' for _,source,_ in MEMBERS)}
    require(required<=set(names),'combined source catalog omits an actual build input')
    domain_profiles=profiles(root)
    current=domain_profiles['domains']['current']
    original_raw,_=read_source(root,current['binding_path']);binding=json.loads(original_raw)
    require(pin(original_raw)==current['binding'],'current original source authority differs')
    sources={};modes={}
    for name in names:
        data,mode=read_source(root,name);sources[name]=pin(data);modes[name]=mode
    require(len(MEMBERS)==154 and len(EXTRA)==105 and [row[0] for row in MEMBERS[-5:]]==FENCE,
            'composed graph cardinality or fence placement differs')
    binding['sources']=sources
    layout=binding['current_layout']
    layout.update(descriptor_slots=105,direct_hia_members=154,expected_physical_containers=158,
                  expected_runtime_hia_images=259,work_high=14912,output_high=14920,
                  configured_file_slots=[98,99,100,101,102,103,104],configured_file_frontend_selector=23,
                  configured_file_queries={'transport':17,'native_jobs':18,'native_files':19,'selection':20},
                  configuration_host_fields=21,ssh_active_context_offset=504,
                  ssh_shared_hub_offsets=[224,232],ssh_owned_node_span=[2592,3544])
    require(layout['source_registered_route_count']==22 and layout['source_unregistered_route_count']==114
            and layout['complete_catalog_declaration_input_count']==136,'original registered/catalog domains differ')
    binding['original_complete_domains']={name:{key:value for key,value in profile.items() if key!='files'}
                                          for name,profile in domain_profiles['domains'].items()}
    binding['configured_filebytes_composition']={
        'schema':'hepta.runtime.configured-filebytes-source-composition.v1',
        'current_parent':current['commit'],'filebytes_parent':domain_profiles['domains']['filebytes']['commit'],
        'current_descriptors_0_to_97_preserved':True,'new_mutable_descriptors':[98,99,100,101,102,103,104],
        'immutable_parameter_images_reused_with_independent_descriptor_rows':[99,100],
        'selection_before_async_effect':True,'fallback_only_for_config_absence_host_absence_or_unconfigured_native_files':True,
        'malformed_config_or_transport_error_fallback':False,
        'complete_original_domains_materialized_and_checked_separately':True,
        'original_IO_built_in_complete_current_source_view':True,
        'new_products_reproduced_before_native_compilation':True,
        'source_catalog':{'path':CATALOG,**pin(raw)},'source_modes':modes,
        'native_build_qualified':False,'public_route_qualified':False,'whole_runtime_qualified':False}
    binding['qualification']={'all_previous_nested_flags_are_historical_only':True,
        'historical_results_do_not_qualify_this_composed_graph':True,'combined_native_build':'NOT_RUN',
        'combined_public_routes':'NOT_RUN','generic_ssh_lifecycle':'NOT_RUN','fresh_cold':'NOT_RUN',
        'async':False,'full_sdk':False,'whole_runtime':False}
    for name,expected in sources.items():
        actual,mode=read_source(root,name)
        require(pin(actual)==expected and mode==modes[name],'source bytes or mode changed during binding: '+name)
    require(read_source(root,CATALOG)[0]==raw,'source catalog changed during binding')
    out=args.output.absolute();out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('xb') as stream:stream.write(ENC(binding))
    print(json.dumps({'schema':binding['schema'],'source_count':len(sources),'binding':pin(out.read_bytes()),
                      'native_executed':False,'registered_routes':22,'catalog_declarations':136}))
if __name__=='__main__':main()
