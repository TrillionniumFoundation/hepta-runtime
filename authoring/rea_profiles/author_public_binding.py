#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the full new source graph after both previous complete inverses pass."""
from pathlib import Path
import argparse,hashlib,json,sys
sys.dont_write_bytecode=True

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();root=a.runtime.resolve(strict=True)
 sys.path.insert(0,str(root/'scripts'))
 from public_health_build import source_paths,verify_base
 verify_base(root)
 raw=(root/'authoring/rea_profiles/public_base/native/runtime_mcp_sources.json').read_bytes()
 assert hashlib.sha256(raw).hexdigest()=='290e1881098799cf3d9897b48b5ff386df4cda50e3375a504795cd0f35634c86'
 value=json.loads(raw);assert len(value['sources'])==1159
 from public_nine_build import BASE,TRANSPORT,BOUNDARIES,FIXTURE_BOUNDARIES,HELPERS,MEMBERS,catalog_source_paths
 paths=set(value['sources'])|set(source_paths(root))|{BASE,TRANSPORT,*BOUNDARIES,*FIXTURE_BOUNDARIES,*HELPERS,*catalog_source_paths(root),'native/runtime_mcp_image_packer.hepta',*('native/'+source+'.hepta' for _,source,_ in MEMBERS)};sources={}
 for name in sorted(paths):
  path=root/name;assert path.is_file() and not path.is_symlink() and path.resolve()==path,name
  data=path.read_bytes();sources[name]=dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
 value['sources']=sources
 value['current_layout'].update(descriptor_slots=94,direct_hia_members=140,expected_physical_containers=144,expected_runtime_hia_images=190,work_high=14208,output_high=14216,implemented_route_count=20,source_registered_route_count=20,source_unregistered_route_count=116,full_catalog_current_profile=136,full_catalog_flag_selection=[0,1,3,5,7,9,11,13,15],new_catalog_configuration_not_installed=False)
 value['public_rea_profiles_extension']=dict(schema='hepta.runtime.public-rea-profiles-source.v1',retained_public188_binding_sha256=hashlib.sha256(raw).hexdigest(),whole_public188_inverse=True,public_selector=20,slots=[92,93],params_slot=91,query=16,child_slots=[91,11,93],configuration_replacement_sources=['config_json_span_rea','config_validation_span_rea','config_identity_rea','config_rea_profiles_owner_span'],runtime_hia_images=190,direct_hia_images=140,physical_images=144,private_slots=94,source_registered_route_count=20,public_routes_qualified=False,whole_runtime_replaced=False,old_path_removed=False,production_activated=False)
 out=a.output.absolute();assert not out.exists();out.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
 for name,row in sources.items():
  data=(root/name).read_bytes();assert row==dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest()),name
 print(json.dumps(dict(status='FULL_SOURCE_BINDING_PASS',sources=len(sources),bytes=out.stat().st_size,sha256=hashlib.sha256(out.read_bytes()).hexdigest()),sort_keys=True))
if __name__=='__main__':main()
