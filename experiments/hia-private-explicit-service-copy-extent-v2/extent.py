#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit package-readmission-bound service copy extent experiment, not default owner."""
from __future__ import annotations
import argparse,hashlib,json,os,re,stat,subprocess,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207'
ORIGINAL_PAIR='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4'
CORE='804e19ddb20f96d9b4bcc5eac35ea0e561ba8701';CORE_TREE='616a1b9363df3b7d2a8a5d613d056f506a82f495'
ADAPTER='hia/authoring/public_hia_worker_v1/native_service_process.S'
BINDING='hia/native/runtime_mcp_sources.json'
OLD_EXTENT=9128893
SELECTED_PROFILE_PIN={'bytes': 1418, 'sha256': 'bb6079c74525313e502aa7f4a051ff53523602af8c2d9b9c03b9cab1f3a5ded5'}
FILES={
 'package.json':{'bytes':203272,'sha256':'30ef8544cd51b78c063096ff086843637cb08aa4d5c025c95067f798e4a0d7f0'},
 'inputs.json':{'bytes':36779,'sha256':'1e270256c01a1b481b719e5305c38f1f025652613168c1bb32efd33d76ee8b29'},
 'lineage.json':{'bytes':261004,'sha256':'ceb56f0a1e6ca264791a4168bb8185f8bd1b657d69fc7ca09040698284bcd14a'},
 'package-source-map.json':{'bytes':900,'sha256':'f58e196313c0c6e251300ef2b2de56a84a40a954411adf4d8d8d1e4e63297762'},
 'hia-mcp-job-bridge':{'bytes':2625510,'sha256':'1a792a6da75cbe2506cff66bf1ba65d28873bc4cd6ac99be7c7eeb34dd729fac'},
 'hia-mcp-request-audit':{'bytes':2528219,'sha256':'f37ec96548432bd3ecb7d333a5aaa436913a8e3df2e6d45110184530c00f6265'},
 'hia-mcp-service':{'bytes':10709754,'sha256':'2a67deeff75d91b8ff82d77fc9b760acee7e65dc88a295104af9c57706e6e217'},
}
PRODUCTS={'bridge':'hia-mcp-job-bridge','audit':'hia-mcp-request-audit','service':'hia-mcp-service'}
COUNTS={'bridge':4,'audit':27,'service':4}
OLD_SOURCE={'bytes':25188,'sha256':'4806fa2a78cb60f5d7fa11ea3338a47033ccacad0042b545121738af74a05670'}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args])
def unique(pairs):
 d={}
 for k,v in pairs:require(k not in d,'duplicate JSON key');d[k]=v
 return d
def document(raw):return json.loads(raw,object_pairs_hook=unique)
def canon(j):return (json.dumps(j,sort_keys=True,indent=2)+'\n').encode()
def source(root,name):
 p=Path(name);require(not p.is_absolute() and '..' not in p.parts and str(p)==name,'source relative path differs')
 raw=(root/p).read_bytes();require((root/p).is_file() and not (root/p).is_symlink() and raw==git(root,'show','HEAD:'+name),'exact source file differs: '+name)
 return raw
def capture_package(folder,selected):
 """Local authorized copies only; original physical admission is separately pinned."""
 folder=Path(folder).absolute();require(folder.resolve(strict=True)==folder,'private copy root path must be explicit no-symlink')
 st=folder.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'private package copy root custody refused')
 fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 fields=('st_dev','st_ino','st_mode','st_uid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
 stamp=lambda v:tuple(getattr(v,k) for k in fields)
 dirstamp=lambda v:tuple(getattr(v,k) for k in ('st_dev','st_ino','st_mode','st_uid','st_mtime_ns','st_ctime_ns'))
 require(dirstamp(os.fstat(fd))==dirstamp(st),'private package root changed')
 try:
  require(set(os.listdir(fd))==set(selected),'closed original package copied inventory required')
  result={}
  for name,want in selected.items():
   require('/' not in name and name not in ('.','..'),'copy basename refused')
   before=os.stat(name,dir_fd=fd,follow_symlinks=False)
   require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode)==0o600 and before.st_uid==os.geteuid() and before.st_nlink==1,'private package file custody refused: '+name)
   require(before.st_size==want['bytes'],'exact package file length differs: '+name)
   one=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
   try:
    require(stamp(os.fstat(one))==stamp(before),'package file changed before read: '+name)
    raw=bytearray()
    while len(raw)<=want['bytes']:
     c=os.read(one,min(1<<20,want['bytes']+1-len(raw)))
     if not c:break
     raw.extend(c)
    raw=bytes(raw)
    require(pin(raw)==want,'exact package bytes differ: '+name)
    require(stamp(os.fstat(one))==stamp(before)==stamp(os.stat(name,dir_fd=fd,follow_symlinks=False)),'package file changed while reading: '+name)
    result[name]=raw
   finally:os.close(one)
  require(folder.resolve(strict=True)==folder and dirstamp(os.fstat(fd))==dirstamp(st)==dirstamp(folder.lstat()) and set(os.listdir(fd))==set(selected),'package root changed during admission')
  return result
 finally:os.close(fd)
def derive(runtime,core,raw,readmission):
 require(git(runtime,'rev-parse','HEAD').strip().decode()==RUNTIME and not git(runtime,'status','--porcelain'),'exact Runtime source checkout required')
 require(git(core,'rev-parse','HEAD').strip().decode()==CORE and git(core,'rev-parse','HEAD^{tree}').strip().decode()==CORE_TREE and not git(core,'status','--porcelain'),'exact original #1399 Core checkout required, not current #1410')
 pair=document(git(runtime,'show',ORIGINAL_PAIR+':config/hia-source-pair.json'))
 require(pair['hepta_source_sha']==CORE and pair['catalog_sha256']=='6b30c5ea00eae39bd586ed9a64665e0f9c0c8951175ebe5bbfde8ce40bd903fe' and pair['production_activated'] is False,'original Runtime source pair differs')
 adapter=source(runtime,ADAPTER);require(pin(adapter)==OLD_SOURCE and adapter==git(runtime,'show',ORIGINAL_PAIR+':'+ADAPTER),'original fixed adapter identity differs')
 require(document(source(runtime,BINDING))['sources'][ADAPTER.removeprefix('hia/')]==OLD_SOURCE,'original selected source binding differs')
 residual=source(runtime,'hia/scripts/public_hia_service_build.py')
 require(residual==git(runtime,'show',ORIGINAL_PAIR+':hia/scripts/public_hia_service_build.py') and b'SERVICE_COPY_BYTES = 9128893' in residual,'original prepack owner changed')
 require(b'len(service_raw) == embedded_service_copy_extent(root)' in residual,'original fixed-copy guard missing')
 require(len(re.findall(rb'(?m)^\.equ[ \t]+HIP_SERVICE_BYTES,[ \t]*9128893[ \t]*$',adapter))==1 and adapter.count(b'mov edx,HIP_SERVICE_BYTES')==1 and adapter.count(b'cmp r14,HIP_SERVICE_BYTES')==1,'original fixed copy source differs')
 report=document(raw['package.json']);manifest=document(raw['inputs.json']);lineage=document(raw['lineage.json']);source_map=document(raw['package-source-map.json'])
 require(report['schema']=='hepta.audit.current-mcp-package.v1' and report['status']=='CURRENT_MCP_THREE_NATIVE_ELFS_ASSEMBLED_UNEXECUTED' and report['roles']==64 and report['unique_sources']==62 and report['scope']=='actual admitted HIA packers assembled complete original bridge/audit/service ELF bytes; services unexecuted','actual original package report differs')
 require(report['all_62_complete_sources_admitted'] is True and report['all_160_predecessor_calls_admitted'] is True and report['complete_word64_object_origin_admitted'] is True and report['packers_execute_actual_admitted_HIA'] is True,'complete original admission required')
 require(all(report[k] is False for k in ('target_services_executed','full_cold_qualification_passed','whole_product_native_complete','ordinary_selection_changed')),'unexecuted scope differs')
 require(report['manifest_sha256']==FILES['inputs.json']['sha256'] and report['lineage_sha256']==FILES['lineage.json']['sha256'] and report['package_source_map_sha256']==FILES['package-source-map.json']['sha256'],'original package identities differ')
 require(manifest['schema']=='hepta.audit.current-mcp-package-inputs.v1' and lineage['schema']=='hepta.audit.current-mcp-package-lineage.v1' and source_map['schema']=='hepta.audit.current-mcp-package-source-map.v1','original package metadata schema differs')
 require(report['source_root']==manifest['source_root']==lineage['source_root'] and lineage['manifest_sha256']==FILES['inputs.json']['sha256'] and lineage['package_driver_source_map_sha256']==FILES['package-source-map.json']['sha256'],'source lineage mismatch')
 require(lineage['all_62_complete_sources_admitted'] is True and lineage['all_160_predecessor_calls_admitted'] is True and lineage['complete_original_ABI_bridge_controls_admitted'] is True and lineage['target_services_executed'] is False,'original lineage scope differs')
 roles=lineage['roles'];rows=lineage['sources'];consumers=manifest['consumers']
 require(type(roles) is dict and len(roles)==64 and len(set(roles.values()))==len(rows)==len(consumers)==62 and set(roles.values())==set(rows)==set(consumers),'complete original distinct source domain differs')
 for path,v in rows.items():
  data=source(core,path)
  require(pin(data)=={'bytes':v['source_bytes'],'sha256':v['source_sha256']} and consumers[path]['source_sha256']==v['source_sha256'],'original source row differs')
 for path,want in lineage['adapter_sources'].items():require(pin(source(core,path))==want,'original package adapter source differs')
 driver='experiments/hia_current_mcp_package/'
 require(set(source_map['files'])=={'README.md','package_admission.py','run_current_mcp_package.py','owned_package_packer.py','test_current_mcp_package.py'},'original driver source set differs')
 for path,want in source_map['files'].items():require(pin(source(core,driver+path))==want,'original package driver source differs')
 require(set(report['products'])==set(PRODUCTS),'three exact products required')
 for role,name in PRODUCTS.items():
  product=report['products'][role]
  require(product['file']==name and {'bytes':product['bytes'],'sha256':product['sha256']}==FILES[name] and product['complete_native_call_count']==COUNTS[role] and len(product['cases'])==COUNTS[role] and product['complete_prefix_and_all_bodies_equal'] is True and product['ELF_executed'] is False,'original admitted product differs')
  require(raw[name].startswith(b'\x7fELF') and pin(raw[name])==FILES[name],'actual copied ELF product differs')
 # Filled only from actual independently observed original package re-admission.
 require(type(readmission) is dict and set(readmission)=={'package_report_sha256','manifest_sha256','lineage_sha256','complete_native_call_count','products','all_62_complete_sources_admitted','target_services_executed','whole_product_native_complete','full_cold_qualification_passed'},'closed original result metadata required')
 require(readmission['package_report_sha256']==FILES['package.json']['sha256'] and readmission['manifest_sha256']==FILES['inputs.json']['sha256'] and readmission['lineage_sha256']==FILES['lineage.json']['sha256'] and readmission['complete_native_call_count']==35,'original readmission custody identity differs')
 require(readmission['products']=={k:FILES[v] for k,v in PRODUCTS.items()} and readmission['all_62_complete_sources_admitted'] is True and all(readmission[k] is False for k in ('target_services_executed','whole_product_native_complete','full_cold_qualification_passed')),'actual readmission product/scope differs')
 new=FILES['hia-mcp-service']['bytes'];old=b'.equ HIP_SERVICE_BYTES,9128893\n';replacement=('.equ HIP_SERVICE_BYTES,'+str(new)+'\n').encode()
 require(new==len(raw['hia-mcp-service']) and new!=OLD_EXTENT and 0<new<1<<31 and adapter.count(old)==1,'explicit admitted service extent differs')
 derived=adapter.replace(old,replacement,1);require(derived.count(replacement)==1 and derived.replace(replacement,old,1)==adapter,'reversible v2 adapter derivation differs')
 descriptor={'schema':'hepta.runtime.private-explicit-service-copy-extent.v2','runtime_source':RUNTIME,'original_runtime_source_pair':ORIGINAL_PAIR,'actual_package_core':{'commit':CORE,'tree':CORE_TREE},'old_copy_bytes':OLD_EXTENT,'copy_bytes':new,'old_source':pin(adapter),'derived_versioned_source':pin(derived),'original_prepack_guard_source':pin(residual),'actual_package_files':FILES,'actual_original_readmission':readmission,'source_rows':62,'source_driver_files':5,'original_native_packer_calls':35,'current_runtime_pair_is_not_package_core':True,'ordinary_selection_changed':False,'target_service_executed':False,'production_activated':False}
 return derived,descriptor

def selected_profile(path):
    # The final experiment publishes one exact observed independent receipt pin.
    # A profile is supplied explicitly, never selected from image length or a
    # caller-supplied executable. It has no default production entrypoint.
    raw=path.read_bytes();require(pin(raw)==SELECTED_PROFILE_PIN,'exact explicit original receipt profile pin differs');value=document(raw)
    require(type(value) is dict and set(value)=={'schema','actual_core','package_files','readmission_file','readmission_pin','readmission_metadata_key'},'closed explicit profile required')
    require(value['schema']=='hepta.runtime.private-explicit-service-copy-selection.v2' and value['actual_core']=={'commit':CORE,'tree':CORE_TREE} and value['package_files']==FILES,'selected original package profile differs')
    require(type(value['readmission_file']) is str and '/' not in value['readmission_file'] and value['readmission_file'] not in FILES and set(value['readmission_pin'])=={'bytes','sha256'} and type(value['readmission_pin']['bytes']) is int and value['readmission_pin']['bytes']>0 and isinstance(value['readmission_pin']['sha256'],str) and re.fullmatch('[0-9a-f]{64}',value['readmission_pin']['sha256']),'explicit independent receipt identity required')
    return raw,value

def prepare(runtime,core,folder,profile_path,output):
    require(not output.exists(),'output must be absent before guard')
    profile_raw,profile=selected_profile(profile_path)
    expected={**FILES,profile['readmission_file']:profile['readmission_pin']}
    actual=capture_package(folder,expected)
    receipt=document(actual[profile['readmission_file']])
    require(type(receipt) is dict and set(receipt)=={'status','metadata','source_commit','source_tree'} and receipt['status']=='ORIGINAL_COMPLETE_62_SOURCE_35_CALL_PACKAGE_READMISSION_PASS' and receipt['source_commit']==CORE and receipt['source_tree']==CORE_TREE,'exact actual original independent readmission receipt scope differs')
    require(profile['readmission_metadata_key']=='metadata','original readmission metadata selection differs')
    metadata=receipt['metadata']
    derived,descriptor=derive(runtime,core,actual,metadata)
    descriptor['explicit_selection']=pin(profile_raw)
    descriptor['original_independent_readmission_receipt']=profile['readmission_pin']
    # Nothing below runs until complete source/file/report/lineage/readmission
    # identity admission. No v1 source or production packer is modified.
    output.mkdir(mode=0o700)
    (output/'native_service_process_extent_v2.S').write_bytes(derived)
    (output/'EXTENT_DESCRIPTOR.json').write_bytes(canon(descriptor))
    artifact=output/'admitted-service.bin';artifact.write_bytes(actual['hia-mcp-service']);artifact.chmod(0o400)
    require(pin(artifact.read_bytes())==FILES['hia-mcp-service'],'captured copy service changed')
    return derived,descriptor,artifact
