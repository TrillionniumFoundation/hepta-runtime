# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the inode native helper from source and retain the whole public207 graph."""
from pathlib import Path
import importlib.util,json,os,shutil,struct,subprocess,sys,time
from contextlib import contextmanager
from public_upload_build import source_paths as previous_paths, constants
from public_upload_build import build_images as previous_images, verify_base as verify_previous
from hia_native_public_read_dependencies import pin,require,encoded
PREVIOUS_BINDING=dict(bytes=300122,sha256='4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c')
INODE_ELF=dict(bytes=6717440,sha256='2ed9cd364055400e689c6bc1fd7dd66bca7f161e3712ea2f14bec3bd05d4a729')
NEW_MODULES=['public_inode_frontend','public_inode_gateway','public_inode_wire','public_inode_selector',
             'binary_patch_inode_params','jobs_audit_inode_append','jobs_audit_inode_event']
def verify_base(root):
 previous=verify_previous(root)
 author=root/'authoring/public_binary_inode';profile=json.loads((author/'PUBLIC_BASE.json').read_bytes())
 binding_path=author/'public_base/native/runtime_mcp_sources.json'
 require(pin(binding_path)==profile['binding']==PREVIOUS_BINDING,'complete retained public207 binding differs')
 binding=json.loads(binding_path.read_bytes());retained=set(profile['retained_paths'])
 require(len(binding['sources'])==profile['complete_source_count']==1420 and len(retained)==5,'retained public207 source extent differs')
 require(retained<=binding['sources'].keys(),'retained source was not in original binding')
 for name,expected in binding['sources'].items():
  rel=Path(name);require(not rel.is_absolute() and '..' not in rel.parts and str(rel)==name,'retained source escaped checkout')
  p=(author/'public_base' if name in retained else root)/rel
  require(p.is_file() and not p.is_symlink() and p.resolve()==p and pin(p)==expected,'complete public207 source inverse differs: '+name)
 frozen=json.loads((author/'FROZEN_INPUTS.json').read_bytes())
 require(frozen['historical_binding']==PREVIOUS_BINDING and frozen['component_executable']==INODE_ELF,'inode source custody differs')
 for name,expected in frozen['files'].items():
  rel=Path(name);require(not rel.is_absolute() and '..' not in rel.parts and str(rel)==name,'inode source escaped checkout')
  p=root/rel;require(p.is_file() and not p.is_symlink() and p.resolve()==p and pin(p)==expected,'inode source input differs: '+name)
 return previous
def source_paths(root):
 paths=set(previous_paths(root));paths.update(['scripts/public_inode_build.py','asm/public_inode_ssh.S','native/public_inode_integration_composition.json'])
 for prefix in ['authoring/public_binary_inode','runtime_support/binary_inode']:
  paths.update(p.relative_to(root).as_posix() for p in (root/prefix).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
 for name in NEW_MODULES:
  for suffix in ('.hepta','_composition.json'):paths.add('native/'+name+suffix)
 return sorted(paths)
@contextmanager
def qualified_assembly_environment(root):
 """Preserve qualified padding while the unchanged retained builders execute."""
 directory=root/'authoring/public_binary_inode/assembler'
 real=Path(shutil.which('as')).resolve(strict=True)
 require(real!=directory/'as','recursive qualified assembler')
 identity=pin(real)
 updates={'PATH':str(directory)+os.pathsep+os.environ['PATH'],
          'HIA_ORIGINAL_AS':str(real),'HIA_ORIGINAL_AS_SHA256':identity['sha256'],
          'HIA_CANONICAL_RUNTIME':str(root)}
 before={key:os.environ.get(key) for key in updates}
 for key,value in updates.items():os.environ[key]=value
 try:
  yield dict(actual_assembler=str(real),actual_assembler_identity=identity,
             source_files={p.name:pin(p) for p in sorted(directory.iterdir()) if p.is_file()})
 finally:
  for key,value in before.items():
   if value is None:os.environ.pop(key,None)
   else:os.environ[key]=value
  require(pin(real)==identity,'build assembler changed during retained compilation')

def build_images(root,build,folder):
 author_output=folder/'inode-public-authored'
 command=[sys.executable,'-I','-S','-B',str(root/'authoring/public_binary_inode/rebuild.py'),
          '--runtime',str(root),'--hepta',str(build.hepta),'--output',str(author_output)]
 started=time.monotonic()
 with (folder/'inode-public-author.stdout').open('xb') as stdout, (folder/'inode-public-author.stderr').open('xb') as stderr:
  process=subprocess.run(command,cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,check=False)
 author_process=dict(command=command,returncode=process.returncode,seconds=time.monotonic()-started,
   stdout=pin(folder/'inode-public-author.stdout'),stderr=pin(folder/'inode-public-author.stderr'))
 (folder/'inode-public-author.process.json').write_bytes(encoded(author_process))
 require(process.returncode==0 and author_process['stderr']['bytes']==0,'complete public inode author reproduction failed')
 author_report=json.loads((author_output/'REPRODUCTION.json').read_bytes())
 require(author_report['status']=='PASS' and author_report['all_installed_product_bytes_equal']
   and author_report['source_products']==6 and author_report['mechanical_products']==6,
   'complete public inode source author did not match installed products')
 with qualified_assembly_environment(root) as assembler:
  images,prior=previous_images(root,build,folder)
 padding=folder/'public-binary-write/bridge.canonicalization.json'
 padding_report=json.loads(padding.read_bytes())
 require(padding_report['status']=='WHOLE_ORIGINAL_OBJECT_PASS' and padding_report['whole_original_object_equal'],
         'retained whole writer object was not reproduced')
 assembler['writer_complete_padding_proof']={'path':str(padding),**pin(padding)}
 upload_padding=folder/'public-binary-upload/bridge.canonicalization.json'
 upload_padding_report=json.loads(upload_padding.read_bytes())
 require(upload_padding_report['status']=='WHOLE_ORIGINAL_OBJECT_PASS' and upload_padding_report['whole_original_object_equal'],
         'retained whole upload object was not reproduced')
 assembler['upload_complete_padding_proof']={'path':str(upload_padding),**pin(upload_padding)}
 package=root/'runtime_support/binary_inode'
 spec=importlib.util.spec_from_file_location('public_inode_complete_source_recipe',package/'build_helper.py')
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 output=folder/'public-binary-inode'
 result=module.build(root,build.hepta,package,output,build.root/'bootstrap')
 require(result['status']=='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS'
    and result['fresh_module_compiles']==39 and result['unique_runtime_modules']==37
    and result['native_runtime_image_instances']==39 and result['build_tool_modules']==2
    and result['all_qualified_native_elf_bytes_equal'] and result['complete_source_before_after_equal'],
    'complete native inode source build did not pass')
 binary=output/'stdio/inode-main-stdio.elf';require(pin(binary)==INODE_ELF,'whole qualified inode helper differs')
 original=images['read_helpers'].read_bytes()
 require(original[:8]==b'HRRMIMG1' and original[48:64]==bytes(16),'retained five-helper frame differs')
 sizes=struct.unpack_from('<5Q',original,8);require(len(original)==64+sum(sizes),'retained five-helper complete extent differs')
 data=binary.read_bytes();bundle=folder/'public-inode-helper-images.bin'
 bundle.write_bytes(b'HRRMIMG1'+struct.pack('<7Q',*sizes,len(data),0)+original[64:]+data)
 images['read_helpers']=bundle
 report={**prior,'schema':'hepta.runtime.public-inode.packed-dependencies.v1','inode':result,
   'author_reproduction':dict(path=str(author_output/'REPRODUCTION.json'),**pin(author_output/'REPRODUCTION.json'),process=author_process),
   'helper_bundle':pin(bundle),'helper_kinds_built':[1,2,3,4,5,6],
   'runtime_hia_image_instances':prior['runtime_hia_image_instances']+39,
   'public_routes_qualified':False,'deep_json_resource_semantics_qualified':False,
   'qualified_assembly':assembler}
 (folder/'PUBLIC_INODE_BUILD.json').write_bytes(encoded(report))
 return images,report
