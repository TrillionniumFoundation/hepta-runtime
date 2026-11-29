#!/usr/bin/env python3
"""Freshly compile every fixed inode HIA source, then use native HIA link/pack."""
from pathlib import Path
import argparse,gzip,hashlib,importlib.util,json,os,shutil,struct,subprocess,sys,time
sys.dont_write_bytecode=True
SHA=lambda b:hashlib.sha256(b).hexdigest()
def identity(path):
 b=Path(path).read_bytes();return dict(bytes=len(b),sha256=SHA(b))
def require(ok,message):
 if not ok:raise ValueError(message)
def imported(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def write_json(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def verify(package):
 raw=(package/'COMPONENT.json').read_bytes();doc=json.loads(raw)
 require(doc['schema']=='hepta.runtime.inode-helper.source-component.v2','fixed source schema differs')
 require(len(doc['modules'])==39 and len(doc['main_roles'])==28,'complete source graph count differs')
 actual=set()
 for p in package.rglob('*'):
  require(not p.is_symlink(),'symbolic link in source package')
  if p.is_file() and p.name!='COMPONENT.json':actual.add(str(p.relative_to(package)))
 require(actual==set(doc['source_inputs']),'source package file set differs')
 for rel,pin in doc['source_inputs'].items():
  p=Path(rel);require(not p.is_absolute() and '..' not in p.parts,'invalid package member')
  require(identity(package/p)==pin,'fixed source member differs: '+rel)
 return doc,identity(package/'COMPONENT.json')
def build(runtime,hepta,package,output,bootstrap):
 runtime=Path(runtime).resolve(strict=True);hepta=Path(hepta).resolve(strict=True)
 package=Path(package).resolve(strict=True);output=Path(output).absolute()
 require(not output.exists(),'helper output must be fresh')
 require(sys.version_info[:2]==(3,14),'qualified authoring requires CPython 3.14')
 component,component_pin=verify(package);output.mkdir(parents=True)
 started=time.monotonic();report=dict(schema='hepta.runtime.inode-helper.fresh-source-build.v2',status='RUNNING',component=component_pin,
  public_route_qualified=False,whole_inode_patch_qualified=False,deep_json_resource_semantics_qualified=False,
  native_runtime_image_instances=39,unique_runtime_modules=37,build_tool_modules=2)
 def save():
  report['seconds']=time.monotonic()-started;write_json(output/'BUILD.json',report)
 save()
 try:
  native=imported('inode_helper_fixed_native_build',runtime/'scripts/hia_native_build.py')
  if bootstrap is not None:
   target=output/'build/bootstrap';target.mkdir(parents=True)
   for name in ('bootstrap.json','B1.image.bin','B2.image.bin','B3.image.bin'):shutil.copyfile(Path(bootstrap)/name,target/name)
  builder=native.NativeBuild(hepta,output/'build');builder.bootstrap()
  manifests={};compile_rows=[]
  for name,row in component['modules'].items():
   expected=row['manifest_document']
   require(expected['name']==name and expected['compiler_commit']==component['compiler_commit'] and expected['compiler_sha256']==component['compiler_sha256'],'qualified compiler identity differs')
   path=builder.compile(name,package/row['source']['path'],standalone=expected['standalone'],buffer_profile=expected.get('buffer_profile','standard'))
   got=json.loads(path.read_bytes())
   require(got==expected and identity(path)==row['manifest'],'complete fixed manifest differs: '+name)
   require(identity(path.parent/got['source'])=={k:row['source'][k] for k in ('bytes','sha256')},'complete native source differs: '+name)
   require(identity(path.parent/got['image'])==row['image'],'complete native image differs: '+name)
   manifests[name]=path
   compile_rows.append(dict(name=name,manifest=dict(path=str(path),**identity(path)),source=row['source'],image=row['image']))
  loader=imported('inode_helper_original_loader',runtime/'scripts/hia_native_loader.py')
  layout=imported('inode_helper_original_object_layout',runtime/'runtime_support/binary_write/source/parent/scripts/link_callable.py')
  buildmods={n:manifests['binary-parent-'+n] for n in ('linker','packer')}
  capabilities={}
  for label,cap in component['capabilities'].items():
   directory=output/'capabilities'/label;directory.mkdir(parents=True)
   original=json.loads((package/cap['qualified_build']['path']).read_bytes())
   original_assembly=package/cap['assembly']['path'];objpath=directory/'carrier.o'
   portable=imported('inode_helper_original_padding',package/'portable_asm.py')
   assembly=directory/'combined.S';portable.prepare(runtime,original_assembly,package/cap['reference_object']['path'],assembly)
   processes=[]
   for name,argv in [('assemble',['as','--64','-o',str(objpath),str(assembly)]),('relocations',['readelf','-r',str(objpath)])]:
    t=time.monotonic();r=subprocess.run(argv,capture_output=True,timeout=30,env={**os.environ,'LC_ALL':'C','LANG':'C'})
    (directory/(name+'.stdout')).write_bytes(r.stdout);(directory/(name+'.stderr')).write_bytes(r.stderr)
    processes.append(dict(argv=argv,returncode=r.returncode,seconds=time.monotonic()-t,stdout=identity(directory/(name+'.stdout')),stderr=identity(directory/(name+'.stderr'))))
    require(r.returncode==0 and not r.stderr,'native capability assembly failed: '+label)
   require(b'There are no relocations' in (directory/'relocations.stdout').read_bytes(),'capability contains relocations')
   obj=objpath.read_bytes();code,symbols=layout.object_layout(obj)
   require(symbols==cap['symbols']==original['symbols'],'complete capability symbols differ: '+label)
   calls=[]
   def invoke(name,wire,oc,wc,fill=0):
    mp=buildmods[name]
    with loader.NativeModule(mp,manifest_sha256=identity(mp)['sha256']) as module:
     rc,ob,wb=module.invoke_raw(wire,output_capacity=oc,workspace_capacity=wc,output_fill=fill,workspace_fill=0xc7)
    spans={}
    for suffix,raw in [('input',wire),('output',ob),('workspace',wb)]:
     path=directory/(name+'.'+suffix+'.bin.gz');path.write_bytes(gzip.compress(raw,compresslevel=1,mtime=0))
     require(gzip.decompress(path.read_bytes())==raw,'complete HIA build stream differs')
     spans[suffix]=dict(bytes=len(raw),sha256=SHA(raw),gzip=identity(path))
    calls.append(dict(module=name,returncode=rc,streams=spans));return rc,ob
   wire=b'HIALNK01'+struct.pack('<3Q',1,6,0)+b'_start'+struct.pack('<Q',len(obj))+obj
   rc,ob=invoke('linker',wire,8<<20,32<<20)
   require(rc==((256+len(code)+4095)&~4095),'native linker extent differs')
   require(ob[256:256+len(code)]==code and not any(ob[256+len(code):]),'whole linked code differs')
   prefix=ob[:rc];images=[]
   for role in cap['module_order']:
    mp=manifests[cap['module_names'][role]];md=json.loads(mp.read_bytes());images.append((mp.parent/md['image']).read_bytes())
   patches=cap['patches']
   require(patches==original['patches'] and len(patches)==len(images),'closed image patch table differs')
   for kind,at,index in patches:
    require(kind==2 and 0<=index<len(images) and prefix[at-1:at+4]==b'\xe9\0\0\0\0','invalid fixed image patch')
   wire=b'HIAIMG02'+struct.pack('<4Q',len(prefix),len(images),len(patches),0)+prefix+b''.join(struct.pack('<Q',len(x)) for x in images)+b''.join(struct.pack('<3Q',*p) for p in patches)+b''.join(images)
   expected=bytearray(prefix);offsets=[]
   for image in images:expected+=bytes(-len(expected)%16);offsets.append(len(expected));expected+=image
   end=len(expected);expected+=bytes(-len(expected)%4096)
   for _,at,index in patches:struct.pack_into('<i',expected,at,offsets[index]-at-4)
   struct.pack_into('<QQ',expected,96,end,end);struct.pack_into('<QQQ',expected,128,len(expected),4194304+len(expected),4194304+len(expected))
   require(offsets==cap['image_offsets'],'fixed capability image offsets differ')
   rc,ob=invoke('packer',wire,32+len(expected),4096,0xb3)
   require(rc==32 and ob==b'HIAIMR02'+struct.pack('<3Q',0,len(expected),0)+expected,'whole native packed capability differs')
   elf=directory/cap['elf_name'];elf.write_bytes(ob[32:]);elf.chmod(0o500)
   require(identity(elf)==cap['elf'],'qualified capability ELF differs: '+label)
   built=dict(status='ACTUAL_FRESH_SOURCE_HIA_LINK_AND_PACK_PASS',symbols=symbols,patches=patches,image_offsets=offsets,
    source=cap['assembly'],original_build=cap['qualified_build'],processes=processes,native_build_calls=calls,
    **({'elf':identity(elf)} if label=='journal' else {'native_elf':identity(elf)}))
   write_json(directory/'BUILD.json',built);capabilities[label]=directory
  cfg=dict(runtime=str(runtime),manifests={role:str(manifests[name]) for role,name in component['main_roles'].items()},
    capture_build=str(capabilities['capture']),rights_build=str(capabilities['rights']),journal_build=str(capabilities['journal']),
    parent_carrier=str(package/component['fixed']['parent']['path']),
    hash_carrier=str(package/component['fixed']['hash']['path']),
    write_carrier=str(package/component['fixed']['writer']['path']))
  config=output/'CONFIG.json';write_json(config,cfg);processes=[]
  commands=[
   ('main',[sys.executable,'-I','-S','-B',str(package/'author/build_main_callable.py'),'--config',str(config),'--output',str(output/'main')]),
   ('stdio',[sys.executable,'-I','-S','-B',str(package/'author/build_stdio.py'),'--config',str(config),'--stdio-author',str(package/'stdio'),'--main-build',str(output/'main'),'--output',str(output/'stdio')])]
  for label,command in commands:
   t=time.monotonic();r=subprocess.run(command,stdin=subprocess.DEVNULL,capture_output=True)
   (output/(label+'.stdout')).write_bytes(r.stdout);(output/(label+'.stderr')).write_bytes(r.stderr)
   processes.append(dict(command=command,returncode=r.returncode,seconds=time.monotonic()-t,stdout=identity(output/(label+'.stdout')),stderr=identity(output/(label+'.stderr'))))
   require(r.returncode==0 and not r.stderr,'original native composition failed: '+label)
  require(identity(output/'main/inode-main.elf')==component['native_main'],'complete main ELF differs')
  require(identity(output/'stdio/inode-main-stdio.elf')==component['native_stdio'],'complete stdin ELF differs')
  builder._recheck();after,after_pin=verify(package)
  require(after==component and after_pin==component_pin,'source package changed during native build')
  report.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS',fresh_module_compiles=len(compile_rows),modules=compile_rows,
   capability_builds={k:str(v/'BUILD.json') for k,v in capabilities.items()},original_composition_processes=processes,
   main=dict(path=str(output/'main/inode-main.elf'),**component['native_main']),
   stdio=dict(path=str(output/'stdio/inode-main-stdio.elf'),**component['native_stdio']),
   all_qualified_native_elf_bytes_equal=True,complete_source_before_after_equal=True)
 except BaseException as exc:
  report.update(status='FAIL',error=repr(exc));raise
 finally:save()
 return report
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('runtime','hepta','package','output'):p.add_argument('--'+name,type=Path,required=True)
 p.add_argument('--bootstrap',type=Path);a=p.parse_args()
 result=build(a.runtime,a.hepta,a.package,a.output,a.bootstrap)
 print(json.dumps({k:result[k] for k in ('status','fresh_module_compiles','unique_runtime_modules','native_runtime_image_instances','seconds','main','stdio')},sort_keys=True))
if __name__=='__main__':main()
