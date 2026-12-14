import ast,base64,hashlib,json,os,stat,sys,time
from pathlib import Path
PATH=Path('/home/qian-qi/wsp_diagnosis_ninecase_20261214_5177_v4.py')
EXPECTED={"io_support.py":{"bytes":8799,"sha256":"8a8412b42285d446c58e2427e472845dd64e487df587f82e143a2441f7837fc0"},"analysis_tools.py":{"bytes":3309,"sha256":"de972266649547d5adf7cb0259b5d6fb048bf281b875bfcc87e0d970d3dffccf"},"replay.py":{"bytes":21471,"sha256":"75f1390156cfa525241bad2e91834e27462936cf7df3f3e3efc8cc4423c4b504"},"bootstrap.py":{"bytes":8191,"sha256":"3bd4712849132e008c2e14cedf6e9926c2d6967ed5d16a0a2a284ba861e40aeb"},"PROTOCOL.json":{"bytes":13469,"sha256":"fd4baf7fd0dbff122655616abcf9b3076d457a7a4c0bfb115281775ba177ea46"},"README.md":{"bytes":5702,"sha256":"045f83349f27d36b304046cffdaa91952580db23ce7c9d8e1beed1a75a60c960"},"UPSTREAM_LICENSE.txt":{"bytes":11357,"sha256":"c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"},"PREFLIGHT_ENVIRONMENT.json":{"bytes":3155,"sha256":"935f6e7abcbe59dd4f4d38bea3f98cd0038abd8a8366cd0dcfffb2c626b3c149"},"SOURCE_SEAL.json":{"bytes":1161,"sha256":"d22b2fcfd1cd03b683fccc0edc012a9d5b92765e59db1b38f3ca0fb56ab7e1ee"}}
def need(ok,msg):
 if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
started=time.monotonic()
need(not any(n in sys.modules for n in ('numpy','scipy','torch')),'fresh stdlib-only audit')
fd=os.open(PATH,os.O_RDONLY|os.O_NOFOLLOW)
try:
 before=os.fstat(fd)
 need(stat.S_ISREG(before.st_mode) and before.st_size==111627,'exact regular entry extent')
 raw=b''
 while len(raw)<=111627:
  part=os.read(fd,min(65536,111628-len(raw)))
  if not part:break
  raw+=part
 after=os.fstat(fd)
 need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'entry stable during read')
finally:os.close(fd)
need(len(raw)==111627 and sha(raw)=='49c0887259ed14e4156144bbdb7cc2c1f462c7b4f78a1c19d7eb780be938103f','entry identity')
tree=ast.parse(raw,filename=str(PATH));constants={}
for node in tree.body:
 if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('PAYLOAD_BASE64','PAYLOAD_SHA256','PROTOCOL_SHA256'):
  need(isinstance(node.value,ast.Constant) and isinstance(node.value.value,str),'literal constant only')
  need(node.targets[0].id not in constants,'unique entry constant')
  constants[node.targets[0].id]=node.value.value
need(set(constants)=={'PAYLOAD_BASE64','PAYLOAD_SHA256','PROTOCOL_SHA256'},'three declared literals')
need(constants['PAYLOAD_SHA256']=='7327796919f62108f1cf545b293c3106466ffb73f1121b0743d7b37df17e1538','frozen payload hash literal')
need(constants['PROTOCOL_SHA256']=='fd4baf7fd0dbff122655616abcf9b3076d457a7a4c0bfb115281775ba177ea46','frozen protocol hash literal')
payload_raw=base64.b64decode(constants['PAYLOAD_BASE64'],validate=True)
need(len(payload_raw)==81459 and sha(payload_raw)==constants['PAYLOAD_SHA256'],'exact embedded payload')
payload=json.loads(payload_raw);need(payload['schema']=='wsp-public-ninecase-cloud-source-payload-v1','schema')
need(len(payload['files'])==9 and {f['name'] for f in payload['files']}==set(EXPECTED),'exact nine-member set')
files={};parsed=[]
for f in payload['files']:
 name=f['name'];data=f['content'].encode('utf-8');identity=dict(bytes=len(data),sha256=sha(data))
 need(Path(name).name==name and identity==EXPECTED[name] and identity=={k:f[k] for k in ('bytes','sha256')},'frozen source member')
 files[name]=data
 if name.endswith('.py'):
  ast.parse(data,filename=name);parsed.append(name)
need(set(parsed)=={'io_support.py','analysis_tools.py','replay.py','bootstrap.py'},'exact four algorithm ASTs')
seal=json.loads(files['SOURCE_SEAL.json']);need(seal['schema']=='wsp-public-numerical-source-seal-v1','seal schema')
need(set(seal['files'])==set(EXPECTED)-{'SOURCE_SEAL.json'},'exact eight seal entries')
for name,identity in seal['files'].items():need(identity==EXPECTED[name],'source seal binding')
protocol=json.loads(files['PROTOCOL.json']);profile=json.loads(files['PREFLIGHT_ENVIRONMENT.json'])
need(protocol['status']=='FROZEN_FOR_ONE_NUMERICAL_REPLAY','frozen status')
need(protocol['numerical_environment']['preflight_environment_sha256']==sha(files['PREFLIGHT_ENVIRONMENT.json']),'preflight identity binding')
need(protocol['numerical_environment']['python_full_version']=='3.13.18' and all(protocol['numerical_environment'][k]==profile['packages'][k]['version'] for k in ('numpy','scipy','torch')),'preinstalled versions binding')
need(not any(n in sys.modules for n in ('numpy','scipy','torch')),'no numerical import')
report=dict(schema='paper-v4-actual-entry-stdlib-AST-qualification-v1',status='passed',entry_path=str(PATH),entry_bytes=len(raw),entry_sha256=sha(raw),entry_device=before.st_dev,entry_inode=before.st_ino,parser_python=sys.version,payload_bytes=len(payload_raw),payload_sha256=sha(payload_raw),source_members=EXPECTED,ast_files=[str(PATH)]+parsed,ast_count=5,source_seal_entries=8,protocol_sha256=sha(files['PROTOCOL.json']),preflight_sha256=sha(files['PREFLIGHT_ENVIRONMENT.json']),numerical_modules_imported=[],executed_entry=False,scientific_source_imports=0,checkpoint_reads=0,dataset_reads=0,retained_array_reads=0,tensor_constructions=0,model_calls=0,solver_calls=0,gradient_updates=0,package_installations=0,new_scientific_attempts=0,mutated_target_files=0,wall_seconds=time.monotonic()-started)
print(json.dumps(report,sort_keys=True),flush=True)
