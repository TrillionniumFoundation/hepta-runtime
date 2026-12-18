import pathlib,json,hashlib,zipfile,io,base64,shutil,sys,os,resource,datetime,time,traceback
sys.dont_write_bytecode=True
resource.setrlimit(resource.RLIMIT_CPU,(60,60));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
task=pathlib.Path('/tmp/hepta-wsp77-hia-f32-20261217-v1')
durable=pathlib.Path('/home/qian-qi/.local/state/hepta-research/wsp77-hia-f32-native-20261217-v1')
payload=json.load(sys.stdin);blob=base64.b64decode(payload['zip_base64'],validate=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(blob)=='eecef6bd50beeb825833458900553deb9e05afdec341ad9ae1f0e8c0bcb56170'
out=task/'kernel-reproduction-v2';out.mkdir(mode=0o700)
compiler=task/'compiler-read-closure-v2';shutil.copytree(task/'frozen-v1/compiler_snapshot',compiler)
z=zipfile.ZipFile(io.BytesIO(blob));manifest=json.loads(z.read('COMPILER_SOURCE_CLOSURE.json'))
assert sha(z.read('COMPILER_SOURCE_CLOSURE.json'))=='4c6f28feef5fe9211087e97ea80890c4374362528b9ff173cc360390eeea85e4'
for name in z.namelist():
 if name.startswith('compiler_snapshot/'):
  rel=pathlib.PurePosixPath(name).relative_to('compiler_snapshot');assert not rel.is_absolute() and '..' not in rel.parts
  path=compiler/rel;assert not path.exists();path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(z.read(name))
for row in manifest['files']:
 raw=(compiler/row['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
(out/'COMPILER_SOURCE_CLOSURE.json').write_bytes(z.read('COMPILER_SOURCE_CLOSURE.json'))
(out/'SUPPLEMENT_INPUT.zip').write_bytes(blob)
(out/'PREVIOUS_BUILD_ONLY_FAILURE.json').write_text(json.dumps(payload['previous_failure'],sort_keys=True,indent=2)+'\n')
source=task/'frozen-v1/source';praw=(task/'frozen-v1/PROTOCOL_FROZEN.json').read_bytes();protocol=json.loads(praw)
for name,digest in protocol['source_sha256'].items():assert sha((source/name).read_bytes())==digest
for name,digest in protocol['compiler_source_sha256'].items():assert sha((compiler/name).read_bytes())==digest
before={'schema':'hepta.hia.f32.build-only-reproduction.v2','started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'supplement_sha256':sha(blob),'full_compiler_manifest_sha256':sha(z.read('COMPILER_SOURCE_CLOSURE.json')),'imported_snapshot_files':38,'read_closure_files':52,'protocol_sha256':sha(praw),'native_invocations_planned':0,'cpu_limit_seconds':60,'address_space_limit_bytes':512<<20,'outer_timeout_seconds':90}
(out/'START.json').write_text(json.dumps(before,sort_keys=True,indent=2)+'\n')
start=time.monotonic();result=dict(before);result['artifacts']={}
try:
 sys.path.insert(0,str(compiler))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 expected={'f32_patch_batch':('3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b','c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56'),'f32_patch_batch_alternate':('5f51336a27aa8d5c1b374c57a7e632d952d20a62740d17438cc5f21be4c2675b','546e1a38334658a586c988a308f0b450e73bba0e694bfaccfb08daed3512525b')}
 canon=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
 for name,(expected_elf,expected_profile) in expected.items():
  raw=(source/(name+'.hepta')).read_bytes();program=assemble_program(raw)
  machine=emit_program_machine(program,foreign_buffer_exports=(('hia_f32_patch_batch_v1',1<<20),))
  target=out/(name+'.so')
  receipt=compile_program_machine(machine,program=program,output=target,linker='ld',timeout_seconds=30)
  (out/(name+'.build.json')).write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
  profile={'schema':'hepta.weight.hia-f32-patch-profile.v1','abi':'hepta.weight.hia-f32-packed-patch.v1','kernel_sha256':sha(target.read_bytes()),'hia_source_sha256':sha(raw),'compiler_closure_sha256':sha(canon(protocol['compiler_source_sha256'])),'maximum_edits':1024,'maximum_window_bytes':1<<20,'lower_f32_word':0xFF7FFFFF,'upper_f32_word':0x7F7FFFFF}
  pp=out/(name+'.profile.json');pp.write_text(json.dumps(profile,sort_keys=True,indent=2)+'\n');pp.chmod(0o600)
  result['artifacts'][name]={'elf_sha256':sha(target.read_bytes()),'profile_sha256':sha(pp.read_bytes()),'expected_qualified_elf_sha256':expected_elf,'expected_qualified_profile_sha256':expected_profile,'elf_byte_identity':sha(target.read_bytes())==expected_elf,'profile_byte_identity':sha(pp.read_bytes())==expected_profile,'implementation_sha256':receipt['implementation_sha256']}
 result['passed']=all(x['elf_byte_identity'] and x['profile_byte_identity'] and x['implementation_sha256']=='fa3a1064a78f0a3c292e42cee36453e6627366c23e39793dc3db17e9308334f9' for x in result['artifacts'].values())
except BaseException as e:
 result['passed']=False;result['exception']=repr(e);result['traceback']=traceback.format_exc()
result['wall_seconds']=time.monotonic()-start;result['native_invocations_actual']=0
result['completed_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
r=json.dumps(result,sort_keys=True,indent=2)+'\n';(out/'KERNEL_REPRODUCTION.json').write_text(r)
(durable/'KERNEL_REPRODUCTION_V2.json').write_text(r)
print(r)
raise SystemExit(0 if result['passed'] else 1)
