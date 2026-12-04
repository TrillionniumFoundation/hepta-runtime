import pathlib,hashlib,json,os,subprocess,time,platform
root=pathlib.Path('<linux-operator-home>/work/wsp-darwin-linux-20261204-v1');source=root/'source'
os.umask(0o022)
manifest_raw=(root/'source-complete-manifest.json').read_bytes()
assert hashlib.sha256(manifest_raw).hexdigest()=='2051e28b020d0886294c6bfc4a4291cedb8484f6c40f212b36b3f6b8b75a0c45'
manifest=json.loads(manifest_raw)
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def verify():
 actual={str(p.relative_to(source)) for p in source.rglob('*') if p.is_file()}
 assert actual==set(manifest['files']),{'extra':sorted(actual-set(manifest['files'])),'missing':sorted(set(manifest['files'])-actual)}
 for p,h in manifest['files'].items():
  q=source/p;assert not q.is_symlink() and digest(q)==h,p
verify()
build=root/'owner-build-v4-result.json';build_data=json.loads(build.read_bytes())
assert build_data['exit_code']==0 and build_data['source_unchanged']
binary=pathlib.Path(build_data['test_binaries'][0]['path'])
expected_binary='9a5bf043d44c3ec238b5aaa1ab7aa638c9532b4034ddc9dc7050395094bce363'
assert digest(binary)==expected_binary
nextest=root/'tooling/bin/cargo-nextest'
assert digest(nextest)=='e5a7a990c08c34dec5184f30fc3cbc21860f0a0dc89d0aa09efd19b53e910aa8'
env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_TARGET_DIR=str(root/'target'),TMPDIR=str(root/'owner-tmp'),PATH=str(root/'tooling/bin')+':<linux-operator-home>/.cargo/bin:'+os.environ.get('PATH',''))
expr='test(/^mcp::weight_artifact::/) | test(/^mcp::weight_guard_journal::/) | test(/^mcp::weight_atomic_publish_tests::/) | test(/^mcp::rea_files::rea_files_tests::/) | test(/^mcp::rea_evidence_file::checkpoint_order::tests::/)'
argv=['<linux-operator-home>/.cargo/bin/cargo','+1.95.0','nextest','run','--locked','--no-default-features','--lib','-E',expr,'--test-threads','1','--retries','0','--no-fail-fast']
record={'schema':'hepta.wsp.darwin-linux.owner-nextest.v2','source_manifest_sha256':digest(root/'source-complete-manifest.json'),'source_file_count':len(manifest['files']),'source_commit':'f8fef63c51564386f16c7b07d9b0eda1829a8b04','portability_patch_sha256':'4e5936bba90c21f929e40282b4ecde2c0ce1e6050f4df477e0882b9c2452dedb','source_mix':'QR source f8fef63 plus Darwin 13 Rust files; 73 base 0d649 compile fixtures; noncompiled ledger not applied','build_receipt_sha256':digest(build),'test_binary':str(binary),'test_binary_sha256':expected_binary,'nextest_sha256':digest(nextest),'nextest_version':subprocess.check_output([str(nextest),'--version'],text=True).strip(),'rustc_version':subprocess.check_output(['<linux-operator-home>/.cargo/bin/rustc','+1.95.0','--version','--verbose'],text=True).strip(),'platform':platform.platform(),'machine':platform.machine(),'hostname':platform.node(),'argv':argv,'environment_overrides':{k:env[k] for k in ['CARGO_BUILD_JOBS','CARGO_INCREMENTAL','CARGO_PROFILE_DEV_DEBUG','CARGO_PROFILE_TEST_DEBUG','CARGO_TARGET_DIR','TMPDIR','PATH']},'umask':'022','started_unix':time.time()}
start=time.monotonic()
try:
 with (root/'owner-nextest-v2.stdout').open('xb') as out,(root/'owner-nextest-v2.stderr').open('xb') as err:
  proc=subprocess.run(argv,cwd=source,env=env,stdout=out,stderr=err,timeout=240)
 record['exit_code']=proc.returncode
 verify();record['source_unchanged']=True
 assert digest(binary)==expected_binary
 record['test_binary_unchanged']=True
except BaseException as e:
 record['error']=repr(e);record['exit_code']=1
record['elapsed_seconds']=time.monotonic()-start;record['completed_unix']=time.time()
for name in ['owner-nextest-v2.stdout','owner-nextest-v2.stderr']:
 p=root/name
 if p.exists():record[name]={'sha256':digest(p),'bytes':p.stat().st_size}
(root/'owner-nextest-v2-result.json').write_bytes(json.dumps(record,sort_keys=True,indent=2).encode()+bytes([10]))
print(json.dumps(record),flush=True)
raise SystemExit(record['exit_code'])
