from pathlib import Path
import os,json,hashlib,subprocess,time,platform
root=Path('/home/qian-qi/work/wsp-reset-native-guard-20261204-v1')
source=root/'source'
env=dict(os.environ,CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_TARGET_DIR=str(root/'target'),TMPDIR=str(root/'tmp'))
env['PATH']='/home/qian-qi/work/wsp-darwin-linux-20261204-v1/tooling/bin:/home/qian-qi/.cargo/bin:'+env.get('PATH','')
os.umask(0o022)
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def manifest(): return {str(p.relative_to(source)):{'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(source.rglob('*')) if p.is_file()}
available=int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:')))*1024
admission={'mem_available_bytes':available,'minimum_available_bytes':8589934592,'compile_memory_cap_bytes':6442450944,'status':'admitted' if available>=8589934592 else 'blocked'}
(root/'BUILD_ADMISSION_V3.json').write_text(json.dumps(admission,indent=2)+'\\n')
assert available>=8589934592, 'insufficient host headroom for isolated compile'
assert not Path('/proc/4111531').exists() and not Path('/proc/4111535').exists(), 'original process identity not absent'
before=manifest()
assert before==json.loads((root/'SOURCE_MANIFEST_V1.json').read_text()), 'frozen source changed after cancelled build'
(root/'SOURCE_MANIFEST_V3.json').write_text(json.dumps(before,sort_keys=True,indent=2)+'\n')
argv=['/home/qian-qi/.cargo/bin/cargo','+1.95.0','nextest','run','--locked','--offline','--no-default-features','--lib','-E','test(/^mcp::weight_reset::/) | test(/^mcp::weight_artifact::reset::/)','--test-threads','1','--retries','0','--no-fail-fast']
started=time.perf_counter()
with (root/'nextest-v3.stdout').open('wb') as out,(root/'nextest-v3.stderr').open('wb') as err:
 p=subprocess.run(argv,cwd=source,env=env,stdout=out,stderr=err,timeout=1100)
after=manifest()
receipt={'schema':'hepta.reset-native-nextest.v3','argv':argv,'exit_code':p.returncode,'elapsed_seconds':time.perf_counter()-started,'hostname':platform.node(),'platform':platform.platform(),'umask':'022','source_commit':'0d6496483b0119bc8a55ee08779ac4e4d4ec0366','source_plus':'native Reset owner guard candidate','source_manifest_sha256':digest(root/'SOURCE_MANIFEST_V3.json'),'source_file_count':len(before),'source_unchanged':before==after,'environment_overrides':{k:env[k] for k in ['CARGO_BUILD_JOBS','CARGO_INCREMENTAL','CARGO_PROFILE_DEV_DEBUG','CARGO_PROFILE_TEST_DEBUG','CARGO_TARGET_DIR','TMPDIR','PATH']},'streams':{n:{'bytes':(root/n).stat().st_size,'sha256':digest(root/n)} for n in ['nextest-v3.stdout','nextest-v3.stderr']},'live_services_modified':False,'host_mem_available_before_bytes':available,'build_memory_cap_bytes':6442450944,'previous_attempts':['1a24085a71f-e37d-8e65 unit OOM before tests','1a2408c8576-e37d-8f04 headroom admission refused before compile']}
(root/'NEXTEST_V3.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt))
raise SystemExit(p.returncode if before==after else 90)

