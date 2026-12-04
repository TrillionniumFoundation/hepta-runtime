from pathlib import Path
import os,json,hashlib,subprocess,time,platform
root=Path('/home/qian-qi/work/wsp-reset-roundtrip-20261204-v1')
source=root/'source'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def manifest():return {str(p.relative_to(source)):{'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(source.rglob('*')) if p.is_file()}
assert digest(root/'NEXTEST_V2.json')=='612c863192e3c1675accda2dedcc8df507777fbd2a75a9de25ecc96372eae8f4'
assert digest(root/'SOURCE_MANIFEST_V2.json')=='9cd88365dd06930933a853e77ffb72e228de7719720897332a057934cfdd927a'
before=json.loads((root/'SOURCE_MANIFEST_V2.json').read_text())
assert manifest()==before
available=int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))*1024
assert available>=8589934592,'insufficient host headroom for isolated build'
env=dict(os.environ,CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_TARGET_DIR=str(root/'target'),TMPDIR=str(root/'tmp'))
env['PATH']='/home/qian-qi/work/wsp-darwin-linux-20261204-v1/tooling/bin:/home/qian-qi/.cargo/bin:'+env.get('PATH','')
os.umask(0o022)
cargo='/home/qian-qi/.cargo/bin/cargo'
commands=[
 ('format-check',[cargo,'+1.95.0','fmt','--all','--','--check']),
 ('clippy-nodefault',[cargo,'+1.95.0','clippy','--locked','--offline','--no-default-features','--lib','--tests','--','-D','warnings']),
 ('clippy-allfeatures',[cargo,'+1.95.0','clippy','--locked','--offline','--all-features','--lib','--tests','--','-D','warnings']),
 ('build-cli',[cargo,'+1.95.0','build','--locked','--offline','--all-features','--bin','hepta-runtime'])]
started=time.perf_counter();results=[]
for name,argv in commands:
 t=time.perf_counter()
 with (root/(name+'-v3.stdout')).open('wb') as out,(root/(name+'-v3.stderr')).open('wb') as err:
  p=subprocess.run(argv,cwd=source,env=env,stdout=out,stderr=err,timeout=800)
 results.append({'name':name,'argv':argv,'exit_code':p.returncode,'elapsed_seconds':time.perf_counter()-t})
 (root/'BUILD_V3_PROGRESS.json').write_text(json.dumps(results,indent=2)+'\n')
 if p.returncode:break
after=manifest();binary=root/'target/debug/hepta-runtime'
receipt={'schema':'hepta.reset-roundtrip.build.v3','commands':results,'elapsed_seconds':time.perf_counter()-started,
 'source_manifest_sha256':digest(root/'SOURCE_MANIFEST_V2.json'),'source_file_count':len(before),'source_unchanged':before==after,
 'prior_actual_nextest_receipt_sha256':digest(root/'NEXTEST_V2.json'),
 'environment_overrides':{k:env[k] for k in ['CARGO_BUILD_JOBS','CARGO_INCREMENTAL','CARGO_PROFILE_DEV_DEBUG','CARGO_PROFILE_TEST_DEBUG','CARGO_TARGET_DIR','TMPDIR','PATH']},
 'host_mem_available_before_bytes':available,'memory_cap_bytes':6442450944,'cpu_quota_percent':100,'nice':19,
 'hostname':platform.node(),'platform':platform.platform(),'live_services_modified':False}
if len(results)==len(commands) and results[-1]['exit_code']==0:
 receipt.update(binary_path=str(binary),binary_bytes=binary.stat().st_size,binary_sha256=digest(binary))
receipt['status']='PASS' if len(results)==len(commands) and all(x['exit_code']==0 for x in results) and before==after else 'FAIL'
(root/'BUILD_V3.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt))
raise SystemExit(0 if receipt['status']=='PASS' else 1)
