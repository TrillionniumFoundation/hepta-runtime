from pathlib import Path
import os,json,hashlib,subprocess,time,platform,tarfile
root=Path('/home/qian-qi/work/wsp-reset-native-guard-20261204-v1')
source=root/'source'
archive=Path('/home/qian-qi/work/wsp-reset-native-test-style-20261204-v1.tar.gz')
assert hashlib.sha256(archive.read_bytes()).hexdigest()=='a1116c074ab5c75ecd6af1ba9d59596fc462e746f0f8e7d7ef0e0590e04763a9'
available=int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:')))*1024
assert available>=8589934592, 'insufficient host headroom for isolated build'
old=json.loads((root/'SOURCE_MANIFEST_V3.json').read_text())
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def manifest():return {str(p.relative_to(source)):{'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(source.rglob('*')) if p.is_file()}
assert manifest()==old,'source changed after qualified V3 tests'
style={'src/mcp/weight_reset_tests.rs','src/mcp/weight_artifact_reset_tests.rs'}
with tarfile.open(archive,'r:gz') as t:
 assert set(t.getnames())==style and all(m.isfile() for m in t.getmembers())
 t.extractall(source,filter='data')
env=dict(os.environ,CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_TARGET_DIR=str(root/'target'),TMPDIR=str(root/'tmp'))
env['PATH']='/home/qian-qi/work/wsp-darwin-linux-20261204-v1/tooling/bin:/home/qian-qi/.cargo/bin:'+env.get('PATH','')
os.umask(0o022)
started=time.perf_counter()
copy=subprocess.run(['/usr/bin/cp','--reflink=auto','-a','-n','/home/qian-qi/work/wsp-runtime-shadow-20261204-v1/target/.',str(root/'target')],capture_output=True,timeout=120)
(root/'cache-copy-v4.stderr').write_bytes(copy.stderr);assert copy.returncode==0
cargo='/home/qian-qi/.cargo/bin/cargo'
fmt=subprocess.run([cargo,'+1.95.0','fmt','--all'],cwd=source,env=env,capture_output=True,timeout=60)
(root/'format-v4.stderr').write_bytes(fmt.stderr);assert fmt.returncode==0
before=manifest();assert all(before[k]==v for k,v in old.items() if k not in style),'production source changed during test-only style fix'
(root/'SOURCE_MANIFEST_V4.json').write_text(json.dumps(before,sort_keys=True,indent=2)+'\n')
with tarfile.open(root/'formatted-style-v4.tar.gz','w:gz') as t:
 for n in sorted(style):t.add(source/n,arcname=n,recursive=False)
commands=[
 ('clippy-nodefault',[cargo,'+1.95.0','clippy','--locked','--offline','--no-default-features','--lib','--tests','--','-D','warnings']),
 ('clippy-allfeatures',[cargo,'+1.95.0','clippy','--locked','--offline','--all-features','--lib','--tests','--','-D','warnings']),
 ('build-cli',[cargo,'+1.95.0','build','--locked','--offline','--all-features','--bin','hepta-runtime'])]
results=[]
for name,argv in commands:
 t=time.perf_counter()
 with (root/(name+'-v4.stdout')).open('wb') as out,(root/(name+'-v4.stderr')).open('wb') as err:
  p=subprocess.run(argv,cwd=source,env=env,stdout=out,stderr=err,timeout=850)
 row={'name':name,'argv':argv,'exit_code':p.returncode,'elapsed_seconds':time.perf_counter()-t}
 results.append(row)
 (root/'BUILD_V4_PROGRESS.json').write_text(json.dumps(results,indent=2)+'\n')
 if p.returncode:break
after=manifest();binary=root/'target/debug/hepta-runtime'
receipt={'schema':'hepta.reset-native-build.v4','commands':results,'elapsed_seconds':time.perf_counter()-started,'source_manifest_sha256':digest(root/'SOURCE_MANIFEST_V4.json'),'source_file_count':len(before),'source_unchanged':before==after,'test_only_style_changes':sorted(style),'qualified_v3_production_sources_unchanged':True,'environment_overrides':{k:env[k] for k in ['CARGO_BUILD_JOBS','CARGO_INCREMENTAL','CARGO_PROFILE_DEV_DEBUG','CARGO_PROFILE_TEST_DEBUG','CARGO_TARGET_DIR','TMPDIR','PATH']},'host_mem_available_before_bytes':available,'memory_cap_bytes':6442450944,'existing_services_modified':False,'hostname':platform.node(),'platform':platform.platform()}
if len(results)==len(commands) and results[-1]['exit_code']==0:
 receipt.update(binary_path=str(binary),binary_bytes=binary.stat().st_size,binary_sha256=digest(binary))
receipt['status']='PASS' if len(results)==len(commands) and all(x['exit_code']==0 for x in results) and before==after else 'FAIL'
(root/'BUILD_V4.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt))
raise SystemExit(0 if receipt['status']=='PASS' else 1)

