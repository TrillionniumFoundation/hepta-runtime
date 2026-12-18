"""Bounded exact-source build and focused owner/config validation; no model calls."""
from pathlib import Path
import datetime,fcntl,hashlib,json,os,resource,shutil,signal,subprocess,time

BASE=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1')
ROUTE=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-native-mcp-hia-route-20261217-v1')
OUT=ROUTE/'build-v2'
SOURCE_SHA='acbbb2068dc792140671f9e4f38ee49bf00fb4664250051b18099221495421ca'
OWNER_SHA='1613149a428116d9c0b6e1ae87a5c61ddd43038578c643b5484f5b3c3d02d200'
OLD_MCP=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-agent-interface-20261217-v2/installed-mcp')
OLD_MCP_SHA='a002f38b837fd991114cafffa4b7af7a0172e6669cc77d919a94de41c908c543'
def sha(b):return hashlib.sha256(b).hexdigest()
def write(path,value):
 b=value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
 with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def verify(manifest):
 for row in manifest['all_source_files']:
  b=(ROUTE/'runtime'/row['path']).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'],row['path']
 assert sha((BASE/'installed-owner').read_bytes())==OWNER_SHA
 assert sha(OLD_MCP.read_bytes())==OLD_MCP_SHA
def main():
 os.umask(0o077);OUT.mkdir(mode=0o700,exist_ok=False)
 lock=(BASE/'mcp-main-build.lock').open('a+b');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 raw=(ROUTE/'SOURCE_MANIFEST_FROZEN.json').read_bytes();assert sha(raw)==SOURCE_SHA;m=json.loads(raw);verify(m)
 prior=json.loads((ROUTE/'build-v1/BUILD_RESULT.json').read_bytes());assert prior['source_manifest_sha256']==SOURCE_SHA and prior['steps'][0]['name']=='main-all-features' and prior['steps'][0]['exit_code']==0 and prior['steps'][1]['exit_code']==101
 error=(ROUTE/'build-v1/focused-all-features.stderr').read_bytes();assert b'rustc-LLVM ERROR: out of memory' in error and b'codegen-units=1' in error
 assert str(ROUTE/'runtime/src/main.rs') in (BASE/'target/debug/hepta-runtime.d').read_text()
 main_bytes=(BASE/'target/debug/hepta-runtime').read_bytes();main_sha=sha(main_bytes)
 mem={line.split(':')[0]:int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines() if len(line.split())>=2}
 cpus=sorted(os.sched_getaffinity(0));pre={'available_memory_kib':mem['MemAvailable'],'free_disk_bytes':shutil.disk_usage(BASE).free,'observed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
 pre['admitted']=pre['available_memory_kib']>=14*1024*1024 and pre['free_disk_bytes']>=4<<30 and len(cpus)>=2;write(OUT/'PREFLIGHT.json',pre)
 if not pre['admitted']:print(json.dumps(pre),flush=True);return 2
 os.sched_setaffinity(0,set(cpus[-2:]));resource.setrlimit(resource.RLIMIT_AS,(10<<30,10<<30))
 tc=Path('/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin');env=os.environ.copy()
 for key in tuple(env):
  if key.startswith('CARGO_') or key.startswith('RUST'):env.pop(key,None)
 env.update(CARGO_HOME=str(BASE/'cargo-home'),CARGO_TARGET_DIR=str(BASE/'target'),CARGO_BUILD_JOBS='2',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_PROFILE_DEV_CODEGEN_UNITS='1',CARGO_PROFILE_TEST_CODEGEN_UNITS='1',PATH=str(tc)+':/home/qian-qi/.cargo/bin:/usr/bin:/bin',RUSTC=str(tc/'rustc'),PYTHONDONTWRITEBYTECODE='1')
 prefix=[str(tc/'cargo'),'--config','profile.dev.package.hepta-runtime.codegen-units=16','--config','profile.test.package.hepta-runtime.codegen-units=16','--config','profile.dev.package.hepta-runtime.opt-level=0','--config','profile.test.package.hepta-runtime.opt-level=0']
 selected='test(weight_artifact::cohort::) | test(runtime::config::tests::configured_cohort_hia_identity_changes_runtime_policy_without_changing_disabled_json) | test(runtime::config::tests::disabled_analysis_extensions_preserve_the_existing_runtime_policy_identity)'
 steps=[]
 for feature in ['--all-features','--no-default-features']:
  steps.append(('focused-'+feature[2:],prefix[:1]+['nextest','run']+prefix[1:]+['--verbose','--offline','--locked','--lib',feature,'--test-threads','1','--retries','0','--no-fail-fast','-E',selected]))
 version=subprocess.run([str(tc/'cargo'),'nextest','--version'],env=env,capture_output=True,timeout=10);assert version.returncode==0 and b'0.9.137' in version.stdout
 write(OUT/'BUILD_PROTOCOL_FROZEN.json',{'source_sha256':SOURCE_SHA,'source_commit':'d33da477d947d5189f77de1e7fd849eeaa11b234','steps':steps,'max_seconds_each':900,'nextest_version':version.stdout.decode(),'cpu_affinity':sorted(os.sched_getaffinity(0)),'new_model_calls':0,'full_release_gates':False,'research_profile_overrides':True,'nextest_options_after_run':True,'test_child_umask':'022','prior_main_repeated':False,'prior_failed_test_build_sha256':sha(error),'main_binary_before_tests_sha256':main_sha})
 results=[];begin=time.monotonic()
 for name,command in steps:
  print(json.dumps({'phase':'starting','step':name}),flush=True);start=time.monotonic();signals=[];timed=False
  with (OUT/(name+'.stdout')).open('xb') as out,(OUT/(name+'.stderr')).open('xb') as err:
   prior_mask=os.umask(0o022)
   try:child=subprocess.Popen(command,cwd=ROUTE/'runtime',env=env,stdout=out,stderr=err,start_new_session=True)
   finally:os.umask(prior_mask)
   try:child.wait(timeout=900)
   except subprocess.TimeoutExpired:
    timed=True
    for sig,grace in [(signal.SIGTERM,3),(signal.SIGKILL,5)]:
     try:os.killpg(child.pid,sig);signals.append(int(sig))
     except ProcessLookupError:break
     try:child.wait(timeout=grace);break
     except subprocess.TimeoutExpired:continue
    child.wait(timeout=5)
  verify(m);row={'name':name,'exit_code':child.returncode,'timed_out':timed,'seconds':time.monotonic()-start,'signals':signals}
  results.append(row);write(OUT/(name+'.result.json'),row);print(json.dumps(row),flush=True)
  if timed or child.returncode!=0:break
 passed=len(results)==2 and all(r['exit_code']==0 and not r['timed_out'] for r in results)
 result={'passed':passed,'steps':results,'wall_seconds':time.monotonic()-begin,'source_files_verified':len(m['all_source_files']),'source_manifest_sha256':SOURCE_SHA,'old_owner_and_mcp_unchanged':True,'new_model_calls':0,'full_release_gates':False,'prior_main_repeated':False,'test_child_umask':'022','main_binary_sha256':main_sha}
 assert sha((BASE/'target/debug/hepta-runtime').read_bytes())==main_sha
 if passed:
  b=main_bytes;p=OUT/'installed-mcp';write(p,b);p.chmod(0o500);result['binary']={'path':str(p),'sha256':sha(b),'bytes':len(b),'nlink':p.stat().st_nlink}
 write(OUT/'BUILD_RESULT.json',result);print(json.dumps(result),flush=True);return 0 if passed else 3
if __name__=='__main__':raise SystemExit(main())
