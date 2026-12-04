from pathlib import Path
import os,json,hashlib,subprocess,time,platform,tarfile
root=Path('/home/qian-qi/work/wsp-reset-roundtrip-20261204-v1')
source=root/'source'
archive=Path('/home/qian-qi/work/wsp-reset-roundtrip-prebuild-20261204-v2.tar.gz')
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def manifest():return {str(p.relative_to(source)):{'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(source.rglob('*')) if p.is_file()}
available=int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))*1024
admission={'host_mem_available_bytes':available,'minimum_available_bytes':8589934592,'memory_cap_bytes':6442450944,'status':'admitted' if available>=8589934592 else 'blocked'}
(root/'BUILD_ADMISSION_V2.json').write_text(json.dumps(admission,indent=2)+'\n')
assert available>=8589934592,'insufficient host headroom for isolated compile'
assert digest(root/'SOURCE_MANIFEST_V1.json')=='e62a04710ecc5c1bc74545895b165b783faa761c6fc3aed99a4631abd96b25ee'
old=json.loads((root/'SOURCE_MANIFEST_V1.json').read_text())
assert manifest()==old
assert digest(archive)=='cd0d92c6d45f7f30d78df41b6ce69c8e351789b6ec45198e5e0a7675a17ad6f4'
changed=["src/mcp/weight_reset_roundtrip.rs","src/mcp/runtime/effect_owner_fence_tests.rs","src/mcp/weight_reset_transaction.rs"]
with tarfile.open(archive,'r:gz') as t:
 assert set(t.getnames())==set(changed) and all(m.isfile() for m in t.getmembers())
 t.extractall(source,filter='data')
env=dict(os.environ,CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_TARGET_DIR=str(root/'target'),TMPDIR=str(root/'tmp'))
env['PATH']='/home/qian-qi/work/wsp-darwin-linux-20261204-v1/tooling/bin:/home/qian-qi/.cargo/bin:'+env.get('PATH','')
os.umask(0o022)
cargo='/home/qian-qi/.cargo/bin/cargo'
fmt=subprocess.run([cargo,'+1.95.0','fmt','--all'],cwd=source,env=env,capture_output=True,timeout=60)
(root/'format-v2.stderr').write_bytes(fmt.stderr)
assert fmt.returncode==0,fmt.stderr.decode()[-6000:]
before=manifest()
assert set(before)==set(old) and all(before[n]==v for n,v in old.items() if n not in changed)
(root/'SOURCE_MANIFEST_V2.json').write_text(json.dumps(before,sort_keys=True,indent=2)+'\n')
with tarfile.open(root/'formatted-changes-v2.tar.gz','w:gz') as t:
 for n in ["qualification/reset-native-roundtrip-20261204/PLAN.md","src/mcp/runtime/effect_owner_fence_tests.rs","src/mcp/server.rs","src/mcp/weight_artifact_reset.rs","src/mcp/weight_artifact_reset_roundtrip.rs","src/mcp/weight_guard_journal.rs","src/mcp/weight_reset.rs","src/mcp/weight_reset_roundtrip.rs","src/mcp/weight_reset_roundtrip_crash_tests.rs","src/mcp/weight_reset_roundtrip_tests.rs","src/mcp/weight_reset_tests.rs","src/mcp/weight_reset_transaction.rs","src/mcp/weight_reset_transaction_records.rs"]:t.add(source/n,arcname=n,recursive=False)
argv=[cargo,'+1.95.0','nextest','run','--locked','--offline','--no-default-features','--lib','-E',
 'test(/^mcp::weight_reset::/) | test(/^mcp::weight_artifact::reset::/) | test(/^mcp::weight_guard_journal::/) | test(/^mcp::runtime::effect_owner_fence::/)',
 '--test-threads','1','--retries','0','--no-fail-fast','--success-output','immediate']
started=time.perf_counter();unix_started=time.time()
(root/'BUILD_V2_STARTED.json').write_text(json.dumps({'argv':argv,'source_manifest_sha256':digest(root/'SOURCE_MANIFEST_V2.json'),'unix_started':unix_started},indent=2)+'\n')
with (root/'nextest-v2.stdout').open('wb') as out,(root/'nextest-v2.stderr').open('wb') as err:
 result=subprocess.run(argv,cwd=source,env=env,stdout=out,stderr=err,timeout=1050)
after=manifest()
binaries=[{'path':str(p),'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted((root/'target/debug/deps').glob('hepta_runtime-*'))
 if p.is_file() and not p.suffix and os.access(p,os.X_OK) and p.stat().st_mtime>=unix_started]
receipt={'schema':'hepta.reset-native-roundtrip.nextest.v2','argv':argv,'exit_code':result.returncode,
 'elapsed_seconds':time.perf_counter()-started,'hostname':platform.node(),'platform':platform.platform(),'umask':'022',
 'source_commit':'050d736c409bb09147ec37cbcc2b3728fd7a2501','source_plus':'Reset single owner edit/proof/inverse and durable reconciliation',
 'source_manifest_sha256':digest(root/'SOURCE_MANIFEST_V2.json'),'source_file_count':len(before),'source_unchanged':before==after,
 'environment_overrides':{k:env[k] for k in ['CARGO_BUILD_JOBS','CARGO_INCREMENTAL','CARGO_PROFILE_DEV_DEBUG','CARGO_PROFILE_TEST_DEBUG','CARGO_TARGET_DIR','TMPDIR','PATH']},
 'streams':{n:{'bytes':(root/n).stat().st_size,'sha256':digest(root/n)} for n in ['nextest-v2.stdout','nextest-v2.stderr']},
 'test_binaries_emitted':binaries,'formatted_changes_sha256':digest(root/'formatted-changes-v2.tar.gz'),
 'formatted_changes_bytes':(root/'formatted-changes-v2.tar.gz').stat().st_size,
 'host_mem_available_before_bytes':available,'memory_cap_bytes':6442450944,'live_services_modified':False,
 'test_only_sigkill_hooks_in_shipped_binary':False}
(root/'NEXTEST_V2.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt))
raise SystemExit(result.returncode if before==after else 90)
