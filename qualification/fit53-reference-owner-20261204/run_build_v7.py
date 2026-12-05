from pathlib import Path
import json,hashlib,subprocess,os,time,resource,traceback,sys,platform,shutil
TASK=Path('/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1');source=TASK/'source-v2'
started=time.monotonic();end=started+880
report={'schema':'hepta.fit53-reference-owner-build.v7','status':'RUNNING','commands':[],'model_training_calls':0,'gpu_used':False,'source_commit_base':'1eaaf500e4cbe026ad17dbe411c2ae59ba6ed414'}
def sha(b):return hashlib.sha256(b).hexdigest()
def inventory():return {str(p.relative_to(source)):{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in sorted(source.rglob('*')) if p.is_file()}
def save():(TASK/'BUILD_V7.json').write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
try:
 assert json.loads((TASK/'STAGE_V6.json').read_text())['status']=='PASS'
 before=json.loads((TASK/'SOURCE_MANIFEST_V2.json').read_text());assert inventory()==before
 report['source_manifest_sha256']=sha((TASK/'SOURCE_MANIFEST_V2.json').read_bytes())
 mem=int(next(x for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')).split()[1])*1024
 report['mem_available_before']=mem;report['disk_free_before']=shutil.disk_usage(TASK).free;report['host']=platform.node();save()
 assert mem>=6*1024**3,('available_memory_below_6GiB',mem)
 assert report['disk_free_before']>=3*1024**3,('disk_below_3GiB',report['disk_free_before'])
 report['resource_successor_reason']='Source-v2 gates only the standalone audit helper/export under cfg(test), because production owner uses compare_reference; the original reader and source-v1 are unchanged. v5 passed all 36 tests but Clippy correctly rejected the unused non-owner export. The same 16MiB runtime thread setting remains explicit. Earlier v4 compiled the source-v1 full test binary successfully, but default 2MiB test/Tokio stacks overflowed in both existing and new async owners. The v5 successor preserved those failures and used the same source-v1 binary/opt0 profile with explicit 16MiB Rust thread stacks; actual stdio uses the identical setting. Core module test-name filters are corrected. Earlier v2 has verified 3GiB OOM; v3 ran zero commands with insufficient 7GiB headroom. This independently identified qualification profile sets dev/test opt-level0, debug0, incremental0, existing lto=false/codegen256, 5GiB process cap and at least 1GiB available headroom; no normal-release qualification claim'
 report['qualification_build_profile']={'dev_opt_level':0,'test_opt_level':0,'debug':0,'incremental':0,'lto':False,'codegen_units':256,'normal_release_qualified':False,'rust_min_stack_bytes':16777216}
 report['prior_cancelled_job']='1a24328e745-e37d-baaf'
 report['prior_cancelled_job_exit_sha256']='6859b1cc9e85d35d55fc4a73cd87f6cf0a648646cc566f15ee4eafd4f31b24a6'
 report['prior_build_receipt_sha256']=sha((TASK/'BUILD_V6.json').read_bytes())
 old_test=TASK/'target/debug/deps/hepta_runtime-18f458aa09dcca45'
 assert old_test.stat().st_size==208158160
 saved=TASK/'qualified-tests-v5';saved.mkdir()
 shutil.copy2(old_test,saved/'hepta-runtime-lib')
 report['preserved_prior_successful_test_binary']={'path':str(saved/'hepta-runtime-lib'),'bytes':old_test.stat().st_size,'sha256':sha(old_test.read_bytes()),'source_manifest_sha256':sha((TASK/'SOURCE_MANIFEST_V1.json').read_bytes()),'tests_log_sha256':sha((TASK/'nextest-nodefault-v5.stderr').read_bytes())}
 save()
 env=dict(os.environ,CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_PROFILE_DEV_OPT_LEVEL='0',CARGO_PROFILE_TEST_OPT_LEVEL='0',RUST_MIN_STACK='16777216',CARGO_TARGET_DIR=str(TASK/'target'),TMPDIR=str(TASK/'tmp'))
 env['PATH']='/home/qian-qi/work/wsp-darwin-linux-20261204-v1/tooling/bin:/home/qian-qi/.cargo/bin:/usr/local/bin:/usr/bin:/bin'
 os.umask(0o022);cargo='/home/qian-qi/.cargo/bin/cargo'
 def run(label,args):
  report['running_label']=label;save();t=time.monotonic();c0=resource.getrusage(resource.RUSAGE_CHILDREN)
  with (TASK/(label+'.stdout')).open('wb') as out,(TASK/(label+'.stderr')).open('wb') as err:
   p=subprocess.run(args,cwd=source,env=env,stdout=out,stderr=err,timeout=max(1,end-time.monotonic()))
  c1=resource.getrusage(resource.RUSAGE_CHILDREN)
  row={'label':label,'command':args,'exit_code':p.returncode,'wall_seconds':time.monotonic()-t,'children_cpu_seconds':c1.ru_utime+c1.ru_stime-c0.ru_utime-c0.ru_stime,'stdout_sha256':sha((TASK/(label+'.stdout')).read_bytes()),'stderr_sha256':sha((TASK/(label+'.stderr')).read_bytes())}
  report['commands'].append(row);save();assert p.returncode==0,(label,p.returncode)
 run('toolchain-v7',[cargo,'+1.95.0','--version'])
 run('nextest-version-v7',[cargo,'+1.95.0','nextest','--version'])
 selected='test(/^mcp::weight_policy::/) | test(/^mcp::weight_guard_journal::/) | test(/^mcp::weight_semantic::core::policy_reference::tests::/) | test(/^mcp::weight_semantic::core::policy_normalized::tests::/)'
 run('clippy-nodefault-v7',[cargo,'+1.95.0','clippy','--locked','--offline','--no-default-features','--lib','--tests','--','-D','warnings'])
 run('clippy-allfeatures-v7',[cargo,'+1.95.0','clippy','--locked','--offline','--all-features','--lib','--bins','--','-D','warnings'])
 run('nextest-nodefault-v7',[cargo,'+1.95.0','nextest','run','--locked','--offline','--no-default-features','--lib','-E',selected,'--test-threads','1','--retries','0','--no-fail-fast','--success-output','immediate'])
 run('build-cli-v7',[cargo,'+1.95.0','build','--locked','--offline','--all-features','--bin','hepta-runtime'])
 report['test_binaries']=[{'path':str(p),'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in sorted((TASK/'target/debug/deps').glob('hepta_runtime-*')) if p.is_file() and os.access(p,os.X_OK)]
 binary=TASK/'target/debug/hepta-runtime';report['binary']={'path':str(binary),'bytes':binary.stat().st_size,'sha256':sha(binary.read_bytes())}
 (TASK/'qualified-cli-v7').mkdir();shutil.copy2(binary,TASK/'qualified-cli-v7/hepta-runtime')
 report['preserved_binary_path']=str(TASK/'qualified-cli-v7/hepta-runtime')
 report['status']='PASS'
except BaseException as e:report.update({'status':'FAIL','error':repr(e),'traceback':traceback.format_exc()})
finally:
 report['wall_seconds']=time.monotonic()-started
 report['source_unchanged']=inventory()==before if 'before' in locals() else False
 report['rusage']={'user':resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,'system':resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,'maxrss_kib':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}
 report['resource_limits']={'cpu_quota_percent':100,'nice':19,'memory_max_bytes':5368709120,'outer_timeout_seconds':900}
 save();print(json.dumps(report,sort_keys=True,allow_nan=False))
sys.exit(0 if report['status']=='PASS' else 1)
