"""Bounded owner-only build; no full Runtime build, model or graph evaluation."""
import hashlib,json,os,pathlib,resource,shutil,subprocess,sys,time,zipfile
root=pathlib.Path(sys.argv[1]);source=root/'source';plan=json.loads((source/'PLAN_v1.json').read_bytes())
env=os.environ.copy();env.update({'PATH':'/home/qq/.cargo/bin:'+env.get('PATH',''),'CARGO_BUILD_JOBS':'1','RUST_TEST_THREADS':'1','OMP_NUM_THREADS':'1','OPENBLAS_NUM_THREADS':'1','CARGO_TARGET_DIR':plan['build']['reuse_own_target'],'TMPDIR':str(root/'tmp')})
(root/'tmp').mkdir(exist_ok=True);(root/'logs_v1').mkdir(exist_ok=True)
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def pin(p):return {'bytes':p.stat().st_size,'sha256':sha(p)}
def dump(p,x):p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
start=time.perf_counter();self0=resource.getrusage(resource.RUSAGE_SELF);child0=resource.getrusage(resource.RUSAGE_CHILDREN)
result={'schema':'hepta.weight.bump-floor.owner-build.v1','status':'RUNNING','plan_sha256':sha(source/'PLAN_v1.json'),'phases':[],'new_nn_calls':0,'new_dp_calls':0,'full_runtime_compiled':False}
def run(name,cmd):
 t=time.perf_counter();u=resource.getrusage(resource.RUSAGE_CHILDREN)
 with (root/'logs_v1'/f'{name}.stdout').open('wb') as out,(root/'logs_v1'/f'{name}.stderr').open('wb') as err:
  p=subprocess.run(cmd,cwd=source,env=env,stdout=out,stderr=err,timeout=180)
 v=resource.getrusage(resource.RUSAGE_CHILDREN)
 rec={'name':name,'argv':cmd,'exit_code':p.returncode,'cpu_seconds':v.ru_utime+v.ru_stime-u.ru_utime-u.ru_stime,'wall_seconds':time.perf_counter()-t,'stdout':pin(root/'logs_v1'/f'{name}.stdout'),'stderr':pin(root/'logs_v1'/f'{name}.stderr')}
 result['phases'].append(rec);dump(root/'BUILD_v1.json',result);print(json.dumps(rec),flush=True)
 if p.returncode:raise RuntimeError('phase failed: '+name)
 if sum(x['cpu_seconds'] for x in result['phases'])>plan['build']['cpu_phase_ceiling_seconds']:raise RuntimeError('CPU phase budget exceeded')
try:
 for path,expected in plan['draft_source_files'].items():assert pin(source/path)==expected,path
 changed=['src/mcp/weight_program.rs','src/mcp/weight_program_worker.rs','src/mcp/weight_program_bump_floor.rs','src/mcp/weight_program_bump_floor_tests.rs']
 run('format',['/home/qq/.cargo/bin/rustfmt','+1.95.0','--edition','2021','--config','hard_tabs=true,skip_children=true']+[str(source/p) for p in changed])
 native=pathlib.Path(plan['build']['reuse_native_source']);assert sha(native/'SOURCE_BINDING.json')==plan['native_core_manifest_sha256']
 run('extract',['/usr/bin/python3',str(source/'prepare_harness.py'),str(source),'--native-root',str(native)])
 q=source/'qualification/owner_bump_floor';frozen={'schema':'hepta.weight.bump-floor.owner-frozen-source.v1','plan_sha256':result['plan_sha256'],'source_files':{p:pin(source/p) for p in plan['draft_source_files']},'extraction':pin(q/'EXTRACTION.json'),'cargo_lock':pin(q/'Cargo.lock'),'script':pin(source/'prepare_harness.py'),'native_source_manifest_sha256':sha(native/'SOURCE_BINDING.json'),'native_execution_before_freeze':0}
 dump(root/'FROZEN_SOURCE_v1.json',frozen)
 with zipfile.ZipFile(root/'FORMATTED_SOURCE_v1.zip','w',zipfile.ZIP_DEFLATED) as z:
  for p in sorted(source.rglob('*')):
   if p.is_file():z.write(p,str(p.relative_to(source)))
 result['frozen_source']=pin(root/'FROZEN_SOURCE_v1.json');result['formatted_source']=pin(root/'FORMATTED_SOURCE_v1.zip')
 cargo=['/home/qq/.cargo/bin/cargo','+1.95.0'];manifest=['--manifest-path',str(q/'Cargo.toml'),'--locked','--offline']
 for feature,label in [('--all-features','all'),('--no-default-features','nodefault')]:
  run('test_'+label,cargo+['test']+manifest+['--all-targets',feature])
 for feature,label in [('--all-features','all'),('--no-default-features','nodefault')]:
  run('clippy_'+label,cargo+['clippy']+manifest+['--all-targets',feature,'--','-D','warnings'])
 run('release',cargo+['build']+manifest+['--release','--bin','hepta-owner-bump-floor-qualification'])
 binary=pathlib.Path(env['CARGO_TARGET_DIR'])/'release/hepta-owner-bump-floor-qualification';shutil.copy2(binary,root/'owner_bump_floor_replay_v1')
 result['binary']=pin(root/'owner_bump_floor_replay_v1');result['status']='PASS'
except Exception as e:result['status']='FAILED';result['error']=str(e)
finally:
 s=resource.getrusage(resource.RUSAGE_SELF);c=resource.getrusage(resource.RUSAGE_CHILDREN)
 result['complete_build_cpu_seconds']=s.ru_utime+s.ru_stime-self0.ru_utime-self0.ru_stime+c.ru_utime+c.ru_stime-child0.ru_utime-child0.ru_stime
 result['complete_build_wall_seconds']=time.perf_counter()-start;dump(root/'BUILD_v1.json',result);print(json.dumps(result),flush=True)
sys.exit(0 if result['status']=='PASS' else 1)
