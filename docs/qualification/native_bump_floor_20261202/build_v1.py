# Public source-only build driver. No checkpoint, input graph, or neural execution.
import hashlib,json,os,pathlib,resource,shutil,subprocess,sys,time,zipfile
ROOT=pathlib.Path(sys.argv[1]); SOURCE=ROOT/'source'; CORE=SOURCE/'crates/weight-program-native'
PLAN=json.loads((ROOT/'PLAN_v1.json').read_bytes()); BEFORE=json.loads((CORE/'SOURCE_BINDING.json').read_bytes())
ENV=os.environ.copy(); ENV.update({'PATH':'/home/qq/.cargo/bin:'+ENV.get('PATH',''),'CARGO_BUILD_JOBS':'1','RUST_TEST_THREADS':'1','OMP_NUM_THREADS':'1','OPENBLAS_NUM_THREADS':'1','CARGO_TARGET_DIR':PLAN['build_protocol']['reuse_own_dependency_target'],'TMPDIR':str(ROOT/'build_tmp')})
(ROOT/'build_tmp').mkdir(exist_ok=True);(ROOT/'build_logs').mkdir(exist_ok=True);os.umask(0o022)
START=time.perf_counter(); SELF0=resource.getrusage(resource.RUSAGE_SELF); CHILD0=resource.getrusage(resource.RUSAGE_CHILDREN)
RESULT={'schema':'hepta.weight.bump-floor.build-result.v1','plan_sha256':hashlib.sha256((ROOT/'PLAN_v1.json').read_bytes()).hexdigest(),'phases':[],'status':'RUNNING','source_parent_commit':PLAN['source_parent_commit'],'science_invocations':0}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def pin(p):return {'bytes':p.stat().st_size,'sha256':sha(p)}
def dump(name,obj):
 (ROOT/name).write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
def run(name,cmd):
 u=resource.getrusage(resource.RUSAGE_CHILDREN);t=time.perf_counter()
 with (ROOT/'build_logs'/f'{name}.stdout').open('wb') as out,(ROOT/'build_logs'/f'{name}.stderr').open('wb') as err:
  proc=subprocess.run(cmd,cwd=SOURCE,env=ENV,stdout=out,stderr=err,timeout=480)
 a=resource.getrusage(resource.RUSAGE_CHILDREN)
 rec={'name':name,'argv':cmd,'exit_code':proc.returncode,'cpu_seconds':a.ru_utime+a.ru_stime-u.ru_utime-u.ru_stime,'wall_seconds':time.perf_counter()-t,'stdout':pin(ROOT/'build_logs'/f'{name}.stdout'),'stderr':pin(ROOT/'build_logs'/f'{name}.stderr')}
 RESULT['phases'].append(rec);dump('BUILD_v1.json',RESULT)
 print(json.dumps(rec),flush=True)
 if proc.returncode:raise RuntimeError('phase failed: '+name)
 if sum(x['cpu_seconds'] for x in RESULT['phases'])>PLAN['build_protocol']['cpu_budget_seconds']:raise RuntimeError('build CPU budget exceeded; no next phase')
try:
 assert sha(CORE/'SOURCE_BINDING.json')==PLAN['reviewed_parent_core_manifest_sha256']
 expected=BEFORE['files']|PLAN['input_draft_source_changes']
 for rel,value in expected.items():assert pin(CORE/rel)==value,rel
 assert {str(p.relative_to(CORE)) for p in CORE.rglob('*') if p.is_file() and p.name!='SOURCE_BINDING.json'}==set(expected)
 cargo=['/home/qq/.cargo/bin/cargo','+1.95.0']
 run('format',cargo+['fmt','--manifest-path',str(CORE/'Cargo.toml'),'--all'])
 files={str(p.relative_to(CORE)):pin(p) for p in sorted(CORE.rglob('*')) if p.is_file() and p.name!='SOURCE_BINDING.json'}
 actual_changed={p for p,v in files.items() if v!=BEFORE['files'].get(p)}
 assert actual_changed<=set(PLAN['input_draft_source_changes']),sorted(actual_changed-set(PLAN['input_draft_source_changes']))
 manifest=BEFORE.copy();manifest.update({'files':files,'prior_manifest_sha256':PLAN['reviewed_parent_core_manifest_sha256'],'source_base_commit':PLAN['source_parent_commit'],'scope':'Named native core source bytes including read-only exact baseline-plus-z sufficient-action certificates; not complete execution closure, input provenance, shared-head realizability, owner routing or production qualification.'})
 (CORE/'SOURCE_BINDING.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
 frozen={'schema':'hepta.weight.bump-floor.frozen-source.v1','prior_plan_sha256':RESULT['plan_sha256'],'source_binding':pin(CORE/'SOURCE_BINDING.json'),'rustfmt':pin(SOURCE/'rustfmt.toml'),'files':files,'changed_from_base':sorted(actual_changed),'native_science_invocations_before_freeze':0,'cargo_lock':pin(CORE/'Cargo.lock')}
 dump('FROZEN_SOURCE_v1.json',frozen)
 with zipfile.ZipFile(ROOT/'FORMATTED_SOURCE_v1.zip','w',zipfile.ZIP_DEFLATED) as z:
  for p in sorted(SOURCE.rglob('*')):
   if p.is_file():z.write(p,str(p.relative_to(SOURCE)))
 RESULT['frozen_source']=pin(ROOT/'FROZEN_SOURCE_v1.json'); RESULT['formatted_source_zip']=pin(ROOT/'FORMATTED_SOURCE_v1.zip')
 dump('BUILD_v1.json',RESULT)
 for features,label in [('--all-features','all'),('--no-default-features','nodefault')]:
  run('test_'+label,cargo+['test','--manifest-path',str(CORE/'Cargo.toml'),'--workspace','--locked','--offline','--all-targets',features])
 for features,label in [('--all-features','all'),('--no-default-features','nodefault')]:
  run('clippy_'+label,cargo+['clippy','--manifest-path',str(CORE/'Cargo.toml'),'--workspace','--locked','--offline','--all-targets',features,'--','-D','warnings'])
 run('release',cargo+['build','--manifest-path',str(CORE/'Cargo.toml'),'--locked','--offline','--release','--bin','hepta-weight-program-native'])
 binary=pathlib.Path(ENV['CARGO_TARGET_DIR'])/'release/hepta-weight-program-native';shutil.copy2(binary,ROOT/'native_bump_floor_v1')
 RESULT['binary']=pin(ROOT/'native_bump_floor_v1');RESULT['status']='PASS'
except Exception as e:
 RESULT['status']='FAILED';RESULT['error']=str(e)
finally:
 a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
 RESULT['process_cpu_seconds']=a.ru_utime+a.ru_stime-SELF0.ru_utime-SELF0.ru_stime+b.ru_utime+b.ru_stime-CHILD0.ru_utime-CHILD0.ru_stime
 RESULT['process_wall_seconds']=time.perf_counter()-START;RESULT['phase_cpu_seconds']=sum(x['cpu_seconds'] for x in RESULT['phases'])
 dump('BUILD_v1.json',RESULT);print(json.dumps(RESULT),flush=True)
sys.exit(0 if RESULT['status']=='PASS' else 1)
