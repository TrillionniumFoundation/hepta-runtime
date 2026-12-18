import os,sys,subprocess,shutil,json,time,hashlib,traceback
from pathlib import Path
HEAD='03b2e88c5c4b512d72331cc9870909ef59ea5556'
TREE='fba47fd1fb257411a68c8f3f0ae3f29716151ae4'
BASE=Path('/home/qq/hia-root-a205-cold')
ROOT=BASE/'Hepta-main-03b2'
OUT=BASE/'current-main-03b2-v1'
PY=BASE/'python31410-preparation-v1/distribution/bin/python3.14'
assert not ROOT.exists() and not OUT.exists()
assert shutil.disk_usage(BASE).free > 2 << 30
env={k:v for k,v in os.environ.items() if not k.startswith('HEPTA_') and k not in ('PYTHONPATH','PYTHONHOME')}
env.update(GIT_TERMINAL_PROMPT='0',PYTHONDONTWRITEBYTECODE='1')
OUT.mkdir(mode=0o700);(OUT/'driver.py').write_text(sys.argv[1])
report={'schema':'hepta.full-native-integration.v1','head':HEAD,'tree':TREE,'status':'RUNNING','stages':[],
        'native_owner_budgets_changed':False,'default_route_enabled':False,
        'whole_stack_rewritten_in_HIA':False,'cold_source_qualified':False,
        'free_bytes_at_start':shutil.disk_usage(BASE).free}
def sha(path):
 h=hashlib.sha256()
 with Path(path).open('rb') as f:
  while data:=f.read(1<<20):h.update(data)
 return h.hexdigest()
def save():
 (OUT/'report.json').write_text(json.dumps(report,indent=2)+'\n')
def command(label,args,cwd,limit):
 started=time.monotonic()
 row={'stage':label,'command':[str(x) for x in args],'cwd':str(cwd),
      'outer_collection_timeout_seconds':limit,'timed_out':False}
 with (OUT/(label+'.stdout')).open('xb') as so,(OUT/(label+'.stderr')).open('xb') as se:
  try:
   done=subprocess.run([str(x) for x in args],cwd=cwd,env=env,stdout=so,stderr=se,timeout=limit)
   row['returncode']=done.returncode
  except subprocess.TimeoutExpired:
   row.update(returncode=124,timed_out=True)
 row.update(seconds=time.monotonic()-started,stdout_sha256=sha(OUT/(label+'.stdout')),
            stderr_sha256=sha(OUT/(label+'.stderr')),free_bytes_after=shutil.disk_usage(BASE).free)
 report['stages'].append(row);save();print(json.dumps(row),flush=True)
 return row['returncode']
def run(label,args,limit):
 return command(label,[PY,'-B',*args],ROOT,limit)
def read(relative):
 return json.loads((OUT/relative).read_bytes())
def mark(name,code):
 report[name]=code==0;save();return code==0
try:
 assert command('fetch',['git','fetch','--no-tags','--depth=1','origin',HEAD],BASE/'Hepta-7b',100)==0
 assert command('worktree',['git','worktree','add','--detach',ROOT,HEAD],BASE/'Hepta-7b',30)==0
 assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()==HEAD
 assert subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=ROOT,text=True).strip()==TREE
 assert subprocess.check_output(['git','status','--porcelain'],cwd=ROOT)==b''
 temporary=OUT/'tmp';temporary.mkdir(mode=0o700);env['TMPDIR']=str(temporary)
 assert run('cold',['tools/replay_hia_selfhost_cold.py','--output',OUT/'cold.json'],230)==0
 cold=read('cold.json')
 assert cold['status']=='COLD_SELFHOST_REPLAY_PASS' and all(cold['checks'].values())
 assert cold['qualification_wall_limit_seconds']==180 and cold['cleanup_wall_limit_seconds']==3
 assert len(cold['generation_sha256'])==3 and len(set(cold['generation_sha256']))==1
 report.update(cold_source_qualified=True,cold_report_sha256=sha(OUT/'cold.json'),
               generation_sha256=cold['generation_sha256'],cold_checks=cold['checks']);save()
 compiler=OUT/'cold.cold/qualification.evidence/B3.image.bin'
 env['HEPTA_HIA_SLOT_STATUS_COLD_REPORT']=str(OUT/'cold.json')
 env['HEPTA_HIA_SLOT_STATUS_EVIDENCE']=str(OUT/'slot-result')
 mark('slot_result_passed',run('slot-result',['tools/run_hia_unittest_gate.py','tests.test_hia_slot_result_native.SlotResultNativeTests'],300))
 env.pop('HEPTA_HIA_SLOT_STATUS_COLD_REPORT');env.pop('HEPTA_HIA_SLOT_STATUS_EVIDENCE')
 env['HEPTA_HIA_WORKER_ARTIFACT_COLD_REPORT']=str(OUT/'cold.json')
 env['HEPTA_HIA_WORKER_ARTIFACT_EVIDENCE']=str(OUT/'worker-artifact')
 mark('worker_artifact_passed',run('worker-artifact',['tools/run_hia_unittest_gate.py','tests.test_hia_worker_artifact_bundle.WorkerArtifactNativeTests'],600))
 env.pop('HEPTA_HIA_WORKER_ARTIFACT_COLD_REPORT');env.pop('HEPTA_HIA_WORKER_ARTIFACT_EVIDENCE')
 mark('core_loan_passed',run('core-loan',['tools/qualify_hia_core_loan_modules.py','--compiler',compiler,
          '--cold-report',OUT/'cold.json','--output',OUT/'core-loan'],230))
 built=mark('installed_ledger_built',run('installed-ledger-build',['tools/build_hia_installed_release_ledger.py',
          '--compiler',compiler,'--cold-report',OUT/'cold.json','--output',OUT/'installed-ledger'],230))
 if built:
  manifest=read('installed-ledger/manifest.json');image=OUT/'installed-ledger'/manifest['image_path']
  source=ROOT/'examples/hia_bootstrap/installed_release_ledger.hepta'
  assert sha(source)==manifest['source_sha256'] and sha(image)==manifest['image_sha256']
  mark('installed_journal_passed',run('installed-journal',['tools/qualify_hia_installed_release_ledger.py',
          '--image',image,'--image-sha256',manifest['image_sha256'],'--source',source,
          '--source-sha256',manifest['source_sha256'],'--output',OUT/'installed-ledger/journal-controls'],300))
  mark('installed_helper_passed',run('installed-helper',['tools/qualify_hia_installed_release_ledger_helper.py',
          '--subject',ROOT/'tests/fixtures/hia_installed_release/prepared_worker_release_subject.json',
          '--image',image,'--image-sha256',manifest['image_sha256'],
          '--output',OUT/'installed-ledger/helper-controls'],300))
 workspace=mark('workspace_passed',run('workspace',['-I',
          'experiments/hia_compiler_modules_v5_workspace/run_qualification.py',
          '--cold-report',OUT/'cold.json','--output',OUT/'workspace'],230))
 chain=mark('modular_chain_passed',run('modular-chain',['-I',
          'experiments/hia_compiler_owners_modular/run_cold_chain.py',
          '--cold-report',OUT/'cold.json','--output',OUT/'modular-chain'],600))
 if chain and workspace:
  chain_sha=sha(OUT/'modular-chain/chain.json')
  owners=OUT/'workspace/owners-build';owners_sha=sha(owners/'build-report.json')
  behavior=mark('modular_behavior_passed',run('modular-behavior',['-I',
          'experiments/hia_compiler_owners_modular/run_cold_behavior.py',
          '--chain',OUT/'modular-chain','--chain-report-sha256',chain_sha,
          '--original-owners-build',owners,'--original-owners-build-sha256',owners_sha,
          '--output',OUT/'modular-behavior'],600))
  if behavior:
   generations=mark('recursive_bool_generations_passed',run('recursive-bool-generations',['-I',
          'experiments/hia_compiler_owners_modular/run_recursive_bool_chain.py',
          '--baseline-chain',OUT/'modular-chain','--baseline-report-sha256',chain_sha,
          '--output',OUT/'recursive-bool-generations'],600))
   if generations:
    arguments=['--baseline-chain',OUT/'modular-chain','--baseline-report-sha256',chain_sha,
          '--generations',OUT/'recursive-bool-generations',
          '--generations-report-sha256',sha(OUT/'recursive-bool-generations/chain.json'),
          '--original-owners-build',owners,'--original-owners-build-sha256',owners_sha]
    for script,label in [('run_recursive_bool_baseline.py','recursive-bool-baseline'),
                         ('run_recursive_bool_behavior.py','recursive-bool-behavior')]:
     mark(label.replace('-','_')+'_passed',run(label,['-I',
          'experiments/hia_compiler_owners_modular/'+script,*arguments,'--output',OUT/label],600))
 mark('word_memory_passed',run('word-memory',['tools/qualify_hia_word_memory.py','--compiler',compiler,
          '--clang','/usr/bin/clang-20','--output',OUT/'word-memory'],300))
 report['source_clean_after']=subprocess.check_output(['git','status','--porcelain'],cwd=ROOT)==b''
 required=['worker_artifact_passed','slot_result_passed','core_loan_passed','installed_ledger_built','installed_journal_passed','installed_helper_passed',
           'workspace_passed','modular_chain_passed','modular_behavior_passed',
           'recursive_bool_generations_passed','recursive_bool_baseline_passed',
           'recursive_bool_behavior_passed','word_memory_passed','source_clean_after']
 report['required_checks']={name:report.get(name,False) for name in required}
 report['status']='PASS' if all(report['required_checks'].values()) else 'INCOMPLETE_OR_FAILED'
 save();print(json.dumps({'status':report['status'],'checks':report['required_checks']}),flush=True)
 if report['status']!='PASS':raise SystemExit(1)
except BaseException as exc:
 if report['status']=='RUNNING':report['status']='FAILED'
 report['exception']={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
 if ROOT.exists():
  report['source_clean_after']=subprocess.check_output(['git','status','--porcelain'],cwd=ROOT)==b''
 save();raise
