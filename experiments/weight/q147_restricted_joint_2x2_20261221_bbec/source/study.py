"""Real stages run only after source/synthetic freeze and root review receipt."""
from common import *
import argparse,math,resource,signal,traceback

def setup():
 for key in ['OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS','VECLIB_MAXIMUM_THREADS','BLIS_NUM_THREADS']:os.environ[key]='1'
 import numpy as np
 import torch
 torch.set_num_threads(1);torch.set_num_interop_threads(1)
 return np,torch
def source_files(root):
 paths=[]
 for folder in ['source','original_support','original_guard','inputs/original_source']:
  paths.extend(p for p in (root/folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
 for name in ['PROTOCOL_FROZEN.json','METHOD_FOR_REVIEW_ZH.md','ASSETS_FROZEN.json','ASSETS_SUPPLEMENT_FROZEN.json','ORIGINAL_COMMON_BINDING_FROZEN.json','SYNTHETIC_QUALIFICATION.json']:
  paths.append(root/name)
 paths.extend((root/'provenance').glob('ADMITTED_COMMON_*.json'))
 return sorted(set(paths))
def freeze(root):
 q=obj(root/'SYNTHETIC_QUALIFICATION.json');need(q['status']=='PASS' and q['synthetic_only'],'completed synthetic qualification')
 current=[{'relative_path':str(p.relative_to(root)),**pin(p.read_bytes())} for p in sorted((root/'source').glob('*.py'))]
 need(current==q['qualified_source_files'],'qualification binds current exact source')
 files=[{'relative_path':str(p.relative_to(root)),**pin(p.read_bytes())} for p in source_files(root)]
 save(root/'SOURCE_FROZEN.json',{'schema':'hepta.q147.restricted2x2.source-freeze.v1','files':files,'real_fit_executed':False,'real_value_or_test_executed':False,'root_review_pending':True,'requires_separate_root_admission':True})
def admit(root,admission,stage):
 f=obj(root/'SOURCE_FROZEN.json')
 for rec in f['files']:checked(root/rec['relative_path'],rec)
 a=obj(admission)
 need(a.get('approved') is True and stage in a['authorized_stages'],'root-approved stage')
 need(a['source_freeze_sha256']==pin((root/'SOURCE_FROZEN.json').read_bytes())['sha256'],'root reviewed exact source freeze')
 need(a['protocol_sha256']==pin((root/'PROTOCOL_FROZEN.json').read_bytes())['sha256'],'root reviewed exact method protocol')
 need(a.get('venue') and a.get('venue_preference_evidence'),'venue and Colab/Kaggle preference evidence required')
 return a
def bind_epoch(np,torch,root,run,stage):
 profile=readonly_profile(np,torch)
 need(profile==obj(root/'SYNTHETIC_QUALIFICATION.json')['numeric_profile'],'same synthetic-qualified current epoch')
 if stage=='fit':save(run/'NUMERIC_PROFILE.json',profile)
 else:need(profile==obj(run/'NUMERIC_PROFILE.json'),'same current epoch across all real stages')
 return profile
def enforce_budget(protocol):
 limits=protocol['execution_limits'];cpu=math.ceil(time.process_time()+limits['CPU_seconds'])
 def limited(signum,frame):raise TimeoutError('predeclared scientific resource limit signal '+str(signum))
 signal.signal(signal.SIGALRM,limited);signal.signal(signal.SIGXCPU,limited)
 resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu+1));resource.setrlimit(resource.RLIMIT_FSIZE,(limits['single_file_bytes'],limits['single_file_bytes']))
 signal.alarm(limits['wall_seconds'])
def run_stage(stage,np,torch,root,run,admission):
 a=admit(root,admission,stage);protocol=obj(root/'PROTOCOL_FROZEN.json');run.mkdir(parents=True,exist_ok=True)
 ledger=Ledger();started=time.monotonic();save(run/(stage.upper()+'_STARTED.json'),{'stage':stage,'admission':file_pin(admission),'source_freeze':file_pin(root/'SOURCE_FROZEN.json')})
 try:
  bind_epoch(np,torch,root,run,stage);assets=Assets(root)
  from actor_and_guard import ActorRuntime
  rt=ActorRuntime(np,assets,ledger)
  if stage=='fit':
   from fit_stage import fit
   fit(np,torch,assets,rt,run,protocol,ledger)
  elif stage=='validation':
   from evaluate_stage import validation
   validation(np,assets,rt,run,ledger)
  elif stage=='audit':
   from evaluate_stage import audit
   audit(np,assets,rt,run,ledger)
  elif stage=='replay':
   from replay_stage import replay,summarize
   replay(np,assets,rt,run,ledger);summarize(run)
  need(readonly_profile(np,torch)==obj(run/'NUMERIC_PROFILE.json'),'unchanged numerical epoch after stage')
  save(run/(stage.upper()+'_COMPLETED.json'),{'stage':stage,'ledger':ledger.snapshot(),'wall_seconds':time.monotonic()-started,'process_CPU_snapshot_seconds':time.process_time(),'maxrss_KiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss})
 except BaseException as exc:
  save(run/(stage.upper()+'_FAILED.json'),{'stage':stage,'error':repr(exc),'traceback':traceback.format_exc(),'ledger':ledger.snapshot(),'partial_outputs_retained':True,'automatic_retry':False,'production_parent_unchanged':True})
  raise

def main():
 parser=argparse.ArgumentParser();parser.add_argument('stage',choices=['qualify','freeze','fit','validation','audit','replay','all']);parser.add_argument('--assets',type=Path,default=Path(__file__).resolve().parent.parent);parser.add_argument('--run',type=Path);parser.add_argument('--admission',type=Path);args=parser.parse_args();root=args.assets.resolve()
 if args.stage=='freeze':freeze(root);return
 np,torch=setup()
 if args.stage=='qualify':
  from qualify import qualification
  started=time.monotonic();result=qualification(np,torch,root)
  result['numeric_profile']=readonly_profile(np,torch)
  result['qualified_source_files']=[{'relative_path':str(p.relative_to(root)),**pin(p.read_bytes())} for p in sorted((root/'source').glob('*.py'))]
  result['whole_process_CPU_seconds']=time.process_time();result['wall_seconds']=time.monotonic()-started
  save(root/'SYNTHETIC_QUALIFICATION.json',result);print(json.dumps({'status':result['status'],'synthetic_tests':len(result['tests']),'real_scientific_calls':0}));return
 need(args.run is not None and args.admission is not None,'real stage requires run directory and root admission')
 protocol=obj(root/'PROTOCOL_FROZEN.json');enforce_budget(protocol)
 stages=['fit','validation','audit','replay'] if args.stage=='all' else [args.stage]
 for stage in stages:run_stage(stage,np,torch,root,args.run.resolve(),args.admission.resolve())
 if args.stage in ['all','replay']:
  run=args.run.resolve();files=[{'relative_path':str(p.relative_to(run)),**pin(p.read_bytes())} for p in sorted(run.rglob('*')) if p.is_file()]
  need(sum(p['bytes'] for p in files)<=protocol['execution_limits']['retained_total_bytes'],'complete retained output budget')
  save(run/'OUTPUT_MANIFEST.json',{'schema':'hepta.q147.restricted2x2.outputs.v1','files':files,'excludes_itself':True,'process_CPU_total_seconds':time.process_time(),'maxrss_KiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss})
 print(json.dumps({'stage':args.stage,'completed':True,'production_checkpoint_modified':False}))
if __name__=='__main__':main()
