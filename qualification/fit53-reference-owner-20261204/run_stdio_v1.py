from pathlib import Path
import hashlib,json,subprocess,os,time,traceback,sys,re,resource
TASK=Path('/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1')
PLAN_SHA='cae2fe746828ce6d6ad71b1f64d3bfd5c85e74d01c9d36dc50aec6afa7043069'
started=time.monotonic();report={'schema':'hepta.fit53-reference-owner-stdio-execution.v1','status':'RUNNING','plan_sha256':PLAN_SHA,'model_refits':0,'new_worlds_drawn':0,'separate_patch_restore_rpcs':0}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def inventory(root):return {str(p.relative_to(root)):{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in sorted(root.rglob('*')) if p.is_file()}
def save():(TASK/'STDIO_EXECUTION_V1.json').write_text(json.dumps(report,indent=2,sort_keys=True,allow_nan=False)+'\n')
try:
 plan_raw=(TASK/'STDIO_PLAN_V1.json').read_bytes();assert sha(plan_raw)==PLAN_SHA;plan=json.loads(plan_raw)
 source=TASK/plan['source_directory'];manifest_raw=(TASK/'SOURCE_MANIFEST_V2.json').read_bytes();assert sha(manifest_raw)==plan['source_manifest_sha256'];before=json.loads(manifest_raw);assert inventory(source)==before
 build_raw=(TASK/'BUILD_V7.json').read_bytes();assert sha(build_raw)==plan['build_receipt_sha256'];build=json.loads(build_raw);assert build['status']=='PASS' and build['source_unchanged']
 assert build['binary']['sha256']==plan['binary_sha256'] and build['preserved_binary_path']==plan['binary_path']
 for name,pin in plan['harness_sources'].items():
  assert name in ['owner_stdio.py','mcp_transport.py','owned_cleanup.py'];raw=(TASK/name).read_bytes();assert len(raw)==pin['bytes'] and sha(raw)==pin['sha256'];compile(raw,str(TASK/name),'exec')
 binary=Path(plan['binary_path']);assert binary.stat().st_size==plan['binary_bytes'] and sha(binary.read_bytes())==plan['binary_sha256']
 block=(source/'src/mcp/weight_policy.rs').read_text().split('const SOURCES:')[1].split('\n];')[0]
 names=re.findall(r'\(\s*"([^\"]+)",\s*include_bytes!\(',block);assert len(names)==24
 h=hashlib.sha256(b'hepta.policy-delta-guard-source.v1\0')
 for name in names:
  raw=(source/name).read_bytes();h.update(len(name.encode()).to_bytes(8,'little'));h.update(name.encode());h.update(len(raw).to_bytes(8,'little'));h.update(raw)
 assert h.hexdigest()==plan['implementation_sha256'];report['implementation_sha256']=h.hexdigest()
 prior_reader=Path(plan['reference_task'])/'target/release/fit53-fixed-reference-native-reader'
 prior_reader_sha=sha(prior_reader.read_bytes());assert prior_reader_sha=='136cff88894084be49d93dbe04dfc296f7c86a5f8ad5fdd5a67f862793b44adf'
 report['prior_reader_unchanged_before']=True;report['source_manifest_sha256']=sha(manifest_raw);report['binary_sha256']=plan['binary_sha256'];save()
 os.umask(0o077)
 cmd=['/usr/bin/python3','-B',str(TASK/'owner_stdio.py'),str(TASK),PLAN_SHA]
 with (TASK/'stdio-v1.stdout').open('wb') as out,(TASK/'stdio-v1.stderr').open('wb') as err:
  proc=subprocess.run(cmd,cwd=TASK,stdout=out,stderr=err,timeout=540)
 report['command']=cmd;report['exit_code']=proc.returncode
 report['stdout_sha256']=sha((TASK/'stdio-v1.stdout').read_bytes());report['stderr_sha256']=sha((TASK/'stdio-v1.stderr').read_bytes())
 result_raw=(TASK/'stdio-v1/RESULT.json').read_bytes();result=json.loads(result_raw);report['result_sha256']=sha(result_raw);report['result_bytes']=len(result_raw);report['rpc_count']=result['rpc_count'];report['checks']=len(result['checks'])
 assert proc.returncode==0 and result['status']=='PASS'
 assert result['separate_patch_restore_rpcs']==0 and result['new_worlds_drawn']==0 and result['model_refits']==0
 report['prior_reader_unchanged_after']=sha(prior_reader.read_bytes())==prior_reader_sha;assert report['prior_reader_unchanged_after']
 report['status']='PASS'
except BaseException as e:report.update(status='FAIL',error=repr(e),traceback=traceback.format_exc())
finally:
 if 'source' in locals() and 'before' in locals():report['compiled_source_unchanged_after']=inventory(source)==before
 if 'binary' in locals():report['binary_unchanged_after']=sha(binary.read_bytes())==plan['binary_sha256']
 if report.get('compiled_source_unchanged_after') is False or report.get('binary_unchanged_after') is False:report['status']='FAIL'
 report['wall_seconds']=time.monotonic()-started;report['rusage']={'user':resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,'system':resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,'maxrss_kib':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss};save();print(json.dumps(report,sort_keys=True))
sys.exit(0 if report['status']=='PASS' else 1)
