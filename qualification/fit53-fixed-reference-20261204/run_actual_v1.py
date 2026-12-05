import pathlib, json, hashlib, subprocess, time, resource, os, sys, traceback, struct, re
TASK=pathlib.Path('/home/qian-qi/work/wsp-fit53-fixed-reference-20261204-v1')
OUTPUT=TASK/'actual-v1';OUTPUT.mkdir(mode=0o700)
SOURCE_SHA='a293d5aca43aaeebfff5991d7986743d8b967d3bf062219042d6ea71dacb8f58'
BINARY_SHA='136cff88894084be49d93dbe04dfc296f7c86a5f8ad5fdd5a67f862793b44adf'
IMPLEMENTATION='67213cb881d05ba45abe67b4384d359c095f91f305aed69e54e414d873dba24b'
PACKET_SHA='776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7'
MODEL_SET_SHA='8e890e88c64a2051f0b9960a34952386d677bd58eb5ba1cca188df44f77996b6'
PROFILE='hepta.joint-renewal.fit53-fixed-reference-policy-delta-guard.v1'
started=time.monotonic();deadline=started+300
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(v):return (json.dumps(v,separators=(',',':'),allow_nan=False)+'\n').encode()
def save(): (OUTPUT/'RESULT.json').write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
report={'schema':'hepta.fit53-fixed-reference-actual-execution.v1','status':'RUNNING','models':{},'negative_controls':{},'gpu_used':False,'new_worlds_drawn':0,'optimizer_calls':0,'effect_authorized':False,'source_modified':False,'production_eligible':False}
try:
 manifest_path=TASK/'COMPILED_SOURCE_MANIFEST_V1.json';assert sha(manifest_path.read_bytes())==SOURCE_SHA
 manifest=json.loads(manifest_path.read_bytes())
 for f in manifest['files']:assert sha((TASK/f['path']).read_bytes())==f['sha256']
 binary=TASK/'target/release/fit53-fixed-reference-native-reader';assert sha(binary.read_bytes())==BINARY_SHA
 q=TASK/'qualification/fit53-fixed-reference-20261204'
 packet=(q/'ENVIRONMENT_REFERENCE.json').read_bytes();assert sha(packet)==PACKET_SHA
 model_set=(q/'MODEL_SET.private.json').read_bytes();assert sha(model_set)==MODEL_SET_SHA
 models=json.loads(model_set)['models'];assert len(models)==6
 originals={}
 for model in models:
  raw=(TASK/'inputs'/str(model['label']+'.json')).read_bytes()
  assert len(raw)==model['bytes'] and sha(raw)==model['sha256'];originals[model['label']]=raw
 baseline=originals['trained_q_trained_b'];assert sha(baseline)=='608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937'
 worlds=[]
 for name,pin in [('world_0000_PUBLIC.json','1b51c51f450a0c4acea6c8b20750aa0a9dbf89762d505b797952dc96c160caab'),('world_0032_PUBLIC.json','16cf08ada19c85c54116326ec6492119b8e9704a67852dd6c14e31ee04c1ef2d')]:
  raw=(TASK/'inputs'/name).read_bytes();assert sha(raw)==pin;worlds.append({'public_json':raw.decode(),'expected_public_sha256':pin})
 common={'profile':PROFILE,'expected_implementation_sha256':IMPLEMENTATION,'original_json':baseline.decode(),'expected_original_sha256':sha(baseline),'environment_reference_json':packet.decode(),'expected_environment_reference_sha256':PACKET_SHA,'worlds':worlds}
 def run(label,request,success):
  raw=encoded(request);(OUTPUT/(label+'.request.json')).write_bytes(raw)
  t=time.monotonic();cpu=resource.getrusage(resource.RUSAGE_CHILDREN)
  p=subprocess.run([str(binary)],input=raw,capture_output=True,timeout=min(40,max(1,deadline-time.monotonic())),cwd=TASK)
  after=resource.getrusage(resource.RUSAGE_CHILDREN)
  (OUTPUT/(label+'.response.json')).write_bytes(p.stdout);(OUTPUT/(label+'.stderr')).write_bytes(p.stderr)
  row={'exit_code':p.returncode,'wall_seconds':time.monotonic()-t,'child_cpu_seconds':after.ru_utime+after.ru_stime-cpu.ru_utime-cpu.ru_stime,'request_sha256':sha(raw),'response_sha256':sha(p.stdout),'response_bytes':len(p.stdout),'stderr_sha256':sha(p.stderr)}
  assert len(p.stdout)<=8*1024*1024
  if success:
   assert p.returncode==0,(label,p.stderr[:1000]);value=json.loads(p.stdout)
   assert value['request_sha256']==sha(raw) and value['original_sha256']==sha(baseline)
   assert value['candidate_sha256']==request['expected_candidate_sha256'] and value['environment_reference_sha256']==PACKET_SHA
   assert value['source_identity']['implementation_sha256']==IMPLEMENTATION and value['quality']['complete_requested_cohort_evaluated']
   assert value['quality']['worlds_checked']==2 and len(value['worlds'])==2
   assert not value['effect_authorized'] and not value['production_eligible'] and not value['incumbent_adoption']
   graphs=[]
   for audit,quality in zip(value['worlds'],value['quality']['worlds']):
    assert len(audit['rows'])==quality['states_checked']==quality['states_enumerated']
    assert audit['environment_graph_sha256']==quality['environment_graph_sha256']
    graphs.append(audit['environment_graph_sha256'])
   row.update({'candidate_sha256':value['candidate_sha256'],'quality':value['quality'],'environment_graph_sha256':graphs,'states':sum(len(a['rows']) for a in value['worlds'])})
  else:
   assert p.returncode!=0 and not p.stdout,(label,p.returncode)
   row['expected_rejection']=True;row['error']=p.stderr.decode(errors='replace')[:1000]
  return row
 graphs=None
 for model in models:
  label=model['label'];raw=originals[label];request=dict(common,candidate_json=raw.decode(),expected_candidate_sha256=sha(raw))
  row=run(label,request,True)
  if graphs is None:graphs=row['environment_graph_sha256']
  else:assert graphs==row['environment_graph_sha256']
  report['models'][label]=row;save()
 request=dict(common,candidate_json=baseline.decode(),expected_candidate_sha256=sha(baseline))
 altered=dict(request,environment_reference_json=packet.decode()+' ',expected_environment_reference_sha256=sha(packet+b' '))
 report['negative_controls']['rebound_environment_packet']=run('negative-rebound-environment',altered,False);save()
 altered=dict(request,profile='hepta.joint-renewal.normalized-policy-delta-guard.v1')
 report['negative_controls']['old_profile']=run('negative-old-profile',altered,False);save()
 altered=dict(request);candidate=json.loads(baseline);candidate['confusion'][0][0]=0.75;raw=encoded(candidate)
 altered.update(candidate_json=raw.decode(),expected_candidate_sha256=sha(raw))
 report['negative_controls']['candidate_physics_change']=run('negative-candidate-physics',altered,False);save()
 altered=dict(request,caller_graph={'claim':'PASS'})
 report['negative_controls']['caller_graph']=run('negative-caller-graph',altered,False);save()
 for f in manifest['files']:assert sha((TASK/f['path']).read_bytes())==f['sha256']
 for model in models:assert sha((TASK/'inputs'/str(model['label']+'.json')).read_bytes())==model['sha256']
 assert sha(binary.read_bytes())==BINARY_SHA and sha((q/'ENVIRONMENT_REFERENCE.json').read_bytes())==PACKET_SHA
 report.update(status='PASS',all_environment_graphs_identical=True,compiled_source_manifest_sha256=SOURCE_SHA,binary_sha256=BINARY_SHA,implementation_sha256=IMPLEMENTATION,environment_reference_sha256=PACKET_SHA,model_set_sha256=MODEL_SET_SHA,input_and_source_unchanged=True)
except BaseException as e:
 report.update(status='FAIL',error=repr(e),traceback=traceback.format_exc())
finally:
 report['wall_seconds']=time.monotonic()-started;report['self_cpu_seconds']=time.process_time()
 usage=resource.getrusage(resource.RUSAGE_CHILDREN);report['children_rusage']={'user':usage.ru_utime,'system':usage.ru_stime,'maxrss_kib':usage.ru_maxrss}
 save()
 print(json.dumps({'status':report['status'],'wall_seconds':report['wall_seconds'],'models':{k:{'accepted':v['quality']['accepted'],'all_state':v['quality']['all_state_gross_noninferiority'],'mean_root_gain':v['quality']['uniform_cohort_mean_gross_gain'],'states':v['states']} for k,v in report['models'].items()},'negative_controls':len(report['negative_controls']),'error':report.get('error')},sort_keys=True,allow_nan=False))
sys.exit(0 if report['status']=='PASS' else 1)
