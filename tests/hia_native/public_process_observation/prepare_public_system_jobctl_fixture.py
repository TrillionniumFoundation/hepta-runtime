#!/usr/bin/env python3
"""Create one real systemd/DynamicUser capture fixture using a private administrator-policy mount."""
import argparse,hashlib,json,os,pathlib,re,subprocess,time,traceback,grp
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',type=pathlib.Path,required=True)
parser.add_argument('--job-id',required=True)
args=parser.parse_args();JOB=args.job_id
assert re.fullmatch(r'hia-2c241863-[A-Za-z0-9_-]+',JOB)
O=args.output.absolute();os.umask(0o022);O.mkdir(mode=0o755)
HELPER=pathlib.Path('/usr/local/libexec/hepta-runtime-jobctl')
REGISTRY=pathlib.Path('/var/lib/hepta-runtime-jobctl')/JOB
STATE=pathlib.Path('/var/lib')/('hepta-job-'+JOB)
WORKSPACE=pathlib.Path('/var/lib/hepta-runtime/workspaces')/(JOB+'-workspace')
POLICY=pathlib.Path('/etc/hepta-runtime/job-policy.json')
report=dict(schema='runtime-owned-system-read-fixture-v2',status='FAIL',job_id=JOB,commands=[],public_route_qualified=False,shared_policy_installed=False,actual_systemd_dynamic_user=False)
inputs={};started=time.monotonic()
def pin(p):
 p=pathlib.Path(p);b=p.read_bytes();s=p.stat();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),mode=s.st_mode&0o777,uid=s.st_uid,gid=s.st_gid,dev=s.st_dev,ino=s.st_ino,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns,nlink=s.st_nlink)
def capture(p):
 p=pathlib.Path(p).resolve(strict=True);v=pin(p);assert str(p) not in inputs or inputs[str(p)]==v;inputs[str(p)]=v;return p.read_bytes()
def save(): (O/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
def invoke(label,body):
 wire=(json.dumps(body,separators=(',',':'))+'\n').encode();(O/(label+'.stdin')).write_bytes(wire);before=time.monotonic()
 r=subprocess.run([str(HELPER)],input=wire,capture_output=True,timeout=30,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
 for key in ('stdout','stderr'):(O/(label+'.'+key)).write_bytes(getattr(r,key))
 row=dict(label=label,argv=[str(HELPER)],request=body,returncode=r.returncode,elapsed_seconds=time.monotonic()-before,timeout_seconds=30,streams={key:pin(O/(label+'.'+key)) for key in ('stdin','stdout','stderr')});report['commands'].append(row);save()
 assert r.returncode==0 and not r.stderr,(label,r.returncode,r.stderr)
 return json.loads(r.stdout)
try:
 assert os.geteuid()==0
 report['mount_namespace']=os.readlink('/proc/self/ns/mnt');report['pid1_mount_namespace']=os.readlink('/proc/1/ns/mnt')
 assert report['mount_namespace']!=report['pid1_mount_namespace']
 assert not os.path.lexists(POLICY),'Original shared policy state differs; do not replace it'
 assert not os.path.lexists(REGISTRY) and not os.path.lexists(STATE) and not os.path.lexists(WORKSPACE)
 original=capture(HELPER);assert hashlib.sha256(original).hexdigest()=='980f14a6322b0632710c68241657bc3cb1c4087541a9f745974b002c760c34c1'
 for p in (pathlib.Path(__file__),pathlib.Path('/usr/bin/systemd-run'),pathlib.Path('/usr/bin/systemctl'),pathlib.Path('/usr/bin/python3').resolve(strict=True),pathlib.Path('/usr/bin/mount')):capture(p)
 assert WORKSPACE.parent.is_dir();workspace_gid=grp.getgrnam('hepta-workspace').gr_gid
 for name in ('etc-upper','etc-work'):(O/name).mkdir(mode=0o755)
 argv=['/usr/bin/mount','-t','overlay','overlay','-o','lowerdir=/etc,upperdir='+str(O/'etc-upper')+',workdir='+str(O/'etc-work'),'/etc']
 m=subprocess.run(argv,capture_output=True,timeout=20);(O/'mount.stdout').write_bytes(m.stdout);(O/'mount.stderr').write_bytes(m.stderr);report['private_overlay']=dict(argv=argv,returncode=m.returncode);m.check_returncode()
 WORKSPACE.mkdir(mode=0o2770);os.chown(WORKSPACE,0,workspace_gid);WORKSPACE.chmod(0o2770)
 POLICY.parent.mkdir(mode=0o755,exist_ok=True)
 policy=json.dumps(dict(workspace=str(WORKSPACE),max_timeout_seconds=60,max_cpu_percent=100,max_memory_bytes=268435456))+'\n'
 with POLICY.open('x') as f:f.write(policy)
 POLICY.chmod(0o600);report['private_policy']=pin(POLICY)
 workload="import os;os.write(1,bytes(range(256))*160);os.write(2,b'error\\n'+bytes.fromhex('e4b8ade69687f09f988000'))"
 request=dict(op='start',job_id=JOB,executable='/usr/bin/python3',args=['-I','-S','-c',workload],cwd=str(WORKSPACE),timeout_seconds=10,cpu_quota_percent=100,memory_max_bytes=134217728,nice=10)
 report['start']=invoke('start',request);assert report['start']['ok'] is True
 deadline=time.monotonic()+30;index=0
 while True:
  v=invoke('status-'+str(index),dict(op='status',job_id=JOB))
  if v.get('terminal_publication_confirmed') is True:
   assert v['state']=='succeeded' and v['exit_code']==0 and v['output_complete'] is True and v['output_durable'] is True
   report['terminal']=v;break
  assert v.get('state') in ('running','finalizing'),v
  assert time.monotonic()<deadline
  index+=1;time.sleep(.1)
 report['read']=invoke('read',dict(op='read',job_id=JOB,stdout_offset=0,stderr_offset=0,limit=16384))
 assert report['read']['stdout']['size']==40960 and bytes.fromhex(report['read']['stdout']['bytes_hex'])==bytes(range(256))*64
 assert report['read']['stderr']['bytes_hex']==(b'error\n'+bytes.fromhex('e4b8ade69687f09f988000')).hex()
 raw=capture(STATE/'exit.json');witness=json.loads(capture(STATE/'exit.witness'));assert witness['exit_sha256']==hashlib.sha256(raw).hexdigest()
 assert STATE.stat().st_uid!=0
 for p in (REGISTRY/'record.json',REGISTRY/'spec.json',STATE/'stdout.log',STATE/'stderr.log'):capture(p)
 for p in sorted(O.iterdir()):
  if p.is_file() and p.name!='RESULT.json':capture(p)
 for p in list(inputs):capture(p)
 assert capture(HELPER)==original
 report.update(status='PASS',actual_systemd_dynamic_user=True,actual_owned_job_terminal=True,all_captured_inputs_terminal_reread=True,qualification_inputs=inputs,state_owner_uid=STATE.stat().st_uid,private_policy_namespace_only=True,shared_helper_unchanged=True,helper_source_build_qualified=False,system_read_status_public_gate_performed_here=False)
except BaseException:
 report['traceback']=traceback.format_exc()
 if REGISTRY.exists():
  r=subprocess.run(['/usr/bin/systemctl','stop','--','hepta-job-'+JOB+'.service'],capture_output=True,timeout=10)
  report['failure_owned_unit_stop']=dict(returncode=r.returncode,stdout=r.stdout.decode(errors='replace'),stderr=r.stderr.decode(errors='replace'))
 raise
finally:
 report['elapsed_seconds']=time.monotonic()-started;save()
 print(json.dumps({k:report.get(k) for k in ('status','job_id','actual_owned_job_terminal','actual_systemd_dynamic_user','elapsed_seconds','traceback')}),flush=True)
