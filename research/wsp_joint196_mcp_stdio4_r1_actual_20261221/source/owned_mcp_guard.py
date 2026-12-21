"""Owned systemd cgroup supervision; refuses process-group fallback."""
from pathlib import Path
import hashlib,json,os,re,subprocess,sys,time

def sha(b):return hashlib.sha256(b).hexdigest()
def put(root,name,value):
 root.mkdir(mode=0o700,exist_ok=True);b=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
 with (root/name).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def seconds(text):
 units={'us':1e-6,'ms':1e-3,'s':1,'min':60,'h':3600,'d':86400};tokens=re.findall(r'(\d+(?:\.\d+)?)\s*(min|ms|us|s|h|d)',text)
 assert ''.join(n+u for n,u in tokens)==re.sub(r'\s+','',text),text
 return sum(float(n)*units[u] for n,u in tokens)
def identity(contract,inner):
 rows=[line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::')];assert len(rows)==1
 cg=rows[0];unit=cg.rstrip('/').rsplit('/',1)[-1]
 if inner:assert unit==contract['unit']
 else:assert unit.startswith('hepta-runtime-job-') and unit.endswith('.service'),'owned h systemd unit required; no fallback'
 keys=['ControlGroup','KillMode','MainPID','InvocationID','ActiveState','Type','RuntimeMaxUSec','MemoryMax','CPUQuotaPerSecUSec','KillSignal']
 proc=subprocess.run(['systemctl','--user','show',unit,*['--property='+k for k in keys]],capture_output=True,text=True,timeout=5);assert proc.returncode==0,proc.stderr
 props=dict(line.split('=',1) for line in proc.stdout.splitlines() if '=' in line)
 assert props['ControlGroup']==cg and props['KillMode']=='control-group' and int(props['MainPID'])>0 and props['InvocationID'] and props['ActiveState']=='active'
 if inner:
  assert props['Type']=='exec' and props['KillSignal']=='9'
  assert seconds(props['RuntimeMaxUSec'])==contract['wall_seconds']
  assert seconds(props['CPUQuotaPerSecUSec'])==contract['CPUQuotaPercent']/100
  assert int(props['MemoryMax'])==contract['MemoryMax']
  assert os.sched_getaffinity(0)==set(contract['CPU_affinity'])
 return {'pid':os.getpid(),'unit':unit,'cgroup':cg,'properties':props,'unix_time':time.time()}
def verify_pins(contract):
 for row in contract['pins']:
  b=Path(row['path']).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'],row['path']
def main():
 mode,path,expected=sys.argv[1:];assert mode in ['preflight','outer','inner'];raw=Path(path).read_bytes();assert sha(raw)==expected;c=json.loads(raw);verify_pins(c)
 root=Path(c['supervision_root']);witness=identity(c,mode=='inner');witness['contract_sha256']=expected
 if mode=='preflight':put(root,'PREFLIGHT.json',witness);print(json.dumps({'preflight':True,'unit':witness['unit'],'new_scientific_calls':0}));return 0
 if mode=='inner':put(root,'INNER_GUARD.json',witness);os.execv(c['driver_argv'][0],c['driver_argv'])
 put(root,'OUTER_GUARD.json',witness)
 argv=['systemd-run','--user','--wait','--pipe','--collect','--service-type=exec','--unit='+c['unit'],
  '--property=RuntimeMaxSec='+str(c['wall_seconds']),'--property=MemoryMax='+str(c['MemoryMax']),
  '--property=CPUQuota='+str(c['CPUQuotaPercent'])+'%','--property=CPUAffinity='+' '.join(str(x) for x in c['CPU_affinity']),
  '--property=KillMode=control-group','--property=KillSignal=SIGKILL',
  '/usr/bin/python3','-I','-B',str(Path(__file__).resolve()),'inner',path,expected]
 start=time.monotonic();proc=subprocess.run(argv)
 terminal={'schema':'hepta.gzip-f64-mcp.owned-supervisor.v1','argv':argv,'inner_exit_code':proc.returncode,'wall_seconds':time.monotonic()-start,'passed':False,'fallback_allowed':False}
 try:
  b=Path(c['result_path']).read_bytes();result=json.loads(b);terminal['worker_result']={'bytes':len(b),'sha256':sha(b),'passed':result.get('passed')}
  assert proc.returncode==0 and result['passed'] is True;verify_pins(c);terminal.update(passed=True,final_pins_verified=True)
 except BaseException as e:terminal['error']=repr(e)
 put(root,'OUTER_TERMINAL.json',terminal);print(json.dumps(terminal,sort_keys=True));return 0 if terminal['passed'] else 2
if __name__=='__main__':sys.exit(main())
