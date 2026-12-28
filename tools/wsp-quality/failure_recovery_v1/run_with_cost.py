"""Measure the complete qualification subprocess, including imports and waited children."""
import argparse,hashlib,json,os,resource,signal,subprocess,sys,time
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument('--inputs',type=Path,required=True);p.add_argument('--binary',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
    if a.receipt.exists() or a.out.exists():raise RuntimeError('fresh outputs required')
    log=a.receipt.parent/'HARNESS_STDOUT.private.log';err=a.receipt.parent/'HARNESS_STDERR.private.log'
    before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.monotonic();forced=False
    cmd=[sys.executable,str(Path(__file__).with_name('fault_injection_harness.py')),'--inputs',str(a.inputs),'--binary',str(a.binary),'--out',str(a.out)]
    with log.open('xb') as stdout,err.open('xb') as stderr:
        proc=subprocess.Popen(cmd,stdout=stdout,stderr=stderr,start_new_session=True)
        try:code=proc.wait(timeout=120)
        except subprocess.TimeoutExpired:
            forced=True;os.killpg(proc.pid,signal.SIGKILL);code=proc.wait(timeout=5)
    end=resource.getrusage(resource.RUSAGE_CHILDREN)
    row={'schema':'hepta.wsp.failure-recovery-process-cost.v1','exit_code':code,'forced_owned_group_kill':forced,
      'CPU_user_seconds':end.ru_utime-before.ru_utime,'CPU_system_seconds':end.ru_stime-before.ru_stime,
      'CPU_total_seconds':end.ru_utime+end.ru_stime-before.ru_utime-before.ru_stime,
      'wall_seconds':time.monotonic()-start,'max_RSS_KiB':end.ru_maxrss,
      'scope':'complete fresh qualification Python child including imports, waited native Runtime and recovery workers; excludes original Runtime build and previous experiments',
      'stdout':{'bytes':log.stat().st_size,'sha256':hashlib.sha256(log.read_bytes()).hexdigest()},
      'stderr':{'bytes':err.stat().st_size,'sha256':hashlib.sha256(err.read_bytes()).hexdigest()}}
    raw=(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode()
    with a.receipt.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    print(json.dumps(row),flush=True)
    if code!=0:raise SystemExit(1)
if __name__=='__main__':main()
