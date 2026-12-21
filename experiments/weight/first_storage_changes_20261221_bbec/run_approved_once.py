"""One subprocess only; never writes the separate root authorization file."""
from pathlib import Path
import argparse,hashlib,json,os,resource,subprocess,time

ROOT=Path(__file__).resolve().parent
PYTHON='/tmp/bbec3217471b-torch-cpu/bin/python'

def save(path,value):
    with path.open('x') as stream:json.dump(value,stream,indent=2,sort_keys=True);stream.write('\n')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--review',required=True);args=parser.parse_args()
    review_path=Path(args.review).resolve();review=json.loads(review_path.read_bytes())
    assert review.get('actual_events_authorized') is True and review.get('single_actual_run_only') is True
    assert review['source_freeze_sha256']==hashlib.sha256((ROOT/'SOURCE_FROZEN.json').read_bytes()).hexdigest()
    control=ROOT/'control_v1';control.mkdir(exist_ok=False)
    assert not (ROOT/'run_v1').exists()
    env=os.environ.copy()
    env.update(OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1',PYTHONNOUSERSITE='1',PYTHONHASHSEED='0')
    command=[PYTHON,str(ROOT/'source/study.py'),'--review',str(review_path)]
    start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    save(control/'STARTED.json',{'command':command,'wall_clock_start_unix':time.time(),
                               'wall_limit_seconds':180,'CPU_child_limit_seconds':120,'automatic_retries':0})
    with (control/'stdout.log').open('xb') as stdout,(control/'stderr.log').open('xb') as stderr:
        child=subprocess.Popen(command,cwd=ROOT,env=env,stdout=stdout,stderr=stderr)
        print(json.dumps({'child_pid':child.pid,'control':str(control),'run':str(ROOT/'run_v1')}),flush=True)
        timed_out=False
        try:returncode=child.wait(timeout=180)
        except subprocess.TimeoutExpired:
            timed_out=True;child.kill();returncode=child.wait()
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'returncode':returncode,'outer_wall_seconds':time.monotonic()-start,
            'child_user_CPU_seconds':after.ru_utime-before.ru_utime,
            'child_system_CPU_seconds':after.ru_stime-before.ru_stime,'child_peak_RSS_KiB':after.ru_maxrss,
            'wall_timeout':timed_out,'automatic_retries':0}
    save(control/'RESULT.json',result);print(json.dumps(result),flush=True)
    raise SystemExit(returncode if returncode>=0 else 128-returncode)

if __name__=='__main__':main()
