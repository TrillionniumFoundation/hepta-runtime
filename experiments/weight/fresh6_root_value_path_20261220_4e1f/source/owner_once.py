"""One bounded exposed root-value score-path worker with an owned group; preserve every terminal."""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[1]
def need(v,m):
    if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def put(name,x):
    with (ROOT/name).open('xb') as f:f.write((json.dumps(x,sort_keys=True,separators=(',',':'))+'\n').encode());f.flush();os.fsync(f.fileno())
def run(a):
    start=time.monotonic();cpu=time.process_time();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    pb=(ROOT/'preparation/PROTOCOL_FROZEN.json').read_bytes();need(sha(pb)==a.protocol_sha256,'frozen protocol')
    p=json.loads(pb);need(p['status']=='ROOT_APPROVED_EXPOSED_ROOT_VALUE_SCORE_PATH','root release')
    need(not (ROOT/'run').exists() and not (ROOT/'LAUNCH_INTENT.json').exists(),'one original owner')
    saved=json.loads((ROOT/'PRELAUNCH_SAVED.json').read_text());need(saved['saved'] is True and saved['protocol_sha256']==a.protocol_sha256,'prelaunch persistence')
    need(os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize>=512*1024**2,'free output reserve')
    need(str(Path(sys.executable).resolve())==p['python_executable'],'fixed Python executable')
    mp=p['manifest_pin'];mb=(ROOT/mp['path']).read_bytes();need(len(mb)==mp['bytes'] and sha(mb)==mp['sha256'],'manifest identity')
    for r in json.loads(mb)['files']:
        b=(ROOT/r['path']).read_bytes();need(len(b)==r['bytes'] and sha(b)==r['sha256'],'complete source/input identity')
    argv=[p['python_executable'],'-I','-S','-B',str(ROOT/'source/worker_entry.py'),'--protocol-sha256',a.protocol_sha256,'--parent',str(os.getpid())]
    def limits():
        for name,new in [('CPU',(240,241)),('AS',(2147483648,2147483648)),('FSIZE',(8388608,8388608)),('CORE',(0,0))]:
            k=getattr(resource,'RLIMIT_'+name);old=resource.getrlimit(k)
            need(all(x==resource.RLIM_INFINITY or y<=x for x,y in zip(old,new)),'lower limits only')
            resource.setrlimit(k,new)
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    (ROOT/'run').mkdir(mode=0o700)
    put('LAUNCH_INTENT.json',{'event_key':p['event_key'],'protocol_sha256':a.protocol_sha256,'argv':argv,'one_worker':True,'automatic_retry':False})
    proc=None;reason=None;rc=None;peak=0;signals=[]
    try:
        with (ROOT/'worker.stdout').open('xb') as out,(ROOT/'worker.stderr').open('xb') as err:
            proc=subprocess.Popen(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
                start_new_session=True,close_fds=True,preexec_fn=limits,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            put('CHILD_STARTED.json',{'pid':proc.pid,'parent':os.getpid()})
            while proc.poll() is None:
                if time.monotonic()-start>320:raise TimeoutError('owned wall cap')
                try:
                    s=Path(f'/proc/{proc.pid}/status').read_text();rss=next((int(x.split()[1])*1024 for x in s.splitlines() if x.startswith('VmRSS:')),0);peak=max(peak,rss)
                    if rss>1024**3:raise MemoryError('sampled worker RSS cap')
                except FileNotFoundError:pass
                if sum(x.stat().st_size for x in (ROOT/'run').rglob('*') if x.is_file())>128*1024**2:raise ValueError('output cap')
                try:proc.wait(timeout=.25)
                except subprocess.TimeoutExpired:pass
            rc=proc.returncode
    except BaseException as e:reason=type(e).__name__+': '+str(e)
    finally:
        if proc is not None and proc.poll() is None:
            for sig,wait in [(signal.SIGTERM,2),(signal.SIGKILL,3)]:
                if proc.poll() is not None:break
                try:os.killpg(proc.pid,sig);signals.append(signal.Signals(sig).name)
                except ProcessLookupError:pass
                try:proc.wait(timeout=wait)
                except subprocess.TimeoutExpired:pass
        if proc is not None:rc=proc.poll()
    result=None;parse_error=None
    try:
        b=(ROOT/'run/RESULT.json').read_bytes();need(len(b)<=8388608,'receipt bound');result=json.loads(b)
        need(result['protocol_sha256']==a.protocol_sha256 and result['event_key']==p['event_key'],'worker binding')
    except BaseException as e:parse_error=type(e).__name__+': '+str(e)
    after=resource.getrusage(resource.RUSAGE_CHILDREN);child=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    own=time.process_time()-cpu;wall=time.monotonic()-start
    success=rc==0 and reason is None and parse_error is None and result is not None and result['status']=='COMPLETE_EXPOSED_ROOT_VALUE_SCORE_PATH' and child+own<=250 and wall<=325
    terminal={'status':'COMPLETE' if success else 'FAILED_PRESERVED_NO_RETRY','event_key':p['event_key'],'protocol_sha256':a.protocol_sha256,'child_exit_code':rc,'error':reason,'parse_error':parse_error,'signals':signals,'owner_CPU':own,'reaped_child_CPU':child,'combined_CPU':own+child,'owner_wall':wall,'peak_sampled_worker_RSS':peak,'peak_reaped_child_RSS':after.ru_maxrss*1024,'counts':result.get('counts') if result else 'UNKNOWN','quality_admission':False,'nested_times_do_not_add':True}
    put('OWNER_RESULT.json',terminal);print(json.dumps(terminal,sort_keys=True));return 0 if success else 1
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--protocol-sha256',required=True);raise SystemExit(run(a.parse_args()))
