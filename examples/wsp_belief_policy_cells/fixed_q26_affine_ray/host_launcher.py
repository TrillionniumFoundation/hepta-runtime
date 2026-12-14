"""Single create-only analysis claim with bounded child and preserved failures."""
import argparse,datetime,hashlib,json,os,re,subprocess,sys,time,zipfile
from pathlib import Path

KEY='wsp-q26-fixed-belief-ray-cells-20261214-5177-v1'
BASE=Path('/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery')
ATTEMPT=BASE/'belief_policy_cells_science_attempt_v1'
PYTHON=Path('/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12')
PYTHON_SHA='869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def syncfile(path):
    with path.open('rb') as f:os.fsync(f.fileno())
    syncdir(path.parent)
def write(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    syncdir(path.parent)
    return dict(bytes=len(raw),sha256=sha(raw))

def file_identity(path):
    if path.is_symlink() or not path.is_file():raise ValueError('regular immutable file')
    raw=path.read_bytes();return dict(bytes=len(raw),sha256=sha(raw))

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--publication-commit',required=True)
    parser.add_argument('--protocol-sha256',required=True);args=parser.parse_args()
    if not re.fullmatch('[0-9a-f]{40}',args.publication_commit) or not re.fullmatch('[0-9a-f]{64}',args.protocol_sha256):
        raise ValueError('exact published identities')
    source=Path(__file__).resolve().parent
    # Mandatory exclusive science gate. No path in this module removes it.
    ATTEMPT.mkdir(exist_ok=False)
    syncdir(BASE);syncdir(ATTEMPT)
    started=utc();clock=time.monotonic();child=None;failure=None;p=None;before={};after={}
    receipt=dict(schema='ideal-policy-cell-single-attempt-transport-v1',attempt_key=KEY,
        publication_commit=args.publication_commit,protocol_sha256=args.protocol_sha256,
        publication_requires_root_exact_commit_readback=True,started_utc=started,
        child_launch_attempted=False,child_started=False,child_returncode=None,timed_out=False,
        child_wall_limit_seconds=300,operator_wall_limit_seconds=360,no_retry=True,
        numerical_analysis_is_not_model_forward=True)
    write(ATTEMPT/'ATTEMPT_CLAIM.json',receipt)
    try:
        raw=(source/'PROTOCOL_FROZEN.json').read_bytes()
        if sha(raw)!=args.protocol_sha256:raise ValueError('frozen protocol identity')
        p=json.loads(raw)
        if p['attempt_key']!=KEY or p['attempt_path']!=str(ATTEMPT):raise ValueError('frozen claim')
        for name,wanted in p['source_files'].items():
            if Path(name).name!=name or file_identity(source/name)!=wanted:raise ValueError('frozen source identity')
        qualification=p['qualification']
        if qualification['status']!='passed' or file_identity(source/qualification['file'])!={k:qualification[k] for k in ('bytes','sha256')}:
            raise ValueError('completed bound pure qualification required')
        q=json.loads((source/qualification['file']).read_bytes())
        if q['status']!='passed' or q['checks_passed']!=21 or any(q['source_sha256'][n]!=p['source_files'][n]['sha256'] for n in q['source_sha256']):
            raise ValueError('pure qualification/source linkage')
        if sha(PYTHON.read_bytes())!=PYTHON_SHA or Path(sys.executable).resolve()!=PYTHON.resolve():
            raise ValueError('existing interpreter identity')
        for name,item in p['inputs'].items():
            actual=file_identity(Path(item['path']))
            if actual!={k:item[k] for k in ('bytes','sha256')}:raise ValueError('immutable input preflight')
            before[name]=actual
        os.sched_setaffinity(0,{0})
        env=os.environ.copy()
        for name in ('PYTHONPATH','PYTHONHOME'):env.pop(name,None)
        for name in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):env[name]='1'
        env['PYTHONDONTWRITEBYTECODE']='1';env['PYTHONHASHSEED']='0'
        receipt['child_launch_attempted']=True
        write(ATTEMPT/'BEFORE_CHILD.json',receipt)
        with (ATTEMPT/'science.stdout.log').open('xb') as out,(ATTEMPT/'science.stderr.log').open('xb') as err:
            child=subprocess.Popen([str(PYTHON),'-B',str(source/'run_cells.py'),'--output',str(ATTEMPT)],
                cwd=source,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err)
            receipt['child_started']=True;receipt['child_pid']=child.pid
            try:receipt['child_returncode']=child.wait(timeout=300)
            except subprocess.TimeoutExpired:
                receipt['timed_out']=True;child.kill();receipt['child_returncode']=child.wait(timeout=10)
    except BaseException as error:failure=dict(type=type(error).__name__,message=str(error))
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            try:receipt['child_returncode']=child.wait(timeout=10)
            except subprocess.TimeoutExpired:receipt['own_child_after_kill_unknown']=True
    for name in ('science.stdout.log','science.stderr.log'):
        if (ATTEMPT/name).exists():syncfile(ATTEMPT/name)
    if p is not None:
        for name,item in p['inputs'].items():
            try:after[name]=file_identity(Path(item['path']))
            except BaseException as error:after[name]=dict(error=type(error).__name__)
    receipt['inputs_before']=before;receipt['inputs_after']=after
    receipt['all_inputs_unchanged']=bool(before) and before==after
    result=None;exact=False;progress={}
    try:
        if (ATTEMPT/'PROGRESS.json').exists():progress=json.loads((ATTEMPT/'PROGRESS.json').read_bytes())
        if (ATTEMPT/'public/RESULTS.json').exists():
            result=json.loads((ATTEMPT/'public/RESULTS.json').read_bytes())
            complete=json.loads((ATTEMPT/'public/COMPLETE.json').read_bytes())
            exact=(receipt['child_returncode']==0 and not receipt['timed_out']
                and result['status']=='complete_ideal_ray_enumeration'
                and result['protocol_sha256']==args.protocol_sha256
                and complete==dict(status=result['status'],results_sha256=sha((ATTEMPT/'public/RESULTS.json').read_bytes())))
    except BaseException as error:
        failure=failure or dict(type=type(error).__name__,message='result recovery: '+str(error))
    receipt.update(finished_utc=utc(),wall_seconds=time.monotonic()-clock,failure=failure,
        completed_ideal_analysis=bool(exact and receipt['all_inputs_unchanged'] and failure is None),
        last_durable_progress=progress,
        actual_counters_exact=bool(exact),
        numerical_work_possible_upper_bounds=None if p is None or exact or not receipt['child_launch_attempted'] else p['limits'],
        missing_or_partial_counters_are_not_zero_work_claim=True)
    write(ATTEMPT/'HOST_TRANSPORT_RECEIPT.json',receipt)
    members={}
    for path in sorted(ATTEMPT.rglob('*')):
        if path.is_file():members[str(path.relative_to(ATTEMPT))]=file_identity(path)
    write(ATTEMPT/'EVIDENCE_MANIFEST.json',dict(files=members,
        private_paths=[n for n in members if n.startswith('private/')],
        complete_ideal_analysis=receipt['completed_ideal_analysis']))
    paths=sorted(n for n in members)+['EVIDENCE_MANIFEST.json']
    for filename,public_only in [('belief_policy_cells_private.zip',False),('belief_policy_cells_public.zip',True)]:
        with zipfile.ZipFile(ATTEMPT/filename,'x',compression=zipfile.ZIP_DEFLATED) as z:
            for name in paths:
                if not public_only or not name.startswith('private/'):z.write(ATTEMPT/name,name)
        syncfile(ATTEMPT/filename)
    print(json.dumps(dict(completed_ideal_analysis=receipt['completed_ideal_analysis'],
        attempt=str(ATTEMPT),child_returncode=receipt['child_returncode'],
        counters=None if result is None else result.get('counters'),
        public_archive=file_identity(ATTEMPT/'belief_policy_cells_public.zip'),
        private_archive=file_identity(ATTEMPT/'belief_policy_cells_private.zip')),sort_keys=True),flush=True)
    return 0 if receipt['completed_ideal_analysis'] else 2

if __name__=='__main__':raise SystemExit(main())
