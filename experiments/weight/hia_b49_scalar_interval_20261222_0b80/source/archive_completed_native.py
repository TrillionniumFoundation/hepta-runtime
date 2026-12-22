"""Archive fixed, already completed native inputs and outputs. No target execution."""
import time
START = time.monotonic()
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import zipfile

ROOT = Path('/home/qian-qi/wsp0b80-hia-b49-scalar-interval-v1')
OUT = ROOT / 'native_archive_once'
KEY = 'wsp0b80-hia-b49-completed-native-byte-archive-once-v1'
READ_CAP = 8 << 20
WRITE_CAP = 2 << 20
read_bytes = written = 0

def need(ok, message):
    if not ok:
        raise ValueError(message)

def stop(sig, frame):
    raise TimeoutError('archive resource signal %d' % sig)

def ident(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_nlink, s.st_uid,
            s.st_gid, s.st_mtime_ns, s.st_ctime_ns)

def read(path, pin=None, cap=2 << 20):
    global read_bytes
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and a.st_uid == os.getuid()
             and 0 <= a.st_size <= cap, 'regular owned bounded file')
        need(read_bytes + a.st_size + 1 <= READ_CAP, 'read precharge cap')
        read_bytes += a.st_size + 1
        left, parts = a.st_size + 1, []
        while left:
            b = os.read(fd, min(left, 65536))
            if not b:
                break
            parts.append(b)
            left -= len(b)
        raw = b''.join(parts)
        need(len(raw) == a.st_size and ident(a) == ident(os.fstat(fd)) == ident(Path(path).lstat()),
             'stable complete read')
        if pin is not None:
            need(len(raw) == pin['bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256'],
                 'pinned full bytes')
        return raw
    finally:
        os.close(fd)

def encode(x):
    return (json.dumps(x, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()

def write(path, raw):
    global written
    need(len(raw) <= 2 << 20 and written + len(raw) <= WRITE_CAP, 'write precharge cap')
    written += len(raw)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    pin = {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    need(read(path, pin) == raw, 'published bytes readback')
    return pin

def sync():
    for p in (OUT, ROOT):
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

def usage():
    u = resource.getrusage(resource.RUSAGE_SELF)
    return {'CPU_seconds': u.ru_utime+u.ru_stime, 'wall_seconds': time.monotonic()-START,
            'peak_RSS_KiB': u.ru_maxrss, 'read_precharged_bytes': read_bytes, 'written_bytes': written}

def main(sha):
    for k, v in ((resource.RLIMIT_CPU,(10,12)), (resource.RLIMIT_AS,(256<<20,256<<20)),
                 (resource.RLIMIT_FSIZE,(2<<20,2<<20)), (resource.RLIMIT_CORE,(0,0)),
                 (resource.RLIMIT_NOFILE,(64,64))):
        resource.setrlimit(k,v)
    os.sched_setaffinity(0,{0})
    os.setpriority(os.PRIO_PROCESS,0,15)
    signal.signal(signal.SIGALRM,stop)
    signal.signal(signal.SIGXCPU,stop)
    signal.setitimer(signal.ITIMER_REAL,max(.001,20-(time.monotonic()-START)))
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated stdlib')
    raw=read(ROOT/'NATIVE_ARCHIVE_INPUTS_FROZEN.json',cap=256<<10)
    need(hashlib.sha256(raw).hexdigest()==sha,'archive input identity')
    p=json.loads(raw)
    need(p['key']==KEY and p['root']==str(ROOT) and len(p['files'])==417,'fixed identity and count')
    need(p['source']['path']==str(Path(__file__)),'fixed source')
    read(Path(__file__),p['source'],cap=16384)
    need(len({r['name'] for r in p['files']})==417 and len({r['path'] for r in p['files']})==417,
         'unique fixed input paths')
    expected_native={Path(r['name']).name for r in p['files'] if r['name'].startswith('native_once/')}
    need(len(expected_native)==277,'complete native manifest census')
    observed=[]
    with os.scandir(ROOT/'native_once') as entries:
        for entry in entries:
            need(len(observed)<277 and entry.is_file(follow_symlinks=False),'bounded native directory')
            observed.append(entry.name)
    need(set(observed)==expected_native,'complete native directory member set')
    OUT.mkdir(mode=0o700)
    result={'schema':'hepta.b49.completed-native-byte-archive.v1','key':KEY,'passed':False,
            'new_native_reference_BFS_model_LP_DP_PMF':0,'automatic_retry':False,
            'input_manifest_sha256':sha}
    try:
        mem=io.BytesIO()
        members=[]
        with zipfile.ZipFile(mem,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
            for ref in p['files']:
                rel=Path(ref['name'])
                need(not rel.is_absolute() and rel.parts and all(x not in ('','.','..') for x in rel.parts),
                     'safe archive member')
                need(ref['path']==str(ROOT/rel),'fixed source root')
                body=read(ref['path'],ref)
                zi=zipfile.ZipInfo(ref['name'],date_time=(1980,1,1,0,0,0))
                zi.compress_type=zipfile.ZIP_DEFLATED
                zi.external_attr=0o600<<16
                z.writestr(zi,body)
                members.append({k:ref[k] for k in ('name','bytes','sha256')})
                need(mem.tell()<=1536<<10,'in-memory compressed limit')
            manifest=encode({'schema':'hepta.b49.private-native-members.v1','members':members,
                'external_system_tool':p['external_system_tool'],'zero_new_native_calls':True})
            need(len(manifest)<=128<<10,'member manifest bound')
            z.writestr('ARCHIVE_MANIFEST.json',manifest)
        body=mem.getvalue()
        need(len(body)<=1536<<10,'final archive bound before publication')
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            need(len(z.infolist())==418 and z.testzip() is None,'complete CRC and census')
            for ref in members:
                b=z.read(ref['name'])
                need(len(b)==ref['bytes'] and hashlib.sha256(b).hexdigest()==ref['sha256'],
                     'every member full bytes')
        archive=write(OUT/'Hepta_B49_Scalar_Interval_Native_Complete_20261222_0b80.private.zip',body)
        result.update(passed=True,archive=archive,original_members=417,total_members=418,
                      original_member_bytes=sum(r['bytes'] for r in members))
    except BaseException as exc:
        result.update(error_type=type(exc).__name__,error=str(exc)[:1024])
    result['usage_before_result']=usage()
    result_pin=write(OUT/'RESULT.json',encode(result))
    sync()
    print(json.dumps({'key':KEY,'passed':result['passed'],'result':result_pin,
                      'archive':result.get('archive'),'post_fsync':usage()},sort_keys=True),flush=True)
    u=usage()
    okay=result['passed'] and u['CPU_seconds']<=10 and u['wall_seconds']<=20
    signal.setitimer(signal.ITIMER_REAL,0)
    return 0 if okay else 1

if __name__=='__main__':
    try:
        need(len(sys.argv)==2 and len(sys.argv[1])==64,'explicit input SHA')
        raise SystemExit(main(sys.argv[1]))
    except SystemExit:
        raise
    except BaseException as exc:
        print(json.dumps({'key':KEY,'passed':False,'error_type':type(exc).__name__,
                          'error':str(exc)[:1024],'usage':usage()},sort_keys=True),flush=True)
        raise SystemExit(1)
