"""Fixed identity, per-process bounds and pure-stdlib runtime pins."""
from pathlib import Path
import ctypes
import hashlib
import json
import os
import resource
import signal
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
EVENT='wsp4e1f-sb-fixed-residual-box-20261221-r1'

def need(ok,why):
    if not ok:raise ValueError(why)

def pin(path):
    p=Path(path)
    need(p.resolve()==p and not p.is_symlink() and p.is_file(),'original regular path')
    h=hashlib.sha256();n=0
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''):h.update(chunk);n+=len(chunk)
    return {'bytes':n,'sha256':h.hexdigest()}

def load(expected):
    path=ROOT/'preparation/PROTOCOL_FROZEN.private.json'
    raw=path.read_bytes();need(hashlib.sha256(raw).hexdigest()==expected,'frozen protocol')
    p=json.loads(raw)
    need(p['event_key']==EVENT and Path(p['event_root'])==ROOT,'fixed identity')
    release=json.loads((ROOT/'preparation/ROOT_RELEASE.json').read_bytes())
    need(release.get('authorized')is True and release.get('event_key')==EVENT
         and release.get('protocol_sha256')==expected,'independent root release')
    return p

def identity(p):
    for row in p['source_pins']+p['runtime_pins']:
        need(pin(row['path'])=={k:row[k] for k in ('bytes','sha256')},'source/runtime pin')
    return {'source':len(p['source_pins']),'runtime':len(p['runtime_pins'])}

def lower(kind,soft,hard):
    before=resource.getrlimit(kind)
    need(all(x==resource.RLIM_INFINITY or x>=y for x,y in zip(before,(soft,hard))),
         'inherited limits only decrease')
    resource.setrlimit(kind,(soft,hard))

def prepare_worker(p,parent):
    need(os.getppid()==parent,'owned parent before pdeath')
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==parent,'parent-death binding')
    r=p['resources']
    lower(resource.RLIMIT_CPU,r['worker_CPU_soft_seconds'],r['worker_CPU_hard_seconds'])
    lower(resource.RLIMIT_AS,r['worker_AS_bytes'],r['worker_AS_bytes'])
    lower(resource.RLIMIT_FSIZE,r['single_output_bytes'],r['single_output_bytes'])
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,p['affinity'])
    need(sorted(os.sched_getaffinity(0))==p['affinity'],'frozen affinity')
    need(sys.byteorder=='little' and sys.platform=='linux','original byte ABI')

class Budget:
    def __init__(self,p,wall,cpu):self.p,self.wall,self.cpu=p,wall,cpu
    def __call__(self):
        r=self.p['resources']
        need(time.monotonic()-self.wall<=r['worker_wall_seconds'],'worker wall budget')
        need(time.process_time()-self.cpu<=r['worker_CPU_soft_seconds'],'worker CPU budget')
        need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024<=r['worker_RSS_bytes'],
             'worker observed RSS')
        st=os.statvfs(ROOT)
        need(st.f_bavail*st.f_frsize>=r['minimum_free_bytes'],'output disk reserve')
