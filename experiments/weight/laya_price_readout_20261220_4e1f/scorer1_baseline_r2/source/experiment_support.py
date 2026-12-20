"""Offline scientific owner support. This is not a native publisher or trading API."""
from pathlib import Path
import hashlib
import json
import os
import stat
import sys
from capture_contract import read_pin,read_stable,unique_json

class ResourceLimitError(RuntimeError):
    pass


def canonical(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def load_approved(protocol_path,phase):
    raw=read_stable(protocol_path);p=unique_json(raw)
    if p.get('status')!='FROZEN_APPROVED' or p.get('phase')!=phase:
        raise ValueError('NO_FROZEN_EXECUTION_RELEASE')
    cp=p['contract_pin'];contract_raw=read_pin(cp['path'],cp['sha256']);c=unique_json(contract_raw)
    rp=p['release_pin'];release=unique_json(read_pin(rp['path'],rp['sha256']))
    if release.get('status')!='APPROVED_ONCE' or release.get('phase')!=phase or release.get('contract_sha256')!=cp['sha256'] or release.get('event_key')!=c['event_key']:
        raise ValueError('ROOT_RELEASE_BINDING')
    if c.get('phase')!=phase or c.get('native_owner_calls')!=0 or c.get('encoder_calls')!=0:
        raise ValueError('OFFLINE_SCOPE')
    return p,c,sha(raw)


def verify_manifest(pin):
    d=unique_json(read_pin(pin['path'],pin['sha256']))
    seen=set()
    for item in d['files']:
        if item['path'] in seen:raise ValueError('MANIFEST_DUPLICATE_PATH')
        seen.add(item['path'])
        raw=read_pin(item['path'],item['sha256'])
        if len(raw)!=item['bytes']:raise ValueError('INPUT_SIZE_PIN')
    return len(d['files'])


def file_sha(path):
    p=Path(path)
    fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW);h=hashlib.sha256()
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size>4*1024**3:raise ValueError('NUMERIC_IMAGE_PATH_OR_SIZE')
        total=0
        while True:
            b=os.read(fd,1024*1024)
            if not b:break
            h.update(b);total+=len(b)
            if total>before.st_size:raise ValueError('NUMERIC_IMAGE_GREW')
        after=os.fstat(fd)
        attrs=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink','st_mode')
        if total!=before.st_size or any(getattr(before,k)!=getattr(after,k) for k in attrs):
            raise ValueError('NUMERIC_IMAGE_CHANGED_DURING_READ')
    finally:os.close(fd)
    return h.hexdigest()


def verify_loaded_image_membership(profile):
    bound={str(Path(x['path']).resolve()) for x in profile['numeric_images']}
    mapped=set()
    with Path('/proc/self/maps').open('rb') as stream:raw=stream.read(1024*1024+1)
    if len(raw)>1024*1024:raise ValueError('LOADED_MAPS_SIZE_LIMIT')
    for line in raw.decode('utf-8').splitlines():
        fields=line.split(maxsplit=5)
        if len(fields)!=6 or not fields[5].startswith('/'):continue
        if fields[5].endswith(' (deleted)'):raise ValueError('DELETED_LOADED_IMAGE')
        path=Path(fields[5].replace('\\040',' ').replace('\\011','\t')).resolve()
        if '.so' in path.name or path==Path(sys.executable).resolve():mapped.add(str(path))
    unbound=sorted(mapped-bound)
    if unbound:raise ValueError('UNBOUND_LOADED_NUMERIC_IMAGES:'+repr(unbound))
    return {'mapped_image_count':len(mapped),'unbound_paths':[]}


def verify_runtime(pin,*,loaded=False):
    d=unique_json(read_pin(pin['path'],pin['sha256']))
    if str(Path(sys.executable).resolve())!=d['python_executable'] or sys.version!=d['python_version']:
        raise ValueError('PYTHON_PROFILE')
    if file_sha(Path(sys.executable).resolve())!=d['python_sha256']:
        raise ValueError('PYTHON_ELF')
    for x in d['numeric_images']:
        if Path(x['path']).stat().st_size!=x['bytes'] or file_sha(x['path'])!=x['sha256']:
            raise ValueError('NUMERIC_IMAGE_CHANGED')
    for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):
        if os.environ.get(key)!='1':raise ValueError('FIXED_THREAD_PROFILE')
    for key,value in d.get('environment',d.get('thread_environment',{})).items():
        if os.environ.get(key)!=value:raise ValueError('FROZEN_CPU_ENVIRONMENT')
    if 'affinity' in d and sorted(os.sched_getaffinity(0))!=d['affinity']:
        raise ValueError('FROZEN_CPU_AFFINITY')
    if loaded:
        import numpy as np
        import torch
        if np.__version__!=d['numpy_version'] or torch.__version__!=d['torch_version']:
            raise ValueError('LOADED_FRAMEWORK_VERSION')
        if torch.get_num_threads()!=1 or torch.get_num_interop_threads()!=1:
            raise ValueError('TORCH_THREADS')
        if torch.cuda.is_initialized():raise ValueError('GPU_INITIALIZED_IN_CPU_EVENT')
        for fd in Path('/proc/self/fd').iterdir():
            try:target=os.readlink(fd)
            except FileNotFoundError:continue
            if target=='/dev/kfd' or target.startswith('/dev/dri/'):
                raise ValueError('GPU_DESCRIPTOR_IN_CPU_EVENT')
        bound={str(Path(x['path']).resolve()) for x in d['numeric_images']}
        for mod in (np,torch,np.random._pcg64,np.random._generator,np.random.bit_generator,
                    np._core._multiarray_umath,np.linalg._umath_linalg,torch._C):
            if str(Path(mod.__file__).resolve()) not in bound:raise ValueError('UNBOUND_NUMERIC_MODULE')
        verify_loaded_image_membership(d)
    return d


def cpu_runtime_boundary(evidence,name,torch,pin):
    # Read only state and GPU-descriptor targets; never enumerate GPU devices or close a descriptor.
    initialized=bool(torch.cuda.is_initialized())
    descriptors=[]
    for fd in Path('/proc/self/fd').iterdir():
        try:target=os.readlink(fd)
        except FileNotFoundError:continue
        if target=='/dev/kfd' or target.startswith('/dev/dri/'):
            descriptors.append({'fd':fd.name,'target':target})
    state={'schema':'wsp.price.readonly-CPU-boundary.v1',
           'torch_cuda_is_initialized':initialized,
           'GPU_descriptor_targets':sorted(descriptors,key=lambda x:int(x['fd'])),
           'snapshot_atomic':False,'device_count_or_is_available_called':False,
           'file_descriptors_closed':0}
    evidence.json(name,state)
    if initialized or descriptors:raise ValueError('GPU_CONTEXT_OR_DESCRIPTOR_AT_CPU_BOUNDARY')
    return verify_runtime(pin,loaded=True)


class Evidence:
    def __init__(self,root,cap):
        self.root=Path(root)
        if not self.root.is_absolute() or self.root.parent.resolve()!=self.root.parent:
            raise ValueError('OUTPUT_PARENT')
        self.root.mkdir(mode=0o700)
        self.cap=cap;self.bytes=0;self.records=[]

    def write(self,name,raw):
        q=Path(name)
        if q.is_absolute() or '..' in q.parts:raise ValueError('OUTPUT_RELATIVE_PATH')
        if self.bytes+len(raw)>self.cap:raise ResourceLimitError('OUTPUT_CAP')
        self.bytes+=len(raw)
        p=self.root/q;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        if p.read_bytes()!=raw:raise ValueError('OUTPUT_READBACK')
        item={'path':name,'bytes':len(raw),'sha256':sha(raw)};self.records.append(item)
        return item

    def json(self,name,value):return self.write(name,canonical(value))

    def finish(self):
        return self.json('MANIFEST.json',{'files':list(self.records),'content_bytes_before_manifest':self.bytes})
